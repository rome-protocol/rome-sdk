//! Pack planning for multi-`DoTx` batching.
//!
//! A single-lane packer pulls a FIFO batch of signed txs, emulates them in
//! order against an accumulating overlay (see [`super::overlay::OverlayStore`]),
//! and composes the longest prefix that still fits one atomic Solana tx. This
//! module is the pure decision core: given each candidate's emulation outcome
//! and the running composed cost, it picks how many leading txs to pack.
//!
//! The whole pack is atomic on-chain, so a tx that fails emulation (would
//! revert) poisons it — the prefix must end before that tx. The poison tx and
//! everything after it are the caller's to submit individually (the fallback)
//! or to carry into the next pack.

use {
    crate::error::ProgramResult,
    solana_sdk::{instruction::Instruction, pubkey::Pubkey},
    std::collections::BTreeSet,
};
#[cfg(feature = "emulator-inproc")]
use {
    super::{overlay::OverlayStore, TxBuilder},
    crate::{error::RomeEvmError, EmulationApi, FlowView},
    mollusk::Mollusk,
    solana_sdk::account::Account,
    std::{collections::HashMap, sync::Arc},
};

/// Caps for a single packed Solana tx. The byte/CU defaults are the Solana
/// protocol hard limits; `max_count` is an operator-tunable ceiling.
#[derive(Debug, Clone, Copy)]
pub struct PackLimits {
    pub max_count: usize,
    pub max_bytes: usize,
    pub max_cu: u32,
    /// Union-gate ceiling (v1 composer, §2.5.2): the running UNIQUE-account
    /// count across every ix accepted into the pack so far must never exceed
    /// this. v1's hard per-message cap is 64 addresses; 60 leaves headroom
    /// for the payer + rome program id + ComputeBudget program id (+
    /// ed25519, when present) that the compose chokepoint adds on top of the
    /// planner's tx-account union. No prod traffic hits this today (no
    /// single-EVM-tx flow composes >62 accounts), but the gate ships with
    /// the composer rather than waiting for a live overflow.
    pub max_accounts: usize,
    /// Bounded retries (fixed 50, 100, 200 ms backoff) of a TRANSIENT RPC
    /// failure — HTTP 502/503/504 or a connection reset/refused — on the
    /// overlay's base account reads during pack emulation. Timeouts and
    /// 429 are NOT retried. Clamped to at most 3 (`MAX_ACCOUNT_READ_RETRIES`),
    /// so one read waits at most ~350 ms extra whatever is configured. 0 = off
    /// = no retry, exactly today's behaviour. Pack path only — no other read
    /// path consults this.
    pub account_read_retries: u32,
}

impl PackLimits {
    /// Solana protocol caps: v1's 4096-byte packet (`solana_message::v1::
    /// MAX_TRANSACTION_SIZE` — was the legacy 1232 B tx size), compute
    /// budget 1.4M CU, with a conservative default count ceiling.
    pub fn solana() -> Self {
        Self {
            max_count: 16,
            max_bytes: solana_message::v1::MAX_TRANSACTION_SIZE,
            max_cu: 1_400_000,
            max_accounts: 60,
            account_read_retries: 0,
        }
    }
}

/// Outcome of emulating the next FIFO tx against the pack's accumulating
/// overlay. For [`Candidate::Emulated`], `bytes`/`cu` are the running totals
/// for the pack **through and including** this tx — the packer composes
/// incrementally and measures the serialized Solana tx + accumulated CU after
/// adding each ix.
#[derive(Debug, Clone, Copy)]
pub enum Candidate {
    Emulated { bytes: usize, cu: u32 },
    /// Emulation failed against the overlay (the tx would revert) — it poisons
    /// the atomic pack.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// Every candidate packed.
    AllConsumed,
    /// A candidate would push the pack past `max_count` / `max_bytes` / `max_cu`.
    LimitExceeded,
    /// A candidate failed emulation (would revert) and poisons the pack.
    EmulationFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackPlan {
    /// Number of leading txs that pack together atomically within the limits.
    pub take: usize,
    pub stop: StopReason,
}

/// Choose the longest FIFO prefix that all emulate atomically and whose composed
/// Solana tx stays within `limits`. Stops at the first tx that fails emulation
/// (poison) or would breach a limit; `take` excludes that tx.
pub fn plan_prefix(candidates: &[Candidate], limits: &PackLimits) -> PackPlan {
    for (i, candidate) in candidates.iter().enumerate() {
        match candidate {
            Candidate::Failed => {
                return PackPlan {
                    take: i,
                    stop: StopReason::EmulationFailed,
                };
            }
            Candidate::Emulated { bytes, cu } => {
                let count = i + 1;
                if count > limits.max_count || *bytes > limits.max_bytes || *cu > limits.max_cu {
                    return PackPlan {
                        take: i,
                        stop: StopReason::LimitExceeded,
                    };
                }
            }
        }
    }
    PackPlan {
        take: candidates.len(),
        stop: StopReason::AllConsumed,
    }
}

/// One tx's contribution to a pack: the built rome-evm `DoTx` instruction and
/// the compute units its execution consumes.
#[derive(Debug)]
pub struct EmulatedTx {
    pub ix: Instruction,
    pub cu: u32,
}

/// Emulates one tx against the pack's accumulating overlay, merging its writes
/// so the next tx sees them. `Err` means the tx fails emulation (would revert)
/// — it poisons the atomic pack. The real impl drives `emulator::emulate` +
/// Mollusk + `TxBuilder::build_ix`; tests use a mock.
///
/// TODO(emulator-rpc): keyed on `OverlayStore` (`tx/overlay.rs`), which
/// implements the inproc-only `AccountStorage` trait — gated alongside it
/// until the pack path grows an RPC-backed overlay equivalent.
#[cfg(feature = "emulator-inproc")]
pub trait OverlayEmulator {
    fn emulate_next(&self, overlay: &OverlayStore, rlp: &[u8]) -> ProgramResult<EmulatedTx>;
}

/// The packable prefix: the rome-evm ixs that compose into one atomic Solana tx
/// (`ixs.len() == take`), plus why packing stopped. `txs[take..]` is the
/// remainder — the caller submits it individually (poison) or in the next pack.
#[derive(Debug)]
pub struct BuiltPack {
    pub ixs: Vec<Instruction>,
    pub take: usize,
    pub stop: StopReason,
    /// Summed measured cu of the ACCEPTED prefix only (`cu_acc` at the point
    /// packing stopped) — never the poisoned/over-limit/never-emulated tail.
    /// The caller right-sizes the SENT tx's requested cu from this
    /// instead of composing with the flat fit-check bound (`limits.max_cu`).
    pub cu: u32,
}

/// Build the longest packable FIFO prefix of `txs`: emulate each in order
/// against `overlay` (threading writes), append its ix, and re-measure the
/// composed size. Stops — excluding the offending tx — at the first limit
/// breach (`max_count` / `max_bytes` / `max_cu`) or poison. `measure` composes
/// the running ix list and returns its serialized Solana-tx byte length.
#[cfg(feature = "emulator-inproc")]
pub fn build_pack<E, M>(
    emulator: &E,
    overlay: &OverlayStore,
    txs: &[Vec<u8>],
    measure: M,
    limits: &PackLimits,
) -> BuiltPack
where
    E: OverlayEmulator,
    M: Fn(&[Instruction]) -> usize,
{
    let mut ixs: Vec<Instruction> = Vec::new();
    let mut cu_acc: u32 = 0;
    // Union-gate: running UNIQUE account-key set across every ix accepted so
    // far (§2.5.2). Tracked alongside bytes/cu so a candidate that would push
    // the union past `max_accounts` is excluded the same way an over-budget
    // byte/CU candidate is.
    let mut accounts_acc: BTreeSet<Pubkey> = BTreeSet::new();

    for rlp in txs {
        if ixs.len() >= limits.max_count {
            let take = ixs.len();
            return BuiltPack { ixs, take, stop: StopReason::LimitExceeded, cu: cu_acc };
        }
        match emulator.emulate_next(overlay, rlp) {
            Err(_) => {
                let take = ixs.len();
                return BuiltPack { ixs, take, stop: StopReason::EmulationFailed, cu: cu_acc };
            }
            Ok(EmulatedTx { ix, cu }) => {
                let mut accounts_next = accounts_acc.clone();
                accounts_next.extend(ix.accounts.iter().map(|m| m.pubkey));
                accounts_next.insert(ix.program_id);

                ixs.push(ix);
                let bytes = measure(&ixs);
                let cu_next = cu_acc.saturating_add(cu);
                if bytes > limits.max_bytes
                    || cu_next > limits.max_cu
                    || accounts_next.len() > limits.max_accounts
                {
                    ixs.pop();
                    let take = ixs.len();
                    return BuiltPack { ixs, take, stop: StopReason::LimitExceeded, cu: cu_acc };
                }
                cu_acc = cu_next;
                accounts_acc = accounts_next;
            }
        }
    }

    let take = ixs.len();
    BuiltPack { ixs, take, stop: StopReason::AllConsumed, cu: cu_acc }
}

/// Fixed user-facing message for a panic contained on the pack path.
/// The raw panic text can carry the upstream RPC URL, so it is
/// neither returned nor logged (only a fixed category line is logged).
pub const PACK_PANIC_USER_MSG: &str = "pack emulation failed (upstream error); retry";

/// Await `fut`, containing a panic raised while polling it. Used by
/// `send_pack` around its non-pack `send_transaction` legs, whose synchronous
/// `emulator::emulate` can hit the same program-crate storage `expect` and
/// would otherwise unwind the calling tokio worker. A panic is answered with the
/// fixed-message `Err` and a fixed-category log line (no payload text).
pub async fn contain_panic<F, T>(fut: F) -> ProgramResult<T>
where
    F: std::future::Future<Output = ProgramResult<T>>,
{
    use futures::FutureExt;
    match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
        Ok(res) => res,
        Err(payload) => {
            // Fixed category only: no text of the panic payload is logged or
            // returned (it can carry the upstream RPC URL + key).
            tracing::error!(
                "send leg panicked (upstream account read or emulator error); \
                 answered with a retryable error"
            );
            Err(pack_panic_error(no_answer_panic(payload.as_ref())))
        }
    }
}

/// Whether a panic came from a Solana node that gave no answer. The payload is
/// only tested, never kept.
fn no_answer_panic(payload: &(dyn std::any::Any + Send)) -> bool {
    payload
        .downcast_ref::<String>()
        .is_some_and(|text| rome_solana::failover::no_answer_text(text))
}

fn pack_panic_error(no_answer: bool) -> crate::error::RomeEvmError {
    let message = PACK_PANIC_USER_MSG.to_string();
    if no_answer {
        crate::error::RomeEvmError::SolanaTransport(message)
    } else {
        crate::error::RomeEvmError::Custom(message)
    }
}

/// Run [`build_pack`] on the blocking pool, mirroring `run_blocking` in
/// `emulator_backend/inproc.rs`. Emulation drives the audited program crate,
/// whose storage handler `expect`s on a failed account read (e.g. an RPC 503)
/// and would otherwise unwind the calling tokio worker — killing the proxy's
/// packer task for good. On the blocking pool a panic surfaces as a
/// `JoinError`, returned here as `Err(`[`PACK_PANIC_USER_MSG`]`)` so the caller
/// fails the group instead of unwinding. The panic payload is never logged or
/// returned (it can carry the upstream RPC URL + API key); only a fixed
/// category line is logged.
#[cfg(feature = "emulator-inproc")]
pub async fn build_pack_blocking<E, M>(
    emulator: E,
    overlay: OverlayStore,
    txs: Vec<Vec<u8>>,
    measure: M,
    limits: PackLimits,
) -> Result<BuiltPack, String>
where
    E: OverlayEmulator + Send + 'static,
    M: Fn(&[Instruction]) -> usize + Send + 'static,
{
    build_pack_on_blocking_pool(emulator, overlay, txs, measure, limits)
        .await
        .map_err(|_| PACK_PANIC_USER_MSG.to_string())
}

/// [`build_pack_blocking`], with the failure as the error `send_pack` returns.
#[cfg(feature = "emulator-inproc")]
pub(crate) async fn build_pack_on_blocking_pool<E, M>(
    emulator: E,
    overlay: OverlayStore,
    txs: Vec<Vec<u8>>,
    measure: M,
    limits: PackLimits,
) -> Result<BuiltPack, crate::error::RomeEvmError>
where
    E: OverlayEmulator + Send + 'static,
    M: Fn(&[Instruction]) -> usize + Send + 'static,
{
    tokio::task::spawn_blocking(move || build_pack(&emulator, &overlay, &txs, measure, &limits))
        .await
        .map_err(|e| {
            let panicked = e.is_panic();
            if panicked {
                tracing::error!(
                    "pack emulation panicked (upstream account read or emulator error); \
                     group answered with retryable error"
                );
            } else {
                tracing::error!(
                    "pack emulation task did not complete; group answered with retryable error"
                );
            }
            pack_panic_error(panicked && no_answer_panic(e.into_panic().as_ref()))
        })
}

/// Production [`OverlayEmulator`]: drives the real emulator + Mollusk per tx,
/// threading post-state into the overlay. Build once per pack with the chain's
/// program account + ELF (e.g. via [`crate::util::load_upgradeable_program`]).
#[cfg(feature = "emulator-inproc")]
pub struct RomeOverlayEmulator {
    pub program_id: Pubkey,
    pub payer: Pubkey,
    pub fee_recipient: Vec<u8>,
    pub program_store: HashMap<Pubkey, Account>,
    pub program_elf: HashMap<Pubkey, Account>,
}

#[cfg(feature = "emulator-inproc")]
impl OverlayEmulator for RomeOverlayEmulator {
    fn emulate_next(&self, overlay: &OverlayStore, rlp: &[u8]) -> ProgramResult<EmulatedTx> {
        // `[DoTx] || fee_block(0) || rlp` (mirrors AtomicTx::tx_data). Pack
        // is unpriced — `fee_recipient` here already carries a 0 pri_fee
        // stamped by the caller (`client_state_advance.rs`); no restamp.
        let mut data = vec![crate::instruction::Instruction::DoTx as u8];
        data.extend_from_slice(&self.fee_recipient);
        data.extend_from_slice(rlp);

        // Reads resolve overlay-first; the clone shares the same overlay map,
        // so the merge below is visible to the caller's handle.
        let storage: Arc<dyn crate::AccountStorage> =
            Arc::new(overlay.clone());
        let mut emu = emulator::emulate(&self.program_id, &data, &self.payer, storage, None)?;
        if emu.flow() != FlowView::Atomic {
            return Err(RomeEvmError::Custom("tx is not atomic; cannot pack".to_string()));
        }
        emu.extend_original(self.program_store.clone());
        emu.extend_upgradeable_elf(self.program_elf.clone());

        let ix = TxBuilder::build_ix(&self.program_id, &emu, data);
        // Current-block clock: pack is the common-case coalesce path and takes no
        // next-block sizing (the atomic recompose-on-exceed path is the only
        // next-block consumer).
        let res = Mollusk::new(emu.original_accounts(), &emu.upgradeable_elf_accounts())?
            .execute_with_sysvar(&ix, None)?;
        if !Mollusk::is_success(&res) {
            return Err(RomeEvmError::Custom(
                "tx mollusk execution failed; cannot pack".to_string(),
            ));
        }
        overlay.merge_writes(res.resulting_accounts);

        Ok(EmulatedTx {
            ix,
            cu: res.compute_units_consumed as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> PackLimits {
        PackLimits {
            max_count: 4,
            max_bytes: 4096,
            max_cu: 1_400_000,
            max_accounts: 60,
            account_read_retries: 0,
        }
    }

    /// `PackLimits::solana()` must pack against the v1 4096-byte packet,
    /// not the legacy 1232-byte one — candidates whose composed bytes
    /// straddle 1232..4096 must pack MORE than the count that stops at 1232.
    #[test]
    fn pack_fills_v1_4096_not_legacy_1232() {
        let c = vec![
            Candidate::Emulated { bytes: 1200, cu: 100_000 },
            Candidate::Emulated { bytes: 1800, cu: 100_000 }, // > legacy 1232
            Candidate::Emulated { bytes: 2500, cu: 100_000 },
            Candidate::Emulated { bytes: 3200, cu: 100_000 },
            Candidate::Emulated { bytes: 3900, cu: 100_000 }, // <= v1 4096
            Candidate::Emulated { bytes: 4200, cu: 100_000 }, // > v1 4096
        ];
        let plan = plan_prefix(&c, &PackLimits::solana());
        assert_eq!(
            plan,
            PackPlan { take: 5, stop: StopReason::LimitExceeded },
            "PackLimits::solana() must pack against v1's 4096-byte packet, not the \
             legacy 1232-byte one"
        );
    }

    #[test]
    fn all_fit_consumes_everything() {
        let c = vec![
            Candidate::Emulated { bytes: 300, cu: 100_000 },
            Candidate::Emulated { bytes: 600, cu: 200_000 },
            Candidate::Emulated { bytes: 900, cu: 300_000 },
        ];
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 3, stop: StopReason::AllConsumed }
        );
    }

    #[test]
    fn stops_when_bytes_exceed() {
        let c = vec![
            Candidate::Emulated { bytes: 3000, cu: 100_000 },
            Candidate::Emulated { bytes: 4000, cu: 200_000 },
            Candidate::Emulated { bytes: 4300, cu: 300_000 }, // > v1 4096
            Candidate::Emulated { bytes: 4500, cu: 400_000 },
        ];
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 2, stop: StopReason::LimitExceeded }
        );
    }

    #[test]
    fn stops_when_cu_exceeds() {
        let c = vec![
            Candidate::Emulated { bytes: 200, cu: 500_000 },
            Candidate::Emulated { bytes: 400, cu: 1_000_000 },
            Candidate::Emulated { bytes: 600, cu: 1_500_000 }, // > 1.4M
        ];
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 2, stop: StopReason::LimitExceeded }
        );
    }

    #[test]
    fn stops_at_count_ceiling() {
        let mk = |b| Candidate::Emulated { bytes: b, cu: 1_000 };
        let c = vec![mk(100), mk(200), mk(300), mk(400), mk(500)]; // max_count = 4
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 4, stop: StopReason::LimitExceeded }
        );
    }

    #[test]
    fn poison_ends_prefix_before_it() {
        let c = vec![
            Candidate::Emulated { bytes: 300, cu: 100_000 },
            Candidate::Emulated { bytes: 600, cu: 200_000 },
            Candidate::Failed, // would revert against the overlay
            Candidate::Emulated { bytes: 700, cu: 300_000 },
        ];
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 2, stop: StopReason::EmulationFailed }
        );
    }

    #[test]
    fn poison_at_head_takes_nothing() {
        let c = vec![
            Candidate::Failed,
            Candidate::Emulated { bytes: 300, cu: 100_000 },
        ];
        assert_eq!(
            plan_prefix(&c, &limits()),
            PackPlan { take: 0, stop: StopReason::EmulationFailed }
        );
    }

    #[test]
    fn empty_consumes_nothing() {
        assert_eq!(
            plan_prefix(&[], &limits()),
            PackPlan { take: 0, stop: StopReason::AllConsumed }
        );
    }

    // --- build_pack orchestration (mock emulator, synthetic measure) ---
    // TODO(emulator-rpc): needs `OverlayStore` (inproc-only `AccountStorage`
    // impl) — gated alongside `build_pack`/`OverlayEmulator` above.
    #[cfg(feature = "emulator-inproc")]
    use {
        crate::{error::RomeEvmError, tx::overlay::OverlayStore, AccountStorage},
        solana_sdk::{account::Account, instruction::Instruction, pubkey::Pubkey},
        std::{cell::Cell, sync::Arc},
    };

    /// Empty base; the mock ignores the overlay so its contents don't matter.
    #[cfg(feature = "emulator-inproc")]
    struct NullStore;
    #[cfg(feature = "emulator-inproc")]
    impl AccountStorage for NullStore {
        fn get_account(&self, _: &Pubkey) -> rome_evm::error::Result<Option<Account>> {
            Ok(None)
        }
        fn get_multiple_accounts(
            &self,
            keys: &[Pubkey],
        ) -> rome_evm::error::Result<Vec<Option<Account>>> {
            Ok(vec![None; keys.len()])
        }
    }

    /// Replays canned per-tx outcomes: `Some((data_len, cu))` yields an ix with
    /// `data_len` data bytes; `None` (or past the end) is a poison (emulation
    /// failure).
    #[cfg(feature = "emulator-inproc")]
    struct MockEmulator {
        outcomes: Vec<Option<(usize, u32)>>,
        calls: Cell<usize>,
    }
    #[cfg(feature = "emulator-inproc")]
    impl OverlayEmulator for MockEmulator {
        fn emulate_next(&self, _overlay: &OverlayStore, _rlp: &[u8]) -> ProgramResult<EmulatedTx> {
            let i = self.calls.get();
            self.calls.set(i + 1);
            match self.outcomes.get(i).copied().flatten() {
                Some((data_len, cu)) => Ok(EmulatedTx {
                    ix: Instruction {
                        program_id: Pubkey::new_unique(),
                        accounts: vec![],
                        data: vec![0u8; data_len],
                    },
                    cu,
                }),
                None => Err(RomeEvmError::Custom("mock poison".into())),
            }
        }
    }

    /// Synthetic composed size = sum of per-ix data lengths.
    #[cfg(feature = "emulator-inproc")]
    fn measure(ixs: &[Instruction]) -> usize {
        ixs.iter().map(|ix| ix.data.len()).sum()
    }

    #[cfg(feature = "emulator-inproc")]
    fn run(outcomes: Vec<Option<(usize, u32)>>, limits: PackLimits) -> BuiltPack {
        let txs: Vec<Vec<u8>> = vec![Vec::new(); outcomes.len()];
        let emu = MockEmulator { outcomes, calls: Cell::new(0) };
        let overlay = OverlayStore::new(Arc::new(NullStore));
        build_pack(&emu, &overlay, &txs, measure, &limits)
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_all_fit() {
        let p = run(
            vec![Some((100, 100_000)), Some((100, 100_000)), Some((100, 100_000))],
            PackLimits { max_count: 4, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 3);
        assert_eq!(p.ixs.len(), 3);
        assert_eq!(p.stop, StopReason::AllConsumed);
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_stops_on_bytes() {
        let p = run(
            vec![
                Some((1200, 1_000)),
                Some((1200, 1_000)),
                Some((1200, 1_000)),
                Some((1200, 1_000)),
            ],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        // 1200, 2400, 3600 fit; 4800 > 4096 (v1) → the fourth tx is excluded.
        assert_eq!(p.take, 3);
        assert_eq!(p.ixs.len(), 3);
        assert_eq!(p.stop, StopReason::LimitExceeded);
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_stops_on_cu() {
        let p = run(
            vec![Some((50, 600_000)), Some((50, 600_000)), Some((50, 600_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        // 600k, 1.2M fit; 1.8M > 1.4M → third excluded.
        assert_eq!(p.take, 2);
        assert_eq!(p.stop, StopReason::LimitExceeded);
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_stops_on_count() {
        let p = run(
            vec![Some((10, 1)); 5],
            PackLimits { max_count: 3, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 3);
        assert_eq!(p.ixs.len(), 3);
        assert_eq!(p.stop, StopReason::LimitExceeded);
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_poison_excludes_and_stops() {
        let p = run(
            vec![Some((100, 1_000)), Some((100, 1_000)), None, Some((100, 1_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 2, "prefix ends before the poison tx");
        assert_eq!(p.ixs.len(), 2);
        assert_eq!(p.stop, StopReason::EmulationFailed);
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_poison_at_head_takes_nothing() {
        let p = run(
            vec![None, Some((100, 1_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 0);
        assert!(p.ixs.is_empty());
        assert_eq!(p.stop, StopReason::EmulationFailed);
    }

    // --- BuiltPack.cu reports the summed measured cu of the accepted
    // prefix, so the caller can right-size the SENT tx's requested cu instead
    // of composing with the flat 1.4M fit-check bound.

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_reports_summed_cu_of_accepted_prefix() {
        let p = run(
            vec![Some((10, 100_000)), Some((10, 200_000)), Some((10, 300_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 3);
        assert_eq!(
            p.cu, 600_000,
            "BuiltPack.cu must be the summed measured cu of the accepted prefix"
        );
    }

    // Poison stop: cu must cover only the accepted prefix (100K+200K), not the
    // poisoned/never-emulated tail.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_cu_excludes_poisoned_tail() {
        let p = run(
            vec![Some((10, 100_000)), Some((10, 200_000)), None, Some((10, 300_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        assert_eq!(p.take, 2);
        assert_eq!(
            p.cu, 300_000,
            "cu must cover only the accepted prefix, not the poisoned tail"
        );
    }

    // Limit-exceeded stop: cu must exclude the excluded (popped) candidate too.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_pack_cu_excludes_over_limit_tail() {
        let p = run(
            vec![Some((10, 600_000)), Some((10, 600_000)), Some((10, 600_000))],
            PackLimits { max_count: 8, max_bytes: 4096, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 },
        );
        // 600k, 1.2M fit; 1.8M > 1.4M -> third excluded.
        assert_eq!(p.take, 2);
        assert_eq!(p.cu, 1_200_000);
        assert_eq!(p.stop, StopReason::LimitExceeded);
    }

    // --- test 5: union_gate_rejects_oversize_composition ---

    /// Each tx contributes `accounts_per_tx` FRESH unique account keys (plus
    /// its own fresh program id) — controllable per test so the union grows
    /// deterministically, isolated from the byte/CU stops (data/cu kept tiny).
    #[cfg(feature = "emulator-inproc")]
    struct MockEmulatorWithAccounts {
        accounts_per_tx: Vec<usize>,
        calls: Cell<usize>,
    }
    #[cfg(feature = "emulator-inproc")]
    impl OverlayEmulator for MockEmulatorWithAccounts {
        fn emulate_next(&self, _overlay: &OverlayStore, _rlp: &[u8]) -> ProgramResult<EmulatedTx> {
            let i = self.calls.get();
            self.calls.set(i + 1);
            let n = self.accounts_per_tx[i];
            let accounts = (0..n)
                .map(|_| solana_sdk::instruction::AccountMeta::new(Pubkey::new_unique(), false))
                .collect();
            Ok(EmulatedTx {
                ix: Instruction {
                    program_id: Pubkey::new_unique(),
                    accounts,
                    data: vec![0u8; 4],
                },
                cu: 1_000,
            })
        }
    }

    #[cfg(feature = "emulator-inproc")]
    fn run_with_accounts(accounts_per_tx: Vec<usize>, limits: PackLimits) -> BuiltPack {
        let txs: Vec<Vec<u8>> = vec![Vec::new(); accounts_per_tx.len()];
        let emu = MockEmulatorWithAccounts { accounts_per_tx, calls: Cell::new(0) };
        let overlay = OverlayStore::new(Arc::new(NullStore));
        build_pack(&emu, &overlay, &txs, measure, &limits)
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn union_gate_rejects_oversize_composition() {
        // Each tx contributes 25 unique accounts + 1 program id = 26 to the
        // running union; a generous byte/CU budget isolates the account
        // check. 2 txs -> union 52 (fits, <=60); a 3rd would push to 78 (>60)
        // — the planner must stop BEFORE taking it.
        let limits = PackLimits { max_count: 8, max_bytes: 100_000, max_cu: 1_400_000, max_accounts: 60, account_read_retries: 0 };
        let p = run_with_accounts(vec![25, 25, 25], limits);
        assert_eq!(p.take, 2, "3rd tx's union (78) exceeds max_accounts (60)");
        assert_eq!(p.stop, StopReason::LimitExceeded);

        // Negative-negative: union always <=60 -> every tx taken. Each tx
        // contributes accounts_per_tx + 1 (its own fresh program id) to the
        // union: 19+1=20 per tx -> cumulative 20, 40, 60 (exactly at cap).
        let p_ok = run_with_accounts(vec![19, 19, 19], limits);
        assert_eq!(p_ok.take, 3, "union staying within 60 must take every tx");
        assert_eq!(p_ok.stop, StopReason::AllConsumed);
    }

    // --- A panic in pack emulation must not unwind into the caller ---

    /// Panics on the first emulation, like the program crate's storage
    /// handler `expect` on a failed RPC read.
    #[cfg(feature = "emulator-inproc")]
    struct PanickingEmulator(String);
    #[cfg(feature = "emulator-inproc")]
    impl OverlayEmulator for PanickingEmulator {
        fn emulate_next(&self, _overlay: &OverlayStore, _rlp: &[u8]) -> ProgramResult<EmulatedTx> {
            panic!("{}", self.0);
        }
    }

    /// `Sync` variant of [`MockEmulator`] (the `Cell` one is not `Send`).
    #[cfg(feature = "emulator-inproc")]
    struct OkEmulator;
    #[cfg(feature = "emulator-inproc")]
    impl OverlayEmulator for OkEmulator {
        fn emulate_next(&self, _overlay: &OverlayStore, _rlp: &[u8]) -> ProgramResult<EmulatedTx> {
            Ok(EmulatedTx {
                ix: Instruction {
                    program_id: Pubkey::new_unique(),
                    accounts: vec![],
                    data: vec![0u8; 10],
                },
                cu: 1_000,
            })
        }
    }

    #[cfg(feature = "emulator-inproc")]
    #[tokio::test]
    async fn pack_emulation_panic_becomes_err_not_unwind() {
        let overlay = OverlayStore::new(Arc::new(NullStore));
        let txs: Vec<Vec<u8>> = vec![Vec::new(); 3];
        let err = build_pack_blocking(
            PanickingEmulator(format!(
                "error to get nonce: {} HTTP status server error (503)",
                api_key_url("https", "node1", "SECRET")
            )),
            overlay,
            txs,
            measure,
            PackLimits::solana(),
        )
        .await
        .expect_err("a panic inside pack emulation must come back as Err");
        assert_eq!(err, PACK_PANIC_USER_MSG);
        assert!(
            !err.contains("503") && !err.contains("SECRET") && !err.contains("node1"),
            "no panic payload text may be returned: {err}"
        );
    }

    #[cfg(feature = "emulator-inproc")]
    #[tokio::test]
    async fn pack_blocking_returns_plan_when_no_panic() {
        let overlay = OverlayStore::new(Arc::new(NullStore));
        let txs: Vec<Vec<u8>> = vec![Vec::new(); 3];
        let plan = build_pack_blocking(OkEmulator, overlay, txs, measure, PackLimits::solana())
            .await
            .expect("no panic");
        assert_eq!(plan.take, 3);
        assert_eq!(plan.stop, StopReason::AllConsumed);
    }

    // --- Panics on send_pack's send_transaction legs are contained ---

    /// A URL that carries the key in its query, built at run time.
    fn api_key_url(scheme: &str, host: &str, key: &str) -> String {
        format!("{scheme}://{host}/?api-key={key}")
    }

    #[tokio::test]
    async fn contain_panic_turns_a_panicking_leg_into_fixed_err() {
        let res: ProgramResult<u8> = contain_panic(async {
            if std::hint::black_box(true) {
                panic!("error to get nonce: {} 503", api_key_url("https", "node1", "SECRET"));
            }
            Ok(1u8)
        })
        .await;
        match res {
            Err(crate::error::RomeEvmError::Custom(m)) => {
                assert_eq!(m, PACK_PANIC_USER_MSG);
                assert!(!m.contains("SECRET"), "panic text must not reach the caller");
            }
            other => panic!("expected the fixed Err, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn contain_panic_passes_ok_and_err_through() {
        let ok: ProgramResult<u8> = contain_panic(async { Ok(7u8) }).await;
        assert_eq!(ok.unwrap(), 7);
        let err: ProgramResult<u8> =
            contain_panic(async { Err(crate::error::RomeEvmError::Custom("plain".into())) }).await;
        assert!(matches!(err, Err(crate::error::RomeEvmError::Custom(m)) if m == "plain"));
    }

    #[tokio::test]
    async fn contain_panic_keeps_the_worker_alive() {
        // Single-thread runtime: an uncontained panic here would abort the test.
        let _: ProgramResult<()> = contain_panic(async { panic!("boom") }).await;
        let after: ProgramResult<u8> = contain_panic(async { Ok(2u8) }).await;
        assert_eq!(after.unwrap(), 2);
    }
}
