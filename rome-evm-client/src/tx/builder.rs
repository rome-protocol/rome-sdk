use {
    crate::{
        error::{
            ProgramResult, RomeEvmError,
        },
        price_manager::{
            PriceManager, PriorityFeeMgr,
        },
        util::load_upgradeable_program,
        Emulation, EmulationApi,
    },
    bincode::serialize,
    rome_solana::{
        batch::{AdvanceTx, OwnedAtomicIxBatch},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{
        instruction::{AccountMeta, Instruction},
        pubkey::Pubkey,
        signer::keypair::{Keypair, Signer,},
        account::Account,
    },
    std::{
        sync::Arc, collections::HashMap,
    },
    tokio::sync::RwLock,
};
// The rest of the tx-build call graph (`build_tx`/`compose_atomic`/
// `compose_iterative`/`overlay_emulator`) drives `RomeEVMClient::emulate`
// (directly or via `AtomicTx`/`IterativeTx`/...), so it's `emulator-inproc`-only.
// `build_ix` migrated onto `EmulationApi` (Phase C4) and no longer needs the gate.
#[cfg(feature = "emulator-inproc")]
use {
    crate::{
        tx::{
            atomic, AtomicTx, AtomicTxHolder,
            IterativeTx, IterativeTxHolder,
            RomeOverlayEmulator,
        },
        Resource,
    },
    ethers::types::{Bytes, TxHash, transaction::eip2718::TypedTransaction,},
};

pub type Iterable<'a> = Box<dyn AdvanceTx<'static, Error = RomeEvmError>>;

/// the token that is used as the rollup token
#[derive(Clone, Debug)]
pub enum Token {
    SOL,
    SPL { mint: Pubkey },
}

/// Transaction Builder for Rome EVM
#[derive(Clone)]
pub struct TxBuilder {
    /// Chain ID of a Rollup
    pub chain_id: u64,
    /// Program ID of the Rome EVM
    pub program_id: Pubkey,
    /// Synchronous Atomic RPC client
    pub rpc_client: Arc<dyn SolanaRpcClient>,
    /// native token of rollup
    pub token: Arc<RwLock<Option<Token>>>, // fill the token info on demand
    /// gas_price multiplier
    pub gas_price_mul: f64,
    /// Price feed manager for handling price operations
    pub price_mgr: Option<Arc<dyn PriceManager>>,
    pub priority_mgr: Option<Arc<dyn PriorityFeeMgr>>,
    /// rome-evm program data
    pub store: HashMap<Pubkey, Account>,
    /// rome-evm program upgradeable data
    pub upgradeable_elf: HashMap<Pubkey, Account>,
}

impl TxBuilder {
    /// Create a new Transaction Builder
    pub fn new(
        chain_id: u64,
        program_id: Pubkey,
        rpc_client: Arc<dyn SolanaRpcClient>,
        gas_price_mul: f64,
        price_mgr: Option<Arc<dyn PriceManager>>,
        priority_mgr: Option<Arc<dyn PriorityFeeMgr>>
    ) -> ProgramResult<Self> {

        let (program, upgradeable_key, upgradeable) = load_upgradeable_program(&rpc_client, &program_id)?;
        let store = HashMap::from([(program_id, program)]);
        let upgradeable_elf = HashMap::from([(upgradeable_key, upgradeable)]);

        Ok(Self {
            chain_id,
            program_id,
            rpc_client: rpc_client.clone(),
            token: Arc::new(RwLock::new(None)),
            gas_price_mul,
            price_mgr,
            store,
            upgradeable_elf,
            priority_mgr,
        })
    }
    pub fn with_priority_mgr(mut self, priority_mgr: Option<Arc<dyn PriorityFeeMgr>>) -> Self {
        self.priority_mgr = priority_mgr;
        self
    }
    pub fn program_id(&self) -> &Pubkey {
        &self.program_id
    }

    /// Build a [`RomeOverlayEmulator`] for multi-`DoTx` pack emulation, reusing
    /// the program account + upgradeable ELF this builder already loaded at
    /// construction (no re-fetch via `load_upgradeable_program`).
    #[cfg(feature = "emulator-inproc")]
    pub fn overlay_emulator(&self, payer: Pubkey, fee_recipient: Vec<u8>) -> RomeOverlayEmulator {
        RomeOverlayEmulator {
            program_id: self.program_id,
            payer,
            fee_recipient,
            program_store: self.store.clone(),
            program_elf: self.upgradeable_elf.clone(),
        }
    }

    /// Migrated onto `EmulationApi` (Phase C4): reads go through
    /// `accounts_iter()` / `ItemView` / `AccountView` instead of indexing
    /// `emulation.accounts` directly, so this is feature-agnostic now — no
    /// `#[cfg(feature = "emulator-inproc")]` needed. Every caller
    /// (`tx::atomic`, `tx::atomic_call`, `tx::treasure`,
    /// `tx::transmit_tx`, `tx::alloc_resource`, `tx::dealloc_resource`, ...) is
    /// still gated `emulator-inproc`-only pending their own migration.
    pub fn build_ix(program_id: &Pubkey, emulation: &Emulation, data: Vec<u8>) -> Instruction {
        let accounts = emulation
            .accounts_iter()
            .map(|(pubkey, item)| {
                let account = item.account();
                AccountMeta {
                    pubkey,
                    is_signer: account.signer(),
                    is_writable: account.writable(),
                }
            })
            .collect::<Vec<AccountMeta>>();

        // No unconditional account injection — `emulation.accounts` is the
        // source of truth. Precompiles that need an external account (e.g.
        // IEd25519 reading `Sysvar::Instructions`) must register it on the
        // emulator side via `Origin::account` so `check_accounts_len` sees
        // the same set the on-wire tx will carry. Removing the previous
        // unconditional `Sysvar::Instructions` push (rome-sdk `2323bec`)
        // per Valentin's review: an unconditional add wastes 1 of the 63
        // `MAX_ALLOWED_ACCOUNTS` slots on every tx and breaks ALT-tests in
        // the tests/ repo when the emulator-tracked set differs from the
        // built ix.

        Instruction {
            program_id: *program_id,
            accounts,
            data,
        }
    }
    /// Build a transaction
    ///
    /// TODO(emulator-rpc): constructs `AtomicTx`/`IterativeTx` — gated
    /// alongside them (see `tx/atomic.rs`, `tx/iterative.rs`).
    #[cfg(feature = "emulator-inproc")]
    pub async fn build_tx(
        &self,
        rlp: Bytes,
        hash: TxHash,
        resource: Arc<Resource>,
        ed25519: Option<Instruction>,
        tx_typed: &TypedTransaction,
    ) -> ProgramResult<Iterable<'_>> {
        // Primary path: current-block sizing.
        self.build_tx_next_block(rlp, hash, resource, ed25519, tx_typed, false).await
    }

    /// Like [`build_tx`], but `next_block` sizes a routed-atomic leg at the
    /// NEXT-block clock — set only by the recompose-on-exceed retry. The
    /// flag is inert on the iterative route (its grow loop splits on exceed).
    pub async fn build_tx_next_block(
        &self,
        rlp: Bytes,
        hash: TxHash,
        resource: Arc<Resource>,
        ed25519: Option<Instruction>,
        tx_typed: &TypedTransaction,
        next_block: bool,
    ) -> ProgramResult<Iterable<'_>> {
        self.validate_gas_price(tx_typed, resource.clone()).await?;
        let cu_price = self.priority_mgr.as_ref().map(|a| a.cu_price());

        let mut atomic_tx = AtomicTx::new(
            self.program_id,
            rlp.to_vec(),
            resource.clone(),
            self.rpc_client.clone(),
            self.store.clone(),
            self.upgradeable_elf.clone(),
            ed25519.clone(),
            cu_price,
        );
        atomic_tx.set_retry_next_block(next_block);
        atomic_tx.ix()?;

        // A holder-routed leg's real on-chain budget is base + the keccak
        // surcharge (see `atomic::holder_cu_surcharge`) — `is_atomic_`'s
        // gate only sees the un-surcharged base, so a tx whose surcharged
        // total would exceed MAX must degrade to iterative here rather than
        // let `holder_cu`'s clamp silently under-request CU at compose time.
        let route_atomic = atomic_tx.is_atomic_()?
            && !(use_holder(atomic_tx.ix.as_ref().unwrap(), &resource.payer())?
                && atomic::holder_atomic_exceeds_cu(atomic_tx.cu, rlp.len()));

        if route_atomic {
            self.compose_atomic(atomic_tx, hash).await
        } else {
            let mut iterative_tx = IterativeTx::new(
                self.program_id,
                self.chain_id,
                self.rpc_client.clone(),
                resource.clone(),
                rlp.to_vec(),
                hash,
                self.store.clone(),
                self.upgradeable_elf.clone(),
                ed25519,
                cu_price,
            )?;
            iterative_tx.ixs()?;
            self.compose_iterative(iterative_tx).await
        }
    }

    #[cfg(feature = "emulator-inproc")]
    async fn compose_atomic(&self, tx: AtomicTx, hash: TxHash) -> ProgramResult<Iterable<'_>> {
        tracing::info!("Building atomic transaction");
        let ix = tx.ix.as_ref().unwrap();

        if use_holder(ix, &tx.resource.payer())? {
            let atomic_tx_holder = AtomicTxHolder::new(tx, self.chain_id, hash);
            let iterable: Iterable = Box::new(atomic_tx_holder);

            self.compose_iterable_with_holder(iterable)
        } else {
            self.compose_iterable_without_holder(Box::new(tx))
        }
    }
    #[cfg(feature = "emulator-inproc")]
    async fn compose_iterative(&self, tx: IterativeTx) -> ProgramResult<Iterable<'_>> {
        tracing::info!("Building iterative transaction");

        let ix = tx
            .ixs
            .as_ref()
            .unwrap()
            .last()
            .expect("no instructions in iterative Tx")
            .clone();

        if use_holder(&ix, &tx.resource().payer())? {
            let iterative_tx_holder = IterativeTxHolder::new(tx);
            let iterable: Iterable = Box::new(iterative_tx_holder);

            self.compose_iterable_with_holder(iterable)
        } else {
            self.compose_iterable_without_holder(Box::new(tx))
        }
    }
    #[cfg(feature = "emulator-inproc")]
    fn compose_iterable_with_holder(&self, iterable_tx: Iterable) -> ProgramResult<Iterable<'_>> {
        tracing::info!("Tx Holder needed");
        Ok(iterable_tx)
    }
    #[cfg(feature = "emulator-inproc")]
    fn compose_iterable_without_holder(&self, iterable_tx: Iterable) -> ProgramResult<Iterable<'_>> {
        Ok(iterable_tx)
    }
}

/// Pure-v1 binary: the holder-split budget is `solana_message::v1::MAX_TRANSACTION_SIZE`
/// (4096 bytes) — measured against `compose_v1_solana_unsigned_tx`'s real
/// serialized length (config mask + values included), not a legacy-shaped
/// estimate.
pub fn use_holder(ix: &OwnedAtomicIxBatch, payer: &Keypair) -> ProgramResult<bool> {
    let data_len = ix.iter().map(|a| a.data.len()).sum::<usize>();

    if data_len > i16::MAX as usize {
        return Ok(true);
    }

    let tx = ix
        .compose_v1_solana_unsigned_tx(&payer.pubkey())
        .map_err(|e| RomeEvmError::Custom(e.to_string()))?;
    Ok(raw_tx_exceeds_packet(
        serialize(&tx)?.len(),
        solana_message::v1::MAX_TRANSACTION_SIZE,
    ))
}

/// Whether a composed Solana tx's RAW serialized length exceeds the single-packet
/// wire limit for `bound`. Above it the EVM tx must be staged in a holder
/// (transmit + execute = 2 Solana txs); at or below it ships as one tx.
fn raw_tx_exceeds_packet(serialized_len: usize, bound: usize) -> bool {
    serialized_len > bound
}
#[cfg(test)]
mod tests {
    use super::*;
    use solana_packet::PACKET_DATA_SIZE;

    /// The holder split is needed only when the RAW serialized tx exceeds the
    /// Solana wire packet (`PACKET_DATA_SIZE` = 1232). Boundary check.
    #[test]
    fn raw_tx_exceeds_packet_boundary() {
        assert!(!raw_tx_exceeds_packet(PACKET_DATA_SIZE - 1, PACKET_DATA_SIZE));
        assert!(!raw_tx_exceeds_packet(PACKET_DATA_SIZE, PACKET_DATA_SIZE)); // fits exactly
        assert!(raw_tx_exceeds_packet(PACKET_DATA_SIZE + 1, PACKET_DATA_SIZE));
    }

    /// Regression: the prior `use_holder` compared the BASE64/JSON-RPC length
    /// (~1.33x raw) against `PACKET_DATA_SIZE - 100`, so it tripped the holder at
    /// raw ~849 bytes — needlessly splitting a tx that fits one packet into
    /// transmit + execute. A ~900-byte raw tx (base64 ~1200, old check would fire)
    /// MUST NOT need a holder under the raw-byte check.
    #[test]
    fn raw_check_does_not_overtrigger_on_base64_inflation() {
        let raw_len = 900;
        assert!(
            !raw_tx_exceeds_packet(raw_len, PACKET_DATA_SIZE),
            "raw {raw_len} < {PACKET_DATA_SIZE} packet limit must not split to a holder"
        );
    }

    fn keys_batch(n: usize) -> OwnedAtomicIxBatch {
        let metas: Vec<AccountMeta> = (0..n)
            .map(|_| AccountMeta::new(Pubkey::new_unique(), false))
            .collect();
        let ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: metas,
            data: vec![0u8; 8],
        };
        OwnedAtomicIxBatch::new_owned(vec![ix])
    }

    // test 6 (v1-only, B4): `use_holder`'s budget is v1's 4096-byte
    // `MAX_TRANSACTION_SIZE` — no legacy 1232-byte arm left to compare
    // against. A 40-key batch (~1280B) fits one v1 tx; a genuinely oversized
    // batch (bulk via instruction DATA, not account count — v1 caps accounts
    // at 64) still needs the holder fallback.
    #[test]
    fn use_holder_bound_is_v1_only() {
        let payer = Keypair::new();

        // ~1280+ raw bytes of keys — well under v1's 4096-byte budget.
        let mid_batch = keys_batch(40);
        assert!(
            !use_holder(&mid_batch, &payer).unwrap(),
            "40-key batch must NOT need a holder under v1 (4096 B budget)"
        );

        // A batch big enough to exceed the v1 budget via instruction DATA.
        let huge_ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![AccountMeta::new(payer.pubkey(), true)],
            data: vec![0u8; 4500],
        };
        let huge_batch = OwnedAtomicIxBatch::new_owned(vec![huge_ix]);
        assert!(
            use_holder(&huge_batch, &payer).unwrap(),
            "oversized RLP must still need the holder fallback under v1"
        );
    }

    #[cfg(feature = "emulator-inproc")]
    use crate::ItemInput;
    #[cfg(feature = "emulator-inproc")]
    use emulator::Flow;
    #[cfg(feature = "emulator-inproc")]
    use std::collections::BTreeMap;

    #[cfg(feature = "emulator-inproc")]
    fn empty_emulation() -> Emulation {
        Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls: 0,
            flow: Flow::Unknown,
        }
    }

    /// `build_ix` MUST be a faithful materialization of `emulation.accounts`
    /// — no unconditional injection of extra accounts on top. The emulator
    /// is the source of truth for the account set (which lets `check_accounts_len`
    /// reject txs that would exceed `MAX_ALLOWED_ACCOUNTS` before submission,
    /// keeps ALT-eligibility consistent, and avoids wasting a slot in the
    /// 63-account budget for txs that don't need a sysvar).
    ///
    /// History: rome-sdk commit `2323bec` unconditionally appended
    /// `Sysvar::Instructions` here for IEd25519. Valentin's review pushed
    /// that responsibility to the emulator (rome-evm commit on
    /// `ed25519-enablement` — `verify_from_allowlist_internal`'s
    /// emulator-only branch now calls `state.account(&sysvar_id)` which
    /// triggers `info_external` and surfaces the sysvar in `emulation.accounts`).
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_ix_does_not_inject_sysvar_unconditionally() {
        let program_id = Pubkey::new_unique();
        let ix = TxBuilder::build_ix(&program_id, &empty_emulation(), vec![1, 2, 3]);

        let sysvar_id = solana_sdk::sysvar::instructions::ID;
        let has_sysvar = ix.accounts.iter().any(|m| m.pubkey == sysvar_id);
        assert!(
            !has_sysvar,
            "regression guard: build_ix must NOT append Sysvar::Instructions when \
             emulation.accounts doesn't list it — emulator-side registration is the \
             contract (see rome-evm `non_evm/ed25519_ix.rs` emulator branch)"
        );
    }

    /// When `emulation.accounts` already lists `Sysvar::Instructions` (e.g.
    /// because an IEd25519 call ran in the emulator and registered it via
    /// `state.account(&sysvar_id)`), `build_ix` MUST surface it on the wire
    /// with `is_signer = false, is_writable = false`.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn build_ix_surfaces_sysvar_when_emulation_lists_it() {
        let program_id = Pubkey::new_unique();
        let sysvar_id = solana_sdk::sysvar::instructions::ID;

        let mut emulation = empty_emulation();
        emulation.insert_account(
            sysvar_id,
            ItemInput::new(solana_sdk_ids::system_program::ID),
        );

        let ix = TxBuilder::build_ix(&program_id, &emulation, vec![]);
        let meta = ix
            .accounts
            .iter()
            .find(|m| m.pubkey == sysvar_id)
            .expect("Sysvar::Instructions must appear in built ix");
        assert!(!meta.is_signer, "Sysvar::Instructions is not a signer");
        assert!(!meta.is_writable, "Sysvar::Instructions is read-only");
    }
}
