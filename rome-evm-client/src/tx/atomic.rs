use {
    super::TxBuilder,
    crate::{
        emulation_api::{EmulationApi, FlowView},
        error::{ProgramResult, RomeEvmError},
        Emulation, Resource, RomeEVMClient, util::{heap_usage, measure_log_collector, next_block_clock},
        tx::cu_pad::CuPad,
    },
    async_trait::async_trait,
    mollusk::Mollusk,
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{
        pubkey::Pubkey, signature::Keypair, account::Account, clock::Clock,
    },
    solana_client::rpc_response::transaction::Instruction,
    std::{
        sync::Arc, collections::HashMap,
    },
    solana_compute_budget::compute_budget_limits::{
        MAX_COMPUTE_UNIT_LIMIT, MAX_HEAP_FRAME_BYTES,
    },
    solana_transaction_context::MAX_INSTRUCTION_TRACE_LENGTH,
};

pub const PREFIX: &'static str = "atomic";
pub const EXTRA_CU: u32 = 50_000;  // flat pad retained for the estimate/eth_call path
// Flat heap pad is deliberate — heap is un-billed under requested-CU billing
// (fee = sigs + cu_price×cu_limit; agave 4.2 `FeeDetails`); revisit only if a
// future SIMD folds heap into requested-resource fees.
pub const EXTRA_HEAP: u32 = 1024 * 10;

/// SENT-tx CU pad: bounded 10%, capped at 50K CU. Under Solana's upcoming
/// requested-CU billing the requested budget is charged, so the sent path
/// pads proportionally instead of a flat 50K — but the cap must still
/// absorb the ~5-7% gap between the inline-Mollusk estimate and real on-chain
/// CU (a past regression): at 10K, that gap exceeded the cap for measured
/// CU ≳210K, so heavy OZ deploys under-requested CU and hit
/// `ProgramFailedToComplete`. 50K bounds the overpay to the earlier
/// exposure while keeping the proportional saving under ~500K measured.
pub const SENT_CU_PAD: CuPad = CuPad::Bounded { pct: 10, cap: 50_000 };

/// Refuse to submit a sent tx with no working CU estimate — a `None` estimate
/// means the tx's own Mollusk emulation failed and the composer would ship a
/// 1.4M-budget guess for a likely-doomed tx. Mirrors the iterative
/// `require_estimated` precedent.
pub fn require_sent_estimate(cu: Option<u32>) -> ProgramResult<()> {
    if cu.is_none() {
        return Err(RomeEvmError::Custom(
            "atomic sent tx: Mollusk estimate failed, refusing to submit".to_string(),
        ));
    }
    Ok(())
}

/// Gate `require_sent_estimate` to the known-`Atomic` flow only.
/// `Unknown` flow legitimately carries `cu = None`
/// when Mollusk emulation fails atomically but the tx can still be routed
/// iterative (`is_atomic` reads `cu == None` as its routing signal) — erroring
/// there would kill that fallback for a tx that fails atomically on
/// heap/CU/trace-length but would succeed per-leg iteratively. Only the
/// `Atomic` flow is the case that shipped a bare 1.4M-budget guess earlier.
/// Extracted as a pure fn so the gating condition is unit-testable without a
/// live emulation.
fn require_sent_estimate_if_atomic(flow: FlowView, cu: Option<u32>) -> ProgramResult<()> {
    if flow == FlowView::Atomic {
        require_sent_estimate(cu)?;
    }
    Ok(())
}

/// Fixed parse/dispatch overhead for a holder-routed leg, on top of the
/// keccak variable term in [`holder_cu_surcharge`].
pub const HOLDER_PARSE_CU: u32 = 5_000;

/// Additional CU surcharge for holder-routed legs (`DoTxHolder` /
/// `DoTxHolderIterative`). Unlike the inline `DoTx`/`DoTxIterative` shape that
/// Mollusk measures, a holder-routed leg runs an ON-CHAIN `keccak256` over the
/// FULL RLP inside `Holder::rlp` before dispatch — Solana's keccak256 syscall
/// bills a base cost (~85 CU) plus a per-byte term (~1 CU per 2 input bytes),
/// so the variable term scales with `rlp_len`. The bounded SENT pad
/// ([`SENT_CU_PAD`], 10% capped at 50K) does not account for this — it was sized against
/// the old flat 50K pad, which happened to absorb it. Without this surcharge
/// a large tx (e.g. a ~40KB deploy) can under-request CU and hit
/// `ComputeBudgetExceeded` on-chain on the holder-routed leg.
pub fn holder_cu_surcharge(rlp_len: usize) -> u32 {
    (rlp_len as u32).div_ceil(2).saturating_add(HOLDER_PARSE_CU)
}

/// `base_cu` (already bounded-padded by [`SENT_CU_PAD`]) plus the holder
/// surcharge for `rlp_len`, clamped to `MAX_COMPUTE_UNIT_LIMIT`. `None` in,
/// `None` out — a missing estimate stays missing rather than silently
/// becoming a guess. Single chokepoint so both holder compose sites
/// (`atomic_holder.rs`, `iterative_holder.rs`) apply the identical formula.
pub fn holder_cu(base_cu: Option<u32>, rlp_len: usize) -> Option<u32> {
    base_cu.map(|cu| {
        cu.saturating_add(holder_cu_surcharge(rlp_len))
            .min(MAX_COMPUTE_UNIT_LIMIT)
    })
}

/// True when a holder-routed ATOMIC leg's real budget (base + on-chain
/// keccak surcharge) would exceed MAX — the point where `holder_cu`'s clamp
/// would mask an under-request, so the tx must degrade to iterative instead.
pub fn holder_atomic_exceeds_cu(base_cu: Option<u32>, rlp_len: usize) -> bool {
    base_cu.is_some_and(|cu| {
        cu.saturating_add(holder_cu_surcharge(rlp_len)) > MAX_COMPUTE_UNIT_LIMIT
    })
}

enum Steps {
    Execute,
    End,
}
/// A simple atomic transaction
pub struct AtomicTx {
    pub program_id: Pubkey,
    pub cli: Arc<dyn SolanaRpcClient>,
    pub rlp: Vec<u8>,
    pub ix: Option<OwnedAtomicIxBatch>,
    pub emulation: Option<Emulation>,
    step: Steps,
    pub resource: Arc<Resource>,
    pub cu: Option<u32>,
    pub heap: Option<u32>,
    store: HashMap<Pubkey, Account>,
    upgradeable_elf: HashMap<Pubkey, Account>,
    pub ed25519_ix: Option<Instruction>,
    /// Price in µlamports per CU; the batch carries the flat lamports `ceil(cu x price / 1e6)`.
    pub cu_price: Option<u64>,
    /// The DoTx instruction as emulated (priority stamped 0), kept so `reprice` can restamp it.
    unpriced_ix: Option<Instruction>,
    /// Recompose-on-exceed flag. When set, `ix()` sizes the leg at the
    /// NEXT-block clock so a time-gated branch that fired on-chain (blowing the
    /// current-block-sized budget) is priced in. Default false — the primary
    /// compose sizes at the current-block clock (common case lands same-slot).
    retry_next_block: bool,
    /// `measure_unlimited_log`: the CU/heap measurement keeps the whole program log (off by default).
    measure_unlimited_log: bool,
}

impl AtomicTx {
    pub fn new(
        program_id: Pubkey,
        rlp: Vec<u8>,
        resource: Arc<Resource>,
        cli: Arc<dyn SolanaRpcClient>,
        store: HashMap<Pubkey, Account>,
        upgradeable_elf: HashMap<Pubkey, Account>,
        ed25519_ix: Option<Instruction>,
        cu_price: Option<u64>,
    ) -> Self {
        Self {
            program_id,
            cli,
            rlp,
            ix: None,
            emulation: None,
            step: Steps::Execute,
            resource,
            cu: None,
            heap: None,
            store,
            upgradeable_elf,
            ed25519_ix,
            cu_price,
            unpriced_ix: None,
            retry_next_block: false,
            measure_unlimited_log: false,
        }
    }

    /// Measure CU and heap with a log collector that has no byte limit
    /// (`measure_unlimited_log`; off by default).
    pub fn with_measure_unlimited_log(mut self, on: bool) -> Self {
        self.measure_unlimited_log = on;
        self
    }

    /// Size this leg at the NEXT-block clock on `ix()` — set only for the
    /// recompose-on-exceed retry.
    pub fn set_retry_next_block(&mut self, v: bool) {
        self.retry_next_block = v;
    }
    pub fn tx_data(&self) -> Vec<u8> {
        // Stamped 0 here — emulation/measurement runs against an unpriced
        // tx; `ix()` re-stamps the real pri_fee once (cu, cu_price) are
        // final.
        let mut data = vec![crate::instruction::Instruction::DoTx as u8];
        data.append(&mut self.resource.fee_block(0));
        data.extend_from_slice(self.rlp.as_ref());
        data
    }
    pub fn estimate_cu_heap(
        emu: &Emulation,
        ix: &Instruction,
        pad: CuPad,
        extra_heap: u32,
        clock: Option<Clock>,
        unlimited_log: bool,
    ) -> ProgramResult<(Option<u32>, Option<u32>)> {
        let store = emu.original_accounts();
        let upgradeable_elf = emu.upgradeable_elf_accounts();
        let mollusk = Mollusk::new(store, &upgradeable_elf)?;
        let logger = measure_log_collector(unlimited_log);

        let res = mollusk.execute_with_sysvar_at(ix, Some(logger.clone()), clock)?;

        let (cu, heap) = if Mollusk::is_success(&res) {
            let cu = pad.apply(res.compute_units_consumed as u32);
            let heap = heap_usage(logger)? + extra_heap;
            (Some(cu), Some(heap))
        } else {
            tracing::warn!("Mollusk error on atomic_tx: {:?}", res.program_result);
            (None, None)
        };

        Ok((cu, heap))
    }

    pub fn ix(&mut self) -> ProgramResult<()> {
        let data = self.tx_data();
        let mut emu = RomeEVMClient::emulate(
            &self.program_id,
            &data,
            &self.resource.payer_key(),
            self.cli.clone(),
            self.ed25519_ix.clone()
        )?;
        emu.extend_original(self.store.clone());
        emu.extend_upgradeable_elf(self.upgradeable_elf.clone());

        if emu.flow() != FlowView::Iterative {
            let ix = TxBuilder::build_ix(&self.program_id, &emu, data);
            // Primary sizing uses the current-block clock (`None`): the common
            // case lands in the SAME slot as the emulation (emulate ~10ms <<
            // ~400ms slot), so `timeElapsed == 0` and the oracle branch is
            // correctly NOT priced — no ~13% over-budget on every tx. Only the
            // recompose-on-exceed retry (`retry_next_block`) sizes at the
            // next-block clock, because the exceed proved the branch WILL fire
            // one block later. Falls back to Clock::get() if the sysvar is absent.
            let clock = if self.retry_next_block {
                next_block_clock(&emu.original_accounts())
            } else {
                None
            };
            (self.cu, self.heap) = Self::estimate_cu_heap(
                &emu, &ix, SENT_CU_PAD, EXTRA_HEAP, clock, self.measure_unlimited_log,
            )?;
            // Sent tx must always carry an explicit, measured CU limit on the
            // known-Atomic flow — refuse to submit a 1.4M-budget guess when
            // the emulation failed. `Unknown` flow keeps cu=None as
            // the routing signal for the atomic->iterative fallback.
            require_sent_estimate_if_atomic(emu.flow(), self.cu)?;

            self.unpriced_ix = Some(ix.clone());
            self.ix = Some(self.compose_priced(ix)?);
        }
        self.emulation = Some(emu);

        Ok(())
    }
    /// Re-stamp the real priority now that (cu, cu_price) are final — single-sourced
    /// with the v1 config the batch composes. DoTx's fee block sits immediately
    /// before the trailing rlp — offset computed from the tail, NOT relative to a bare
    /// fee_block() buffer (`ix.data` also carries the leading discriminant tag + the
    /// rest of the fee block ahead of it).
    fn compose_priced(&self, mut ix: Instruction) -> ProgramResult<OwnedAtomicIxBatch> {
        let pri_fee = crate::resources::pri_fee_for(self.cu, self.cu_price)?;
        let offset = crate::resources::pri_fee_offset_before_rlp(ix.data.len(), self.rlp.len());
        crate::resources::restamp_pri_fee_at(&mut ix.data, offset, pri_fee);

        Ok(OwnedAtomicIxBatch::new_composible_owned(
            ix,
            self.ed25519_ix.clone(),
            self.cu,
            self.heap,
            self.cu_price,
        ))
    }
    /// Test seam: the state `ix()` leaves the tx in, from a given emulation and without
    /// emulating (the DoTx ix is built from the emulation, the batch composed at the tx's price).
    #[cfg(test)]
    pub(crate) fn composed_for_test(mut self, emu: Emulation, cu: u32, heap: u32) -> Self {
        let ix = TxBuilder::build_ix(&self.program_id, &emu, self.tx_data());
        self.cu = Some(cu);
        self.heap = Some(heap);
        self.emulation = Some(emu);
        self.unpriced_ix = Some(ix.clone());
        self.ix = Some(self.compose_priced(ix).unwrap());
        self
    }
    /// Price the leg at `cu_price` (µlamports per CU) once the per-account price is
    /// known: re-runs the restamp and compose of `ix()` — same batch as building fresh
    /// at that price. No batch to redo on the iterative flow.
    pub fn reprice(&mut self, cu_price: Option<u64>) -> ProgramResult<()> {
        self.cu_price = cu_price;
        if let Some(ix) = self.unpriced_ix.clone() {
            self.ix = Some(self.compose_priced(ix)?);
        }
        Ok(())
    }
    pub fn is_atomic_(&self) -> ProgramResult<bool> {
        let emu = self.emulation.as_ref().expect("emulation expected");
        // Top-level instruction count of the batch we actually composed (ed25519
        // prefix, if any, + DoTx — no ComputeBudget ixs now that the v1
        // config carries cu/heap/price directly). Read from the composed
        // batch, never assumed.
        let top_level_ixs = self.ix.as_ref().map_or(0, |batch| batch.len());
        Self::is_atomic(emu, self.cu, self.heap, top_level_ixs)
    }
    pub fn is_atomic(
        emu: &Emulation,
        cu: Option<u32>,
        heap: Option<u32>,
        top_level_ixs: usize,
    ) -> ProgramResult<bool> {
        // Instruction-trace lens, alongside the CU and heap checks below. Solana caps a
        // transaction's total instruction trace — top-level instructions plus every CPI — at
        // MAX_INSTRUCTION_TRACE_LENGTH. `emu.syscalls()` is the CPI count the emulation already
        // produced; `top_level_ixs` is the composed batch's ix count (ed25519 prefix, if any,
        // + DoTx). A transaction over the limit cannot execute atomically, so it must be split
        // iterative.
        if top_level_ixs.saturating_add(emu.syscalls() as usize) > MAX_INSTRUCTION_TRACE_LENGTH {
            return Ok(false);
        }
        let res = match emu.flow() {
            FlowView::Atomic => {
                if let Some(cu_) = cu {
                    if cu_ > MAX_COMPUTE_UNIT_LIMIT {
                        return Err(RomeEvmError::TooManyComputeUnitsInAtomicTx(cu_))
                    }
                }
                if let Some(heap_) = heap {
                    if heap_ > MAX_HEAP_FRAME_BYTES {
                        return Err(RomeEvmError::HeapExhausted(heap_))
                    }
                }
                true
            },
            FlowView::Iterative => false,
            FlowView::Unknown => {
                let fit_heap = if let Some(heap_) = heap {
                    heap_ <= MAX_HEAP_FRAME_BYTES
                } else {
                    false
                };
                let fit_cu = if let Some(cu_) = cu {
                    cu_ <= MAX_COMPUTE_UNIT_LIMIT
                } else {
                    false
                };
                fit_heap && fit_cu
            },
        };

        Ok(res)
    }
}

#[async_trait]
impl AdvanceTx<'_> for AtomicTx {
    type Error = RomeEvmError;

    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Execute => {
                let ix = self.ix.take().expect("instruction expected");

                self.step = Steps::End;
                Ok(IxExecStepBatch::Single(ix, TxVersion::V1))
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.resource.payer()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}

#[cfg(test)]
mod sent_vs_estimate_pad_tests {
    use super::*;

    // SENT path pads proportionally (10%, capped at 50K) — must scale with the
    // measured value, unlike the flat estimate pad below.
    #[test]
    fn sent_pad_is_bounded() {
        assert_eq!(SENT_CU_PAD.apply(83_241), 91_566);
        assert_eq!(SENT_CU_PAD.apply(1_000), 1_100);
    }

    // Estimate/eth_call path keeps the FLAT, measured-independent pad so
    // `estimate >= charge` always holds. The flat pad is `EXTRA_CU` (50K) plus
    // `EXTRA_CU_CALL` (50K) = 100K, never below the SENT pad's 50K cap.
    #[test]
    fn estimate_pad_is_flat_unchanged() {
        let estimate_pad = CuPad::Flat(EXTRA_CU + super::super::atomic_call::EXTRA_CU_CALL);
        assert_eq!(estimate_pad.apply(83_241), 83_241 + 100_000);
        // Measured-independent: a much smaller measured value adds the exact
        // same flat pad, not a scaled-down one.
        assert_eq!(estimate_pad.apply(5_000), 5_000 + 100_000);
    }

    // The atomic-fit line must sit at the same emulated CU on the estimate and
    // the send path. `is_atomic` needs an `Emulation`, so this checks the
    // padded values against `MAX_COMPUTE_UNIT_LIMIT` (the comparison
    // `is_atomic` makes) using the real pad constants: the estimate fits up to
    // 1_300_000 emulated CU (1_300_001 does not); the send's pad is bounded at 50K,
    // so its line is 1_350_000.
    #[test]
    fn estimate_atomic_fit_line_is_1_300_000() {
        let estimate_pad = CuPad::Flat(EXTRA_CU + super::super::atomic_call::EXTRA_CU_CALL);
        let fits = |pad: CuPad, measured: u32| pad.apply(measured) <= MAX_COMPUTE_UNIT_LIMIT;

        assert!(fits(estimate_pad, 1_300_000));
        assert!(!fits(estimate_pad, 1_300_001));
        assert!(fits(SENT_CU_PAD, 1_350_000));
        assert!(!fits(SENT_CU_PAD, 1_350_001));
    }
}

#[cfg(test)]
mod require_sent_estimate_tests {
    use super::*;

    #[test]
    fn require_sent_estimate_rejects_none() {
        assert!(require_sent_estimate(None).is_err());
    }

    #[test]
    fn require_sent_estimate_accepts_some() {
        assert!(require_sent_estimate(Some(91_566)).is_ok());
    }
}

// require_sent_estimate must gate on FlowView::Atomic only. Calling
// `require_sent_estimate(self.cu)` for ANY non-Iterative flow (including
// Unknown) would kill the Mollusk-fail ->
// iterative fallback for a tx that fails atomically (heap/CU/trace-length)
// but would succeed per-leg iteratively.
#[cfg(test)]
mod require_sent_estimate_flow_gate_tests {
    use super::*;

    #[test]
    fn atomic_flow_with_none_estimate_errors() {
        assert!(
            require_sent_estimate_if_atomic(FlowView::Atomic, None).is_err(),
            "Atomic flow with a failed Mollusk estimate must still refuse to submit"
        );
    }

    #[test]
    fn atomic_flow_with_some_estimate_is_ok() {
        assert!(require_sent_estimate_if_atomic(FlowView::Atomic, Some(91_566)).is_ok());
    }

    // The point of the gate: Unknown flow with cu=None must NOT error out of ix() — cu=None
    // is the routing signal `is_atomic` reads to fall back to iterative.
    #[test]
    fn unknown_flow_with_none_estimate_does_not_error() {
        assert!(
            require_sent_estimate_if_atomic(FlowView::Unknown, None).is_ok(),
            "Unknown flow must preserve the atomic->iterative fallback, not error out"
        );
    }

    #[test]
    fn unknown_flow_with_some_estimate_is_ok() {
        assert!(require_sent_estimate_if_atomic(FlowView::Unknown, Some(91_566)).is_ok());
    }
}

// Holder-routed legs (`DoTxHolder`/`DoTxHolderIterative`)
// pay an on-chain keccak256(full_rlp) that the inline-shape Mollusk measurement
// never sees. `holder_cu`/`holder_cu_surcharge` add a deterministic surcharge
// on top of the bounded SENT_CU_PAD so a large (e.g. ~40KB) holder-routed tx
// doesn't under-request CU.
#[cfg(test)]
mod holder_cu_surcharge_tests {
    use super::*;

    #[test]
    fn surcharge_is_just_the_parse_constant_at_zero_len() {
        assert_eq!(holder_cu_surcharge(0), HOLDER_PARSE_CU);
    }

    // The core claim: a ~40KB holder-routed leg's surcharge must be at
    // least rlp_len/2 (the unmeasured on-chain keccak cost) on top of the
    // measured CU.
    #[test]
    fn surcharge_scales_with_rlp_len_for_a_40kb_deploy() {
        let rlp_len = 40_000usize;
        let surcharge = holder_cu_surcharge(rlp_len);
        assert!(
            surcharge as u64 >= (rlp_len / 2) as u64,
            "holder surcharge {surcharge} must be >= rlp_len/2 ({})",
            rlp_len / 2
        );
        assert_eq!(surcharge, 20_000 + HOLDER_PARSE_CU);
    }

    #[test]
    fn surcharge_rounds_up_odd_rlp_len() {
        // 41 bytes -> ceil(41/2) = 21, not 20.
        assert_eq!(holder_cu_surcharge(41), 21 + HOLDER_PARSE_CU);
    }

    // A holder-routed leg's total cu
    // must be >= measured + rlp_len/2.
    #[test]
    fn holder_cu_is_at_least_measured_plus_half_rlp_len() {
        let measured = 83_241u32; // e.g. SENT_CU_PAD.apply(...) output
        let rlp_len = 40_000usize;
        let total = holder_cu(Some(measured), rlp_len).expect("Some in -> Some out");
        assert!(
            total as u64 >= measured as u64 + (rlp_len / 2) as u64,
            "holder_cu total {total} must be >= measured {measured} + rlp_len/2 {}",
            rlp_len / 2
        );
    }

    #[test]
    fn holder_cu_clamps_to_max_compute_unit_limit() {
        let near_max = MAX_COMPUTE_UNIT_LIMIT - 100;
        let total = holder_cu(Some(near_max), 40_000).expect("Some in -> Some out");
        assert_eq!(total, MAX_COMPUTE_UNIT_LIMIT);
    }

    #[test]
    fn holder_cu_none_stays_none() {
        assert_eq!(holder_cu(None, 40_000), None);
    }

    // Same input as `holder_cu_clamps_to_max_compute_unit_limit` above: base +
    // surcharge = 1,424,900 > MAX, so the tx must degrade to iterative rather
    // than have `holder_cu` silently clamp the request to MAX (a 24,900-CU
    // under-request on-chain).
    #[test]
    fn holder_atomic_exceeds_cu_true_when_base_plus_surcharge_over_max() {
        let near_max = MAX_COMPUTE_UNIT_LIMIT - 100;
        assert!(holder_atomic_exceeds_cu(Some(near_max), 40_000));
    }

    #[test]
    fn holder_atomic_exceeds_cu_false_just_under_boundary() {
        // 40_000-byte rlp -> surcharge 25_000; base+surcharge == MAX-1 <= MAX.
        let base = MAX_COMPUTE_UNIT_LIMIT - 25_001;
        assert!(!holder_atomic_exceeds_cu(Some(base), 40_000));
    }

    #[test]
    fn holder_atomic_exceeds_cu_false_at_exact_boundary() {
        // base + surcharge == MAX exactly: fits (not > MAX), stays atomic; guards the >/>= boundary.
        let base = MAX_COMPUTE_UNIT_LIMIT - 25_000;
        assert!(!holder_atomic_exceeds_cu(Some(base), 40_000));
    }

    #[test]
    fn holder_atomic_exceeds_cu_false_for_common_case() {
        assert!(!holder_atomic_exceeds_cu(Some(90_000), 40_000));
    }

    #[test]
    fn holder_atomic_exceeds_cu_false_when_no_estimate() {
        // Missing estimate is handled by `require_sent_estimate_if_atomic`,
        // not here.
        assert!(!holder_atomic_exceeds_cu(None, 40_000));
    }
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod trace_lens_tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap as StdHashMap};

    // An emulation reporting `syscalls` CPIs on the given flow; CU/heap set well within limits.
    fn emu(flow: emulator::Flow, syscalls: u64) -> Emulation {
        emulator::api::Emulation {
            accounts: BTreeMap::new(),
            original: StdHashMap::new(),
            upgradeable_elf: StdHashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls,
            flow,
        }
    }
    const OK: Option<u32> = Some(100_000); // fits CU and heap

    // THE fix: total instruction trace = top-level + CPIs. 4 + 61 = 65 > 64 → cannot be atomic,
    // must route iterative. On main (CU/heap only) this wrongly returns true.
    #[test]
    fn over_the_trace_limit_routes_iterative() {
        let e = emu(emulator::Flow::Unknown, 61);
        assert!(!AtomicTx::is_atomic(&e, OK, OK, 4).unwrap());
    }

    // Under the limit (4 + 59 = 63) → the existing CU/heap decision stands, stays atomic.
    #[test]
    fn under_the_trace_limit_stays_atomic() {
        let e = emu(emulator::Flow::Unknown, 59);
        assert!(AtomicTx::is_atomic(&e, OK, OK, 4).unwrap());
    }

    // Exactly 64 is legal on-chain — must not be needlessly demoted to iterative.
    #[test]
    fn exactly_at_the_limit_stays_atomic() {
        let e = emu(emulator::Flow::Unknown, 60);
        assert!(AtomicTx::is_atomic(&e, OK, OK, 4).unwrap());
    }
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod reprice_tests {
    use super::*;
    use crate::{resources::ResourceItem, tx::iterative::heap_frame_request_tests::StubRpc};
    use rome_solana::batch::priority_lamports;
    use std::sync::Mutex;

    const CU: u32 = 133_241;

    /// An `AtomicTx` in the state `ix()` leaves it in, without emulating: the unpriced DoTx
    /// ix is kept and the batch is composed at `price` (µlamports per CU).
    fn composed_at(price: Option<u64>, payer: &Arc<Keypair>) -> AtomicTx {
        let resource = Resource {
            item: ResourceItem { payer_keypair: payer.clone(), holder: 0, fee_recipient: None },
            collector: Arc::new(Mutex::new(Vec::<ResourceItem>::new())),
        };
        let mut tx = AtomicTx::new(
            Pubkey::new_from_array([7; 32]),
            b"signed-rlp".to_vec(),
            Arc::new(resource),
            Arc::new(StubRpc),
            HashMap::new(),
            HashMap::new(),
            None,
            price,
        );
        tx.cu = Some(CU);
        tx.heap = Some(EXTRA_HEAP);
        let ix = Instruction {
            program_id: tx.program_id,
            accounts: vec![],
            data: tx.tx_data(),
        };
        tx.unpriced_ix = Some(ix.clone());
        tx.ix = Some(tx.compose_priced(ix).unwrap());
        tx
    }

    fn wire(tx: &AtomicTx) -> Vec<u8> {
        let payer = tx.resource.payer_key();
        bincode::serialize(&tx.ix.as_ref().unwrap().compose_v1_solana_unsigned_tx(&payer).unwrap()).unwrap()
    }

    #[test]
    fn reprice_is_byte_identical_to_building_fresh_at_that_price() {
        let payer = Arc::new(Keypair::new());
        let mut repriced = composed_at(Some(1), &payer);
        let before = wire(&repriced);
        repriced.reprice(Some(50_000)).unwrap();
        assert_ne!(wire(&repriced), before, "the price is in the bytes");
        assert_eq!(wire(&repriced), wire(&composed_at(Some(50_000), &payer)));
    }

    #[test]
    fn repriced_lamports_follow_the_new_price_not_the_first_emulation() {
        let payer = Arc::new(Keypair::new());
        let mut tx = composed_at(Some(1), &payer);
        let first = tx.ix.as_ref().unwrap().v1_config().unwrap().priority_fee;
        assert_eq!(first, Some(priority_lamports(CU, 1).unwrap()));

        tx.reprice(Some(50_000)).unwrap();
        let landed = tx.ix.as_ref().unwrap().v1_config().unwrap().priority_fee;
        assert_eq!(landed, Some(priority_lamports(CU, 50_000).unwrap()));
        assert_ne!(landed, first);

        // the charge stamped in the DoTx data (what the user pays) equals the landed lamports
        let data = &tx.ix.as_ref().unwrap().iter().last().unwrap().data;
        let (_, stamped, _) = crate::rome_evm::api::split_fee(&data[1..]).unwrap();
        assert_eq!(Some(stamped), landed);
    }
}
