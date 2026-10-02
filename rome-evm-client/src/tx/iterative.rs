use {
    super::{
        atomic::SENT_CU_PAD, builder::TxBuilder, cu_pad::CuPad,
        estimate_call::call_to_eip1559_typed, EstimateAS,
    },
    crate::{
        emulation_api::EmulationApi,
        error::{ProgramResult, RomeEvmError},
        util::heap_usage,
        AccountStorage, Emulation, Resource, RomeEVMClient,
    },
    async_trait::async_trait,
    ethers::types::{Address, TransactionRequest, TxHash},
    mollusk::Mollusk,
    rome_evm::{
        accounts::Iterations, pda::Pda, StateHolder, GAS_ESTIMATE_HOLDER, GAS_ESTIMATE_SESSION,
    },
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_compute_budget::compute_budget_limits::{MAX_COMPUTE_UNIT_LIMIT, MAX_HEAP_FRAME_BYTES},
    solana_sdk::{
        account::Account, account_info::IntoAccountInfo, instruction::Instruction, pubkey::Pubkey,
        signature::Keypair,
    },
    solana_svm_log_collector::LogCollector,
    std::{collections::HashMap, sync::Arc, time::Instant},
};

struct State {
    map: HashMap<Pubkey, Account>,
}
impl State {
    fn new(map: HashMap<Pubkey, Account>) -> Self {
        Self { map }
    }
}
impl AccountStorage for State {
    fn get_account(&self, key: &Pubkey) -> rome_evm::error::Result<Option<Account>> {
        Ok(self.map.get(key).cloned())
    }
    fn get_multiple_accounts(
        &self,
        keys: &[Pubkey],
    ) -> rome_evm::error::Result<Vec<Option<Account>>> {
        let vec = keys
            .iter()
            .map(|key| self.map.get(key).cloned())
            .collect::<Vec<_>>();

        Ok(vec)
    }
}

// in Mollusk execution the number of iterations may be slightly different than in evm-emulator execution.
// opcode_test::case_01_opcode_msize_returndatacopy  reproduces this problem.
pub const ADD_ITERATIONS: u64 = 2;
pub const EXTRA_CU_ITERATIVE: u32 = 50_000;
pub const EXTRA_CU_ITERATIVE_CALL: u32 = 100_000;
// Defect 2: a grow-loop pass is only accepted if its measured Mollusk peak
// leaves at least this much headroom under the hard 256 KiB frame — refusing a
// plan whose peak sits within Mollusk-vs-chain drift distance of the ceiling.
// 32 KiB (12.5% of the frame) is deliberate headroom over the observed 0-byte
// drift; the full frame is requested regardless (see `compose_with_cu_override`),
// so this margin's only job is to reject drift-risky plans, which fall back to
// the prior smaller-limit pass (existing terminal-status semantics).
pub const HEAP_ACCEPT_MARGIN: u32 = 2 * 1024;
pub const OPCODE_START: u64 = 1500; // grow-loop starting per-leg opcode limit
pub const OPCODE_INCREMENT: u64 = 1500; // opcodes added to the per-leg limit each grow pass
pub const MOLLUSK_RUN_LIMIT: u64 = 50;
// Machinery-seeded opcode-limit predictor (`predict_target_limit`): the
// number of Solana execute legs the first guess aims for. 4 is a judgment
// call -- few enough legs to be worth consolidating into, not so few that a
// single leg risks the CU/heap ceiling on its own. Operator-tunable.
pub const TARGET_EXEC_LEGS: u64 = 4;
// Ceiling on the predicted per-leg opcode limit -- matches the old
// doubling search's practical top (OPCODE_START doubled ~6 times). A sane,
// tunable bound; a total_opcodes count that would predict past this is
// clamped down to it instead of chasing an ever-larger single leg.
pub const OPCODE_LIMIT_MAX: u64 = 64 * OPCODE_START; // 96_000
// Hard cap on Mollusk passes the bounded opcode-limit search
// (`predict_and_probe_opcode_limit`) may spend correcting its first guess.
// The guess is already opcode-count-derived (near the real knee), so this
// bounds a malformed/mispredicted request at 3 Mollusk passes rather than
// the old search's up-to-twelve doublings.
pub const MAX_PROBES: u64 = 3;
// safety ceiling on the per-leg leg count while the grow loop adds legs to
// absorb heap-driven splits. The companion program change makes the on-chain VM
// serialize a leg early once its heap high-water crosses the budget, so a
// heap-split tx needs MORE legs than the opcode-only emulator count predicts
// (`grow_legs_until_terminal`). Real product txs settle well under 30 legs (a
// heap-split DS-token transfer converges at 18); 128 is >4x that bar —
// comfortably above any legitimate tx yet a hard finite bound on a pathological
// one. Growth is geometric (doubling), so reaching the cap from a ~2-leg start
// costs ~6 estimate passes and total Mollusk work O(MAX_LEGS). A cap hit retries
// at the next bounded opcode budget; exhausting that second dimension is a real
// error, never silent truncation.
// Distinct from the old fail-closed MAX_LEGS=1000 (since removed) — this
// is a tighter ceiling sized to the heap-split reality.
pub const MAX_LEGS: u64 = 128;
// Leg-consolidation trigger for a SUCCESSFUL fast-path plan (measured regression:
// a removeLiquidity tx that historically settled in <=7 legs was landing 31-53,
// heap/CU nowhere near either ceiling -- see `fast_plan_disposition`). At or
// under this many legs there is nothing worth consolidating; the extra Mollusk
// probes a re-optimize pass costs are not worth it for a plan that was already
// close to the historical baseline. Deliberately pinned to that observed
// baseline rather than derived, so tightening/loosening it is a one-line,
// operator-reviewable change -- not a rediscovery of the regression evidence.
pub const LEG_CONSOLIDATION_FLOOR: u64 = 7;
// Headroom fraction (of the hard heap frame / CU ceiling) below which a
// successful plan is judged to have real room to try a larger opcode limit.
// 3/4: the measured regression's heap peak (137,216 B, 53% of the 262,144 B
// frame) and CU (260k-505k of 1,400,000, 19-36%) both sit far under this bar,
// so the fix actually fires on the evidence that motivated it; a plan idling
// near the ceiling (>75%) is judged to have nowhere safe left to grow into and
// is accepted as-is rather than chasing a probe that likely re-hits
// HeapExceeded/CuExceeded. This is a judgment call, not a derived bound --
// see the PR description for the operator to gate/tune it.
const HEADROOM_NUMERATOR: u64 = 3;
const HEADROOM_DENOMINATOR: u64 = 4;
pub const PREFIX: &str = "iterative";
pub enum Steps {
    Execute,
    Confirm,
    Complete,
}

pub enum Request {
    Tx(Vec<u8>),
    Call((Vec<u8>, Address)),
}

pub struct IterativeTx {
    pub program_id: Pubkey,
    pub chain_id: u64,
    pub cli: Arc<dyn SolanaRpcClient>,
    pub request: Request,
    pub resource: Option<Arc<Resource>>,
    // A wallet-owned payer for a pre-composed Solana-native transaction. This
    // contains no signing material and is safe to use from an RPC response.
    external_payer: Option<Pubkey>,
    external_holder: Option<u64>,
    pub ixs: Option<Vec<OwnedAtomicIxBatch>>,
    step: Steps,
    pub hash: TxHash,
    session: u64,
    pub cu: Option<u32>,
    pub heap: Option<u32>,
    pub emulation: Option<Emulation>,
    pub limit: Option<u64>,
    store: HashMap<Pubkey, Account>,
    upgradeable_elf: HashMap<Pubkey, Account>,
    ed25519_ix: Option<Instruction>,
    pub cu_price: Option<u64>,
}

#[derive(Debug, Clone, Default)]
enum Status {
    HeapExceeded,
    CuExceeded,
    MolluskError,
    #[default]
    InProgress,
    Success,
    Failed,
}
#[derive(Debug, Clone, Default)]
struct MolluskInfo {
    cu: u32,
    heap: u32,
    iters: u64,
    execute_iters: u64,
    status: Status,
}

// A terminal status is only safe to submit without erroring if a prior grow-loop pass already
// landed a working cu/heap estimate (the tx already emulated to completion once; this pass was
// just an attempt to shrink the leg count further). With nothing estimated yet, there is no
// working plan to fall back to, so the failure must propagate instead of being submitted anyway.
fn require_estimated(err: &str, cu: Option<u32>, heap: Option<u32>) -> ProgramResult<()> {
    if cu.is_none() || heap.is_none() {
        tracing::warn!("{}", err);
        return Err(RomeEvmError::Custom(err.to_string()));
    }
    Ok(())
}

// Ok(true) => Status::Success, keep growing the per-leg opcode limit.
// Ok(false) => terminal status, but a prior pass already has a working cu/heap plan to submit.
// Err => terminal status with nothing usable to fall back to.
fn evaluate_status(status: &Status, cu: Option<u32>, heap: Option<u32>) -> ProgramResult<bool> {
    match status {
        Status::MolluskError => {
            require_estimated("Mollusk emulation failed (program error)", cu, heap)?;
            Ok(false)
        }
        // A two-dimensional search consumes the `MAX_LEGS` cap at each bounded
        // opcode budget before InProgress reaches here. Arriving here means no
        // candidate converged, with no working plan to fall back to.
        Status::InProgress => {
            require_estimated("Iterative tx did not converge within MAX_LEGS", cu, heap)?;
            Ok(false)
        }
        Status::CuExceeded => {
            require_estimated("CU limit is reached", cu, heap)?;
            Ok(false)
        }
        Status::HeapExceeded => {
            require_estimated("Heap exhausted", cu, heap)?;
            Ok(false)
        }
        Status::Failed => {
            require_estimated("Tx Failed", cu, heap)?;
            Ok(false)
        }
        Status::Success => Ok(true),
    }
}

// The direct emulator's iteration count is the fast-path prediction. A
// completed Mollusk validation is authoritative; only resource/leg-shape
// mismatches warrant the slower adaptive recovery search. A revert or program
// error is a transaction verdict, not an optimization problem.
fn needs_adaptive_replan(status: &Status) -> bool {
    matches!(
        status,
        Status::InProgress | Status::CuExceeded | Status::HeapExceeded
    )
}

/// Classifies the authoritative first Mollusk pass.  Keeping this separate
/// from the logging means the timing output can say whether a request took
/// the normal predicted-plan route, recovery, optimization, or ended at a
/// transaction verdict without changing composition semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPlanDisposition {
    Accepted,
    // A Success plan that is under-filled (many legs, real heap+CU headroom) --
    // re-run the growth search to consolidate into fewer, fuller legs.
    Optimize,
    AdaptiveRecovery,
    TerminalVerdict,
}

fn fast_plan_disposition(
    status: &Status,
    executed_legs: u64,
    measured_heap: u32,
    measured_cu: u32,
) -> FastPlanDisposition {
    if matches!(status, Status::Success) {
        if successful_plan_is_underfilled(executed_legs, measured_heap, measured_cu) {
            FastPlanDisposition::Optimize
        } else {
            FastPlanDisposition::Accepted
        }
    } else if needs_adaptive_replan(status) {
        FastPlanDisposition::AdaptiveRecovery
    } else {
        FastPlanDisposition::TerminalVerdict
    }
}

// THE fix: a fast-path plan that SUCCEEDS at the minimum opcode limit is only
// left as-is when it is either already small (nothing to consolidate) or has
// nowhere safe to grow (heap or CU already near its ceiling). Otherwise it is
// under-filled -- accepting it unconditionally is the root cause of the
// measured regression (>7 legs -> 31-53 legs while heap/CU sat far under
// budget) -- so route it back through the same growth search that already
// consolidates on adaptive recovery.
fn successful_plan_is_underfilled(executed_legs: u64, measured_heap: u32, measured_cu: u32) -> bool {
    executed_legs > LEG_CONSOLIDATION_FLOOR
        && has_headroom(measured_heap as u64, MAX_HEAP_FRAME_BYTES as u64)
        && has_headroom(measured_cu as u64, MAX_COMPUTE_UNIT_LIMIT as u64)
}

// `measured` sits under `HEADROOM_NUMERATOR / HEADROOM_DENOMINATOR` of `ceiling`
// -- cross-multiplied to stay in integer arithmetic.
fn has_headroom(measured: u64, ceiling: u64) -> bool {
    measured.saturating_mul(HEADROOM_DENOMINATOR) <= ceiling.saturating_mul(HEADROOM_NUMERATOR)
}

// Defect 2: a grow-loop pass is accepted only if its measured Mollusk heap
// peak leaves at least `HEAP_ACCEPT_MARGIN` under the hard 256 KiB frame. The old
// check accepted any peak `<= MAX_HEAP_FRAME_BYTES` (zero margin), so a plan whose
// peak sat one byte under the ceiling landed a leg composed at exactly the ceiling
// and OOM'd on-chain the moment real allocation drifted upward.
fn heap_within_acceptance(measured: u32) -> bool {
    measured.saturating_add(HEAP_ACCEPT_MARGIN) <= MAX_HEAP_FRAME_BYTES
}

// the iterative leg-count grow policy, factored pure so the
// "InProgress -> grow legs -> converge" decision is testable without a live
// Mollusk fixture. `estimate(legs)` maps a built leg count to its MolluskInfo.
// `Status::InProgress` means the tx ran the whole built leg set without
// completing (ran out of legs) -> grow and retry. Any other status is a real
// verdict on the plan (Success / Failed / CuExceeded / HeapExceeded /
// MolluskError) -> stop and hand it back; more legs cannot change it. Growth is
// geometric (doubling, strictly increasing, clamped to `max_legs`) so total
// estimate work stays O(final leg count). Reaching `max_legs` still InProgress
// returns that InProgress info at the cap — the caller's `evaluate_status`
// turns it into the not-enough-iterations error (a real error, not truncation).
fn grow_legs_until_terminal<F>(
    initial: u64,
    max_legs: u64,
    mut estimate: F,
) -> ProgramResult<(u64, MolluskInfo)>
where
    F: FnMut(u64) -> ProgramResult<MolluskInfo>,
{
    let mut legs = initial.clamp(1, max_legs);
    loop {
        let info = estimate(legs)?;
        // Terminal verdict, or the cap reached still InProgress — hand back.
        if !matches!(info.status, Status::InProgress) || legs >= max_legs {
            return Ok((legs, info));
        }
        // Ran out of pre-built legs before completing — grow (geometric,
        // strictly increasing) and retry at the same opcode limit.
        legs = legs.saturating_mul(2).clamp(legs + 1, max_legs);
    }
}

// Bounded, machinery-seeded opcode-limit predictor -- replaces the old
// exponential-doubling search. `total_opcodes` is the ONE free signal already
// computed by the emulation run (`VmView::steps_executed`,
// rome-evm-client/src/emulation_api.rs:227), invariant to how the tx is later
// chunked into legs -- so `total_opcodes / TARGET_EXEC_LEGS` is a real,
// zero-extra-cost estimate of "opcodes per leg to land in about
// `TARGET_EXEC_LEGS` legs", clamped to a sane range. This is a single
// informed guess, not a cost model: it replaces "keep doubling until
// well-filled" with "guess once, correct if wrong".
fn predict_target_limit(total_opcodes: u64) -> u64 {
    total_opcodes
        .div_ceil(TARGET_EXEC_LEGS.max(1))
        .clamp(OPCODE_START, OPCODE_LIMIT_MAX)
}

/// Probe the opcode-count-derived guess (`predict_target_limit`), then bound
/// any correction to `max_probes` total Mollusk passes. Each probe grows the
/// leg count to terminal at a fixed opcode limit (`grow_legs_until_terminal`,
/// unchanged). We retain the lowest-leg *measured* Success plan (the surface
/// is not assumed monotonic), but do NOT chase past the first Success --
/// the guess is already opcode-count-derived, so it lands near the knee
/// without the old search's repeated doubling.
///
/// `seed`, when given, is a plan the caller already measured at some opcode
/// limit (typically the fast-path probe at `OPCODE_START`) -- it seeds `best`
/// without spending a Mollusk pass to re-measure it, and its own limit is
/// never re-probed (if the prediction lands on exactly that limit, the
/// search returns the seed with zero probes).
fn predict_and_probe_opcode_limit<F>(
    total_opcodes: u64,
    initial_legs: u64,
    max_probes: u64,
    seed: Option<(u64, MolluskInfo)>,
    mut estimate: F,
) -> ProgramResult<(u64, u64, MolluskInfo)>
where
    F: FnMut(u64, u64) -> ProgramResult<MolluskInfo>,
{
    let max_probes = max_probes.max(1);
    let probe = |limit, estimate: &mut F| {
        grow_legs_until_terminal(initial_legs, MAX_LEGS, |legs| estimate(limit, legs))
    };

    // The lower correction bound: OPCODE_START, or the seed's own limit if
    // it already Succeeded there (a known-working floor to correct toward).
    let mut low = OPCODE_START;
    let mut best: Option<(u64, u64, MolluskInfo)> = None;
    let seed_limit = seed.as_ref().map(|(limit, _)| *limit);
    if let Some((limit, info)) = seed {
        if matches!(info.status, Status::Success) {
            low = limit;
            best = Some((limit, info.iters, info));
        }
    }

    let mut candidate = predict_target_limit(total_opcodes);
    let mut last: Option<(u64, u64, MolluskInfo)> = None;
    let mut probes_used = 0u64;

    while probes_used < max_probes {
        if Some(candidate) == seed_limit {
            // Don't spend a probe re-measuring a limit the caller already has.
            break;
        }
        let (legs, info) = probe(candidate, &mut estimate)?;
        probes_used += 1;
        last = Some((candidate, legs, info.clone()));

        match info.status {
            Status::Success => {
                let replace = best
                    .as_ref()
                    .is_none_or(|(_, _, best_info)| info.iters < best_info.iters);
                if replace {
                    best = Some((candidate, legs, info));
                }
                // The guess is opcode-count-derived (already near the real
                // knee) -- adopt the first Success rather than chasing a
                // marginally better plan across more Mollusk passes.
                break;
            }
            Status::CuExceeded | Status::HeapExceeded => {
                // Guess too big -- step to the midpoint between the low
                // bound and this over-budget candidate, bounded correction.
                let next = low + candidate.saturating_sub(low) / 2;
                if next <= low || next >= candidate {
                    // No room left between the floor and the last over-budget
                    // probe -- further correction can't land anywhere new.
                    break;
                }
                candidate = next;
            }
            Status::InProgress => {
                // `grow_legs_until_terminal` already grew the leg count to
                // MAX_LEGS internally and it's STILL InProgress -- a
                // different opcode limit at the same MAX_LEGS cap won't fix
                // this deterministically; stop rather than spend another
                // pass (`grow_legs_until_terminal`'s own doc explains why
                // this shouldn't happen in practice).
                break;
            }
            Status::MolluskError | Status::Failed => {
                return best.or(last).ok_or_else(|| {
                    RomeEvmError::Custom("iterative estimate produced no candidate".to_string())
                });
            }
        }
    }

    if let Some(best) = best {
        return Ok(best);
    }
    if let Some(last) = last.filter(|(_, _, info)| !matches!(info.status, Status::InProgress)) {
        return Ok(last);
    }
    Err(RomeEvmError::Custom(format!(
        "Iterative tx did not converge within {MAX_LEGS} legs across bounded opcode probes"
    )))
}

impl IterativeTx {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        cli: Arc<dyn SolanaRpcClient>,
        resource: Arc<Resource>,
        rlp: Vec<u8>,
        hash: TxHash,
        store: HashMap<Pubkey, Account>,
        upgradeable_elf: HashMap<Pubkey, Account>,
        ed25519_ix: Option<Instruction>,
        cu_price: Option<u64>,
    ) -> ProgramResult<Self> {
        Ok(Self {
            program_id,
            cli,
            chain_id,
            request: Request::Tx(rlp),
            resource: Some(resource),
            external_payer: None,
            external_holder: None,
            ixs: None,
            step: Steps::Execute,
            hash,
            session: rand::random(),
            cu: None,
            heap: None,
            emulation: None,
            store,
            upgradeable_elf,
            ed25519_ix,
            limit: None,
            cu_price,
        })
    }
    /// Build an inline iterative plan that an external Solana wallet signs.
    /// Large RLP payloads requiring a TxHolder are intentionally out of scope:
    /// their upload lifecycle is not safely representable as a stateless plan.
    pub fn new_external(
        program_id: Pubkey,
        chain_id: u64,
        cli: Arc<dyn SolanaRpcClient>,
        payer: Pubkey,
        holder: u64,
        rlp: Vec<u8>,
        hash: TxHash,
        store: HashMap<Pubkey, Account>,
        upgradeable_elf: HashMap<Pubkey, Account>,
        ed25519_ix: Instruction,
    ) -> ProgramResult<Self> {
        Ok(Self {
            program_id,
            cli,
            chain_id,
            request: Request::Tx(rlp),
            resource: None,
            external_payer: Some(payer),
            external_holder: Some(holder),
            ixs: None,
            step: Steps::Complete,
            hash,
            session: rand::random(),
            cu: None,
            heap: None,
            emulation: None,
            limit: None,
            store,
            upgradeable_elf,
            ed25519_ix: Some(ed25519_ix),
            cu_price: None,
        })
    }
    pub fn new_call(
        program_id: Pubkey,
        chain_id: u64,
        cli: Arc<dyn SolanaRpcClient>,
        call: TransactionRequest,
        store: HashMap<Pubkey, Account>,
        upgradeable_elf: HashMap<Pubkey, Account>,
        cu_price: Option<u64>,
    ) -> ProgramResult<Self> {
        let typed_1559 = call_to_eip1559_typed(call);
        let rlp = typed_1559.rlp();

        // TODO: fix it
        // let hash = TxHash::from(solana_sdk::keccak::hash(rlp.as_ref()).to_bytes());
        let hash = TxHash::default();
        let from = typed_1559.from().unwrap();

        Ok(Self {
            program_id,
            cli,
            chain_id,
            request: Request::Call((rlp.to_vec(), *from)),
            resource: None,
            external_payer: None,
            external_holder: None,
            ixs: None,
            step: Steps::Complete,
            hash,
            session: GAS_ESTIMATE_SESSION,
            cu: None,
            heap: None,
            emulation: None,
            store,
            upgradeable_elf,
            ed25519_ix: None,
            limit: None,
            cu_price,
        })
    }
    fn tx_data(&self, unique: u64, limit: u64) -> Vec<u8> {
        match &self.request {
            Request::Tx(rlp) => self.tx_data_tx(unique, limit, &rlp),
            Request::Call((rlp, from)) => self.tx_data_call(limit, rlp, from),
        }
    }
    fn tx_data_tx(&self, unique: u64, limit: u64, rlp: &[u8]) -> Vec<u8> {
        // Stamped 0 here — `compose_with_cu_override` re-stamps every leg
        // with the final priority once cu/cu_price are settled.
        let mut data = vec![crate::instruction::Instruction::DoTxIterative as u8];
        data.extend(unique.to_le_bytes());
        data.extend(self.session.to_le_bytes());
        data.extend(self.holder_index().to_le_bytes());
        data.extend(limit.to_le_bytes());
        if let Some(resource) = &self.resource {
            data.append(&mut resource.fee_block(0));
        } else {
            data.extend([0]);
            data.extend(0_u64.to_le_bytes());
        }
        data.extend_from_slice(rlp);

        data
    }
    fn tx_data_call(&self, limit: u64, rlp: &[u8], from: &Address) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::DoCallIterative as u8];
        data.extend_from_slice(from.as_bytes());
        data.extend(limit.to_le_bytes());
        data.extend_from_slice(rlp);

        data
    }

    fn update_accs(accs: &Vec<(Pubkey, Account)>, map: &mut HashMap<Pubkey, Account>) {
        for (key, acc) in accs.iter() {
            map.insert(*key, acc.clone());
        }
    }

    fn count_exec_iters(
        &self,
        exec_cnt: &mut u64,
        map: &HashMap<Pubkey, Account>,
    ) -> ProgramResult<()> {
        let pda = Pda::new_(&self.program_id, self.chain_id);
        let (key, _) = pda.state_holder_key(&self.payer_key(), self.holder_index());

        let acc = map
            .get(&key)
            .ok_or(RomeEvmError::Custom(format!(
                "state_holder account not found {}",
                key
            )))?
            .clone();
        let mut bind = (key, acc);
        let info = bind.into_account_info();

        match StateHolder::get_iteration(&info)? {
            Iterations::Start => *exec_cnt = 0,
            Iterations::Execute => *exec_cnt += 1,
            _ => {}
        }

        Ok(())
    }
    // Defect 2: this now yields only the CU pad — the heap half is gone. The
    // leg always requests the full 256 KiB frame (`compose_with_cu_override`), so
    // there is nothing to pad the measured heap peak with; the grow loop instead
    // enforces `heap_within_acceptance` on the raw measured peak.
    fn extra_cu_heap(&self) -> CuPad {
        match self.request {
            // SENT iterative leg — bounded pad.
            Request::Tx(_) => SENT_CU_PAD,
            // Estimate/eth_call — flat pad, measured-independent (estimate >= charge).
            Request::Call(_) => CuPad::Flat(EXTRA_CU_ITERATIVE + EXTRA_CU_ITERATIVE_CALL),
        }
    }
    fn estimate_cu(&self, ixs: &Vec<Instruction>, limit: u64) -> ProgramResult<MolluskInfo> {
        let started = Instant::now();
        let pad = self.extra_cu_heap();
        let emu = self.emulation.as_ref().unwrap();
        let store = emu.original_accounts();
        let upgradeable_elf = emu.upgradeable_elf_accounts();
        let mut mollusk = Mollusk::new(store, &upgradeable_elf)?;
        let mut info = MolluskInfo::default();

        for ix in ixs.iter() {
            let logger = LogCollector::new_ref();
            // Current-block clock (`None`): the iterative grow loop handles a
            // CU-exceeded leg by SPLITTING (growing leg count) within compose,
            // so it needs no next-block re-sizing. The atomic recompose-on-exceed
            // path is the only next-block consumer.
            let res = mollusk.execute_with_sysvar_at(ix, Some(logger.clone()), None)?;

            if !Mollusk::is_success(&res) {
                tracing::warn!("Mollusk error on iterative_tx: {:?}", res.program_result);
                info.status = Status::MolluskError;
                break;
            }
            Self::update_accs(&res.resulting_accounts, &mut mollusk.store);

            info.cu = info.cu.max(pad.apply(res.compute_units_consumed as u32));
            if info.cu > MAX_COMPUTE_UNIT_LIMIT {
                info.status = Status::CuExceeded;
                break;
            }

            let leg_heap = heap_usage(logger.clone())?;
            tracing::debug!(target: "heap530", limit, leg = info.iters, heap = leg_heap,
                cu = res.compute_units_consumed, "mollusk leg");
            info.heap = info.heap.max(leg_heap);

            if !heap_within_acceptance(info.heap) {
                info.status = Status::HeapExceeded;
                break;
            }

            info.iters += 1;
            self.count_exec_iters(&mut info.execute_iters, &mollusk.store)?;

            let confirm = emulator::confirm_tx_iterative_opt(
                &self.program_id,
                self.holder_index(),
                rome_evm::H256::from_slice(self.hash.as_bytes()),
                &self.payer_key(),
                Arc::new(State::new(mollusk.store.clone())),
                self.chain_id,
                self.session,
            )?;

            if let Some(res) = confirm {
                if res {
                    info.status = Status::Success;
                } else {
                    info.status = Status::Failed;
                }
                break;
            }
        }

        tracing::info!(
            target: "estimate_timing",
            opcode_limit = limit,
            requested_legs = ixs.len(),
            executed_legs = info.iters,
            execute_steps = info.execute_iters,
            status = ?info.status,
            measured_cu = info.cu,
            measured_heap = info.heap,
            elapsed_ms = started.elapsed().as_millis(),
            "iterative Mollusk validation"
        );

        Ok(info)
    }

    fn do_ixs(&self, limit: u64, count: u64) -> Vec<Instruction> {
        let emu = self.emulation.as_ref().unwrap();

        (0..count)
            .map(|unique| {
                let data = self.tx_data(unique, limit);
                TxBuilder::build_ix(&self.program_id, emu, data)
            })
            .collect::<Vec<Instruction>>()
    }
    // run `estimate_cu` at `limit`, growing the built leg count whenever
    // Mollusk keeps its mutated account store while it walks a supplied vector
    // of legs. Give each opcode probe the full bounded vector once: execution
    // stops at the terminal leg, so a six-leg plan runs six legs, rather than
    // replaying 2 + 4 + 6 legs in separate Mollusk instances. The geometric
    // helper still represents the plan bound, but only its cap invokes the
    // expensive simulator.
    //
    // `seed`, when the caller already has a Success measurement at some
    // opcode limit (the fast-path probe, in the `Optimize` disposition), is
    // threaded straight into the search so it neither re-probes that limit
    // nor loses it as a fallback floor if nothing better is found (latency
    // follow-up to the leg-consolidation fix).
    fn estimate_cu_grow_legs(
        &self,
        seed: Option<(u64, MolluskInfo)>,
    ) -> ProgramResult<(u64, MolluskInfo, Vec<Instruction>)> {
        // `steps_executed()` (emulation_api.rs:227) is the total opcode count
        // across the whole tx -- invariant to how it's later chunked into
        // legs -- already computed by the emulation run in `ixs()`. It drives
        // the search's one informed first guess (`predict_target_limit`);
        // falling back to 0 (-> OPCODE_START) only if `self.emulation` or its
        // `vm()` is somehow unset, which `ixs()` never leaves the case.
        let total_opcodes = self
            .emulation
            .as_ref()
            .and_then(|emu| emu.vm())
            .map(|vm| vm.steps_executed())
            .unwrap_or(0);

        let (settled_limit, legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            seed,
            |candidate_limit, legs| {
                if legs < MAX_LEGS {
                    return Ok(MolluskInfo {
                        iters: legs,
                        status: Status::InProgress,
                        ..Default::default()
                    });
                }
                let ixs = self.do_ixs(candidate_limit, legs);
                self.estimate_cu(&ixs, candidate_limit)
            },
        )?;

        tracing::debug!(target: "heap530", limit = settled_limit, legs, status = ?info.status,
            iters = info.iters, total_opcodes, "iterative estimate settled after bounded opcode-limit prediction");

        let ixs = self.do_ixs(settled_limit, legs);
        Ok((settled_limit, info, ixs))
    }

    fn estimate_cu_fast_path(
        &self,
        limit: u64,
        predicted_legs: u64,
    ) -> ProgramResult<(MolluskInfo, Vec<Instruction>)> {
        let ixs = self.do_ixs(limit, predicted_legs.clamp(1, MAX_LEGS));
        let info = self.estimate_cu(&ixs, limit)?;
        Ok((info, ixs))
    }

    pub fn ixs(&mut self) -> ProgramResult<()> {
        let plan_started = Instant::now();
        let limit = OPCODE_START;

        let emulator_started = Instant::now();
        let data = self.tx_data(0, limit);
        let mut emu = RomeEVMClient::emulate_with_storage(
            &self.program_id,
            &data,
            &self.payer_key(),
            self.acc_storage(),
            self.ed25519_ix.clone(),
        )?;
        let predicted_legs = emu
            .vm()
            .expect("vm expected")
            .iteration_count()
            .saturating_add(ADD_ITERATIONS);
        emu.extend_original(self.store.clone());
        emu.extend_upgradeable_elf(self.upgradeable_elf.clone());
        self.emulation = Some(emu);

        let fast_started = Instant::now();
        let (fast_info, fast_ixs) = self.estimate_cu_fast_path(limit, predicted_legs)?;
        let fast_elapsed_ms = fast_started.elapsed().as_millis();
        let disposition = fast_plan_disposition(
            &fast_info.status,
            fast_info.iters,
            fast_info.heap,
            fast_info.cu,
        );
        tracing::info!(
            target: "estimate_timing",
            predicted_legs,
            opcode_limit = limit,
            disposition = ?disposition,
            status = ?fast_info.status,
            executed_legs = fast_info.iters,
            execute_steps = fast_info.execute_iters,
            measured_cu = fast_info.cu,
            measured_heap = fast_info.heap,
            elapsed_ms = fast_elapsed_ms,
            "iterative predicted-plan validation"
        );

        let (limit, info, mut ixs) = match disposition {
            FastPlanDisposition::Accepted | FastPlanDisposition::TerminalVerdict => {
                (limit, fast_info, fast_ixs)
            }
            FastPlanDisposition::Optimize => {
                // The fast plan already SUCCEEDED but is under-filled (many legs,
                // heap/CU headroom to spare) -- re-run the same opcode-limit growth
                // search adaptive recovery uses, to consolidate into fewer, fuller
                // legs. `estimate_cu_grow_legs` is untouched by this branch (same
                // search, same heap-acceptance guard); this call site just decides
                // whether its result is actually better than what we already have.
                // Seed the search with the fast plan we already measured at `limit`
                // -- it starts doubling from the NEXT limit instead of re-probing
                // this one, and the seed stays the fallback floor if nothing better
                // turns up.
                let optimize_started = Instant::now();
                let result = self.estimate_cu_grow_legs(Some((limit, fast_info.clone())));
                match result {
                    Ok((settled_limit, optimized, optimized_ixs))
                        if optimized.iters < fast_info.iters
                            || (optimized.iters == fast_info.iters && settled_limit < limit) =>
                    {
                        // Strictly better (or equal legs at a lower limit) -- the
                        // grow search's own "best by fewest iters" bookkeeping
                        // already enforces this is a real improvement, never a
                        // regression vs. what it explored.
                        tracing::info!(
                            target: "estimate_timing",
                            settled_opcode_limit = settled_limit,
                            fast_plan_legs = fast_info.iters,
                            executed_legs = optimized.iters,
                            execute_steps = optimized.execute_iters,
                            measured_cu = optimized.cu,
                            measured_heap = optimized.heap,
                            elapsed_ms = optimize_started.elapsed().as_millis(),
                            "iterative leg consolidation"
                        );
                        (settled_limit, optimized, optimized_ixs)
                    }
                    Ok((_, optimized, _)) => {
                        // The search found nothing better than the fast plan --
                        // the fast plan is the floor/fallback, never regress to
                        // MORE legs than it already had.
                        tracing::info!(
                            target: "estimate_timing",
                            fast_plan_legs = fast_info.iters,
                            optimized_legs = optimized.iters,
                            elapsed_ms = optimize_started.elapsed().as_millis(),
                            "iterative leg consolidation found nothing better than the fast plan"
                        );
                        (limit, fast_info, fast_ixs)
                    }
                    Err(error) => {
                        tracing::warn!(
                            target: "estimate_timing",
                            error = %error,
                            elapsed_ms = optimize_started.elapsed().as_millis(),
                            "iterative leg consolidation failed, keeping the fast plan"
                        );
                        (limit, fast_info, fast_ixs)
                    }
                }
            }
            FastPlanDisposition::AdaptiveRecovery => {
                // No usable seed here -- the fast plan did not reach Success, so
                // there's nothing measured to reuse; the search starts fresh at
                // OPCODE_START.
                let recovery_started = Instant::now();
                let result = self.estimate_cu_grow_legs(None);
                match &result {
                    Ok((settled_limit, recovered, _)) => tracing::info!(
                        target: "estimate_timing",
                        settled_opcode_limit = settled_limit,
                        status = ?recovered.status,
                        executed_legs = recovered.iters,
                        execute_steps = recovered.execute_iters,
                        measured_cu = recovered.cu,
                        measured_heap = recovered.heap,
                        elapsed_ms = recovery_started.elapsed().as_millis(),
                        "iterative adaptive recovery"
                    ),
                    Err(error) => tracing::warn!(
                        target: "estimate_timing",
                        error = %error,
                        elapsed_ms = recovery_started.elapsed().as_millis(),
                        "iterative adaptive recovery failed"
                    ),
                }
                result?
            }
        };
        evaluate_status(&info.status, None, None)?;
        ixs.truncate(info.iters as usize);
        self.cu = Some(info.cu);
        self.heap = Some(info.heap);
        self.limit = Some(limit);
        self.ixs = Some(self.compose_with_cu(ixs)?);

        tracing::debug!(target: "heap530", settled_limit = ?self.limit,
            legs = ?self.ixs.as_ref().map(|v| v.len()), max_heap = ?self.heap, "settled plan");
        tracing::info!(
            target: "estimate_timing",
            direct_emulator_ms = emulator_started.elapsed().as_millis(),
            total_plan_ms = plan_started.elapsed().as_millis(),
            settled_opcode_limit = ?self.limit,
            composed_legs = ?self.ixs.as_ref().map(|v| v.len()),
            measured_cu = ?self.cu,
            measured_heap = ?self.heap,
            "iterative plan complete"
        );

        if self.cu.is_none() || self.heap.is_none() {
            tracing::warn!("Heap and CU are not estimated");
        }

        Ok(())
    }
    /// Composes this tx's own DoTxIterative legs (inline shape — fee block
    /// precedes a trailing rlp) at `self.cu`.
    pub fn compose_with_cu(&self, ixs: Vec<Instruction>) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        self.compose_with_cu_override(ixs, self.cu, false)
    }
    /// Same as [`Self::compose_with_cu`] but with an explicit `cu` override —
    /// used by `IterativeTxHolder` to compose holder-routed legs with a
    /// surcharged CU value (`atomic::holder_cu`) instead of the plain
    /// inline-measured `self.cu` (follow-up fix).
    ///
    /// `terminal` selects the ix-data layout for the pri_fee restamp:
    /// `false` — DoTxIterative legs, fee block immediately precedes a
    /// trailing `rlp` (length read from `self.request`); `true` —
    /// DoTxHolderIterative legs (no rlp in ix data — it's read on-chain from
    /// the holder account), fee block is the ix data's terminal 8 bytes.
    /// `IterativeTxHolder::ixs()` always passes `true` — `self.request` here
    /// still carries the full signed rlp (used for hashing), which is NOT
    /// what's in a holder leg's ix data, so the caller must declare the
    /// shape explicitly rather than have it inferred from `self.request`.
    pub fn compose_with_cu_override(
        &self,
        ixs: Vec<Instruction>,
        cu: Option<u32>,
        terminal: bool,
    ) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        // Re-stamp every leg with the final priority now that (cu, cu_price)
        // are settled — single-sourced with the v1 config each leg composes
        // below. `Request::Call` (DoCallIterative, the estimate path)
        // carries no fee block at all — nothing to stamp.
        let rlp_len = match &self.request {
            Request::Tx(rlp) => Some(rlp.len()),
            Request::Call(_) => None,
        };
        let pri_fee = match rlp_len {
            Some(_) => Some(crate::resources::pri_fee_for(cu, self.cu_price)?),
            None => None,
        };

        let batches = ixs
            .into_iter()
            .map(|mut ix| {
                if let Some(pri_fee) = pri_fee {
                    let offset = if terminal {
                        crate::resources::pri_fee_offset_terminal(ix.data.len())
                    } else {
                        crate::resources::pri_fee_offset_before_rlp(
                            ix.data.len(),
                            rlp_len.expect("pri_fee is Some only when rlp_len is Some"),
                        )
                    };
                    crate::resources::restamp_pri_fee_at(&mut ix.data, offset, pri_fee);
                }
                OwnedAtomicIxBatch::new_composible_owned(
                    ix,
                    self.ed25519_ix.clone(),
                    cu,
                    // Defect 1: the leg must run in the SAME 256 KiB frame
                    // Mollusk measured it in (mollusk lib.rs pins heap_size = 256
                    // KiB). Heap is un-billed under requested-CU billing; the cost
                    // is +56 CU/leg vs a 32 KiB frame. `self.heap` keeps its
                    // measured value (telemetry + `require_estimated` gating).
                    Some(MAX_HEAP_FRAME_BYTES),
                    self.cu_price,
                )
            })
            .collect::<Vec<_>>();

        Ok(batches)
    }
    pub fn resource(&self) -> Arc<Resource> {
        match &self.request {
            Request::Tx(_) => self.resource.as_ref().unwrap().clone(),
            Request::Call(_) => unreachable!(),
        }
    }
    fn payer_key(&self) -> Pubkey {
        match &self.request {
            Request::Tx(_) => self
                .resource
                .as_ref()
                .map(|resource| resource.payer_key())
                .or(self.external_payer)
                .expect("tx request has a payer"),
            Request::Call(_) => {
                let pda = Pda::new_(&self.program_id, self.chain_id);
                pda.gas_estimate_key()
            }
        }
    }
    fn holder_index(&self) -> u64 {
        match &self.request {
            Request::Tx(_) => self
                .resource
                .as_ref()
                .map(|resource| resource.holder_index())
                .or(self.external_holder)
                .expect("tx request has a holder"),
            Request::Call(_) => GAS_ESTIMATE_HOLDER,
        }
    }
    fn acc_storage(&self) -> Arc<dyn AccountStorage> {
        match &self.request {
            Request::Tx(_) => self.cli.get_account_storage(),
            Request::Call(_) => EstimateAS::new(self.cli.get_account_storage(), self.payer_key()),
        }
    }
}

#[async_trait]
impl AdvanceTx<'_> for IterativeTx {
    type Error = RomeEvmError;
    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Execute => {
                self.step = Steps::Confirm;
                let ixs = self.ixs.take().expect("instruction expected");

                Ok(IxExecStepBatch::ParallelUnchecked(ixs, TxVersion::V1))
            }
            Steps::Confirm => {
                self.step = Steps::Complete;

                let confirm = emulator::confirm_tx_iterative(
                    &self.program_id,
                    self.resource().holder_index(),
                    rome_evm::H256::from_slice(self.hash.as_bytes()),
                    &self.resource().payer_key(),
                    self.cli.get_account_storage(),
                    self.chain_id,
                    self.session,
                )?;

                Ok(IxExecStepBatch::ConfirmationIterativeTx(confirm))
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.resource().payer()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}

// Direct value-level pins for the two `extra_cu_heap()` arms. Building
// a real `IterativeTx` to reach `extra_cu_heap()` needs a live Mollusk/emulation
// fixture; the arms just return one of these two `CuPad` constants keyed on
// `Request::Tx` vs `Request::Call`, so pinning the constants directly is the
// cheap, equivalent check — `Request::Tx` => `SENT_CU_PAD` (bounded),
// `Request::Call` => `CuPad::Flat(EXTRA_CU_ITERATIVE + EXTRA_CU_ITERATIVE_CALL)`
// (flat, unchanged).
#[cfg(test)]
mod extra_cu_heap_arm_tests {
    use super::*;

    // Request::Tx arm — SENT_CU_PAD, bounded 10% capped at 10K.
    #[test]
    fn tx_arm_pad_is_bounded() {
        assert_eq!(SENT_CU_PAD.apply(83_241), 91_566);
    }

    // Request::Call arm — flat, measured-independent pad.
    #[test]
    fn call_arm_pad_is_flat_and_measured_independent() {
        let call_pad = CuPad::Flat(EXTRA_CU_ITERATIVE + EXTRA_CU_ITERATIVE_CALL);
        assert_eq!(call_pad.apply(83_241), 83_241 + 150_000);
        assert_eq!(call_pad.apply(5_000), 5_000 + 150_000);
    }
}

#[cfg(test)]
mod emulation_gate_tests {
    use super::*;

    // THE bug: a Mollusk-level crash (program error, e.g. ProgramFailedToComplete from exceeding
    // BPF-to-BPF call depth) with no prior working estimate must not be swallowed — `ixs()` was
    // returning Ok(()) and submitting a tx that had already failed emulation. On main (before the
    // fix) this is Ok(false), i.e. the loop breaks with no error.
    #[test]
    fn mollusk_crash_with_no_prior_estimate_is_reported_as_error() {
        let result = evaluate_status(&Status::MolluskError, None, None);
        assert!(
            result.is_err(),
            "a Mollusk-level crash with nothing estimated yet must not be swallowed"
        );
    }

    // Once a prior grow-loop pass has a working cu/heap plan, a crash on a later (larger-limit)
    // pass just means the earlier plan should be submitted instead — same fallback semantics as
    // the other terminal statuses below.
    #[test]
    fn mollusk_crash_with_prior_estimate_falls_back_to_the_last_working_plan() {
        let result = evaluate_status(&Status::MolluskError, Some(21_000), Some(4096));
        assert!(matches!(result, Ok(false)));
    }

    // `Status::Failed` (a reverting / failed EVM tx) is treated exactly as before this change —
    // `require_estimated` gates it, byte-identical to the old `Status::Failed => f(...)?` arm.
    // The cu/heap here come from a PRIOR fully-successful grow pass (`self.cu`/`self.heap`), NOT
    // from this pass's ix result: with a prior working plan present the arm returns Ok(false) =
    // fall back to that plan. (In practice a revert is deterministic against the fixed emulation
    // snapshot and reverts on pass 1, where cu/heap are None -> Err — see the next test. This case
    // just pins the Some/Some behaviour; it is unchanged by this fix.)
    #[test]
    fn revert_with_prior_estimate_falls_back_to_the_last_working_plan() {
        let result = evaluate_status(&Status::Failed, Some(21_000), Some(4096));
        assert!(matches!(result, Ok(false)));
    }

    // A revert on the very first pass (no prior estimate at all) has nothing to submit — errors.
    #[test]
    fn revert_with_no_prior_estimate_is_reported_as_error() {
        assert!(evaluate_status(&Status::Failed, None, None).is_err());
    }

    // `require_estimated` gates on EITHER cu OR heap missing (the `||`). A terminal status with a
    // half-estimate (only one of cu/heap set) must still error — pins `||` against a `&&` mutation.
    // (Both are set together in the real loop, so this is a defensive-invariant test.)
    #[test]
    fn terminal_with_half_estimate_is_reported_as_error() {
        assert!(evaluate_status(&Status::MolluskError, Some(21_000), None).is_err());
        assert!(evaluate_status(&Status::MolluskError, None, Some(4096)).is_err());
        assert!(evaluate_status(&Status::Failed, Some(21_000), None).is_err());
    }

    // The other terminal arms share the require_estimated gate; pin both directions cheaply.
    #[test]
    fn other_terminal_arms_gate_on_estimate() {
        for status in [Status::CuExceeded, Status::HeapExceeded, Status::InProgress] {
            assert!(evaluate_status(&status, None, None).is_err());
            assert!(matches!(
                evaluate_status(&status, Some(21_000), Some(4096)),
                Ok(false)
            ));
        }
    }

    #[test]
    fn success_continues_growing() {
        assert!(matches!(
            evaluate_status(&Status::Success, None, None),
            Ok(true)
        ));
    }

    #[test]
    fn only_resource_or_leg_mismatches_enter_adaptive_recovery() {
        for status in [Status::InProgress, Status::CuExceeded, Status::HeapExceeded] {
            assert!(needs_adaptive_replan(&status), "{status:?} must re-plan");
        }
        for status in [Status::Success, Status::Failed, Status::MolluskError] {
            assert!(
                !needs_adaptive_replan(&status),
                "{status:?} is a final transaction verdict"
            );
        }
    }

    #[test]
    fn fast_plan_disposition_keeps_transaction_verdicts_out_of_recovery() {
        // A Success shaped like the historically-normal case (few legs, nothing to
        // consolidate) stays Accepted. The Optimize trigger itself is pinned
        // separately in `leg_consolidation_tests` below.
        assert_eq!(
            fast_plan_disposition(&Status::Success, LEG_CONSOLIDATION_FLOOR, 0, 0),
            FastPlanDisposition::Accepted
        );
        for status in [Status::InProgress, Status::CuExceeded, Status::HeapExceeded] {
            assert_eq!(
                fast_plan_disposition(&status, 50, 0, 0),
                FastPlanDisposition::AdaptiveRecovery,
                "{status:?} must be measured again with a different plan"
            );
        }
        for status in [Status::MolluskError, Status::Failed] {
            assert_eq!(
                fast_plan_disposition(&status, 50, 0, 0),
                FastPlanDisposition::TerminalVerdict,
                "{status:?} is a transaction verdict, not an optimization input"
            );
        }
    }

    // THE regression: a fast-path plan can SUCCEED at the minimum opcode limit
    // while still being wildly under-filled -- many legs, heap/CU nowhere near
    // either ceiling. Accepting it unconditionally (the old
    // `Status::Success => Accepted` mapping, with no leg/heap/cu input at all) is
    // exactly the bug: a removeLiquidity tx that historically settled in <=7 legs
    // now settles in 31-53 (measured on a devnet chain: heap peak 137,216 B = 53% of the
    // 262,144 B frame; CU 260k-505k of 1,400,000 -- neither heap- nor CU-bound).
    // `fast_plan_disposition` must route a plan shaped like that measured
    // regression to `Optimize` (re-run the growth search for fewer, fuller legs)
    // instead of `Accepted` -- while a plan that is already few-legged, or one
    // with no real heap/CU headroom left to grow into, must still be `Accepted`
    // as-is (nothing to consolidate / nowhere safe to grow).
    #[test]
    fn success_with_many_legs_and_headroom_routes_to_optimize() {
        let disposition = fast_plan_disposition(&Status::Success, 31, 137_216, 400_000);
        assert_eq!(
            disposition,
            FastPlanDisposition::Optimize,
            "a Success at 31 legs with 137,216B heap / 400,000 CU (well under both \
             ceilings) is under-filled and must be re-optimized, not accepted as-is"
        );
    }

    #[test]
    fn success_with_few_legs_is_accepted_even_with_headroom() {
        // Historically-normal case: settles at or under the consolidation floor.
        // Nothing to consolidate -- accept without spending extra Mollusk probes.
        let disposition =
            fast_plan_disposition(&Status::Success, LEG_CONSOLIDATION_FLOOR, 50_000, 200_000);
        assert_eq!(disposition, FastPlanDisposition::Accepted);
    }

    #[test]
    fn success_near_heap_ceiling_is_accepted_despite_many_legs() {
        // Many legs, but the measured heap sits right up against the acceptance
        // margin -- there is no safe room left to try a bigger opcode limit into.
        let near_ceiling = MAX_HEAP_FRAME_BYTES - HEAP_ACCEPT_MARGIN;
        let disposition = fast_plan_disposition(&Status::Success, 40, near_ceiling, 300_000);
        assert_eq!(
            disposition,
            FastPlanDisposition::Accepted,
            "no headroom to grow into -- must not chase a plan that will re-hit HeapExceeded"
        );
    }

    #[test]
    fn success_near_cu_ceiling_is_accepted_despite_many_legs() {
        // Same shape, but CU (not heap) is the one near its ceiling.
        let near_ceiling = MAX_COMPUTE_UNIT_LIMIT - MAX_COMPUTE_UNIT_LIMIT / 20; // 95%
        let disposition = fast_plan_disposition(&Status::Success, 40, 50_000, near_ceiling);
        assert_eq!(
            disposition,
            FastPlanDisposition::Accepted,
            "no CU headroom to grow into -- must not chase a plan that will re-hit CuExceeded"
        );
    }
}

// `predict_target_limit`: the opcode-limit predictor's pure first-guess
// decision, factored so it is testable without a live Mollusk fixture (same
// pattern as `heap_within_acceptance` / `successful_plan_is_underfilled`
// above). Replaces the old fill-fraction early-stop (`plan_is_well_filled`,
// deleted) -- instead of doubling until a Success plan's CU/heap crosses a
// target fraction, the search makes ONE informed guess from the total opcode
// count and bounds any correction (see `predict_and_probe_opcode_limit`).
#[cfg(test)]
mod predict_target_limit_tests {
    use super::*;

    // Small total_opcodes: ceil(3000/4) = 750, below OPCODE_START -- clamps
    // up to the floor. A tiny tx must never get a below-floor opcode limit.
    #[test]
    fn small_total_opcodes_clamps_to_opcode_start() {
        assert_eq!(predict_target_limit(3_000), OPCODE_START);
    }

    // Mid-size total_opcodes: ceil(24000/4) = 6000, comfortably inside
    // [OPCODE_START, OPCODE_LIMIT_MAX] -- the guess is used as-is.
    #[test]
    fn mid_total_opcodes_maps_to_total_over_target_exec_legs() {
        assert_eq!(predict_target_limit(24_000), 6_000);
    }

    // Huge total_opcodes: ceil(10_000_000/4) = 2_500_000, far past the
    // ceiling -- clamps down to OPCODE_LIMIT_MAX rather than proposing an
    // unbounded single-leg opcode budget.
    #[test]
    fn huge_total_opcodes_clamps_to_opcode_limit_max() {
        assert_eq!(predict_target_limit(10_000_000), OPCODE_LIMIT_MAX);
    }

    // Boundary: total_opcodes that divides evenly onto OPCODE_START itself
    // must land exactly there, not one step above or below (div_ceil, not
    // integer-truncating division).
    #[test]
    fn exact_multiple_of_target_exec_legs_divides_evenly() {
        assert_eq!(
            predict_target_limit(OPCODE_START * TARGET_EXEC_LEGS),
            OPCODE_START
        );
        assert_eq!(
            predict_target_limit(OPCODE_START * TARGET_EXEC_LEGS + 1),
            OPCODE_START + 1
        );
    }
}

/// Characterization — **NOT a regression guard**. Reimplements the grow
/// loop's shape over a pure CU-model (production `ixs()`/`estimate_cu` is never
/// run), showing leg count is CU-bound, not `OPCODE_START`-keyed. Stays green
/// if production regresses; a real guard needs a Mollusk fixture (follow-up).
#[cfg(test)]
mod grow_loop_leg_count_characterization {
    use super::{MOLLUSK_RUN_LIMIT, OPCODE_INCREMENT, OPCODE_START};

    /// Grow loop with a pure `estimate` oracle in place of `estimate_cu`.
    fn grow_loop_terminal_leg_count(
        start: u64,
        increment: u64,
        run_limit: u64,
        mut estimate: impl FnMut(u64) -> (u64, u64),
    ) -> u64 {
        let mut limit = start;
        let mut runs = 0u64;

        loop {
            let (execute_iters, iters) = estimate(limit);

            if execute_iters <= 1 {
                return iters;
            }
            limit += increment;
            runs += 1;
            if runs > run_limit {
                return iters;
            }
        }
    }

    /// Opcodes/leg saturate at the fixed CU/heap ceiling regardless of the
    /// requested `limit`, so leg count converges to ceil(total/ceiling).
    fn cu_bound_model(
        total_opcodes: u64,
        cu_ceiling_opcodes: u64,
    ) -> impl FnMut(u64) -> (u64, u64) {
        move |limit: u64| {
            let opcodes_per_leg = limit.min(cu_ceiling_opcodes).max(1);
            let iters = total_opcodes.div_ceil(opcodes_per_leg);
            (iters, iters)
        }
    }

    #[test]
    fn grow_loop_leg_count_is_cu_bound_not_opcode_start() {
        let total_opcodes = 50_000u64;
        let cu_ceiling_opcodes = 4_200u64; // fixed runtime CU/heap ceiling, independent of `limit`

        let mut converged = Vec::new();
        // Pinned to the real OPCODE_START const (not copied literals) — 1x/2x/4x.
        for opcode_start in [OPCODE_START, OPCODE_START * 2, OPCODE_START * 4] {
            let leg_count = grow_loop_terminal_leg_count(
                opcode_start,
                OPCODE_INCREMENT,
                MOLLUSK_RUN_LIMIT,
                cu_bound_model(total_opcodes, cu_ceiling_opcodes),
            );
            converged.push((opcode_start, leg_count));
        }

        let expected = total_opcodes.div_ceil(cu_ceiling_opcodes);
        for (opcode_start, leg_count) in &converged {
            assert_eq!(
                *leg_count, expected,
                "OPCODE_START={opcode_start} converged to {leg_count} legs, expected {expected} \
                 (CU-bound) — leg count must not depend on the starting opcode budget"
            );
        }

        // Explicit pairwise check per the task wording: 1500/3000/6000 all agree.
        assert_eq!(converged[0].1, converged[1].1);
        assert_eq!(converged[1].1, converged[2].1);
    }
}

// Defect 1 — the composed iterative leg must request the SAME 256 KiB heap
// frame Mollusk measured it in (mollusk lib.rs pins heap_size = 256 KiB), not the
// measured `self.heap`. Drives the compose chokepoint (`compose_with_cu_override`)
// through the public `v1_config()` of the resulting batch. `StubRpc` proves the
// compose path touches no RPC — any method firing is a loud test failure.
#[cfg(test)]
mod heap_frame_request_tests {
    use super::*;
    use solana_client::{
        client_error::Result as ClientResult,
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
        rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResult},
    };
    use solana_commitment_config::CommitmentConfig;
    use solana_sdk::{
        clock::Slot, hash::Hash, signature::Signature, transaction::VersionedTransaction,
    };
    use solana_transaction_status::{
        EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
    };

    struct StubRpc;

    #[async_trait]
    impl SolanaRpcClient for StubRpc {
        #[cfg(feature = "emulator-inproc")]
        fn get_account_storage(&self) -> Arc<dyn emulator::account_storage::AccountStorage> {
            unimplemented!("not called on the compose path")
        }
        async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
            unimplemented!("not called on the compose path")
        }
        async fn get_slot(&self) -> ClientResult<Slot> {
            unimplemented!("not called on the compose path")
        }
        async fn send_and_confirm_transaction(
            &self,
            _tx: &VersionedTransaction,
        ) -> ClientResult<Signature> {
            unimplemented!("not called on the compose path")
        }
        async fn send_and_confirm_transaction_with_spinner_and_config(
            &self,
            _transaction: &VersionedTransaction,
            _commitment: CommitmentConfig,
            _config: RpcSendTransactionConfig,
        ) -> ClientResult<Signature> {
            unimplemented!("not called on the compose path")
        }
        fn commitment(&self) -> CommitmentConfig {
            unimplemented!("not called on the compose path")
        }
        async fn get_first_available_block(&self) -> ClientResult<Slot> {
            unimplemented!("not called on the compose path")
        }
        async fn get_block_with_config(
            &self,
            _slot: Slot,
            _config: RpcBlockConfig,
        ) -> ClientResult<UiConfirmedBlock> {
            unimplemented!("not called on the compose path")
        }
        async fn get_signatures_for_address_with_config(
            &self,
            _address: &Pubkey,
            _config: GetConfirmedSignaturesForAddress2Config,
        ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
            unimplemented!("not called on the compose path")
        }
        async fn get_transaction_with_config(
            &self,
            _signature: &Signature,
            _config: RpcTransactionConfig,
        ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
            unimplemented!("not called on the compose path")
        }
        fn url(&self) -> String {
            unimplemented!("not called on the compose path")
        }
        async fn get_slot_with_commitment(
            &self,
            _commitment_config: CommitmentConfig,
        ) -> ClientResult<Slot> {
            unimplemented!("not called on the compose path")
        }
        async fn get_minimum_balance_for_rent_exemption(
            &self,
            _data_len: usize,
        ) -> ClientResult<u64> {
            unimplemented!("not called on the compose path")
        }
        async fn get_account_with_commitment(
            &self,
            _pubkey: &Pubkey,
            _commitment_config: CommitmentConfig,
        ) -> RpcResult<Option<Account>> {
            unimplemented!("not called on the compose path")
        }
        async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
            unimplemented!("not called on the compose path")
        }
        async fn get_signature_statuses(
            &self,
            _sigs: &[Signature],
        ) -> ClientResult<Vec<Option<TransactionStatus>>> {
            unimplemented!("not called on the compose path")
        }
        async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> {
            unimplemented!("not called on the compose path")
        }
    }

    fn dummy_ix() -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![],
            data: vec![],
        }
    }

    fn build_tx() -> IterativeTx {
        IterativeTx::new_call(
            Pubkey::new_unique(),
            1002,
            Arc::new(StubRpc),
            TransactionRequest::default().from(Address::from_low_u64_be(0x1234)),
            HashMap::new(),
            HashMap::new(),
            None,
        )
        .unwrap()
    }

    // Inline (DoTxIterative) lane — the composed leg's requested heap must be the
    // full frame, NOT the measured `self.heap` (200_000 here).
    #[test]
    fn compose_requests_full_heap_frame_inline_lane() {
        let mut tx = build_tx();
        tx.heap = Some(200_000);
        let batches = tx
            .compose_with_cu_override(vec![dummy_ix()], Some(100_000), false)
            .unwrap();
        assert_eq!(
            batches[0].v1_config().unwrap().heap_size,
            Some(MAX_HEAP_FRAME_BYTES),
            "composed inline leg must request the full 256 KiB frame Mollusk measured it in, \
             not the measured self.heap"
        );
    }

    // Holder-routed (DoTxHolderIterative, terminal = true) lane shares this same
    // chokepoint — it must request the full frame too.
    #[test]
    fn compose_requests_full_heap_frame_holder_lane() {
        let mut tx = build_tx();
        tx.heap = Some(200_000);
        let batches = tx
            .compose_with_cu_override(vec![dummy_ix()], Some(100_000), true)
            .unwrap();
        assert_eq!(
            batches[0].v1_config().unwrap().heap_size,
            Some(MAX_HEAP_FRAME_BYTES)
        );
    }

    // Defect 2 — the grow loop must reject a plan whose Mollusk peak sits
    // within drift distance of the hard ceiling, instead of the old zero-margin
    // accept. The third assertion pins the semantic change: a peak at the ceiling
    // (which the old `info.heap > MAX_HEAP_FRAME_BYTES` check accepted) is now
    // rejected.
    #[test]
    fn heap_acceptance_margin_boundaries() {
        assert!(heap_within_acceptance(
            MAX_HEAP_FRAME_BYTES - HEAP_ACCEPT_MARGIN
        )); // boundary accept
        assert!(!heap_within_acceptance(
            MAX_HEAP_FRAME_BYTES - HEAP_ACCEPT_MARGIN + 1
        )); // boundary reject
        assert!(!heap_within_acceptance(MAX_HEAP_FRAME_BYTES)); // old zero-margin accept — now rejected
                                                                // The measured peak leg of the proxied DS-token transfer on chain 1002
                                                                // is 231,662 B (harvested from the proxy `Heap N` trace). It fits the
                                                                // 262,144 frame with 30,482 B to spare and MUST be accepted — a margin
                                                                // that rejects it blocks a plan that would land. RED under a 32 KiB
                                                                // margin (231,662 + 32,768 > 262,144); GREEN at <= 30,482 B.
        assert!(heap_within_acceptance(231_662));
    }
}

// leg-count convergence under heap-driven splits. The on-chain VM
// serializes a leg early once its heap high-water crosses the budget, so a
// heap-split tx needs MORE legs than the off-chain opcode-only emulator count
// (`cnt + ADD_ITERATIONS`) predicts; a pass that runs out of pre-built legs
// returns `Status::InProgress`, which — with nothing estimated yet — used to
// hard-fail as "Not enough iterations". `grow_legs_until_terminal` drives the
// fix: grow the leg count on InProgress and re-estimate until the tx completes
// or `MAX_LEGS` caps it. These pins run the pure policy against a stub oracle
// (no live Mollusk); the control varies the world — a tx that needs more legs
// than it started with MUST grow to converge, one that already fits MUST NOT.
#[cfg(test)]
mod leg_grow_convergence_tests {
    use super::*;
    use std::cell::RefCell;

    // Stub oracle mirroring `estimate_cu`'s shape: InProgress (ran the whole
    // built set) while `legs < need`, Success at the completing leg once
    // `legs >= need`. Records every leg count it was asked to estimate.
    fn split_oracle<'a>(
        need: u64,
        calls: &'a RefCell<Vec<u64>>,
    ) -> impl FnMut(u64) -> ProgramResult<MolluskInfo> + 'a {
        move |legs: u64| {
            calls.borrow_mut().push(legs);
            let (status, iters) = if legs >= need {
                (Status::Success, need) // completes at leg `need`
            } else {
                (Status::InProgress, legs) // ran all `legs`, still not done
            };
            Ok(MolluskInfo {
                status,
                iters,
                ..Default::default()
            })
        }
    }

    // The heap-split scenario: the tx needs more legs than the opcode-only
    // start. Growth must reach Success, build >= the needed legs, and actually
    // retry with a strictly increasing count. This FAILS on a policy that does
    // not grow (single estimate) — RED for the right reason.
    #[test]
    fn grows_until_converged_when_initial_is_insufficient() {
        let calls = RefCell::new(Vec::new());
        let (legs, info) = grow_legs_until_terminal(4, MAX_LEGS, split_oracle(30, &calls)).unwrap();

        assert!(
            matches!(info.status, Status::Success),
            "must converge to Success after growing legs, got {:?}",
            info.status
        );
        assert!(
            legs >= 30,
            "must build at least the 30 legs the tx needs, built {legs}"
        );
        let seq = calls.borrow().clone();
        assert!(
            seq.len() > 1,
            "must retry with more legs, made {} call(s): {seq:?}",
            seq.len()
        );
        assert!(
            seq.windows(2).all(|w| w[1] > w[0]),
            "leg count must strictly grow across retries: {seq:?}"
        );
    }

    // The control's other half: initial legs already suffice -> exactly one
    // estimate, no leg inflation. A "grow unconditionally" bug fails this; the
    // no-growth code passes it. Paired with the test above, neither trivially
    // passes both.
    #[test]
    fn does_not_grow_when_initial_already_fits() {
        let calls = RefCell::new(Vec::new());
        let (legs, info) =
            grow_legs_until_terminal(20, MAX_LEGS, split_oracle(18, &calls)).unwrap();

        assert!(matches!(info.status, Status::Success));
        assert_eq!(
            legs, 20,
            "must not inflate legs when the initial count already completes"
        );
        assert_eq!(
            calls.borrow().len(),
            1,
            "a fitting tx must be estimated exactly once"
        );
    }

    // A pathological tx that never completes is bounded by MAX_LEGS and comes
    // back as InProgress at the cap (a real error upstream via
    // `require_estimated`), never an unbounded loop or silent truncation. Growth
    // stays geometric so the call count is tiny.
    #[test]
    fn caps_at_max_legs_still_in_progress() {
        let calls = RefCell::new(Vec::new());
        let (legs, info) = grow_legs_until_terminal(4, 64, split_oracle(10_000, &calls)).unwrap();

        assert_eq!(legs, 64, "must stop at the cap");
        assert!(
            matches!(info.status, Status::InProgress),
            "cap hit while still InProgress — caller turns this into the not-enough-iterations error"
        );
        // doubling 4->8->16->32->64 = 5 estimates; bounded well under any runaway.
        assert!(
            calls.borrow().len() <= 8,
            "growth must be geometric/bounded: {:?}",
            calls.borrow()
        );
    }

    // `predict_and_probe_opcode_limit`: a Success at the FIRST predicted
    // candidate is adopted immediately -- the guess is opcode-count-derived
    // (already near the real knee), so there is nothing to chase.
    #[test]
    fn first_success_at_predicted_limit_is_adopted_without_chasing() {
        let calls = RefCell::new(Vec::new());
        let total_opcodes = 24_000; // predict_target_limit(24_000) == 6_000
        let (limit, legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            None,
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                Ok(MolluskInfo {
                    status: Status::Success,
                    iters: 5,
                    ..Default::default()
                })
            },
        )
        .expect("a Success at the predicted limit must be returned");

        assert_eq!(limit, 6_000, "must probe the opcode-count-derived guess");
        assert_eq!(legs, ADD_ITERATIONS);
        assert_eq!(info.iters, 5);
        assert_eq!(
            calls.borrow().len(),
            1,
            "a first-probe Success must not spend a single extra Mollusk pass: {:?}",
            calls.borrow()
        );
    }

    // `CuExceeded` / `HeapExceeded` means the guess was too big -- the search
    // must step DOWN to the midpoint between `OPCODE_START` and the
    // over-budget candidate, not double further or give up.
    #[test]
    fn cu_exceeded_steps_down_to_the_midpoint_and_then_succeeds() {
        let calls = RefCell::new(Vec::new());
        let total_opcodes = 24_000; // predict_target_limit == 6_000
        let (limit, _legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            None,
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                let status = if limit == 6_000 {
                    Status::CuExceeded
                } else {
                    Status::Success
                };
                Ok(MolluskInfo {
                    status,
                    iters: legs,
                    ..Default::default()
                })
            },
        )
        .expect("the corrected (lower) candidate must succeed");

        assert_eq!(
            calls.borrow().as_slice(),
            &[(6_000, ADD_ITERATIONS), (3_750, ADD_ITERATIONS)],
            "must step to the midpoint between OPCODE_START (1500) and the \
             over-budget 6000 guess, not double past it"
        );
        assert_eq!(limit, 3_750);
        assert!(matches!(info.status, Status::Success));
    }

    // Bounded correction: a candidate that keeps coming back CuExceeded must
    // never cost more than `MAX_PROBES` Mollusk passes, and every corrected
    // candidate stays a real step DOWN (never below OPCODE_START, never back
    // up past the last over-budget candidate).
    #[test]
    fn probe_count_never_exceeds_max_probes_on_repeated_cu_exceeded() {
        let calls = RefCell::new(Vec::new());
        let total_opcodes = 24_000; // predict_target_limit == 6_000
        let (limit, _legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            None,
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                Ok(MolluskInfo {
                    status: Status::CuExceeded,
                    iters: legs,
                    ..Default::default()
                })
            },
        )
        .expect("a CuExceeded-only run still returns its last measured candidate");

        assert_eq!(
            calls.borrow().len(),
            MAX_PROBES as usize,
            "must never spend more than MAX_PROBES Mollusk passes: {:?}",
            calls.borrow()
        );
        assert!(
            calls.borrow().iter().all(|(limit, _)| *limit >= OPCODE_START),
            "corrected candidates must never fall below the opcode-limit floor"
        );
        assert!(matches!(info.status, Status::CuExceeded));
        assert_eq!(limit, calls.borrow().last().unwrap().0);
    }

    // Seeding + best-by-fewest-legs: when the caller already measured a
    // Success plan (the fast-path probe), and the predicted candidate is
    // WORSE (more legs), the seed must remain the returned plan.
    #[test]
    fn seed_stays_the_floor_when_the_prediction_finds_nothing_better() {
        let calls = RefCell::new(Vec::new());
        let seed_limit = OPCODE_START;
        let seed_info = MolluskInfo {
            status: Status::Success,
            iters: 38,
            cu: 400_000,
            heap: 137_216,
            ..Default::default()
        };
        let total_opcodes = 24_000; // predict_target_limit == 6_000 != seed_limit
        let (limit, legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            Some((seed_limit, seed_info)),
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                // The predicted candidate comes back WORSE (more legs) than
                // the seed -- the seed must win on fewest-legs.
                Ok(MolluskInfo {
                    status: Status::Success,
                    iters: 40,
                    ..Default::default()
                })
            },
        )
        .expect("the seed must be a valid fallback plan");

        assert!(
            calls.borrow().iter().all(|(limit, _)| *limit != seed_limit),
            "must never re-probe the seed's own limit: {:?}",
            calls.borrow()
        );
        assert_eq!(
            (limit, legs, info.iters),
            (seed_limit, 38, 38),
            "the fewest-legs plan (the seed) must be retained over the worse probed candidate"
        );
    }

    // If the predicted candidate collides with the seed's own limit (a small
    // tx whose fast-path probe already ran at exactly the predicted opcode
    // budget), the search must return the seed immediately, zero probes.
    #[test]
    fn seed_matching_the_prediction_short_circuits_with_zero_probes() {
        let calls = RefCell::new(Vec::new());
        let seed_info = MolluskInfo {
            status: Status::Success,
            iters: 18,
            ..Default::default()
        };
        let total_opcodes = 3_000; // predict_target_limit == OPCODE_START
        let (limit, legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            Some((OPCODE_START, seed_info)),
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                Ok(MolluskInfo::default())
            },
        )
        .expect("a prediction-matching seed must be returned as-is");

        assert_eq!((limit, legs, info.iters), (OPCODE_START, 18, 18));
        assert_eq!(
            calls.borrow().len(),
            0,
            "a seed the prediction agrees with costs zero Mollusk probes: {:?}",
            calls.borrow()
        );
    }

    // A genuine transaction verdict (revert / program error) on the first
    // probed candidate must be returned immediately, never retried at a
    // different opcode limit -- more legs or a different budget cannot
    // change a real EVM verdict.
    #[test]
    fn terminal_failure_is_returned_without_retry() {
        let calls = RefCell::new(Vec::new());
        let total_opcodes = 24_000; // predict_target_limit == 6_000
        let (limit, legs, info) = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            None,
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                Ok(MolluskInfo {
                    status: Status::Failed,
                    iters: legs,
                    ..Default::default()
                })
            },
        )
        .expect("a terminal EVM failure must be returned, not retried");

        assert_eq!(limit, 6_000);
        assert_eq!(legs, ADD_ITERATIONS);
        assert!(matches!(info.status, Status::Failed));
        assert_eq!(calls.borrow().as_slice(), &[(6_000, ADD_ITERATIONS)]);
    }

    // The expensive Mollusk closure is called only after the geometric policy
    // reaches its cap. The actual simulator then walks the supplied legs in one
    // stateful run and reports the real completed prefix (`iters = 6`). This
    // prevents the old 2 + 4 + 8 prefix replay for every opcode candidate.
    #[test]
    fn invokes_expensive_leg_simulation_once_per_opcode_candidate() {
        let simulated = RefCell::new(Vec::new());
        let (legs, info) = grow_legs_until_terminal(ADD_ITERATIONS, MAX_LEGS, |legs| {
            if legs < MAX_LEGS {
                return Ok(MolluskInfo {
                    iters: legs,
                    status: Status::InProgress,
                    ..Default::default()
                });
            }
            simulated.borrow_mut().push(legs);
            Ok(MolluskInfo {
                iters: 6,
                status: Status::Success,
                ..Default::default()
            })
        })
        .expect("the cap probe completes in one stateful simulator run");

        assert_eq!(legs, MAX_LEGS);
        assert_eq!(info.iters, 6);
        assert_eq!(simulated.borrow().as_slice(), &[MAX_LEGS]);
    }

    // `Status::InProgress` at the top level means `grow_legs_until_terminal`
    // already grew the leg count to `MAX_LEGS` internally and STILL didn't
    // complete -- a different opcode limit at the same leg cap can't fix
    // this deterministically (and, same as the pre-existing
    // `grow_legs_until_terminal` contract, InProgress is not a usable
    // fallback plan), so the search must stop at ONE probe and report the
    // not-converged error rather than spend its bounded budget chasing it.
    #[test]
    fn stops_immediately_on_inprogress_at_the_predicted_limit() {
        let calls = RefCell::new(Vec::new());
        let total_opcodes = 24_000; // predict_target_limit == 6_000
        let err = predict_and_probe_opcode_limit(
            total_opcodes,
            ADD_ITERATIONS,
            MAX_PROBES,
            None,
            |limit, legs| {
                calls.borrow_mut().push((limit, legs));
                Ok(MolluskInfo {
                    status: Status::InProgress,
                    iters: legs,
                    ..Default::default()
                })
            },
        )
        .expect_err("an InProgress-only result never converged on a usable plan");

        assert!(err.to_string().contains("did not converge"));
        // `grow_legs_until_terminal` grows the LEG count internally while
        // pinned to this one opcode-limit candidate (expected -- that's the
        // leg-growth policy under test elsewhere); what must NOT happen is a
        // second opcode-limit CANDIDATE being tried.
        assert!(
            calls.borrow().iter().all(|(limit, _)| *limit == 6_000),
            "must not try a second opcode-limit candidate after InProgress-at-cap: {:?}",
            calls.borrow()
        );
    }

    // A genuine terminal verdict on a leg (heap too heavy, program error) is NOT
    // a "ran out of legs" signal — growth must stop immediately and hand the
    // status back unchanged. Adding legs cannot fix a single over-budget leg.
    #[test]
    fn does_not_grow_on_genuine_terminal_failure() {
        for status in [
            Status::HeapExceeded,
            Status::MolluskError,
            Status::CuExceeded,
            Status::Failed,
        ] {
            let calls = RefCell::new(Vec::new());
            let s = status.clone();
            let (legs, info) = grow_legs_until_terminal(4, MAX_LEGS, |legs| {
                calls.borrow_mut().push(legs);
                Ok(MolluskInfo {
                    status: s.clone(),
                    iters: legs,
                    ..Default::default()
                })
            })
            .unwrap();

            assert_eq!(
                std::mem::discriminant(&info.status),
                std::mem::discriminant(&status),
                "terminal status must pass through unchanged, got {:?}",
                info.status
            );
            assert_eq!(
                legs, 4,
                "a genuine terminal failure must not trigger leg growth"
            );
            assert_eq!(
                calls.borrow().len(),
                1,
                "must estimate exactly once, no growth"
            );
        }
    }

    // A propagated estimate error (Mollusk `?`-failure) must surface, not be
    // swallowed by the grow loop.
    #[test]
    fn propagates_estimate_error() {
        let res = grow_legs_until_terminal(4, MAX_LEGS, |_legs| {
            Err(RomeEvmError::Custom("mollusk exploded".to_string()))
        });
        assert!(
            res.is_err(),
            "an estimate error must propagate out of the grow loop"
        );
    }
}
