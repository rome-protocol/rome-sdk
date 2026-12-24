use {
    crate::{
        error::{
            ProgramResult, RomeEvmError,
        },
        price_manager::{
            clamp_price_to_budget, rome_wallets, writable_keys, PriceManager, PriorityFeeMgr,
        },
        util::load_upgradeable_program,
        Emulation, EmulationApi,
    },
    bincode::serialize,
    rome_solana::{
        batch::{AdvanceTx, OwnedAtomicIxBatch},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT,
    solana_sdk::{
        instruction::{AccountMeta, Instruction},
        pubkey::Pubkey,
        signer::keypair::{Keypair, Signer,},
        account::Account,
    },
    std::{
        sync::Arc, collections::{HashMap, HashSet},
    },
    tokio::sync::RwLock,
};
// The rest of the tx-build call graph (`build_tx`/`compose_atomic`/
// `compose_iterative`/`overlay_emulator`) drives `RomeEVMClient::emulate`
// (directly or via `AtomicTx`/`IterativeTx`/...), so it's `emulator-inproc`-only.
// `build_ix` reads through `EmulationApi` and does not need the gate.
#[cfg(feature = "emulator-inproc")]
use {
    crate::{
        rome_evm::{SIG_VERIFY_COST, TRANSMIT_CHUNK_SIZE},
        tx::{
            atomic, AtomicTx, AtomicTxHolder,
            IterativeTx, IterativeTxHolder,
            RomeOverlayEmulator,
        },
        Resource,
    },
    ethers::types::{Bytes, TxHash, transaction::eip2718::TypedTransaction,},
};

/// What `plan_at` needs besides the txs: the cluster price, the signed tx and its inputs.
#[cfg(feature = "emulator-inproc")]
struct PlanCtx<'a> {
    cluster_price: Option<u64>,
    tx_typed: &'a TypedTransaction,
    resource: &'a Arc<Resource>,
    ed25519: &'a Option<Instruction>,
    rlp: &'a Bytes,
    hash: TxHash,
}

/// A planned route: the iterative tx (`None`: atomic) and its final price.
#[cfg(feature = "emulator-inproc")]
struct Planned {
    iterative: Option<IterativeTx>,
    price: Option<u64>,
}

/// The shape of a planned route: per-account pricing may only change the price, never this.
#[cfg(feature = "emulator-inproc")]
#[derive(Debug, PartialEq, Eq)]
enum RouteKind {
    Atomic { holder: bool },
    Iterative { holder: bool, legs: usize },
}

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
    /// treasure and sol wallets: never part of the per-account price key
    pub(crate) rome_wallets: HashSet<Pubkey>,
    /// rome-evm program data
    pub store: HashMap<Pubkey, Account>,
    /// rome-evm program upgradeable data
    pub upgradeable_elf: HashMap<Pubkey, Account>,
    /// `iterative_consolidate_high_heap`: iterative plans also consolidate legs above
    /// the heap headroom line (off by default)
    pub consolidate_high_heap: bool,
    /// `measure_unlimited_log`: the CU/heap measurement keeps the whole program log, so the
    /// closing `Heap` line is never dropped (off by default)
    pub measure_unlimited_log: bool,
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
            rome_wallets: rome_wallets(&program_id, chain_id),
            consolidate_high_heap: false,
            measure_unlimited_log: false,
        })
    }
    pub fn with_iterative_consolidate_high_heap(mut self, on: bool) -> Self {
        self.consolidate_high_heap = on;
        self
    }
    pub fn with_measure_unlimited_log(mut self, on: bool) -> Self {
        self.measure_unlimited_log = on;
        self
    }
    pub fn with_priority_mgr(mut self, priority_mgr: Option<Arc<dyn PriorityFeeMgr>>) -> Self {
        self.priority_mgr = priority_mgr;
        self
    }
    /// Whether per-account pricing (and the gas-limit clamp that goes with it) is on.
    pub(crate) fn per_account(&self) -> bool {
        self.priority_mgr.as_ref().is_some_and(|m| m.per_account())
    }
    /// Price in µlamports per CU for a tx that writes `writable`; `None` when unpriced.
    /// `cluster` is the cluster price (µlamports per CU) the caller read before emulating.
    pub(crate) async fn price_for(&self, writable: &[Pubkey], cluster: Option<u64>) -> Option<u64> {
        Some(self.priority_mgr.as_ref()?.cu_price_for(writable, cluster?).await)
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

    /// Reads go through
    /// `accounts_iter()` / `ItemView` / `AccountView` instead of indexing
    /// `emulation.accounts` directly, so this is feature-agnostic — no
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
        // the same set the on-wire tx will carry. An unconditional
        // `Sysvar::Instructions` push would waste 1 of the 63
        // `MAX_ALLOWED_ACCOUNTS` slots on every tx, and the built ix would
        // differ from the emulator-tracked set.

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
        let cluster_price = self.priority_mgr.as_ref().map(|a| a.cu_price());

        let mut atomic_tx = AtomicTx::new(
            self.program_id,
            rlp.to_vec(),
            resource.clone(),
            self.rpc_client.clone(),
            self.store.clone(),
            self.upgradeable_elf.clone(),
            ed25519.clone(),
            cluster_price,
        )
        .with_measure_unlimited_log(self.measure_unlimited_log);
        atomic_tx.set_retry_next_block(next_block);
        atomic_tx.ix()?;

        // The accounts the tx writes are known after the first emulation, so a per-account
        // price (µlamports per CU) can be looked up from them. Off, it is the cluster price.
        let cu_price = self
            .price_from_emulation(atomic_tx.emulation.as_ref().expect("emulation expected"), &resource, cluster_price)
            .await;
        let ctx = PlanCtx { cluster_price, tx_typed, resource: &resource, ed25519: &ed25519, rlp: &rlp, hash };

        let planned = self.plan(&mut atomic_tx, cu_price, &ctx)?;
        match planned.iterative {
            None => self.compose_atomic(atomic_tx, hash).await,
            Some(iterative_tx) => self.compose_iterative(iterative_tx).await,
        }
    }

    /// Plan the tx baseline-first. The baseline is the plan the cluster price gives, built
    /// exactly as with per-account pricing off (its price fit to the signed gas), and an error
    /// planning it is returned as it is today. With per-account pricing on and a `price` that differs from the cluster price,
    /// the tx is planned at that price too (a positive price adds the v1 priority field, so
    /// the tx can change route), and that candidate is used only if [`Self::pick`] accepts it.
    /// A baseline that does not compose is returned before any candidate is planned: it then
    /// fails as it does today, and no candidate can stand in for it.
    #[cfg(feature = "emulator-inproc")]
    fn plan(&self, atomic_tx: &mut AtomicTx, price: Option<u64>, ctx: &PlanCtx<'_>) -> ProgramResult<Planned> {
        self.plan_with(atomic_tx, price, ctx, |tx| self.plan_at(tx, price, ctx))
    }

    /// [`Self::plan`] with the candidate planner given, so the order of the checks can be tested.
    #[cfg(feature = "emulator-inproc")]
    fn plan_with(
        &self,
        atomic_tx: &mut AtomicTx,
        price: Option<u64>,
        ctx: &PlanCtx<'_>,
        plan_candidate: impl FnOnce(&mut AtomicTx) -> ProgramResult<Planned>,
    ) -> ProgramResult<Planned> {
        let baseline = self.plan_at(atomic_tx, ctx.cluster_price, ctx)?;
        if !self.per_account() || price == ctx.cluster_price {
            return Ok(baseline);
        }
        // a baseline whose route cannot be read, or that does not compose, fails when composed,
        // as it does today
        let Ok(kind) = self.route_kind(atomic_tx, &baseline) else { return Ok(baseline) };
        if !self.composes(atomic_tx, &baseline, ctx.hash) {
            return Ok(baseline);
        }
        let candidate = plan_candidate(atomic_tx);
        self.pick(atomic_tx, baseline, &kind, candidate, ctx)
    }

    /// The candidate if it planned, is verified (account bound, packet size, holder execute
    /// leg) and has the baseline's route kind; otherwise the baseline, with one info log. The
    /// candidate's price may have been fit down to the baseline's price: that is the baseline.
    /// Nothing is transmitted here, so a rejected candidate never uploads a holder.
    #[cfg(feature = "emulator-inproc")]
    fn pick(
        &self,
        atomic_tx: &mut AtomicTx,
        baseline: Planned,
        kind: &RouteKind,
        candidate: ProgramResult<Planned>,
        ctx: &PlanCtx<'_>,
    ) -> ProgramResult<Planned> {
        let rejected = match &candidate {
            Err(_) => Some("the repriced plan failed"),
            Ok(c) if c.price == baseline.price => Some("the bid was fit down to the baseline's price"),
            Ok(c) if !self.composes(atomic_tx, c, ctx.hash) => Some("the repriced tx does not compose"),
            Ok(c) if self.route_kind(atomic_tx, c).ok().as_ref() != Some(kind) => Some("the repriced tx changes the route"),
            Ok(_) => None,
        };
        let Some(reason) = rejected else { return candidate };
        tracing::info!(
            reason,
            error = ?candidate.as_ref().err(),
            bid_microlamports_per_cu = candidate.as_ref().ok().and_then(|c| c.price),
            baseline_microlamports_per_cu = baseline.price,
            "per-account priority price not used, sending the cluster-priced plan"
        );
        if baseline.iterative.is_none() && atomic_tx.cu_price != baseline.price {
            atomic_tx.reprice(baseline.price)?;
        }
        Ok(baseline)
    }

    /// The route kind of a planned tx: atomic or iterative, inline or through a holder, and
    /// the iterative leg count.
    #[cfg(feature = "emulator-inproc")]
    fn route_kind(&self, atomic_tx: &AtomicTx, planned: &Planned) -> ProgramResult<RouteKind> {
        match &planned.iterative {
            None => Ok(RouteKind::Atomic { holder: use_holder(atomic_tx.ix.as_ref().unwrap(), &atomic_tx.resource.payer())? }),
            Some(tx) => {
                let legs = tx.ixs.as_deref().unwrap_or_default();
                let last = legs.last().ok_or_else(|| RomeEvmError::Custom("no iterative legs".to_string()))?;
                Ok(RouteKind::Iterative { holder: use_holder(last, &tx.resource().payer())?, legs: legs.len() })
            }
        }
    }

    /// Whether the planned route composes, on the route that composing it will take.
    #[cfg(feature = "emulator-inproc")]
    fn composes(&self, atomic_tx: &AtomicTx, planned: &Planned, hash: TxHash) -> bool {
        match &planned.iterative {
            None => self.atomic_composes(atomic_tx, hash),
            Some(tx) => self.iterative_composes(tx),
        }
    }

    /// Whether the atomic leg takes the atomic route. A holder-routed leg's real on-chain
    /// budget is base + the keccak surcharge (see `atomic::holder_cu_surcharge`),
    /// `is_atomic_`'s gate only sees the un-surcharged base, so a tx whose surcharged total
    /// would exceed MAX must degrade to iterative here rather than let `holder_cu`'s clamp
    /// silently under-request CU at compose time.
    #[cfg(feature = "emulator-inproc")]
    fn atomic_route(&self, atomic_tx: &AtomicTx, resource: &Resource, rlp_len: usize) -> ProgramResult<bool> {
        Ok(atomic_tx.is_atomic_()?
            && !(use_holder(atomic_tx.ix.as_ref().unwrap(), &resource.payer())? && atomic::holder_atomic_exceeds_cu(atomic_tx.cu, rlp_len)))
    }

    /// Plan the tx at `price` (µlamports per CU): the route, then the fit to the signed
    /// gas limit. Nothing is transmitted. `atomic_tx` is repriced in place; the
    /// iterative route is returned (`None`: atomic route, composed by the caller from `atomic_tx`).
    #[cfg(feature = "emulator-inproc")]
    fn plan_at(
        &self,
        atomic_tx: &mut AtomicTx,
        price: Option<u64>,
        ctx: &PlanCtx<'_>,
    ) -> ProgramResult<Planned> {
        if atomic_tx.cu_price != price {
            atomic_tx.reprice(price)?;
        }
        if self.atomic_route(atomic_tx, ctx.resource, ctx.rlp.len())? {
            let mut price = price;
            let batch = atomic_tx.ix.as_ref().unwrap();
            let emu = atomic_tx.emulation.as_ref().unwrap();
            let fit = self.clamp_to_gas_limit(
                price, ctx.tx_typed, ctx.resource, emu, std::slice::from_ref(batch), atomic_tx.cu, false, ctx.rlp.len(),
            );
            if fit != price {
                atomic_tx.reprice(fit)?;
                price = fit;
            }
            Ok(Planned { iterative: None, price })
        } else {
            let mut iterative_tx = IterativeTx::new(
                self.program_id,
                self.chain_id,
                self.rpc_client.clone(),
                ctx.resource.clone(),
                ctx.rlp.to_vec(),
                ctx.hash,
                self.store.clone(),
                self.upgradeable_elf.clone(),
                ctx.ed25519.clone(),
                price,
            )?
            .with_consolidate_high_heap(self.consolidate_high_heap)
            .with_measure_unlimited_log(self.measure_unlimited_log);
            iterative_tx.ixs()?;
            let mut price = price;
            let legs = iterative_tx.ixs.as_ref().unwrap();
            let fit = self.clamp_to_gas_limit(
                price,
                ctx.tx_typed,
                ctx.resource,
                iterative_tx.emulation.as_ref().expect("emulation expected"),
                legs,
                iterative_tx.cu,
                true,
                ctx.rlp.len(),
            );
            if fit != price {
                iterative_tx.reprice(fit)?;
                price = fit;
            }
            Ok(Planned { iterative: Some(iterative_tx), price })
        }
    }

    /// Whether the atomic leg composes on the route `compose_atomic` will take: inline, it
    /// composed within the account bound or `use_holder` fails; holder-routed, the execute
    /// leg is composed with the holder account added.
    #[cfg(feature = "emulator-inproc")]
    fn atomic_composes(&self, atomic_tx: &AtomicTx, hash: TxHash) -> bool {
        match use_holder(atomic_tx.ix.as_ref().unwrap(), &atomic_tx.resource.payer()) {
            Err(_) => false,
            Ok(false) => true,
            Ok(true) => AtomicTxHolder::composes(atomic_tx, self.chain_id, hash),
        }
    }

    /// Same for the iterative legs, on the route `compose_iterative` will take.
    #[cfg(feature = "emulator-inproc")]
    fn iterative_composes(&self, tx: &IterativeTx) -> bool {
        let Some(last) = tx.ixs.as_ref().and_then(|legs| legs.last()) else { return false };
        match use_holder(last, &tx.resource().payer()) {
            Err(_) => false,
            Ok(false) => true,
            Ok(true) => IterativeTxHolder::composes(tx),
        }
    }

    /// Price (µlamports per CU) of a tx from the accounts its emulation writes. Per-account
    /// pricing only: off, the cluster price is returned as is and nothing is computed.
    #[cfg(feature = "emulator-inproc")]
    async fn price_from_emulation(&self, emu: &Emulation, resource: &Resource, cluster: Option<u64>) -> Option<u64> {
        if !self.per_account() {
            return cluster;
        }
        let keys = writable_keys(emu, &resource.payer_key(), &self.program_id, &self.rome_wallets);
        self.price_for(&keys, cluster).await
    }

    /// Every send, per-account pricing on or off. Lowers a bid (µlamports per CU) whose charge,
    /// `batches.len()` legs x the lamports of `cu` at that price, exceeds what the signed gas
    /// limit leaves after the fixed charge, to the largest price that fits by this estimate. There
    /// is no floor: a short quote lowers the bid, down to 0, instead of failing the tx with
    /// `InsufficientGas`. Without a fee recipient the user is not charged, so the clamp is
    /// skipped. The fixed charge is an upper bound: the emulator's gas is the fee before
    /// refunds, while the program checks the fee minus the refund, so the fit is conservative and
    /// never goes over the budget the program checks. `iterative`: the fixed charge follows the
    /// settled leg count (`batches`), not the emulation's.
    #[cfg(feature = "emulator-inproc")]
    #[allow(clippy::too_many_arguments)]
    fn clamp_to_gas_limit(
        &self,
        price: Option<u64>,
        tx_typed: &TypedTransaction,
        resource: &Resource,
        emu: &Emulation,
        batches: &[OwnedAtomicIxBatch],
        cu: Option<u32>,
        iterative: bool,
        rlp_len: usize,
    ) -> Option<u64> {
        if resource.fee_recipient_address().is_none() {
            return price;
        }
        let (Some(p), Some(gas_limit), Some(last)) = (price.filter(|&p| p > 0), tx_typed.gas(), batches.last()) else {
            return price;
        };
        // One holder decision, made with the tx's real payer (already one of the keys).
        let Ok(holder) = use_holder(last, &resource.payer()) else {
            return price;
        };
        let cu = if holder { atomic::holder_cu(cu, rlp_len) } else { cu };
        let legs = batches.len() as u64;
        let emulated_legs = if iterative { emu.vm().map(|vm| vm.iteration_count()) } else { None };
        let fixed = fixed_charge_lamports(emu.gas(), emulated_legs, legs, holder, rlp_len);
        let fit = fit_price(p, gas_limit, fixed, cu, legs);
        if fit < p {
            tracing::warn!(
                bid_microlamports_per_cu = p,
                clamped_microlamports_per_cu = fit,
                %gas_limit,
                fixed_charge_lamports = fixed,
                "priority bid lowered to fit the signed gas limit"
            );
        }
        Some(fit)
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

/// The clamp's arithmetic: `price` (µlamports per CU) lowered so `legs` legs of `cu` CU
/// (`None` = the maximum) charge at most the signed `gas_limit` less the fixed charge
/// (lamports). No floor (down to 0), never above `price`.
#[cfg(feature = "emulator-inproc")]
fn fit_price(
    price: u64,
    gas_limit: &ethers::types::U256,
    fixed_charge_lamports: u64,
    cu: Option<u32>,
    legs: u64,
) -> u64 {
    let gas_limit = if gas_limit.bits() > 64 { u64::MAX } else { gas_limit.as_u64() };
    let budget = gas_limit.saturating_sub(fixed_charge_lamports);
    clamp_price_to_budget(price, 0, cu.unwrap_or(MAX_COMPUTE_UNIT_LIMIT), legs, budget)
}

/// The lamports a tx costs before its priority fee. `emu_gas` is the emulation's gas: rent,
/// plus for an iterative tx the program's per-iteration charges at the emulation's own
/// iteration count (`emulated_legs`). The program bills `SIG_VERIFY_COST` for every iteration
/// and, once, the Commit step's extra two signature fees and `TREASURE_LAMPORTS` (the last
/// are constant in the leg count, so they are already in `emu_gas`): moving to the settled
/// plan's `legs` adds or removes one signature fee per leg. An atomic tx (`None`) bills once.
/// The holder's transmit signatures come on top, billed by the program on the SIGNED rlp
/// (`transmit_fee_from_len`), see `signed_transmit_fee`.
#[cfg(feature = "emulator-inproc")]
fn fixed_charge_lamports(emu_gas: u64, emulated_legs: Option<u64>, legs: u64, holder: bool, rlp_len: usize) -> u64 {
    let leg_fees = |n: u64| SIG_VERIFY_COST.saturating_mul(n);
    let gas = match emulated_legs {
        Some(emulated) if legs >= emulated => emu_gas.saturating_add(leg_fees(legs - emulated)),
        Some(emulated) => emu_gas.saturating_sub(leg_fees(emulated - legs)),
        None => emu_gas,
    };
    gas.saturating_add(signed_transmit_fee(holder, rlp_len))
}

/// The holder's transmit signature fees as the program charges them, for the SIGNED rlp
/// (`rlp_len`): one signature per `TRANSMIT_CHUNK_SIZE` chunk, rounded up; 0 without a
/// holder. The estimate sees only the unsigned rlp and keeps its own formula
/// (`estimate_call::holder_sig_fee`).
#[cfg(feature = "emulator-inproc")]
fn signed_transmit_fee(holder: bool, rlp_len: usize) -> u64 {
    if !holder {
        return 0;
    }
    SIG_VERIFY_COST.saturating_mul((rlp_len as u64).div_ceil(TRANSMIT_CHUNK_SIZE))
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod fit_price_tests {
    use super::*;
    use crate::price_manager::priority_charge_lamports;
    use ethers::types::U256;

    const CU: u32 = 100_000;

    #[test]
    fn the_fixed_charge_comes_off_the_signed_gas_limit() {
        // 1_000 lamports signed, 400 fixed: 600 left = 6_000 µlamports/CU over 100_000 CU
        assert_eq!(fit_price(50_000, &U256::from(1_000u64), 400, Some(CU), 1), 6_000);
        assert_eq!(fit_price(5_000, &U256::from(1_000u64), 400, Some(CU), 1), 5_000, "already fits");
    }

    #[test]
    fn there_is_no_floor_the_fit_goes_to_zero() {
        // 300 signed, 400 fixed: nothing left, the price is 0
        assert_eq!(fit_price(50_000, &U256::from(300u64), 400, Some(CU), 1), 0);
        // 1_000 signed, 600 fixed leaves 400 lamports = 4_000 µlamports/CU
        assert_eq!(fit_price(50_000, &U256::from(1_000u64), 600, Some(CU), 1), 4_000);
        // less than one lamport per leg at this CU: below 1 µlamport/CU, 0
        assert_eq!(fit_price(50_000, &U256::from(1_000u64), 600, Some(CU), 5_000), 0);
    }

    #[test]
    fn legs_and_holder_cu_shrink_the_fit() {
        let atomic = fit_price(50_000, &U256::from(1_000u64), 0, Some(CU), 1);
        let iterative = fit_price(50_000, &U256::from(1_000u64), 0, Some(CU), 4);
        assert!(iterative < atomic, "the charge is paid once per leg");
        assert!(priority_charge_lamports(iterative, CU as u64, 4) <= 1_000);

        let holder_cu = atomic::holder_cu(Some(CU), 2_000);
        let holder = fit_price(50_000, &U256::from(1_000u64), 0, holder_cu, 1);
        assert!(holder <= atomic, "the holder surcharge raises the CU the price multiplies");
        assert!(priority_charge_lamports(holder, holder_cu.unwrap() as u64, 1) <= 1_000);
    }

    #[test]
    fn an_unknown_cu_is_the_maximum_and_a_huge_gas_limit_never_clamps() {
        let max = fit_price(50_000, &U256::from(1_000u64), 0, None, 1);
        assert_eq!(max, fit_price(50_000, &U256::from(1_000u64), 0, Some(MAX_COMPUTE_UNIT_LIMIT), 1));
        assert_eq!(fit_price(50_000, &U256::MAX, 0, Some(CU), 1), 50_000);
    }
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod fixed_charge_tests {
    use super::*;
    use crate::price_manager::priority_charge_lamports;
    use ethers::types::U256;

    #[test]
    fn an_atomic_tx_keeps_the_emulated_gas() {
        assert_eq!(fixed_charge_lamports(12_345, None, 1, false, 100), 12_345);
    }

    #[test]
    fn more_settled_legs_than_emulated_add_a_signature_fee_each() {
        // emulated at 3 iterations, settled at 5 (heap splits): two more billed iterations
        assert_eq!(fixed_charge_lamports(30_000, Some(3), 5, false, 100), 30_000 + 2 * SIG_VERIFY_COST);
    }

    #[test]
    fn consolidated_legs_remove_a_signature_fee_each() {
        // emulated at 8 iterations, consolidated to 3
        assert_eq!(fixed_charge_lamports(60_000, Some(8), 3, false, 100), 60_000 - 5 * SIG_VERIFY_COST);
        assert_eq!(fixed_charge_lamports(10_000, Some(8), 3, false, 100), 0, "never below zero");
        assert_eq!(fixed_charge_lamports(30_000, Some(4), 4, false, 100), 30_000, "same plan, same charge");
    }

    #[test]
    fn a_holder_adds_its_transmit_signatures() {
        let base = fixed_charge_lamports(30_000, Some(3), 3, false, 2_000);
        let held = fixed_charge_lamports(30_000, Some(3), 3, true, 2_000);
        assert_eq!(held, base + SIG_VERIFY_COST * 2_000u64.div_ceil(TRANSMIT_CHUNK_SIZE));
        assert!(held > base);
    }

    /// The program bills one signature per started chunk of the signed rlp: exactly at a
    /// multiple of the chunk size no extra signature, one byte over adds one.
    #[test]
    fn the_transmit_fee_follows_the_program_formula_on_the_signed_rlp() {
        let chunk = TRANSMIT_CHUNK_SIZE as usize;
        assert_eq!(signed_transmit_fee(false, 5 * chunk), 0);
        assert_eq!(signed_transmit_fee(true, chunk), SIG_VERIFY_COST);
        assert_eq!(signed_transmit_fee(true, chunk + 1), 2 * SIG_VERIFY_COST);
        assert_eq!(signed_transmit_fee(true, 2 * chunk), 2 * SIG_VERIFY_COST);
    }

    /// The signed limit must cover the fixed charge of the SETTLED plan plus its priority
    /// fees: priced against the emulation's leg count the total would overshoot it.
    #[test]
    fn the_settled_plan_keeps_the_total_inside_the_signed_limit() {
        let (gas_limit, cu, emu_gas, emulated, settled) = (100_000u64, 100_000u32, 30_000u64, 3u64, 8u64);
        let limit = U256::from(gas_limit);
        let total = |fixed: u64, price: u64| fixed + priority_charge_lamports(price, cu as u64, settled);

        let settled_fixed = fixed_charge_lamports(emu_gas, Some(emulated), settled, false, 0);
        let price = fit_price(200_000, &limit, settled_fixed, Some(cu), settled);
        assert!(total(settled_fixed, price) <= gas_limit);

        let wrong_price = fit_price(200_000, &limit, emu_gas, Some(cu), settled);
        assert!(total(settled_fixed, wrong_price) > gas_limit, "the emulation's fixed charge understates it");

        // consolidated: the emulation overstates the fixed charge and would lower a bid that fits
        let (emulated, settled) = (9u64, 3u64);
        let emu_gas = 50_000u64;
        let settled_fixed = fixed_charge_lamports(emu_gas, Some(emulated), settled, false, 0);
        let fits = fit_price(200_000, &limit, settled_fixed, Some(cu), settled);
        let overcautious = fit_price(200_000, &limit, emu_gas, Some(cu), settled);
        assert_eq!(fits, 200_000);
        assert!(overcautious < 200_000);
    }
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod clamp_gate_tests {
    use super::*;
    use crate::{
        resources::ResourceItem,
        tx::{estimate_call::holder_sig_fee, iterative::heap_frame_request_tests::StubRpc},
    };
    use crate::ItemInput;
    use async_trait::async_trait;
    use ethers::types::Eip1559TransactionRequest;
    use emulator::Flow;
    use std::collections::BTreeMap;
    use tokio::task::JoinHandle;

    const CU: u32 = 100_000;

    struct Mgr {
        per_account: bool,
    }

    #[async_trait]
    impl PriorityFeeMgr for Mgr {
        fn cu_price(&self) -> u64 {
            1
        }
        async fn cu_price_for(&self, _writable: &[Pubkey], cluster: u64) -> u64 {
            assert!(self.per_account, "cu_price_for called with per_account off");
            cluster + 7
        }
        fn per_account(&self) -> bool {
            self.per_account
        }
        fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
            unreachable!("not polled in this test")
        }
    }

    fn builder(per_account: bool) -> TxBuilder {
        TxBuilder {
            chain_id: 1002,
            program_id: Pubkey::new_unique(),
            rpc_client: Arc::new(StubRpc),
            token: Arc::new(RwLock::new(None)),
            gas_price_mul: 1.0,
            price_mgr: None,
            priority_mgr: Some(Arc::new(Mgr { per_account })),
            rome_wallets: HashSet::new(),
            store: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            consolidate_high_heap: false,
            measure_unlimited_log: false,
        }
    }

    #[test]
    fn measure_unlimited_log_defaults_off_and_the_setter_turns_it_on() {
        assert!(!builder(false).measure_unlimited_log);
        assert!(builder(false).with_measure_unlimited_log(true).measure_unlimited_log);
    }

    #[test]
    fn consolidate_high_heap_defaults_off_and_the_setter_turns_it_on() {
        assert!(!builder(false).consolidate_high_heap);
        assert!(builder(false).with_iterative_consolidate_high_heap(true).consolidate_high_heap);
    }

    fn resource() -> Resource {
        resource_with(Some(ethers::types::Address::repeat_byte(1)))
    }

    fn resource_with(fee_recipient: Option<ethers::types::Address>) -> Resource {
        Resource {
            item: ResourceItem { payer_keypair: Arc::new(Keypair::new()), holder: 0, fee_recipient },
            collector: Arc::new(std::sync::Mutex::new(Vec::<ResourceItem>::new())),
        }
    }

    fn emulation() -> Emulation {
        emulation_with(0, None)
    }

    /// An emulation that billed `gas` lamports and ran `iterations` iterations.
    fn emulation_with(gas: u64, iterations: Option<u64>) -> Emulation {
        Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm: iterations.map(|iteration_count| emulator::api::Vm {
                exit_reason: ::rome_evm::ExitReason::StepLimitReached,
                return_value: None,
                steps_executed: 0,
                iteration_count,
                exec_iteration_count: None,
            }),
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas,
            syscalls: 0,
            flow: Flow::Unknown,
        }
    }

    fn typed(gas_limit: u64) -> TypedTransaction {
        TypedTransaction::Eip1559(Eip1559TransactionRequest::new().gas(gas_limit))
    }

    /// payer + `others` accounts + the program: `others + 2` unique keys
    fn batch(payer: &Pubkey, others: usize, data_len: usize) -> OwnedAtomicIxBatch {
        let mut accounts = vec![AccountMeta::new(*payer, true)];
        accounts.extend((0..others).map(|_| AccountMeta::new(Pubkey::new_unique(), false)));
        OwnedAtomicIxBatch::new_owned(vec![Instruction { program_id: Pubkey::new_unique(), accounts, data: vec![0u8; data_len] }])
    }

    fn clamp(b: &TxBuilder, r: &Resource, gas_limit: u64, batch: &OwnedAtomicIxBatch) -> Option<u64> {
        clamp_rlp(b, r, gas_limit, batch, 100)
    }

    fn clamp_rlp(b: &TxBuilder, r: &Resource, gas_limit: u64, batch: &OwnedAtomicIxBatch, rlp_len: usize) -> Option<u64> {
        b.clamp_to_gas_limit(
            Some(50_000), &typed(gas_limit), r, &emulation(), std::slice::from_ref(batch), Some(CU), false, rlp_len,
        )
    }

    fn clamp_plan(
        b: &TxBuilder,
        r: &Resource,
        gas_limit: u64,
        emu: &Emulation,
        legs: usize,
        iterative: bool,
        rlp_len: usize,
    ) -> Option<u64> {
        let batches: Vec<_> = (0..legs).map(|_| batch(&r.payer_key(), 3, 8)).collect();
        b.clamp_to_gas_limit(Some(50_000), &typed(gas_limit), r, emu, &batches, Some(CU), iterative, rlp_len)
    }

    /// With per-account pricing off, the price lookup is not consulted: the
    /// stub manager panics if it is called. The builder's pricing step leaves the cluster
    /// price alone; the fit still lowers it to the signed gas.
    #[tokio::test]
    async fn per_account_off_never_reaches_the_manager() {
        let r = resource();
        let off = builder(false);
        let b1 = batch(&r.payer_key(), 3, 8);
        assert_eq!(off.price_from_emulation(&emulation(), &r, Some(40)).await, Some(40));
        assert_eq!(off.price_from_emulation(&emulation(), &r, None).await, None);
        assert_eq!(clamp(&off, &r, 1, &b1), Some(10), "1 lamport over 100_000 CU: the fit is 10");
        let emu = emulation_with(1_000_000, Some(3));
        assert_eq!(clamp_plan(&off, &r, 1, &emu, 8, true, 100), Some(0), "the fixed charge leaves nothing");

        // on: the manager prices the tx
        let on = builder(true);
        assert_eq!(on.price_from_emulation(&emulation(), &r, Some(40)).await, Some(47));
        assert_eq!(on.price_from_emulation(&emulation(), &r, None).await, None, "unpriced stays unpriced");
    }

    /// Iterative wiring: the fixed charge follows the settled leg count (`batches.len()`),
    /// moved from the emulation's `iteration_count` by one signature fee per leg.
    #[test]
    fn the_iterative_clamp_shifts_the_fixed_charge_to_the_settled_legs() {
        let r = resource();
        let b = builder(true);
        // 8 legs settled, 3 emulated: 5 more signature fees. Each leg's priority at 50_000 is
        // 100_000 CU x 50_000 / 1e6 = 5_000 lamports.
        let emu = emulation_with(30_000, Some(3));
        let exact = 30_000 + 5 * SIG_VERIFY_COST + 8 * 5_000;
        assert_eq!(clamp_plan(&b, &r, exact, &emu, 8, true, 100), Some(50_000));
        let lowered = clamp_plan(&b, &r, exact - 1, &emu, 8, true, 100).unwrap();
        assert!(lowered < 50_000, "one lamport less no longer fits");

        // not iterative: the emulation's own leg count is ignored
        assert_eq!(clamp_plan(&b, &r, 30_000 + 8 * 5_000, &emu, 8, false, 100), Some(50_000));

        // consolidated: 9 emulated, 3 settled: 6 fewer signature fees
        let emu = emulation_with(50_000, Some(9));
        let exact = 50_000 - 6 * SIG_VERIFY_COST + 3 * 5_000;
        assert_eq!(clamp_plan(&b, &r, exact, &emu, 3, true, 100), Some(50_000));
        assert!(clamp_plan(&b, &r, exact - 1, &emu, 3, true, 100).unwrap() < 50_000);
    }

    /// The holder's transmit fee is taken on the SIGNED rlp, as the program bills it. A tx
    /// whose unsigned rlp is just under a chunk boundary and whose signed rlp just crosses it
    /// is estimated at two signatures (`holder_sig_fee`) and must not be charged three.
    #[test]
    fn a_signed_rlp_crossing_a_chunk_boundary_accepts_the_estimate_sized_limit() {
        let r = resource();
        let b = builder(true);
        let chunk = TRANSMIT_CHUNK_SIZE as usize;
        let (unsigned, signed) = (chunk - 50, chunk + 20);
        let held = batch(&r.payer_key(), 4, 40_000); // data over i16::MAX always needs a holder
        assert!(use_holder(&held, &r.payer()).unwrap());

        // what the estimate reserved for the transmit signatures, and what the program bills
        assert_eq!(holder_sig_fee(true, unsigned), 2 * SIG_VERIFY_COST);
        assert_eq!(signed_transmit_fee(true, signed), 2 * SIG_VERIFY_COST);

        let limit = holder_sig_fee(true, unsigned) + 1_000;
        let holder_cu = atomic::holder_cu(Some(CU), signed).unwrap();
        let got = clamp_rlp(&b, &r, limit, &held, signed);
        assert_eq!(got, Some(1_000 * 1_000_000 / holder_cu as u64));
    }

    /// 64 unique keys with the tx's real payer: valid on chain. Checked with a second, fresh
    /// payer it would be 65 keys and the compose would fail.
    #[test]
    fn a_64_account_tx_is_accepted_with_per_account_on_and_off() {
        let r = resource();
        let b64 = batch(&r.payer_key(), 62, 8);
        assert!(!use_holder(&b64, &r.payer()).unwrap());
        assert!(use_holder(&b64, &Keypair::new()).is_err(), "a fresh payer makes 65 keys");

        // off: the fit applies too, a tiny signed limit lowers the bid (1 lamport over 100_000 CU: 10)
        assert_eq!(clamp(&builder(false), &r, 1, &b64), Some(10));
        // on: the real payer's decision is reused, so the 64-account tx is priced, not refused
        assert_eq!(clamp(&builder(true), &r, 1_000_000_000, &b64), Some(50_000));
        assert_eq!(clamp(&builder(true), &r, 1_000, &b64), Some(1_000 * 1_000_000 / CU as u64));
    }

    /// The holder decision is the real payer's at the packet-size boundary: the largest tx that
    /// fits one packet is not charged holder transmit fees (a fresh payer adds a key and a
    /// signature and would push it over).
    #[test]
    fn the_holder_decision_at_the_packet_boundary_uses_the_real_payer() {
        let r = resource();
        let payer = r.payer_key();
        let fits = |n: usize| {
            batch(&payer, 4, n)
                .compose_v1_solana_unsigned_tx(&payer)
                .ok()
                .is_some_and(|tx| serialize(&tx).unwrap().len() <= solana_message::v1::MAX_TRANSACTION_SIZE)
        };
        let n = (1..=4_096usize).rev().find(|&n| fits(n)).expect("some size fits");
        let edge = batch(&payer, 4, n);
        assert!(!use_holder(&edge, &r.payer()).unwrap());
        assert!(matches!(use_holder(&edge, &Keypair::new()), Ok(true)), "a fresh payer invents a holder");

        // no holder: the 1_000 lamports signed all go to the priority fee
        let b = builder(true);
        assert_eq!(clamp(&b, &r, 1_000, &edge), Some(1_000 * 1_000_000 / CU as u64));
        // one byte over the packet: the holder's transmit signatures come off the limit and its
        // keccak surcharge raises the CU the price multiplies
        let over = batch(&payer, 4, n + 1);
        assert!(use_holder(&over, &r.payer()).unwrap());
        let holder_cu = atomic::holder_cu(Some(CU), 100).unwrap();
        let held = clamp(&b, &r, 1_000 + signed_transmit_fee(true, 100), &over);
        assert_eq!(held, Some(1_000 * 1_000_000 / holder_cu as u64));
    }

    /// No fee recipient: the user is not charged, so the clamp is skipped and the per-account
    /// bid goes out as it is.
    #[test]
    fn no_fee_recipient_skips_the_clamp() {
        let none = resource_with(None);
        let b = builder(true);
        let b1 = batch(&none.payer_key(), 3, 8);
        assert_eq!(clamp(&b, &none, 1, &b1), Some(50_000));
        // the same tx with a recipient is clamped
        let some = resource();
        let b2 = batch(&some.payer_key(), 3, 8);
        assert!(clamp(&b, &some, 1_000, &b2).unwrap() < 50_000);
    }

    /// The fit applies to every send, per-account pricing on or off: a bid whose priority
    /// charge exceeds the signed limit less the fixed charge is lowered so the total fits.
    #[test]
    fn the_fit_applies_with_per_account_off() {
        let r = resource();
        let b1 = batch(&r.payer_key(), 3, 8);
        // 1_000 lamports signed, nothing fixed: 1_000 lamports over 100_000 CU = 10_000 µlamports/CU
        assert_eq!(clamp(&builder(false), &r, 1_000, &b1), Some(1_000 * 1_000_000 / CU as u64));
        assert_eq!(clamp(&builder(true), &r, 1_000, &b1), Some(1_000 * 1_000_000 / CU as u64));
    }

    /// No floor: the fit may go below the cluster price, down to 0.
    #[test]
    fn the_fit_goes_below_the_cluster_price_down_to_zero() {
        let r = resource();
        let b1 = batch(&r.payer_key(), 3, 8);
        for per_account in [false, true] {
            let b = builder(per_account);
            let at = |emu: &Emulation, gas_limit: u64| {
                b.clamp_to_gas_limit(
                    Some(50_000), &typed(gas_limit), &r, emu, std::slice::from_ref(&b1), Some(CU), false, 100,
                )
            };
            // 100 lamports signed: 1_000 µlamports/CU fits, however low the cluster price is
            assert_eq!(at(&emulation(), 100), Some(1_000), "per_account={per_account}");
            // the fixed charge alone exceeds the signed limit: nothing is left, the price is 0
            assert_eq!(at(&emulation_with(25_000, None), 21_000), Some(0), "per_account={per_account}");
            // a refund-bearing tx (gross fee over the limit) is conservative: 0
            assert_eq!(at(&emulation_with(1_000_000, None), 21_000), Some(0), "per_account={per_account}");
        }
    }

    /// A bid that already fits is unchanged, on or off.
    #[test]
    fn a_bid_that_fits_is_unchanged() {
        let r = resource();
        let b1 = batch(&r.payer_key(), 3, 8);
        // 50_000 µlamports/CU over 100_000 CU = 5_000 lamports; 5_000 + 0 fixed fits exactly
        assert_eq!(clamp(&builder(false), &r, 5_000, &b1), Some(50_000));
        assert_eq!(clamp(&builder(true), &r, 5_000, &b1), Some(50_000));
        assert_eq!(clamp(&builder(false), &r, 1_000_000_000, &b1), Some(50_000));
        // one lamport short lowers it
        assert!(clamp(&builder(false), &r, 4_999, &b1).unwrap() < 50_000);
        // no price, no clamp; a zero bid stays zero
        let go = |price: Option<u64>| {
            builder(false).clamp_to_gas_limit(
                price, &typed(1), &r, &emulation(), std::slice::from_ref(&b1), Some(CU), false, 100,
            )
        };
        assert_eq!(go(None), None);
        assert_eq!(go(Some(0)), Some(0));
    }

    /// Without a fee recipient nothing changes, per-account pricing on or off.
    #[test]
    fn no_fee_recipient_changes_nothing_with_per_account_off() {
        let none = resource_with(None);
        let b1 = batch(&none.payer_key(), 3, 8);
        assert_eq!(clamp(&builder(false), &none, 1, &b1), Some(50_000));
        assert_eq!(clamp(&builder(true), &none, 1, &b1), Some(50_000));
    }

    /// Atomic, holder and iterative sends, per-account off: the settled total (fixed charge plus
    /// the priority fee of every leg) never exceeds the signed limit.
    #[test]
    fn atomic_holder_and_iterative_sends_all_fit_with_per_account_off() {
        use crate::price_manager::priority_charge_lamports;
        let r = resource();
        let b = builder(false);

        // atomic
        let atomic_batch = batch(&r.payer_key(), 3, 8);
        let gas_limit = 3_000u64;
        let price = clamp(&b, &r, gas_limit, &atomic_batch).unwrap();
        assert!(price < 50_000);
        assert!(priority_charge_lamports(price, CU as u64, 1) <= gas_limit);

        // holder: the transmit signatures come off the limit, its surcharge raises the CU
        let held = batch(&r.payer_key(), 4, 40_000);
        assert!(use_holder(&held, &r.payer()).unwrap());
        let signed = 2_000usize;
        let holder_cu = atomic::holder_cu(Some(CU), signed).unwrap();
        let fixed = signed_transmit_fee(true, signed);
        let gas_limit = fixed + 3_000;
        let price = clamp_rlp(&b, &r, gas_limit, &held, signed).unwrap();
        assert!(price < 50_000);
        assert!(fixed + priority_charge_lamports(price, holder_cu as u64, 1) <= gas_limit);

        // iterative: 8 legs settled, 3 emulated, the charge is paid once per leg
        let emu = emulation_with(30_000, Some(3));
        let fixed = 30_000 + 5 * SIG_VERIFY_COST;
        let gas_limit = fixed + 8 * 2_000;
        let price = clamp_plan(&b, &r, gas_limit, &emu, 8, true, 100).unwrap();
        assert!(price < 50_000);
        assert!(fixed + priority_charge_lamports(price, CU as u64, 8) <= gas_limit);
    }

    /// The whole plan, per-account off: the baseline is fit to the signed gas, so the tx the
    /// builder composes carries the lowered price instead of failing with InsufficientGas.
    #[test]
    fn per_account_off_fits_the_baseline_plan() {
        let b = builder(false);
        let r = Arc::new(resource());
        // 1_000 lamports signed: 100_000 CU at the cluster price (50_000) would charge 5_000
        let typed = typed(1_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(50_000));
        let mut tx = atomic_tx(&b, &r, 100, &[Pubkey::new_unique()], Some(50_000));
        let planned = b.plan(&mut tx, Some(50_000), &ctx).unwrap();
        assert_eq!(planned.price, Some(10_000));
        assert!(planned.iterative.is_none());
        assert_eq!(tx.cu_price, Some(10_000), "the composed tx carries the fit price");
    }

    /// Per-account on: the baseline is fit too, and a candidate that fits to the same price as
    /// the baseline is the baseline.
    #[test]
    fn per_account_on_fits_the_baseline_and_the_candidate() {
        let b = builder(true);
        let r = Arc::new(resource());
        let typed = typed(1_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(50_000));
        let mut tx = atomic_tx(&b, &r, 100, &[Pubkey::new_unique()], Some(50_000));
        let planned = b.plan(&mut tx, Some(60_000), &ctx).unwrap();
        assert_eq!(planned.price, Some(10_000));
        assert_eq!(tx.cu_price, Some(10_000));
    }

    /// An atomic leg over `keys` emulated accounts with a `rlp_len` rlp, built at `price` the way
    /// `ix()` leaves it.
    fn atomic_tx(b: &TxBuilder, r: &Arc<Resource>, rlp_len: usize, keys: &[Pubkey], price: Option<u64>) -> AtomicTx {
        atomic_tx_cu(b, r, rlp_len, keys, price, CU)
    }

    fn atomic_tx_cu(b: &TxBuilder, r: &Arc<Resource>, rlp_len: usize, keys: &[Pubkey], price: Option<u64>, cu: u32) -> AtomicTx {
        let mut emu = emulation();
        for key in keys {
            emu.insert_account(*key, ItemInput::new(solana_sdk_ids::system_program::ID));
        }
        AtomicTx::new(
            b.program_id,
            vec![7u8; rlp_len],
            r.clone(),
            Arc::new(StubRpc),
            HashMap::new(),
            HashMap::new(),
            None,
            price,
        )
        .composed_for_test(emu, cu, 32 * 1024)
    }

    fn plan_ctx<'a>(r: &'a Arc<Resource>, typed: &'a TypedTransaction, rlp: &'a Bytes, cluster: Option<u64>) -> PlanCtx<'a> {
        static NO_ED25519: Option<Instruction> = None;
        PlanCtx { cluster_price: cluster, tx_typed: typed, resource: r, ed25519: &NO_ED25519, rlp, hash: TxHash::zero() }
    }

    fn holder_route(tx: &AtomicTx, r: &Resource) -> ProgramResult<bool> {
        use_holder(tx.ix.as_ref().unwrap(), &r.payer())
    }

    /// An iterative plan with `legs` legs of `accounts` accounts each (more than 64 does not compose).
    fn iterative_plan(b: &TxBuilder, r: &Arc<Resource>, legs: usize, accounts: usize, price: Option<u64>) -> Planned {
        let mut tx = IterativeTx::new(
            b.program_id, b.chain_id, Arc::new(StubRpc), r.clone(), vec![7u8; 100], TxHash::zero(), HashMap::new(), HashMap::new(), None, price,
        )
        .unwrap();
        tx.ixs = Some((0..legs).map(|_| batch(&r.payer_key(), accounts, 8)).collect());
        Planned { iterative: Some(tx), price }
    }

    /// The baseline of a small zero-priced atomic tx, its kind and the tx it is planned on.
    fn atomic_baseline(b: &TxBuilder, r: &Arc<Resource>, ctx: &PlanCtx<'_>, keys: &[Pubkey]) -> (AtomicTx, Planned, RouteKind) {
        let mut tx = atomic_tx(b, r, 100, keys, Some(0));
        let baseline = b.plan_at(&mut tx, Some(0), ctx).unwrap();
        let kind = b.route_kind(&tx, &baseline).unwrap();
        (tx, baseline, kind)
    }

    /// Regression: with the cluster price zero a tx can sit exactly at the packet and at the
    /// 64-key cap inline; the positive per-account price adds the 8-byte priority field, which
    /// pushes it into the holder route, whose execute leg adds the holder account and so
    /// exceeds the cap. It must be planned at the cluster price, what per-account off sends.
    #[test]
    fn a_price_that_pushes_the_tx_over_the_packet_and_the_account_bound_goes_out_at_the_cluster_price() {
        let b = builder(true);
        let r = Arc::new(resource());
        let pool: Vec<Pubkey> = (0..80).map(|_| Pubkey::new_unique()).collect();
        // the most accounts that still compose inline: exactly the 64-key cap
        let k = (1..=pool.len()).take_while(|&k| holder_route(&atomic_tx(&b, &r, 100, &pool[..k], Some(0)), &r).is_ok()).count();
        // the rlp length at which the zero-priced tx just fits the packet and the positive one does not
        let rlp_len = (100..4_200)
            .find(|&n| {
                let zero = atomic_tx(&b, &r, n, &pool[..k], Some(0));
                let mut priced = atomic_tx(&b, &r, n, &pool[..k], Some(0));
                priced.reprice(Some(50_000)).unwrap();
                matches!(holder_route(&zero, &r), Ok(false)) && matches!(holder_route(&priced, &r), Ok(true))
            })
            .expect("a length between the zero-priced and the positive-priced packet size");

        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; rlp_len]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let mut tx = atomic_tx(&b, &r, rlp_len, &pool[..k], Some(0));

        // the repriced plan alone does not compose: that is the bug the baseline prevents
        let candidate = b.plan_at(&mut tx, Some(50_000), &ctx).unwrap();
        assert!(candidate.iterative.is_none() && !b.composes(&tx, &candidate, TxHash::zero()));

        let planned = b.plan(&mut tx, Some(50_000), &ctx).unwrap();
        assert_eq!(planned.price, Some(0));
        assert!(planned.iterative.is_none());
        assert_eq!(tx.cu_price, Some(0));
        assert!(matches!(holder_route(&tx, &r), Ok(false)), "inline again, as at the cluster price");
        assert!(b.atomic_composes(&tx, TxHash::zero()));
    }

    /// A holder route that composes and stays a holder route keeps the per-account price.
    #[test]
    fn a_repriced_holder_route_that_composes_keeps_the_price() {
        let b = builder(true);
        let r = Arc::new(resource());
        let keys: Vec<Pubkey> = (0..10).map(|_| Pubkey::new_unique()).collect();
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 4_300]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let mut tx = atomic_tx(&b, &r, 4_300, &keys, Some(0));
        assert!(matches!(holder_route(&tx, &r), Ok(true)));

        let planned = b.plan(&mut tx, Some(50_000), &ctx).unwrap();
        assert_eq!(planned.price, Some(50_000));
        assert!(planned.iterative.is_none());
        assert_eq!(tx.cu_price, Some(50_000));
    }

    /// The zero-priced tx is atomic, the positive price adds the 8 bytes
    /// that force a holder whose surcharge goes over the CU ceiling, so the repriced plan
    /// is iterative; when that planning fails the baseline atomic plan is sent.
    #[test]
    fn a_repriced_plan_that_fails_goes_out_as_the_baseline() {
        let b = builder(true);
        let r = Arc::new(resource());
        let near_max = solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT - 1;
        let keys = [Pubkey::new_unique()];
        let rlp_len = (100..4_200)
            .find(|&n| {
                let zero = atomic_tx_cu(&b, &r, n, &keys, Some(0), near_max);
                let mut priced = atomic_tx_cu(&b, &r, n, &keys, Some(0), near_max);
                priced.reprice(Some(50_000)).unwrap();
                matches!(holder_route(&zero, &r), Ok(false)) && matches!(holder_route(&priced, &r), Ok(true))
            })
            .expect("a length between the zero-priced and the positive-priced packet size");
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; rlp_len]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let mut tx = atomic_tx_cu(&b, &r, rlp_len, &keys, Some(0), near_max);

        let baseline = b.plan_at(&mut tx, Some(0), &ctx).unwrap();
        let kind = b.route_kind(&tx, &baseline).unwrap();
        assert_eq!(kind, RouteKind::Atomic { holder: false });
        tx.reprice(Some(50_000)).unwrap();
        assert!(!b.atomic_route(&tx, &r, rlp_len).unwrap(), "the repriced plan would be iterative");

        let failed = Err(RomeEvmError::Custom("iterative planning failed".to_string()));
        let planned = b.pick(&mut tx, baseline, &kind, failed, &ctx).unwrap();
        assert!(planned.iterative.is_none());
        assert_eq!(planned.price, Some(0));
        assert_eq!(tx.cu_price, Some(0), "the atomic tx is back at the cluster price");
        assert!(matches!(holder_route(&tx, &r), Ok(false)));
    }

    /// A clamp that brings the repriced plan back to the cluster price
    /// must not keep that plan (iterative here, with a last leg over the account bound) but send
    /// the actual baseline, the atomic tx at the 64-key cap.
    #[test]
    fn a_bid_clamped_back_to_the_cluster_price_sends_the_baseline_plan() {
        let b = builder(true);
        let r = Arc::new(resource());
        let pool: Vec<Pubkey> = (0..80).map(|_| Pubkey::new_unique()).collect();
        let k = (1..=pool.len()).take_while(|&k| holder_route(&atomic_tx(&b, &r, 100, &pool[..k], Some(0)), &r).is_ok()).count();
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let (mut tx, baseline, kind) = atomic_baseline(&b, &r, &ctx, &pool[..k]);
        assert_eq!(kind, RouteKind::Atomic { holder: false });

        let clamped = Ok(iterative_plan(&b, &r, 2, 70, Some(0)));
        let planned = b.pick(&mut tx, baseline, &kind, clamped, &ctx).unwrap();
        assert!(planned.iterative.is_none(), "the baseline atomic plan, not the iterative candidate");
        assert_eq!(planned.price, Some(0));
        assert!(b.atomic_composes(&tx, TxHash::zero()));
    }

    /// A candidate that composes but changes the route goes out as the baseline, both ways.
    #[test]
    fn a_repriced_plan_on_another_route_goes_out_as_the_baseline() {
        let b = builder(true);
        let r = Arc::new(resource());
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));

        // atomic baseline, iterative candidate that composes
        let (mut tx, baseline, kind) = atomic_baseline(&b, &r, &ctx, &[Pubkey::new_unique()]);
        let candidate = Ok(iterative_plan(&b, &r, 2, 3, Some(50_000)));
        let planned = b.pick(&mut tx, baseline, &kind, candidate, &ctx).unwrap();
        assert!(planned.iterative.is_none());
        assert_eq!(planned.price, Some(0));

        // iterative baseline, atomic candidate that composes
        let baseline = iterative_plan(&b, &r, 2, 3, Some(0));
        let kind = b.route_kind(&tx, &baseline).unwrap();
        assert_eq!(kind, RouteKind::Iterative { holder: false, legs: 2 });
        let candidate = b.plan_at(&mut tx, Some(50_000), &ctx);
        assert!(candidate.as_ref().is_ok_and(|c| c.iterative.is_none()));
        let planned = b.pick(&mut tx, baseline, &kind, candidate, &ctx).unwrap();
        assert!(planned.iterative.is_some());
        assert_eq!(planned.price, Some(0));
    }

    /// The same route kind that composes is used with the per-account price; another leg
    /// count is another route.
    #[test]
    fn a_repriced_plan_with_the_same_route_is_used() {
        let b = builder(true);
        let r = Arc::new(resource());
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let (mut tx, _, _) = atomic_baseline(&b, &r, &ctx, &[Pubkey::new_unique()]);

        let kind = RouteKind::Iterative { holder: false, legs: 2 };
        let same = Ok(iterative_plan(&b, &r, 2, 3, Some(50_000)));
        let planned = b.pick(&mut tx, iterative_plan(&b, &r, 2, 3, Some(0)), &kind, same, &ctx).unwrap();
        assert!(planned.iterative.is_some());
        assert_eq!(planned.price, Some(50_000));

        let more_legs = Ok(iterative_plan(&b, &r, 3, 3, Some(50_000)));
        let planned = b.pick(&mut tx, iterative_plan(&b, &r, 2, 3, Some(0)), &kind, more_legs, &ctx).unwrap();
        assert_eq!(planned.price, Some(0));
    }

    /// An atomic holder-route baseline at the 64-key cap does not compose
    /// (its execute leg adds the holder account), while a candidate one key smaller has the same
    /// route kind and composes. The baseline must be returned and no candidate planned.
    #[test]
    fn a_baseline_that_does_not_compose_is_returned_before_a_candidate_is_planned() {
        let b = builder(true);
        let r = Arc::new(resource());
        let pool: Vec<Pubkey> = (0..80).map(|_| Pubkey::new_unique()).collect();
        let k = (1..=pool.len()).take_while(|&k| holder_route(&atomic_tx(&b, &r, 100, &pool[..k], Some(0)), &r).is_ok()).count();
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 4_300]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));

        // the candidate on its own: same route kind as the baseline, and it composes
        let mut smaller = atomic_tx(&b, &r, 4_300, &pool[..k - 1], Some(50_000));
        let candidate = Planned { iterative: None, price: Some(50_000) };
        assert!(b.composes(&smaller, &candidate, TxHash::zero()));
        assert_eq!(b.route_kind(&smaller, &candidate).unwrap(), RouteKind::Atomic { holder: true });

        let mut tx = atomic_tx(&b, &r, 4_300, &pool[..k], Some(0));
        let baseline = b.plan_at(&mut tx, Some(0), &ctx).unwrap();
        assert_eq!(b.route_kind(&tx, &baseline).unwrap(), RouteKind::Atomic { holder: true });
        assert!(!b.composes(&tx, &baseline, TxHash::zero()), "the baseline does not compose");

        let planned_candidate = std::cell::Cell::new(false);
        let planned = b
            .plan_with(&mut tx, Some(50_000), &ctx, |t| {
                planned_candidate.set(true);
                std::mem::swap(t, &mut smaller);
                Ok(Planned { iterative: None, price: Some(50_000) })
            })
            .unwrap();
        assert!(!planned_candidate.get(), "no candidate is planned for a baseline that does not compose");
        assert!(planned.iterative.is_none());
        assert_eq!(planned.price, Some(0));
        assert_eq!(tx.cu_price, Some(0));
    }

    /// Per-account off plans the baseline only: no other price is planned or verified.
    #[test]
    fn per_account_off_plans_the_baseline_only() {
        let b = builder(false);
        let r = Arc::new(resource());
        let typed = typed(1_000_000_000);
        let rlp = Bytes::from(vec![7u8; 100]);
        let ctx = plan_ctx(&r, &typed, &rlp, Some(0));
        let mut tx = atomic_tx(&b, &r, 100, &[Pubkey::new_unique()], Some(0));
        let planned = b.plan(&mut tx, Some(50_000), &ctx).unwrap();
        assert_eq!(planned.price, Some(0));
        assert!(planned.iterative.is_none());
        assert_eq!(tx.cu_price, Some(0), "never repriced");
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

/// Whether `batch` composes as one v1 tx a packet can carry: within the account bound
/// (checked by the compose) and no larger than the v1 packet.
#[cfg(feature = "emulator-inproc")]
pub(crate) fn composes_in_one_packet(batch: &OwnedAtomicIxBatch, payer: &Keypair) -> ProgramResult<()> {
    let tx = batch
        .compose_v1_solana_unsigned_tx(&payer.pubkey())
        .map_err(|e| RomeEvmError::Custom(e.to_string()))?;
    let len = serialize(&tx)?.len();
    if raw_tx_exceeds_packet(len, solana_message::v1::MAX_TRANSACTION_SIZE) {
        return Err(RomeEvmError::Custom(format!("composed tx of {len} bytes exceeds the v1 packet")));
    }
    Ok(())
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

    // v1-only: `use_holder`'s budget is v1's 4096-byte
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
    /// 63-account budget for txs that don't need a sysvar). A call that reads
    /// `Sysvar::Instructions` gets it because the emulator registers it, so that
    /// it is part of `emulation.accounts`.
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
             contract"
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
