use {
    crate::{
        tx::{RemusTx, RheaTx, RomulusTx},
        RomeConfig, RomeTx,
    },
    ethers::types::{transaction::eip2718::TypedTransaction, Address, TransactionRequest, U256},
    rome_evm_client::{
        error::{ProgramResult, RomeEvmError},
        price_manager::PythPriceManager,
        resources::Payer,
        tx::{CrossChainTx, CrossRollupTx, TxBuilder},
        Resource, ResourceFactory, RomeEVMClient,
    },
    rome_jito_bundler::{
        BundleBuilder, BundleHandle, BundleOutcome, BundlerConfig, FallbackPolicy,
        JitoBundleClient, LandingTarget, TipStrategy,
    },
    rome_solana::{
        batch::{AdvanceTx, AtomicIxBatch, TxVersion},
        indexers::clock::SolanaClockIndexer,
        tower::SolanaTower,
        types::AsyncAtomicRpcClient,
    },
    solana_compute_budget::compute_budget_limits::{
        MAX_COMPUTE_UNIT_LIMIT, MAX_HEAP_FRAME_BYTES,
    },
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_sdk::{
        pubkey::Pubkey,
        signature::{Keypair, Signature},
    },
    std::{collections::HashMap, str::FromStr, sync::Arc},
    tokio_util::sync::CancellationToken,
};
use rome_evm_client::util::rlp_to_tx_typed;
// `emulator::eth_get_tx_count` has no `emulator-rpc` counterpart (see the
// `crate::AccountStorage`/`Emulation` alias doc in rome-evm-client's
// `lib.rs`) — only `Rome::transaction_count` needs these, and it's gated to
// `emulator-inproc` below.
#[cfg(feature = "emulator-inproc")]
use rome_evm_client::{emulator, rome_evm::H160 as EvmH160};

/// Stores builder and resources for a particular rollup
pub struct RollupBuilder {
    /// Transaction builder for rollup
    pub tx_builder: TxBuilder,
    /// Resources for rollup
    pub resource_factory: ResourceFactory,
}

/// A centralized structure that manages functionalities of the Rome network
pub struct Rome {
    // Payer keypair
    // payer: Keypair,
    // Solana tower
    solana: SolanaTower,
    /// Mapping Chai1n_id to corresponding Rome-EVM transaction builder
    rollup_builders: HashMap<u64, RollupBuilder>,
    /// Optional Jito bundler integration. Configured at `Rome` construction
    /// via [`Rome::new_with_config_and_bundler`]; when `Some`, the
    /// `send_and_confirm` dispatcher routes `CrossRollupTx` and `CrossChainTx`
    /// through the bundle path (subject to
    /// [`BundlerConfig::enable_for_cross_rollup`]).
    bundler: Option<RomeBundler>,
}

/// Composite handle holding the bundler config + initialized
/// `JitoBundleClient`. Constructed once at `Rome::new_with_config_and_bundler`
/// and shared across every dispatch.
pub struct RomeBundler {
    /// User-supplied bundler configuration. Drives default tip strategy,
    /// landing target, fallback policy, and per-bundle tip clamps.
    pub config: BundlerConfig,
    /// HTTP client wrapping the Jito Block Engine. Cheap to clone via `Arc`.
    pub client: Arc<JitoBundleClient>,
}

/// Per-call override of the bundler's `default_*` fields.
///
/// Builders (Cardo, Compound, MetaHook) reach for this when one
/// orchestration step needs a different tip / landing / fallback than the
/// shared `BundlerConfig` defaults. Every `Option::None` field falls
/// through to the corresponding `bundler.config.default_*` value.
///
/// Constructed by chaining `with_*` methods off `BundleOverrides::default()`:
///
/// ```ignore
/// let overrides = BundleOverrides::default()
///     .with_tip_strategy(TipStrategy::Fixed { lamports: 100_000 })
///     .with_fallback(FallbackPolicy::NeverFallback);
/// rome.send_and_confirm_with_overrides(&mut tx, overrides).await?;
/// ```
#[derive(Clone, Debug, Default)]
pub struct BundleOverrides {
    pub tip_strategy: Option<TipStrategy>,
    pub landing_target: Option<LandingTarget>,
    pub fallback: Option<FallbackPolicy>,
}

impl BundleOverrides {
    pub fn with_tip_strategy(mut self, t: TipStrategy) -> Self {
        self.tip_strategy = Some(t);
        self
    }
    pub fn with_landing_target(mut self, t: LandingTarget) -> Self {
        self.landing_target = Some(t);
        self
    }
    pub fn with_fallback(mut self, p: FallbackPolicy) -> Self {
        self.fallback = Some(p);
        self
    }

    /// Resolve overrides against `BundlerConfig` defaults, returning the
    /// concrete `(tip, landing, fallback)` triple that will drive the
    /// `BundleBuilder`. Pure helper used by both the dispatcher
    /// ([`Rome::build_bundle`]) and the tests below — so unit tests can
    /// pin the precedence rules without standing up a full `Rome`.
    pub fn resolve_against(
        &self,
        config: &BundlerConfig,
    ) -> (TipStrategy, LandingTarget, FallbackPolicy) {
        let tip = self
            .tip_strategy
            .clone()
            .unwrap_or_else(|| config.default_tip_strategy.clone());
        let landing = self
            .landing_target
            .clone()
            .unwrap_or_else(|| config.default_landing_target.clone());
        let fallback = self.fallback.unwrap_or(config.default_fallback_policy);
        (tip, landing, fallback)
    }
}

/// Pure routing predicate used by [`Rome::send_and_confirm`]. Extracted so the
/// dispatcher's boolean logic can be unit-tested without standing up a full
/// `Rome` (which requires Solana RPC and payer keypair files) or a live
/// `RomeBundler` (which requires HTTP for `JitoBundleClient::new` to prime
/// the tip-account cache). Reads only `BundlerConfig` plus the tx-side flag.
/// Returns `true` iff bundler config is provided, the config opts in to
/// cross-rollup dispatch, and the tx self-reports as cross-rollup /
/// cross-chain.
pub(crate) fn should_route_via_bundle<E: std::fmt::Debug>(
    bundler_cfg: Option<&BundlerConfig>,
    tx: &dyn AdvanceTx<'_, Error = E>,
) -> bool {
    match bundler_cfg {
        Some(c) => c.enable_for_cross_rollup && tx.is_cross_rollup_or_cross_chain(),
        None => false,
    }
}

impl Rome {
    /// Create a new instance of [Rome]
    pub fn new(
        // payer: Keypair,
        solana: SolanaTower,
        rollup_builders: HashMap<u64, RollupBuilder>,
    ) -> Self {
        Self {
            // payer,
            solana,
            rollup_builders,
            bundler: None,
        }
    }

    /// Create a new instance of [Rome] from [RomeConfig]
    /// and start the services. Equivalent to
    /// [`Rome::new_with_config_and_bundler(config, gas_price_mul, None)`].
    /// Preserves the existing API for callers that don't use the Jito bundle
    /// path.
    pub async fn new_with_config(config: RomeConfig, gas_price_mul: f64) -> anyhow::Result<Self> {
        Self::new_with_config_and_bundler(config, gas_price_mul, None).await
    }

    /// Create a new instance of [Rome] from [RomeConfig] with optional Jito
    /// bundler integration. When `bundler_config` is `Some`, instantiates a
    /// [`JitoBundleClient`] (which performs one HTTP call to prime the
    /// tip-account cache) and stores it for use by [`Self::send_and_confirm`].
    /// When `None`, behavior is identical to [`Self::new_with_config`].
    pub async fn new_with_config_and_bundler(
        config: RomeConfig,
        gas_price_mul: f64,
        bundler_config: Option<BundlerConfig>,
    ) -> anyhow::Result<Self> {
        Self::new_with_config_inner(config, gas_price_mul, bundler_config).await
    }

    async fn new_with_config_inner(
        config: RomeConfig,
        gas_price_mul: f64,
        bundler_config: Option<BundlerConfig>,
    ) -> anyhow::Result<Self> {
        let async_rpc_client: AsyncAtomicRpcClient =
            Arc::new(config.solana_config.clone().into());

        let clock_indexer = SolanaClockIndexer::new(async_rpc_client.clone())
            .await
            .map_err(|e| anyhow::anyhow!("Failed to create clock indexer: {:?}", e))?;

        let clock = clock_indexer.get_current_clock();

        // WARN: this needs to be spawned outside of the function
        // if the clock exists, it will fail all the transactions
        //
        // start the clock
        tokio::spawn(clock_indexer.start());

        // The tower's submit path may round-robin across additional `rpc_urls`
        // nodes (default-off ⇒ passthrough to the single primary client). Reads,
        // the clock indexer, the price manager and the tx builder keep the
        // concrete primary client.
        let submit_client = config
            .solana_config
            .build_submit_client(async_rpc_client.clone());
        let solana = SolanaTower::new(submit_client, clock);

        let payers = Payer::from_config_list(&config.payers).await?;
        let mut rollup_builders = HashMap::new();

        for (chain_id, rollup_pubkey) in config.rollups {
            let program_id = Pubkey::from_str(&rollup_pubkey).unwrap();

            let manager = PythPriceManager::new(
                program_id,
                chain_id,
                async_rpc_client.clone(),
                config.hermes_api_url.clone(),
                CancellationToken::new(),
            );

            // TODO: use its own payer list for each rollup
            let builder = RollupBuilder {
                tx_builder: TxBuilder::new(
                    chain_id,
                    program_id,
                    async_rpc_client.clone(),
                    gas_price_mul,
                    Some(Arc::new(manager)),
                    None,
                )
                .map_err(|e| anyhow::anyhow!("Failed to create tx_builder: {:?}", e))?,
                resource_factory: ResourceFactory::from_payers(payers.clone()),
            };

            rollup_builders.insert(chain_id, builder);
        }

        // let payer = SolanaKeyPayer::read_from_file(&config.payer_path).await?;

        let bundler = match bundler_config {
            Some(cfg) => {
                let client = JitoBundleClient::new(&cfg)
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to create JitoBundleClient: {}", e))?;
                Some(RomeBundler { config: cfg, client })
            }
            None => None,
        };

        Ok(Self {
            // payer: payer.into_keypair(),
            solana,
            rollup_builders,
            bundler,
        })
    }

    /// Get the transaction builder for the given chain_id
    pub fn get_rollup_builder(&self, chain_id: u64) -> ProgramResult<&RollupBuilder> {
        self.rollup_builders
            .get(&chain_id)
            .ok_or(RomeEvmError::UnsupportedChainId(chain_id))
    }

    /// Get the transaction builder for the given transaction
    pub fn get_rollup_builder_for_tx(
        &self,
        tx: &TypedTransaction,
    ) -> ProgramResult<&RollupBuilder> {
        let Some(chain_id) = tx.chain_id() else {
            return Err(RomeEvmError::NoChainId);
        };

        self.get_rollup_builder(chain_id.as_u64())
    }

    /// Returns transaction count (nonce) of a requested account in the latest block
    ///
    /// * `address` - address of account
    /// * `chain_id` - chain id
    #[cfg(feature = "emulator-inproc")]
    pub fn transaction_count(&self, address: Address, chain_id: u64) -> ProgramResult<u64> {
        let rollup_builder = self.get_rollup_builder(chain_id)?;

        // get the program id
        let program_id = rollup_builder.tx_builder.program_id();

        // get the client
        let client = rollup_builder.tx_builder.rpc_client.get_account_storage();

        // get the transaction count
        let value =
            emulator::eth_get_tx_count(program_id, &EvmH160::from(address.0), client, chain_id)?;

        // convert to U64
        Ok(value)
    }

    /// TODO(emulator-rpc): `emulator::eth_get_tx_count` has no RPC-backend
    /// counterpart yet (see the `crate::AccountStorage` alias doc in
    /// rome-evm-client's `lib.rs`) — stub until `EmulatorBackend` grows a
    /// nonce query.
    #[cfg(all(feature = "emulator-rpc", not(feature = "emulator-inproc")))]
    pub fn transaction_count(&self, _address: Address, _chain_id: u64) -> ProgramResult<u64> {
        unimplemented!("emulator-rpc: Rome::transaction_count is not yet implemented")
    }

    /// Estimate gas amount for a given transaction
    ///
    /// * `tx` - transaction request to estimate gas
    pub async fn estimate_gas(&self, tx: &TransactionRequest) -> ProgramResult<U256> {
        // get the chain id
        let Some(chain_id) = tx.chain_id else {
            return Err(RomeEvmError::NoChainId);
        };

        // get the transaction builder
        let rollup_builder = self.get_rollup_builder(chain_id.as_u64())?;
        let gas = rollup_builder.tx_builder.estimate_gas(tx).await?;

        Ok(gas.into())
    }

    /// Compose a simple rollup transaction
    pub async fn compose_rollup_tx<'a>(&self, tx: RheaTx<'a>) -> ProgramResult<RomeTx<'a>> {
        println!("\nCompose rollup tx\n");
        println!("Transaction {:?}", tx.tx());

        // get the transaction builder
        let builder = self.get_rollup_builder_for_tx(tx.tx())?;

        // get relevant data
        let rlp = tx.signed_rlp_bytes();
        let hash = tx.tx().hash(tx.sig());

        // build the transaction
        let resource = Arc::new(builder.resource_factory.get().await?);
        let tx_typed = rlp_to_tx_typed(&rlp, false)?;
        builder.tx_builder.build_tx(rlp, hash, resource, None, &tx_typed).await
    }

    /// Compose a cross rollup transaction
    pub async fn compose_cross_rollup_tx<'a>(&self, _tx: RemusTx<'a>) -> ProgramResult<RomeTx<'_>> {
        println!("\nCompose cross rollup tx\n");

        let mut instructions = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(MAX_COMPUTE_UNIT_LIMIT),
            ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES),
        ];
        let mut resource: Option<Arc<Resource>> = None;

        for tx in _tx.iter() {
            println!("Transaction {:?}", tx);

            let builder = self.get_rollup_builder_for_tx(tx.tx())?;
            let current_resource = Arc::new(builder.resource_factory.get().await?);
            if resource.is_none() {
                resource = Some(current_resource);
            }

            let rlp = tx.signed_rlp_bytes();
            let tx_typed = tx.tx();
            builder
                .tx_builder
                .validate_gas_price(tx_typed, resource.clone().unwrap())
                .await?;

            let mut data = vec![rome_evm_client::instruction::Instruction::DoTx as u8];
            data.append(&mut resource.as_ref().unwrap().fee_recipient());
            data.extend_from_slice(rlp.as_ref());

            let emu = RomeEVMClient::emulate(
                builder.tx_builder.program_id(),
                &data,
                &resource.as_ref().unwrap().payer_key(),
                builder.tx_builder.rpc_client.clone(),
                None,
            )?;


            let ix = TxBuilder::build_ix(builder.tx_builder.program_id(), &emu, data);
            println!("Instruction {:?}", ix);
            instructions.push(ix);
        }

        let resource = resource.ok_or_else(|| {
            RomeEvmError::Custom("Failed to acquire resource for Solana transaction".to_string())
        })?;

        Ok(Box::new(CrossRollupTx::new(
            AtomicIxBatch::new_owned(instructions),
            resource.payer(),
        )))
    }

    /// Compose a cross chain transaction
    pub async fn compose_cross_chain_tx<'a>(
        &self,
        romulus_tx: RomulusTx<'a>,
        signers: Vec<Arc<Keypair>>,
    ) -> ProgramResult<RomeTx<'_>> {
        println!("\nCompose cross chain tx\n");

        let mut instructions = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(MAX_COMPUTE_UNIT_LIMIT),
            ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES),
        ];
        let mut resource: Option<Arc<Resource>> = None;

        for tx in romulus_tx.eth_txs().iter() {
            println!("Eth Transaction {:?}", tx);

            let builder = self.get_rollup_builder_for_tx(tx.tx())?;
            let current_resource = Arc::new(builder.resource_factory.get().await?);
            if resource.is_none() {
                resource = Some(current_resource);
            }

            let rlp = tx.signed_rlp_bytes();
            let tx_typed = tx.tx();
            builder
                .tx_builder
                .validate_gas_price(tx_typed, resource.clone().unwrap())
                .await?;

            let mut data = vec![rome_evm_client::instruction::Instruction::DoTx as u8];
            data.append(&mut resource.as_ref().unwrap().fee_recipient());
            data.extend_from_slice(rlp.as_ref());
            let emu = RomeEVMClient::emulate(
                builder.tx_builder.program_id(),
                &data,
                &resource.as_ref().unwrap().payer_key(),
                builder.tx_builder.rpc_client.clone(),
                None,
            )?;

            let ix = TxBuilder::build_ix(builder.tx_builder.program_id(), &emu, data);
            println!("Instruction {:?}", ix);
            instructions.push(ix);
        }
        for ix in romulus_tx.sol_ixs().iter() {
            println!("Sol Instruction {:?}", ix);

            instructions.push(ix.clone());
        }

        let resource = resource.ok_or_else(|| {
            RomeEvmError::Custom("Failed to acquire resource for Solana transaction".to_string())
        })?;

        Ok(Box::new(CrossChainTx::new(
            AtomicIxBatch::new_owned(instructions),
            resource.payer(),
            signers,
        )))
    }

    /// Send and confirm. When a bundler is configured AND
    /// [`BundlerConfig::enable_for_cross_rollup`] is set AND the tx
    /// self-reports as cross-rollup / cross-chain (via
    /// [`AdvanceTx::is_cross_rollup_or_cross_chain`]), routes through the
    /// Jito bundle path; otherwise dispatches via the standard
    /// [`SolanaTower::send_and_confirm_tx_iterable`] path.
    pub async fn send_and_confirm(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
    ) -> anyhow::Result<Signature> {
        self.send_and_confirm_with_overrides(tx, BundleOverrides::default())
            .await
    }

    /// Like [`Self::send_and_confirm`] but accepts per-call overrides for
    /// tip strategy, landing target, and fallback policy. Each override
    /// `Option::None` falls through to the corresponding
    /// `bundler.config.default_*` value. When `bundler` is `None`, the
    /// overrides are silently ignored (tx routes through tower).
    ///
    /// Builders (Cardo, Compound, MetaHook) use this to tune one
    /// orchestration step's economics without mutating the shared
    /// `BundlerConfig`.
    pub async fn send_and_confirm_with_overrides(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
        overrides: BundleOverrides,
    ) -> anyhow::Result<Signature> {
        if should_route_via_bundle(self.bundler.as_ref().map(|b| &b.config), tx) {
            // INVARIANT: `should_route_via_bundle` returned true, which can
            // only happen when `self.bundler` is `Some` (the predicate's
            // `Some(c)` branch is the only path returning true).
            let bundler = self
                .bundler
                .as_ref()
                .expect("bundler is Some when should_route_via_bundle returned true");
            return self.send_via_bundle(tx, bundler, &overrides).await;
        }

        // Generic dispatcher over an already-built `dyn AdvanceTx` with no
        // single per-chain `TxBuilder` in scope — pure-v1 binary, so there
        // is only one Solana tx format to compose into.
        Ok(self
            .solana
            .send_and_confirm_tx_iterable(tx, None, &TxVersion::V1)
            .await?
            .into_iter()
            .last()
            .unwrap())
    }

    /// Compose the inner Solana tx via [`SolanaTower::to_tx_for_bundle`],
    /// build the [`BundleBuilder`] with overrides applied (falling through
    /// to `bundler.config.default_*` for unset fields), submit, and return
    /// the [`BundleHandle`] WITHOUT awaiting outcome. Caller owns the
    /// timing of `await_outcome()` — useful for fire-and-forget patterns
    /// or for awaiting with a custom timeout.
    ///
    /// Errors if no bundler is configured. Use [`Self::send_and_confirm`]
    /// or [`Self::send_and_confirm_with_overrides`] for the
    /// transparent-routing version.
    pub async fn send_via_bundle_explicit(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
        overrides: BundleOverrides,
    ) -> anyhow::Result<BundleHandle> {
        let bundler = self.bundler.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "send_via_bundle_explicit requires a configured bundler; \
                 use Rome::new_with_config_and_bundler"
            )
        })?;
        let payer_arc = tx.payer();
        // No single per-chain `TxBuilder` in scope at this generic
        // dispatcher — pure-v1 binary, only one format to compose into.
        let inner_tx = self
            .solana
            .to_tx_for_bundle(tx, &payer_arc, &TxVersion::V1)
            .await?;
        let payer = payer_arc.insecure_clone();
        let recent_blockhash = self.solana.client().get_latest_blockhash().await?;
        let builder = self.build_bundle(bundler, inner_tx, payer, &overrides, recent_blockhash);
        let handle = builder
            .submit()
            .await
            .map_err(|e| anyhow::anyhow!("BundleBuilder::submit: {}", e))?;
        Ok(handle)
    }

    /// Internal helper: compose a [`BundleBuilder::from_single_tx`] with
    /// overrides applied. Fields not specified in `overrides` fall through
    /// to `bundler.config.default_*`. Override-resolution lives in
    /// [`BundleOverrides::resolve_against`] so the precedence rules are
    /// unit-testable independently of `Rome`.
    fn build_bundle(
        &self,
        bundler: &RomeBundler,
        inner_tx: solana_sdk::transaction::VersionedTransaction,
        payer: Keypair,
        overrides: &BundleOverrides,
        recent_blockhash: solana_sdk::hash::Hash,
    ) -> BundleBuilder {
        let (tip, landing, fallback) = overrides.resolve_against(&bundler.config);
        BundleBuilder::from_single_tx(
            bundler.client.clone(),
            bundler.config.clone(),
            payer,
            inner_tx,
            tip,
            landing,
            fallback,
            self.sequential_fallback_for_bundle(),
            recent_blockhash,
        )
    }

    /// Compose the inner Solana tx, submit via the bundler, and await the
    /// terminal [`BundleOutcome`]. Internal use by
    /// [`Self::send_and_confirm_with_overrides`].
    async fn send_via_bundle(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
        bundler: &RomeBundler,
        overrides: &BundleOverrides,
    ) -> anyhow::Result<Signature> {
        let payer_arc = tx.payer();
        let inner_tx = self
            .solana
            .to_tx_for_bundle(tx, &payer_arc, &TxVersion::V1)
            .await?;
        // Convert Arc<Keypair> -> Keypair for the BundleBuilder. Keypair
        // doesn't implement Clone, so we copy via insecure_clone (same
        // semantic as cloning the bytes). The original Arc<Keypair> from
        // `tx.payer()` keeps ownership of the upstream resource.
        let payer = payer_arc.insecure_clone();
        let recent_blockhash = self.solana.client().get_latest_blockhash().await?;
        let builder = self.build_bundle(bundler, inner_tx, payer, overrides, recent_blockhash);
        let handle = builder
            .submit()
            .await
            .map_err(|e| anyhow::anyhow!("BundleBuilder::submit: {}", e))?;
        let outcome = handle
            .await_outcome()
            .await
            .map_err(|e| anyhow::anyhow!("BundleHandle::await_outcome: {}", e))?;
        match outcome {
            BundleOutcome::Landed { sigs, .. } => sigs
                .last()
                .copied()
                .ok_or_else(|| anyhow::anyhow!("Landed outcome had empty sigs vec")),
            BundleOutcome::FellBackToSequential { sig, .. } => Ok(sig),
            BundleOutcome::Failed { reason } => Err(anyhow::anyhow!(reason)),
        }
    }

    /// Build the `SequentialFallback` adapter passed into `BundleBuilder`.
    /// Wires [`rome_jito_bundler::SolanaTowerFallback`] which resubmits the
    /// inner `VersionedTransaction` via the standard tower path when the
    /// bundle misses its landing budget. The adapter is a thin wrapper —
    /// no overhead until `FallbackPolicy::FallbackToSequential` actually
    /// fires. Operators who don't want fallback set
    /// `FallbackPolicy::NeverFallback` in their `BundlerConfig`; the adapter
    /// is then constructed but never invoked.
    fn sequential_fallback_for_bundle(
        &self,
    ) -> Option<Arc<dyn rome_jito_bundler::SequentialFallback>> {
        Some(Arc::new(rome_jito_bundler::SolanaTowerFallback::new(
            self.solana.clone(),
        )))
    }

    /// Get solana tower
    pub fn solana(&self) -> &SolanaTower {
        &self.solana
    }
}

#[cfg(test)]
mod tests {
    //! Dispatcher unit tests for `Rome::send_and_confirm`'s routing predicate.
    //!
    //! `Rome::send_and_confirm` consults [`should_route_via_bundle`] before
    //! choosing between the bundle path (`send_via_bundle`) and the standard
    //! tower path (`send_and_confirm_tx_iterable`). Tests pin the predicate's
    //! truth table so future changes to either the bundler config field or
    //! the `AdvanceTx::is_cross_rollup_or_cross_chain` flag get caught.
    //!
    //! No live RPC, no `JitoBundleClient` HTTP call, no `wiremock`. The
    //! predicate reads `BundlerConfig` and the trait method only — both are
    //! pure data.

    use super::*;
    use rome_jito_bundler::{Cluster, FallbackPolicy, LandingTarget, TipStrategy};
    use rome_solana::batch::{IxExecStepBatch, TxVersion};

    /// Minimal `AdvanceTx` test stub. Only the `is_cross_rollup_or_cross_chain`
    /// flag is read by the dispatch predicate; the other methods exist to
    /// satisfy the trait but are unreachable in these tests.
    struct StubTx {
        is_xrx: bool,
    }

    impl<'a> AdvanceTx<'a> for StubTx {
        type Error = RomeEvmError;
        fn advance(&mut self) -> Result<IxExecStepBatch<'a>, Self::Error> {
            unreachable!("dispatch predicate does not advance the tx")
        }
        fn advance_with_version(
            &mut self,
            _: TxVersion,
        ) -> Result<IxExecStepBatch<'a>, Self::Error> {
            unreachable!()
        }
        fn payer(&self) -> Arc<Keypair> {
            Arc::new(Keypair::new())
        }
        fn prefix(&self) -> String {
            "stub".to_string()
        }
        fn is_cross_rollup_or_cross_chain(&self) -> bool {
            self.is_xrx
        }
    }

    fn test_config(enable_for_cross_rollup: bool) -> BundlerConfig {
        BundlerConfig {
            cluster: Cluster::Devnet,
            block_engine_url: Some("http://test-only".to_string()),
            block_engine_url_per_chain: Default::default(),
            enable_for_cross_rollup,
            default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
            default_landing_target: LandingTarget::BySlots { slots: 5 },
            default_fallback_policy: FallbackPolicy::NeverFallback,
            min_tip_lamports: 1_000,
            max_tip_lamports: 10_000_000,
            poll_interval_ms: 5_000,
            http_timeout_ms: 2_000,
            evm_priority_fee_threshold_wei: None,
        }
    }

    #[test]
    fn route_when_xrx_and_enabled_and_config_some() {
        let cfg = test_config(true);
        let tx = StubTx { is_xrx: true };
        assert!(should_route_via_bundle(Some(&cfg), &tx));
    }

    #[test]
    fn no_route_when_config_none() {
        let tx = StubTx { is_xrx: true };
        assert!(!should_route_via_bundle(None, &tx));
    }

    #[test]
    fn no_route_when_tx_not_xrx() {
        let cfg = test_config(true);
        let tx = StubTx { is_xrx: false };
        assert!(!should_route_via_bundle(Some(&cfg), &tx));
    }

    #[test]
    fn no_route_when_enable_for_cross_rollup_false() {
        let cfg = test_config(false);
        let tx = StubTx { is_xrx: true };
        assert!(!should_route_via_bundle(Some(&cfg), &tx));
    }

    #[test]
    fn no_route_when_xrx_false_and_enabled_false() {
        let cfg = test_config(false);
        let tx = StubTx { is_xrx: false };
        assert!(!should_route_via_bundle(Some(&cfg), &tx));
    }
}
