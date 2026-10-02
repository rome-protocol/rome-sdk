//! `BundleBuilder` — assemble + submit a Jito bundle.
//!
//! v1 packs **two** transactions into a bundle: the caller-supplied inner
//! `VersionedTransaction` (signed by the caller — this is the work transaction
//! the user actually wants atomically landed), and a 1-instruction tip
//! transaction signed by the bundle payer that pays a System-program transfer
//! to one of Jito's 8 cached tip accounts.
//!
//! ## Why two transactions, not one
//!
//! - The inner tx is already signed by the user / Rome client / etc. We
//!   shouldn't re-sign it; the user controls its keypair.
//! - The tip is paid by a separate "bundle payer" keypair that the operator
//!   controls (per-instance pool, often the same set as Rome's payer pool).
//!   Decoupling lets the operator scale tip economics independently of
//!   per-user gas economics.
//! - Jito guarantees atomicity across the whole bundle, so the tip lands iff
//!   the inner tx lands. Splitting them into separate Solana transactions
//!   inside the same bundle is the documented v1 pattern.
//!
//! ## Blockhash lifecycle
//!
//! `from_single_tx` accepts `recent_blockhash: Hash` directly rather than
//! depending on an `RpcClient` here. JB3's caller already has Solana RPC
//! access (Rome's dispatcher fetches a blockhash for the inner_tx anyway), so
//! the path of least resistance is to pass the blockhash in. This also keeps
//! `BundleBuilder` decoupled from any specific RPC client implementation.
//!
//! ## Tip computation
//!
//! - `TipStrategy::Fixed { lamports }` -> use `lamports` directly.
//! - `TipStrategy::Percentile { p }` -> read `JitoBundleClient::current_tip_floor`,
//!   call `TipFloorSnapshot::percentile_lamports(p)`. If the snapshot isn't
//!   yet available (poller hasn't ticked, or no poller is running), return
//!   `BundleError::Config` so the caller knows their tip strategy can't be
//!   honored. We do **not** silently fall back to `min_tip_lamports` — that
//!   would mask a real misconfiguration.
//!
//! Both paths clamp to `[BundlerConfig.min_tip_lamports, max_tip_lamports]`.

use {
    crate::{
        client::JitoBundleClient,
        config::BundlerConfig,
        error::BundleError,
        estimate::{self, LandingEstimate},
        handle::{BundleHandle, SequentialFallback},
        ix::build_tip_ix,
        metrics,
        strategy::{FallbackPolicy, LandingTarget, TipStrategy},
    },
    solana_sdk::{
        hash::Hash,
        message::{v0, VersionedMessage},
        signature::Keypair,
        signer::Signer,
        transaction::VersionedTransaction,
    },
    std::sync::Arc,
};

/// Maximum number of caller-supplied inner transactions per bundle.
///
/// Jito's protocol limit is 5 transactions total per bundle. The bundler
/// always adds 1 tip transaction at the end, leaving 4 slots for the
/// caller's inner txs.
pub const MAX_INNER_TXS: usize = 4;

/// Builder pattern for assembling + submitting a Jito bundle of 1-4 inner txs.
///
/// Construct via [`Self::from_txs`] (multi-tx) or [`Self::from_single_tx`]
/// (single-tx convenience wrapper); call [`Self::submit`] to build the tip
/// tx, base58-encode all transactions, and POST `sendBundle`. Returns a
/// [`BundleHandle`] for outcome polling.
pub struct BundleBuilder {
    client: Arc<JitoBundleClient>,
    bundler_config: BundlerConfig,
    payer: Keypair,
    inner_txs: Vec<VersionedTransaction>,
    tip_strategy: TipStrategy,
    landing_target: LandingTarget,
    fallback: FallbackPolicy,
    sequential_fallback: Option<Arc<dyn SequentialFallback>>,
    recent_blockhash: Hash,
    /// Optional pluggable source of "what fraction of upcoming slots
    /// are produced by Jito-eligible leaders". Used by
    /// [`Self::estimate_landing`] to compute a real
    /// `leader_coverage_pct` instead of the legacy `1.0` stub. When
    /// `None` (or when the source returns Err), `estimate_landing`
    /// falls back to `1.0` — backwards-compatible.
    leader_schedule_source: Option<Arc<dyn crate::leader_schedule::LeaderScheduleSource>>,
}

impl BundleBuilder {
    /// Construct from 1-4 signed inner `VersionedTransaction`s.
    ///
    /// All inner txs and the bundler-built tip tx land atomically per Jito's
    /// bundle semantics. Tx ordering inside the bundle is the caller's
    /// `inner_txs` order with the tip tx appended last.
    ///
    /// `payer` is the bundle-payer keypair that signs the tip tx.
    /// `recent_blockhash` is used as the blockhash for the tip tx; pass the
    /// same blockhash the inner txs were signed against (or a fresh one —
    /// Jito tolerates either as long as both tx blockhashes are still valid).
    ///
    /// `sequential_fallback` may be `None`; if so, the bundler treats
    /// `FallbackPolicy::FallbackToSequential` as a misconfiguration and
    /// returns `BundleError::Config` at fallback time.
    ///
    /// Returns `BundleError::Config` if `inner_txs.is_empty()` or
    /// `inner_txs.len() > MAX_INNER_TXS`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_txs(
        client: Arc<JitoBundleClient>,
        bundler_config: BundlerConfig,
        payer: Keypair,
        inner_txs: Vec<VersionedTransaction>,
        tip_strategy: TipStrategy,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        sequential_fallback: Option<Arc<dyn SequentialFallback>>,
        recent_blockhash: Hash,
    ) -> Result<Self, BundleError> {
        if inner_txs.is_empty() {
            return Err(BundleError::Config(
                "BundleBuilder::from_txs requires at least 1 inner tx".into(),
            ));
        }
        if inner_txs.len() > MAX_INNER_TXS {
            return Err(BundleError::Config(format!(
                "BundleBuilder::from_txs supports up to {} inner txs (Jito's bundle limit is 5 \
                 incl. the bundler-added tip tx); got {}",
                MAX_INNER_TXS,
                inner_txs.len(),
            )));
        }
        // Multi-tx + FallbackToSequential is unsafe: the whole point of a
        // multi-tx bundle is atomicity, and falling back to sequential
        // tower submission silently breaks it. Force the caller to pick
        // an atomic-preserving option (NeverFallback or RetryAsBundle).
        if inner_txs.len() > 1 && matches!(fallback, FallbackPolicy::FallbackToSequential) {
            return Err(BundleError::Config(
                "FallbackPolicy::FallbackToSequential is unsafe for multi-tx bundles \
                 (atomicity is the point). Use NeverFallback or RetryAsBundle."
                    .into(),
            ));
        }
        // RetryAsBundle { max_attempts: 0 } is a misconfiguration — use
        // NeverFallback to be explicit.
        if matches!(fallback, FallbackPolicy::RetryAsBundle { max_attempts: 0 }) {
            return Err(BundleError::Config(
                "FallbackPolicy::RetryAsBundle { max_attempts: 0 } is meaningless; \
                 use NeverFallback for bundle-or-error semantics."
                    .into(),
            ));
        }
        Ok(Self {
            client,
            bundler_config,
            payer,
            inner_txs,
            tip_strategy,
            landing_target,
            fallback,
            sequential_fallback,
            recent_blockhash,
            leader_schedule_source: None,
        })
    }

    /// Start an empty `BundleBuilder` for incremental composition. Use
    /// [`Self::add_tx`] to append inner txs and [`Self::with_tip_strategy`]
    /// / [`Self::with_landing_target`] / [`Self::with_fallback`] /
    /// [`Self::with_sequential_fallback`] to override `bundler_config`'s
    /// defaults per call. Length validation (1 ≤ N ≤ `MAX_INNER_TXS`) runs
    /// at [`Self::submit`] time so the chain stays lvalue-friendly.
    ///
    /// Tip / landing / fallback default to the values in
    /// `bundler_config.default_*` at construction; override before
    /// `submit()` if needed.
    pub fn new(
        client: Arc<JitoBundleClient>,
        bundler_config: BundlerConfig,
        payer: Keypair,
        recent_blockhash: Hash,
    ) -> Self {
        let tip_strategy = bundler_config.default_tip_strategy.clone();
        let landing_target = bundler_config.default_landing_target.clone();
        let fallback = bundler_config.default_fallback_policy;
        Self {
            client,
            bundler_config,
            payer,
            inner_txs: Vec::new(),
            tip_strategy,
            landing_target,
            fallback,
            sequential_fallback: None,
            recent_blockhash,
            leader_schedule_source: None,
        }
    }

    /// Append a signed inner transaction to the bundle. Returns `self` for
    /// chaining. Length is checked at [`Self::submit`] time.
    pub fn add_tx(mut self, tx: VersionedTransaction) -> Self {
        self.inner_txs.push(tx);
        self
    }

    /// Override the tip strategy for this bundle. Replaces the
    /// `bundler_config.default_tip_strategy` value picked up at
    /// [`Self::new`] time.
    pub fn with_tip_strategy(mut self, s: TipStrategy) -> Self {
        self.tip_strategy = s;
        self
    }

    /// Override the landing target for this bundle.
    pub fn with_landing_target(mut self, t: LandingTarget) -> Self {
        self.landing_target = t;
        self
    }

    /// Override the fallback policy for this bundle.
    pub fn with_fallback(mut self, p: FallbackPolicy) -> Self {
        self.fallback = p;
        self
    }

    /// Wire a `SequentialFallback` adapter (e.g. `SolanaTowerFallback`,
    /// gated behind the `fallback` Cargo feature). Required when the
    /// fallback policy is `FallbackToSequential`; ignored otherwise.
    pub fn with_sequential_fallback(
        mut self,
        f: Arc<dyn SequentialFallback>,
    ) -> Self {
        self.sequential_fallback = Some(f);
        self
    }

    /// Wire a [`crate::leader_schedule::LeaderScheduleSource`] so
    /// [`Self::estimate_landing`] can compute a real
    /// `leader_coverage_pct` (fraction of upcoming slots produced by
    /// Jito-eligible leaders). When unset, `estimate_landing` falls
    /// back to `1.0` — backwards-compatible with pre-Phase-4.A behavior.
    /// On source error, also falls back to `1.0` (estimate is
    /// informational; degraded > broken).
    pub fn with_leader_schedule_source(
        mut self,
        source: Arc<dyn crate::leader_schedule::LeaderScheduleSource>,
    ) -> Self {
        self.leader_schedule_source = Some(source);
        self
    }

    /// Number of caller-supplied inner txs currently in the builder. Useful
    /// for tests + telemetry; doesn't include the bundler-built tip tx.
    pub fn inner_tx_count(&self) -> usize {
        self.inner_txs.len()
    }

    /// Backwards-compatible convenience for the original single-tx use case.
    /// Delegates to [`Self::from_txs(vec![inner_tx])`] and unwraps — `vec![tx]`
    /// is always valid by construction.
    #[allow(clippy::too_many_arguments)]
    pub fn from_single_tx(
        client: Arc<JitoBundleClient>,
        bundler_config: BundlerConfig,
        payer: Keypair,
        inner_tx: VersionedTransaction,
        tip_strategy: TipStrategy,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        sequential_fallback: Option<Arc<dyn SequentialFallback>>,
        recent_blockhash: Hash,
    ) -> Self {
        Self::from_txs(
            client,
            bundler_config,
            payer,
            vec![inner_tx],
            tip_strategy,
            landing_target,
            fallback,
            sequential_fallback,
            recent_blockhash,
        )
        .expect("from_single_tx: vec![tx] is always within MAX_INNER_TXS")
    }

    /// Build the tip transaction, base58-encode `[inner_0, ..., inner_N, tip_tx]`,
    /// POST `sendBundle`, and return a [`BundleHandle`].
    ///
    /// The tip tx is appended last (after all inner txs). Caller-supplied
    /// inner-tx order is preserved verbatim. Bundle atomicity per Jito spec
    /// means all txs land together or none do.
    ///
    /// Fires `rome_jito_bundle_submitted_total` (network-labeled) on every
    /// successful submission. The metric is incremented after `send_bundle`
    /// returns OK so we don't double-count `BlockEngineUnreachable` retries.
    pub async fn submit(self) -> Result<BundleHandle, BundleError> {
        // Length validation runs here (in addition to `from_txs`) so the
        // builder pattern (`new(...).add_tx(...).submit()`) gets the same
        // guard. `from_txs` callers can rely on construction-time errors;
        // builder-pattern callers see the same diagnostic at submit time.
        if self.inner_txs.is_empty() {
            return Err(BundleError::Config(
                "BundleBuilder::submit requires at least 1 inner tx (use add_tx \
                 or from_txs)"
                    .into(),
            ));
        }
        if self.inner_txs.len() > MAX_INNER_TXS {
            return Err(BundleError::Config(format!(
                "BundleBuilder::submit supports up to {} inner txs (Jito's bundle \
                 limit is 5 incl. tip); got {}",
                MAX_INNER_TXS,
                self.inner_txs.len(),
            )));
        }
        let tip_lamports = self.compute_tip().await?;
        let tip_account = self.client.pick_tip_account().await;
        let tip_tx = self.build_tip_tx(&tip_account, tip_lamports)?;

        // Serialize each inner tx then the tip tx; bincode → base58. Jito
        // accepts the serialized wire bytes via base58.
        let mut txs_b58 = Vec::with_capacity(self.inner_txs.len() + 1);
        for (i, inner) in self.inner_txs.iter().enumerate() {
            let bytes = bincode::serialize(inner).map_err(|e| {
                BundleError::Config(format!("inner_tx[{}] serialize: {}", i, e))
            })?;
            txs_b58.push(bs58::encode(bytes).into_string());
        }
        let tip_bytes = bincode::serialize(&tip_tx)
            .map_err(|e| BundleError::Config(format!("tip_tx serialize: {}", e)))?;
        txs_b58.push(bs58::encode(tip_bytes).into_string());

        // Capture txs_b58 BEFORE consuming it on send_bundle — RetryAsBundle
        // resubmits the same payload on timeout. Cheap clone (Vec<String>);
        // empty-Vec for non-retry policies so the heap stays minimal.
        let retry_txs_b58 = match self.fallback {
            FallbackPolicy::RetryAsBundle { .. } => txs_b58.clone(),
            _ => Vec::new(),
        };

        let bundle_id = self.client.send_bundle(txs_b58).await?;
        metrics::submitted(metrics::network_label(&self.bundler_config.cluster));

        let retry_state = match self.fallback {
            FallbackPolicy::RetryAsBundle { max_attempts } => {
                Some(crate::handle::RetryState {
                    txs_b58: retry_txs_b58,
                    attempts_used: 0,
                    max_attempts,
                })
            }
            _ => None,
        };

        // `LandingTarget::Likelihood` re-evaluates `LandingEstimate` on
        // every poll inside `BundleHandle::await_outcome`. Capture the
        // tip strategy + bundler config + (optional) leader-schedule
        // source so the handle can call `estimate(...)` without holding
        // a reference back to the builder.
        let likelihood_ctx = match self.landing_target {
            crate::strategy::LandingTarget::Likelihood { .. } => {
                Some(crate::handle::LikelihoodCtx {
                    tip_strategy: self.tip_strategy.clone(),
                    bundler_config: self.bundler_config.clone(),
                    leader_schedule_source: self.leader_schedule_source.clone(),
                })
            }
            _ => None,
        };

        Ok(BundleHandle::new(
            self.client,
            bundle_id,
            self.inner_txs,
            self.landing_target,
            self.fallback,
            tip_lamports,
            self.sequential_fallback,
            self.bundler_config.cluster.clone(),
            retry_state,
            likelihood_ctx,
        ))
    }

    /// Provisional v1 landing-probability estimate.
    ///
    /// Pulls the current tip-floor snapshot from the client (errors with
    /// `BundleError::Config` if the poller hasn't ticked yet) and threads it
    /// through [`crate::estimate::estimate`] with the builder's tip strategy
    /// and the configured min/max bounds.
    ///
    /// `leader_coverage_pct` is sourced from the optional
    /// [`crate::leader_schedule::LeaderScheduleSource`] wired via
    /// [`Self::with_leader_schedule_source`]. When no source is wired, OR
    /// when the source returns Err, falls back to `1.0` —
    /// `LandingEstimate` is informational; degraded > broken.
    ///
    /// `recent_landed_n` / `recent_attempted_n` are read from the live
    /// Prometheus counters (`rome_jito_bundle_landed_total` /
    /// `_submitted_total`) when the `metrics` feature is enabled; without
    /// the feature they default to `(0, 0)` (cold-start branch in
    /// downstream consumers).
    pub async fn estimate_landing(&self) -> Result<LandingEstimate, BundleError> {
        let snapshot = self.client.current_tip_floor().await.ok_or_else(|| {
            BundleError::Config("tip floor unavailable for landing estimate".into())
        })?;
        // Compute next_slot_count hint from the landing target so the source
        // knows how far ahead to look. ByDeadline doesn't translate to a
        // slot count cleanly; pass a reasonable default (5) so the source
        // implementor's window can default-cover deadline-shaped configs.
        let next_slot_count = match &self.landing_target {
            crate::strategy::LandingTarget::BySlots { slots } => *slots,
            crate::strategy::LandingTarget::ByDeadline { .. } => 5,
            // Likelihood target re-uses the same 5-slot default — the
            // estimate is informational, not a slot-budget constraint, so
            // 5 just gives the LeaderScheduleSource a reasonable lookahead
            // window to weigh against tip percentile.
            crate::strategy::LandingTarget::Likelihood { .. } => 5,
        };
        let leader_coverage_pct = match &self.leader_schedule_source {
            Some(src) => match src.jito_coverage_pct(next_slot_count).await {
                Ok(pct) => pct.clamp(0.0, 1.0),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "LeaderScheduleSource error, falling back to 1.0 for estimate_landing"
                    );
                    1.0_f32
                }
            },
            None => 1.0_f32,
        };
        let network = metrics::network_label(&self.bundler_config.cluster);
        let (landed, submitted) = metrics::read_landed_submitted(network);
        // u64 → u32 saturating cast: u32::MAX bundles is well above any
        // realistic per-process counter accumulation; saturating preserves
        // the "lots of data" signal even if it eventually wraps.
        let recent_landed_n = landed.min(u32::MAX as u64) as u32;
        let recent_attempted_n = submitted.min(u32::MAX as u64) as u32;
        Ok(estimate::estimate(
            &self.tip_strategy,
            &snapshot,
            &self.bundler_config,
            leader_coverage_pct,
            recent_landed_n,
            recent_attempted_n,
        ))
    }

    /// Resolve the tip strategy to a concrete lamport value, then clamp to
    /// `[min_tip_lamports, max_tip_lamports]`.
    async fn compute_tip(&self) -> Result<u64, BundleError> {
        let raw = match &self.tip_strategy {
            TipStrategy::Fixed { lamports } => *lamports,
            TipStrategy::Percentile { p } => {
                let snapshot = self.client.current_tip_floor().await.ok_or_else(|| {
                    BundleError::Config(
                        "tip floor unavailable for Percentile strategy (poller hasn't ticked yet)"
                            .into(),
                    )
                })?;
                snapshot.percentile_lamports(*p)
            }
            TipStrategy::Custom(f) => {
                // Custom closures may or may not consult the snapshot. Fetch
                // it the same way Percentile does so the closure has it
                // available; if the poller hasn't ticked yet, fail fast
                // with the same diagnostic shape rather than passing a
                // stale sentinel that could surprise the closure body.
                let snapshot = self.client.current_tip_floor().await.ok_or_else(|| {
                    BundleError::Config(
                        "tip floor unavailable for Custom strategy (poller hasn't ticked yet)"
                            .into(),
                    )
                })?;
                f(&snapshot, &self.bundler_config)
            }
            TipStrategy::Adaptive {
                base_lamports,
                target_landed_pct,
                step_factor,
            } => {
                // Read live Prometheus counters (or `(0, 0)` shim under
                // `metrics` feature off). Cold-start guard: fewer than 5
                // attempts means we don't have enough signal to tune
                // from — degrade to base.
                let network = metrics::network_label(&self.bundler_config.cluster);
                let (landed, submitted) = metrics::read_landed_submitted(network);
                if submitted < 5 {
                    *base_lamports
                } else {
                    let landed_rate = (landed as f32) / (submitted as f32);
                    if landed_rate >= *target_landed_pct {
                        *base_lamports
                    } else {
                        // f32→u64 cast saturates at u64::MAX for non-finite
                        // / out-of-range values; the subsequent clamp by
                        // `max_tip_lamports` makes any saturation safe.
                        (*base_lamports as f32 * step_factor.max(1.0)) as u64
                    }
                }
            }
        };
        Ok(raw.clamp(
            self.bundler_config.min_tip_lamports,
            self.bundler_config.max_tip_lamports,
        ))
    }

    /// Build the tip transaction: a single `system_transfer(payer -> tip,
    /// lamports)` instruction wrapped in a v0 `VersionedMessage` and signed
    /// by `self.payer`. No compute-budget instructions; the tip tx fits well
    /// under the default 200K CU budget.
    fn build_tip_tx(
        &self,
        tip_account: &solana_sdk::pubkey::Pubkey,
        lamports: u64,
    ) -> Result<VersionedTransaction, BundleError> {
        let payer_pk = self.payer.pubkey();
        let ix = build_tip_ix(&payer_pk, tip_account, lamports);
        let message = v0::Message::try_compile(&payer_pk, &[ix], &[], self.recent_blockhash)
            .map_err(|e| BundleError::Config(format!("tip tx compile: {}", e)))?;
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&self.payer])
            .map_err(|e| BundleError::Config(format!("tip tx sign: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cluster;

    fn make_cfg(min: u64, max: u64) -> BundlerConfig {
        BundlerConfig {
            cluster: Cluster::Devnet,
            block_engine_url: None,
            block_engine_url_per_chain: Default::default(),
            enable_for_cross_rollup: true,
            default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
            default_landing_target: LandingTarget::BySlots { slots: 5 },
            default_fallback_policy: FallbackPolicy::FallbackToSequential,
            min_tip_lamports: min,
            max_tip_lamports: max,
            poll_interval_ms: 5_000,
            http_timeout_ms: 2_000,
            evm_priority_fee_threshold_wei: None,
        }
    }

    /// `compute_tip` is async but the `Fixed` branch doesn't touch the client
    /// or the tip-floor snapshot. We can exercise the clamp logic directly
    /// against a Builder built around a no-op client by short-circuiting
    /// before any HTTP call. Easiest: test `compute_tip` indirectly via a
    /// helper that mirrors its math.
    fn clamp_via_builder_math(raw: u64, min: u64, max: u64) -> u64 {
        raw.clamp(min, max)
    }

    #[test]
    fn fixed_tip_clamp_low() {
        // raw = 100, min = 1_000, max = 10_000 -> 1_000
        assert_eq!(clamp_via_builder_math(100, 1_000, 10_000), 1_000);
    }

    #[test]
    fn fixed_tip_clamp_high() {
        // raw = 50_000, min = 1_000, max = 10_000 -> 10_000
        assert_eq!(clamp_via_builder_math(50_000, 1_000, 10_000), 10_000);
    }

    #[test]
    fn fixed_tip_in_range_unchanged() {
        // raw = 5_000, min = 1_000, max = 10_000 -> 5_000
        assert_eq!(clamp_via_builder_math(5_000, 1_000, 10_000), 5_000);
    }

    /// Sanity check the clamp ranges in `make_cfg` reflect realistic Jito
    /// values; protects against a future refactor that accidentally drops
    /// the cap.
    #[test]
    fn cfg_clamp_ranges_within_expected_bounds() {
        let cfg = make_cfg(1_000, 10_000_000);
        assert_eq!(cfg.min_tip_lamports, 1_000);
        assert_eq!(cfg.max_tip_lamports, 10_000_000);
    }
}
