//! `BundleHandle` — async state machine that polls Jito's `getBundleStatuses`
//! until terminal, then either reports the on-chain landing or runs the
//! configured `FallbackPolicy`.
//!
//! ## State machine
//!
//! ```text
//! [Submit complete, bundle_id known]
//!         |
//!         v
//! [Poll getBundleStatuses every 500ms]
//!         |
//!     +---+----+
//!     |        |
//! [Landed]  [Pre-terminal + budget exhausted]
//!     |        |
//!     v        +-> FallbackPolicy match
//!     |              |
//!     |     +--------+--------+
//!     |     |                 |
//!     | [FallbackToSequential] [NeverFallback]
//!     |     |                 |
//!     |     v                 v
//!     | [SequentialFallback   [Timeout error]
//!     |   .submit(inner_tx)]
//!     |     |
//!     |     v
//!     | [FellBackToSequential]
//!     |
//!     v
//! [BundleOutcome::Landed]
//! ```
//!
//! ## Budget conversion
//!
//! - `LandingTarget::BySlots { slots }`: budget = `slots * 400ms` wall-clock.
//!   The 400ms factor is the Solana slot duration; using wall-clock keeps the
//!   handle independent of any clock-RPC dependency in v1.
//! - `LandingTarget::ByDeadline { deadline_unix_secs }`: budget exhausted iff
//!   `now_unix_secs() >= deadline_unix_secs`.
//!
//! ## Fallback seam (`SequentialFallback` trait)
//!
//! `FallbackPolicy::FallbackToSequential` requires resubmitting the inner
//! `VersionedTransaction` via Rome's `SolanaTower`. We don't depend on
//! `rome-solana` directly here in JB2 — that wiring is JB3. Instead we expose
//! a tiny [`SequentialFallback`] trait. JB3 will provide an adapter
//! implementation backed by `SolanaTower::send_and_confirm`. JB2 leaves the
//! field as `Option<Arc<dyn SequentialFallback>>` and returns a clean
//! `BundleError::Config` when the field is `None`.
//!
//! Tests use a tiny in-memory mock implementation that returns a synthetic
//! `Signature` without any RPC traffic.
//!
//! ## What this module does NOT cancel
//!
//! Jito's auction may still land the bundle in a slot after our budget
//! window. We don't cancel — there's no documented `cancelBundle` API. The
//! tower's `send_and_confirm_with_spinner_and_config` tolerates "already
//! confirmed" results so a duplicate fallback submit is harmless. The
//! `bundle_fell_back_total` metric (JB4) lets operators measure the rate of
//! double-submission and tune the budget window.

use {
    crate::{
        client::JitoBundleClient,
        config::Cluster,
        error::{BundleError, TimeoutReason},
        metrics,
        strategy::{FallbackPolicy, LandingTarget},
    },
    async_trait::async_trait,
    solana_sdk::{signature::Signature, transaction::VersionedTransaction},
    std::{
        str::FromStr,
        sync::Arc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    },
};

/// Trait seam for `FallbackPolicy::FallbackToSequential`.
///
/// JB3 will provide a real implementation that wraps `SolanaTower`. JB2
/// keeps the trait definition here so tests can supply an in-memory mock
/// without pulling rome-solana into the dependency graph.
#[async_trait]
pub trait SequentialFallback: Send + Sync {
    /// Resubmit the inner `VersionedTransaction` via Rome's standard tower
    /// path. Returns the resulting Solana signature on confirmation.
    async fn submit(
        &self,
        tx: VersionedTransaction,
    ) -> std::result::Result<Signature, BundleError>;
}

/// Async handle returned by `BundleBuilder::submit`.
///
/// Owns the `bundle_id`, the inner `VersionedTransaction`, the landing target,
/// the fallback policy, an `Arc<JitoBundleClient>` for polling, and (optionally)
/// an `Arc<dyn SequentialFallback>` for fallback submission. The handle is
/// consumed by [`Self::await_outcome`].
pub struct BundleHandle {
    bundle_id: String,
    submitted_at: Instant,
    /// Caller-supplied inner transactions (1 to `MAX_INNER_TXS`). Stored
    /// for fallback resubmission only — bundle atomicity is decided server-
    /// side. Phase 2.A treats `FallbackToSequential` for N>1 as best-effort:
    /// the first inner tx is submitted via tower with a `tracing::warn!`;
    /// Phase 2.D replaces this with `RetryAsBundle` and rejects the unsafe
    /// `FallbackToSequential` for multi-tx at builder construction.
    inner_txs: Vec<VersionedTransaction>,
    landing_target: LandingTarget,
    fallback: FallbackPolicy,
    client: Arc<JitoBundleClient>,
    tip_requested_lamports: u64,
    sequential_fallback: Option<Arc<dyn SequentialFallback>>,
    /// Cluster the bundle targets — drives the `network` Prometheus label
    /// for landed / dropped / fell-back / latency / tip-lamports metrics.
    cluster: Cluster,
    /// Retry state for `FallbackPolicy::RetryAsBundle`. Stores the
    /// base58-encoded txs payload (including the originally-built tip tx)
    /// so a timeout-driven retry can re-`sendBundle` the same content
    /// against a fresh Jito auction. `None` for non-retry policies.
    ///
    /// "Same content" is safe within Solana's ~150-slot blockhash
    /// validity window; v1 retries reuse the original blockhash + tip
    /// since the typical retry budget (a few seconds) is well inside
    /// that window.
    retry_state: Option<RetryState>,
    /// Re-evaluation context for `LandingTarget::Likelihood`. Carries
    /// just enough state to call `crate::estimate::estimate(...)` from
    /// the polling loop after each `getBundleStatuses` poll. `None` for
    /// non-Likelihood targets so the heap stays minimal for the common
    /// case.
    likelihood_ctx: Option<LikelihoodCtx>,
}

/// Re-evaluation context retained for `LandingTarget::Likelihood`.
/// `BundleBuilder::submit` populates this when the target is
/// `Likelihood`; `await_outcome` reads it on each poll to call
/// `estimate::estimate(...)` and decide whether probability has dropped
/// below the configured `min_pct`.
#[derive(Clone)]
pub struct LikelihoodCtx {
    pub tip_strategy: crate::strategy::TipStrategy,
    pub bundler_config: crate::config::BundlerConfig,
    pub leader_schedule_source:
        Option<Arc<dyn crate::leader_schedule::LeaderScheduleSource>>,
}

impl std::fmt::Debug for LikelihoodCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LikelihoodCtx")
            .field("tip_strategy", &self.tip_strategy)
            .field("bundler_config_cluster", &self.bundler_config.cluster)
            .field(
                "leader_schedule_source",
                &self.leader_schedule_source.is_some(),
            )
            .finish()
    }
}

/// Retry state retained by [`BundleHandle`] when
/// `FallbackPolicy::RetryAsBundle` is configured. v1: just the txs +
/// counters. v2 may add fresh-blockhash + fresh-tip rebuilding.
#[derive(Debug, Clone)]
pub struct RetryState {
    /// Base58-encoded `[inner..., tip]` payload submitted to `sendBundle`
    /// for the original attempt. Reused verbatim on every retry.
    pub txs_b58: Vec<String>,
    /// Number of retries attempted so far (excluding the initial submit).
    pub attempts_used: u8,
    /// Cap on retries from `FallbackPolicy::RetryAsBundle::max_attempts`.
    /// `attempts_used == max_attempts` means no more retries; next
    /// timeout returns `BundleError::Timeout`.
    pub max_attempts: u8,
}

/// Terminal outcome returned by [`BundleHandle::await_outcome`].
///
/// `tip_requested_lamports` is the lamport value the tip transaction was
/// configured with — *requested*, not *paid*: bundle atomicity means the tip
/// only lands if the bundle lands. On `FellBackToSequential` the tip ix
/// never executed (the bundle didn't land in time), so the requested figure
/// is reported for telemetry rather than as an actual cost.
#[derive(Debug)]
pub enum BundleOutcome {
    /// Jito's auction landed the bundle within the budget. `sigs` carries the
    /// signatures of every transaction in the bundle, in order.
    Landed {
        sigs: Vec<Signature>,
        slot: u64,
        tip_requested_lamports: u64,
    },
    /// Bundle missed the budget window; sequential fallback resubmitted the
    /// inner tx via tower and it confirmed.
    FellBackToSequential {
        sig: Signature,
        why: TimeoutReason,
        tip_requested_lamports: u64,
    },
    /// Bundle reached a terminal *failure* state (e.g., on-chain error, Jito
    /// rejection) before we could land or time out.
    Failed { reason: BundleError },
}

impl BundleHandle {
    /// Construct from a real `BundleBuilder::submit` flow. Visible to
    /// `crate::builder` only. `retry_state` is `Some` iff the configured
    /// fallback is `RetryAsBundle`; the builder constructs it from the
    /// base58-encoded payload it just submitted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_txs: Vec<VersionedTransaction>,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_requested_lamports: u64,
        sequential_fallback: Option<Arc<dyn SequentialFallback>>,
        cluster: Cluster,
        retry_state: Option<RetryState>,
        likelihood_ctx: Option<LikelihoodCtx>,
    ) -> Self {
        Self {
            bundle_id,
            submitted_at: Instant::now(),
            inner_txs,
            landing_target,
            fallback,
            client,
            tip_requested_lamports,
            sequential_fallback,
            cluster,
            retry_state,
            likelihood_ctx,
        }
    }

    /// Test-only constructor. Public so integration tests under `tests/` can
    /// instantiate a handle without going through `BundleBuilder::submit`.
    /// Accepts a single inner tx for backwards-compatible test ergonomics;
    /// internally wraps as `vec![inner_tx]`. Defaults `cluster` to
    /// [`Cluster::Devnet`] so existing tests keep compiling without touching
    /// every callsite; tests that care about the `network` metric label can
    /// use [`Self::test_handle_with_cluster`].
    pub fn test_handle(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_tx: VersionedTransaction,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_requested_lamports: u64,
        sequential_fallback: Option<Arc<dyn SequentialFallback>>,
    ) -> Self {
        Self::new(
            client,
            bundle_id,
            vec![inner_tx],
            landing_target,
            fallback,
            tip_requested_lamports,
            sequential_fallback,
            Cluster::Devnet,
            None,
            None,
        )
    }

    /// Test-only constructor variant that pins the cluster explicitly. Used by
    /// tests that exercise the `network` Prometheus label end-to-end.
    #[allow(clippy::too_many_arguments)]
    pub fn test_handle_with_cluster(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_tx: VersionedTransaction,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_requested_lamports: u64,
        sequential_fallback: Option<Arc<dyn SequentialFallback>>,
        cluster: Cluster,
    ) -> Self {
        Self::new(
            client,
            bundle_id,
            vec![inner_tx],
            landing_target,
            fallback,
            tip_requested_lamports,
            sequential_fallback,
            cluster,
            None,
            None,
        )
    }

    /// Test-only constructor for [`FallbackPolicy::RetryAsBundle`] tests.
    /// Pins the retry-state shape so tests can verify the retry loop
    /// actually re-submits the captured `txs_b58` payload.
    pub fn test_handle_with_retry(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_tx: VersionedTransaction,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_requested_lamports: u64,
        txs_b58: Vec<String>,
    ) -> Self {
        let max_attempts = match fallback {
            FallbackPolicy::RetryAsBundle { max_attempts } => max_attempts,
            _ => 0,
        };
        Self::new(
            client,
            bundle_id,
            vec![inner_tx],
            landing_target,
            fallback,
            tip_requested_lamports,
            None,
            Cluster::Devnet,
            Some(RetryState {
                txs_b58,
                attempts_used: 0,
                max_attempts,
            }),
            None,
        )
    }

    /// Test-only constructor for [`LandingTarget::Likelihood`] tests. Wires
    /// the [`LikelihoodCtx`] (tip strategy + bundler config + optional
    /// leader-schedule source) needed by `await_outcome`'s mid-flight
    /// estimate re-evaluation. The `tip_requested_lamports` reported on a
    /// terminal `Landed` is synthesized here (the tip tx isn't built by the
    /// test path) — set to `50_000` for parity with other test handles.
    #[allow(clippy::too_many_arguments)]
    pub fn test_handle_with_likelihood(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_tx: VersionedTransaction,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_strategy: crate::strategy::TipStrategy,
        bundler_config: crate::config::BundlerConfig,
    ) -> Self {
        let likelihood_ctx = LikelihoodCtx {
            tip_strategy,
            bundler_config,
            leader_schedule_source: None,
        };
        Self::new(
            client,
            bundle_id,
            vec![inner_tx],
            landing_target,
            fallback,
            50_000,
            None,
            Cluster::Devnet,
            None,
            Some(likelihood_ctx),
        )
    }

    /// Likelihood test constructor that additionally wires a
    /// [`crate::leader_schedule::LeaderScheduleSource`]. Used by failure-mode
    /// tests (Step 3d / Phase D) that exercise the leader-coverage-drop
    /// scenario — the source is consulted on every `evaluate_likelihood` tick
    /// inside [`Self::await_outcome`].
    #[allow(clippy::too_many_arguments)]
    pub fn test_handle_with_likelihood_and_source(
        client: Arc<JitoBundleClient>,
        bundle_id: String,
        inner_tx: VersionedTransaction,
        landing_target: LandingTarget,
        fallback: FallbackPolicy,
        tip_strategy: crate::strategy::TipStrategy,
        bundler_config: crate::config::BundlerConfig,
        leader_schedule_source: Option<Arc<dyn crate::leader_schedule::LeaderScheduleSource>>,
    ) -> Self {
        let likelihood_ctx = LikelihoodCtx {
            tip_strategy,
            bundler_config,
            leader_schedule_source,
        };
        Self::new(
            client,
            bundle_id,
            vec![inner_tx],
            landing_target,
            fallback,
            50_000,
            None,
            Cluster::Devnet,
            None,
            Some(likelihood_ctx),
        )
    }

    /// Bundle ID assigned by the Block Engine at `sendBundle` time.
    /// Useful for post-hoc diagnostic queries (`getBundleStatuses`).
    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    /// Block until the bundle reaches a terminal state (landed, errored, or
    /// timed out). On timeout the configured `FallbackPolicy` runs.
    ///
    /// Fires Prometheus metrics on every terminal branch:
    /// - **Landed**: `rome_jito_bundle_landed_total{network}`,
    ///   `rome_jito_bundle_landing_seconds{network}` (submit→landed wall-clock),
    ///   `rome_jito_bundle_tip_lamports{network}` (requested tip).
    /// - **Timeout (NeverFallback)**: `rome_jito_bundle_dropped_total{network,reason}`.
    /// - **Timeout (FallbackToSequential)**: `_dropped_total` + `_fell_back_total`.
    pub async fn await_outcome(mut self) -> Result<BundleOutcome, BundleError> {
        // `BySlots` / `ByDeadline` use the default 500ms cadence;
        // `Likelihood` honors its own `poll_ms` so operators can tune
        // re-evaluation cadence independently of `getBundleStatuses` polling.
        let poll_interval = match &self.landing_target {
            LandingTarget::Likelihood { poll_ms, .. } => Duration::from_millis(*poll_ms),
            _ => Duration::from_millis(500),
        };
        let network = metrics::network_label(&self.cluster);
        loop {
            // Pre-terminal budget check: timeout takes precedence over a
            // hypothetical late-arriving Landed at exactly this tick. This
            // matches the documented user expectation that a 5-slot budget
            // really does decide outcome at the 5-slot mark.
            if self.budget_exhausted() {
                // For RetryAsBundle, attempt a resubmit before declaring
                // timeout. If retry succeeds, the loop continues with a new
                // bundle_id + reset budget; otherwise fall through to the
                // terminal timeout handler.
                if self.try_retry_as_bundle().await? {
                    // Retry resubmitted; reset poll cadence by continuing.
                    continue;
                }
                return self.handle_timeout().await;
            }

            // Poll Jito.
            let statuses = self
                .client
                .get_bundle_statuses(std::slice::from_ref(&self.bundle_id))
                .await?;
            if let Some(Some(status)) = statuses.into_iter().next() {
                if status.is_landed() {
                    let sigs: Vec<Signature> = status
                        .transactions
                        .iter()
                        .filter_map(|s| Signature::from_str(s).ok())
                        .collect();
                    // is_landed() guarantees slot.is_some(); unwrap_or(0) is
                    // a defensive belt-and-braces in case of upstream drift.
                    let landed_slot = status.slot.unwrap_or(0);
                    let elapsed_ms = self.submitted_at.elapsed().as_secs_f64() * 1000.0;
                    metrics::landed(network);
                    metrics::record_latency_ms(network, elapsed_ms);
                    metrics::record_tip(network, self.tip_requested_lamports);
                    return Ok(BundleOutcome::Landed {
                        sigs,
                        slot: landed_slot,
                        tip_requested_lamports: self.tip_requested_lamports,
                    });
                }
                if !status.err_is_ok() {
                    // Terminal failure: bundle finalized but on-chain err.
                    // Report a Failed outcome rather than retrying. Jito's
                    // `err` JSON value is opaque; surface it as a string.
                    // Counted as a "dropped" bundle with reason "rejected" —
                    // gives operators a visible signal distinct from timeout drops.
                    metrics::dropped(network, "rejected");
                    return Err(BundleError::Rejected(format!(
                        "on-chain bundle error: {}",
                        status.err
                    )));
                }
                // Otherwise the bundle is `Pending` (received by the Block
                // Engine, not yet landed): fall through to the inflight
                // probe below, then Likelihood re-evaluation (if configured),
                // then sleep and re-poll.
            }

            // `getBundleStatuses` is the FINALIZED view; the Block Engine
            // surfaces terminal Failed/Invalid in its in-flight tracker
            // 5-30 s before that state would reflect in the finalized view.
            // Probe `getInflightBundleStatuses` to short-circuit Failed
            // bundles into an explicit `Rejected` outcome rather than
            // letting the budget run out and surfacing a misleading
            // `Timeout(Slots)`. Soft-fail on probe errors — the inflight
            // probe is an optimization, not a correctness contract.
            match self
                .client
                .get_inflight_bundle_statuses(std::slice::from_ref(&self.bundle_id))
                .await
            {
                Ok(inflight) => {
                    if let Some(Some(s)) = inflight.into_iter().next() {
                        if s.is_failed() {
                            metrics::dropped(network, "rejected");
                            return Err(BundleError::Rejected(format!(
                                "inflight bundle status: {}",
                                s.status
                            )));
                        }
                        // Other states (Pending, Landed, Invalid) are not
                        // terminal failures: Pending continues polling;
                        // Landed will be picked up by the next
                        // getBundleStatuses tick; Invalid is the documented
                        // transient state Jito reports during initial
                        // ingestion — letting the loop continue lets it
                        // resolve to Pending → Landed (verified 2026-05-11
                        // on a testnet Rome chain).
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        bundle_id = %self.bundle_id,
                        error = %e,
                        "getInflightBundleStatuses probe failed; continuing polling",
                    );
                }
            }

            // `LandingTarget::Likelihood` mid-flight check. Re-evaluate the
            // landing estimate against the current tip-floor snapshot; if
            // probability has dropped below `min_pct`, declare timeout
            // immediately. This is the variant's whole point — opportunistic
            // bundles that should give up if odds tank (tip floor moves up,
            // leader coverage drops). When the snapshot isn't yet available
            // (poller hasn't ticked), `evaluate_likelihood` returns Ok(None)
            // and the loop continues without firing a false timeout.
            if let LandingTarget::Likelihood { min_pct, .. } = self.landing_target {
                if let Some(probability) = self.evaluate_likelihood().await? {
                    if probability * 100.0 < min_pct as f32 {
                        metrics::dropped(network, "likelihood");
                        return Err(BundleError::Timeout(TimeoutReason::Likelihood));
                    }
                }
            }

            // Status was None (still pending) or empty array (Jito returning
            // "unknown bundle id" — same shape as pending in practice). Sleep
            // and re-poll.
            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Compute a fresh landing-probability estimate against the current
    /// tip-floor snapshot. Returns `Ok(None)` when no snapshot is yet
    /// cached (the tip-floor poller hasn't ticked) — callers treat this
    /// as "no signal yet" rather than "probability is zero" so a quiet
    /// startup window doesn't trip a false `Likelihood` timeout.
    ///
    /// Mirrors `BundleBuilder::estimate_landing` but reads the seeded
    /// `LikelihoodCtx` instead of the builder's fields, so it can run
    /// from inside `await_outcome` after submission.
    async fn evaluate_likelihood(&self) -> Result<Option<f32>, BundleError> {
        let ctx = match self.likelihood_ctx.as_ref() {
            Some(c) => c,
            None => return Ok(None),
        };
        let snapshot = match self.client.current_tip_floor().await {
            Some(s) => s,
            None => return Ok(None),
        };
        let next_slot_count: u32 = match &self.landing_target {
            LandingTarget::Likelihood { .. } => 5,
            LandingTarget::BySlots { slots } => *slots,
            LandingTarget::ByDeadline { .. } => 5,
        };
        let leader_coverage_pct = match &ctx.leader_schedule_source {
            Some(src) => match src.jito_coverage_pct(next_slot_count).await {
                Ok(pct) => pct.clamp(0.0, 1.0),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "LeaderScheduleSource error during Likelihood re-eval, \
                         falling back to 1.0"
                    );
                    1.0_f32
                }
            },
            None => 1.0_f32,
        };
        let network = metrics::network_label(&ctx.bundler_config.cluster);
        let (landed, submitted) = metrics::read_landed_submitted(network);
        let recent_landed_n = landed.min(u32::MAX as u64) as u32;
        let recent_attempted_n = submitted.min(u32::MAX as u64) as u32;
        let est = crate::estimate::estimate(
            &ctx.tip_strategy,
            &snapshot,
            &ctx.bundler_config,
            leader_coverage_pct,
            recent_landed_n,
            recent_attempted_n,
        );
        Ok(Some(est.probability))
    }

    /// On budget exhaustion under `FallbackPolicy::RetryAsBundle`, try
    /// resubmitting the original `txs_b58` payload as a new bundle. Returns
    /// `Ok(true)` if a retry was issued (caller should continue the polling
    /// loop with the new `bundle_id`), `Ok(false)` if no retry is available
    /// (either policy isn't `RetryAsBundle`, or `attempts_used` reached
    /// `max_attempts`).
    ///
    /// The retry counts as a fresh `submitted` metric event so operators
    /// can distinguish retried bundles from initial submissions in
    /// dashboards (each retry adds 1 to `rome_jito_bundle_submitted_total`).
    /// `dropped` is also fired for the original bundle's timeout to keep
    /// the dropped/landed/fell-back counters consistent across retries.
    async fn try_retry_as_bundle(&mut self) -> Result<bool, BundleError> {
        let max_attempts = match self.fallback {
            FallbackPolicy::RetryAsBundle { max_attempts } => max_attempts,
            _ => return Ok(false),
        };
        // Take ownership of retry_state so we can mutate it in-place
        // without holding two refs.
        let state = match self.retry_state.as_mut() {
            Some(s) => s,
            None => return Ok(false),
        };
        if state.attempts_used >= max_attempts {
            return Ok(false);
        }
        let network = metrics::network_label(&self.cluster);
        // Account for this attempt's drop before re-submitting.
        let why = match self.landing_target {
            LandingTarget::BySlots { .. } => "slots",
            LandingTarget::ByDeadline { .. } => "deadline",
            LandingTarget::Likelihood { .. } => "likelihood",
        };
        metrics::dropped(network, why);

        let new_bundle_id = self.client.send_bundle(state.txs_b58.clone()).await?;
        metrics::submitted(network);
        state.attempts_used = state.attempts_used.saturating_add(1);
        tracing::info!(
            old_bundle_id = %self.bundle_id,
            new_bundle_id = %new_bundle_id,
            attempts_used = state.attempts_used,
            max_attempts = max_attempts,
            "RetryAsBundle: resubmitted bundle after timeout"
        );
        self.bundle_id = new_bundle_id;
        self.submitted_at = Instant::now();
        Ok(true)
    }

    fn budget_exhausted(&self) -> bool {
        match &self.landing_target {
            LandingTarget::BySlots { slots } => {
                // 1 slot = 400ms wall-clock approximation. Conservative;
                // actual slot durations vary slot-to-slot but average ~400ms.
                self.submitted_at.elapsed()
                    >= Duration::from_millis((*slots as u64).saturating_mul(400))
            }
            LandingTarget::ByDeadline { deadline_unix_secs } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                now >= *deadline_unix_secs
            }
            // Likelihood is re-evaluation-driven: the polling loop in
            // `await_outcome` decides timeout from probability, not from a
            // wall-clock budget. Always return false here; the inline
            // `evaluate_likelihood` check in the loop body short-circuits
            // when probability falls below `min_pct`.
            LandingTarget::Likelihood { .. } => false,
        }
    }

    async fn handle_timeout(self) -> Result<BundleOutcome, BundleError> {
        let why = match self.landing_target {
            LandingTarget::BySlots { .. } => TimeoutReason::Slots,
            LandingTarget::ByDeadline { .. } => TimeoutReason::Deadline,
            // Likelihood timeouts are emitted directly from the polling
            // loop in `await_outcome`; if `handle_timeout` is reached with
            // a Likelihood target it means `try_retry_as_bundle` exhausted
            // its retries on a Likelihood-shaped budget. Surface the
            // matching `TimeoutReason::Likelihood` for parity.
            LandingTarget::Likelihood { .. } => TimeoutReason::Likelihood,
        };
        let network = metrics::network_label(&self.cluster);
        // Every timeout-path exit is a "dropped" bundle from the bundler's POV;
        // a fallback resubmit is a separate event that gets its own counter.
        metrics::dropped(network, timeout_reason_label(&why));
        match self.fallback {
            FallbackPolicy::NeverFallback => Err(BundleError::Timeout(why)),
            FallbackPolicy::FallbackToSequential => {
                let tower = self.sequential_fallback.ok_or_else(|| {
                    BundleError::Config(
                        "FallbackToSequential requested but no SequentialFallback wired"
                            .to_string(),
                    )
                })?;
                // Builder construction now rejects multi-tx + FallbackToSequential,
                // so by the time we reach handle_timeout, inner_txs.len() == 1
                // is the only valid case for this branch. Asserting it as an
                // invariant rather than silently falling back protects future
                // refactors from re-introducing the unsafe path.
                assert!(
                    self.inner_txs.len() == 1,
                    "FallbackToSequential reached with multi-tx bundle; \
                     builder should have rejected this at construction"
                );
                let inner = self
                    .inner_txs
                    .into_iter()
                    .next()
                    .expect("inner_txs non-empty by construction");
                let sig = tower.submit(inner).await?;
                metrics::fell_back(network);
                Ok(BundleOutcome::FellBackToSequential {
                    sig,
                    why,
                    tip_requested_lamports: self.tip_requested_lamports,
                })
            }
            FallbackPolicy::RetryAsBundle { max_attempts: _ } => {
                // Retry attempts are issued from `await_outcome`'s loop via
                // [`Self::try_retry_as_bundle`]. By the time `handle_timeout`
                // is reached, retries are exhausted (or no retry-state was
                // wired — a misconfiguration we surface as Timeout for
                // observable parity with `NeverFallback`).
                //
                // The `dropped(slots/deadline)` metric for THIS terminal
                // attempt was already fired at the top of `handle_timeout`;
                // total dropped count = max_attempts + 1 (initial + retries).
                Err(BundleError::Timeout(why))
            }
        }
    }
}

/// Stable Prometheus label for a [`TimeoutReason`]. Used as the `reason`
/// label on `rome_jito_bundle_dropped_total{reason}`.
fn timeout_reason_label(r: &TimeoutReason) -> &'static str {
    match r {
        TimeoutReason::Slots => "slots",
        TimeoutReason::Deadline => "deadline",
        TimeoutReason::Likelihood => "likelihood",
    }
}
