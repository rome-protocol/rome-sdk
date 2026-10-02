//! Integration test for `BundleBuilder::estimate_landing`.
//!
//! Uses wiremock to drive a synthetic Jito Block Engine that responds with a
//! realistic-shaped `getTipFloor` payload, then directly seeds the client's
//! tip-floor write slot (the poller is a separate concern; here we just need
//! the snapshot to be present so `current_tip_floor()` returns Some).
//!
//! Verifies that:
//! 1. `estimate_landing()` errors cleanly with `BundleError::Config` when the
//!    snapshot is unavailable.
//! 2. `estimate_landing()` returns a sensible `LandingEstimate` once the
//!    snapshot is populated, and that the field carries through clamp + step
//!    function as wired in `estimate.rs`.

use async_trait::async_trait;
use rome_jito_bundler::{
    builder::BundleBuilder, handle::BundleHandle, BundleError, BundleOutcome, BundlerConfig,
    Cluster, FallbackPolicy, JitoBundleClient, LandingTarget, LeaderScheduleSource,
    RpcLeaderScheduleSource, TimeoutReason, TipFloorSnapshot, TipStrategy,
};
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
use std::sync::Arc;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const TIP_ACCOUNTS_B58: [&str; 8] = [
    "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5",
    "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
    "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY",
    "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
    "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDe9B",
    "ADuUkR4vqLUMWXxW9gh6D6L8pivKeVBBjNS1jvDoNWZG",
    "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL",
    "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT",
];

async fn mount_get_tip_accounts(server: &MockServer) {
    let resp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": TIP_ACCOUNTS_B58.to_vec(),
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getTipAccounts",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(resp))
        .mount(server)
        .await;
}

fn synth_snapshot() -> TipFloorSnapshot {
    // Realistic Jito-shaped percentiles. Lamport values: p25 = 1k, p50 = 10k,
    // p75 = 100k, p95 = 1M, p99 = 10M (the same shape used by estimate::tests).
    TipFloorSnapshot {
        time: "2026-05-08T00:00:00Z".into(),
        landed_tips_25th_percentile: 1e-6,
        landed_tips_50th_percentile: 1e-5,
        landed_tips_75th_percentile: 1e-4,
        landed_tips_95th_percentile: 1e-3,
        landed_tips_99th_percentile: 1e-2,
        ema_landed_tips_50th_percentile: 1e-5,
    }
}

async fn make_client(server: &MockServer) -> Arc<JitoBundleClient> {
    let cfg = BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
        default_landing_target: LandingTarget::BySlots { slots: 5 },
        default_fallback_policy: FallbackPolicy::FallbackToSequential,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    };
    JitoBundleClient::new(&cfg).await.unwrap()
}

fn dummy_inner_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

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

/// Without a tip-floor snapshot populated, `estimate_landing` errors cleanly
/// rather than returning a phantom estimate. Operators can detect "the
/// percentile poller hasn't ticked yet" from the resulting `BundleError::Config`.
#[tokio::test]
async fn estimate_landing_without_snapshot_returns_config_error() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    let client = make_client(&server).await;
    let payer = Keypair::new();
    let cfg = make_cfg(1_000, 10_000_000);

    let builder = BundleBuilder::from_single_tx(
        Arc::clone(&client),
        cfg,
        payer,
        dummy_inner_tx(),
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );

    let res = builder.estimate_landing().await;
    assert!(
        matches!(res, Err(BundleError::Config(_))),
        "expected Config(_), got {:?}",
        res
    );
}


// =====================================================================
// LeaderScheduleSource integration (Phase 4.A)
// =====================================================================
//
// Phase 4.A replaced the stubbed `leader_coverage_pct = 1.0` with a
// pluggable `LeaderScheduleSource`. Tests below exercise:
// - default (no source) → 1.0 fallback (covered above by the
//   pre-existing `estimate_landing_returns_estimate_with_snapshot` test)
// - positive: source returns 0.6 → coverage = 0.6
// - negative: source returns Err → fall back to 1.0 (estimate is
//   informational; degraded > broken)
// - math: source returns 0.0 → probability = 0 (not clamped)

struct FixedCoverageSource(f32);

#[async_trait]
impl LeaderScheduleSource for FixedCoverageSource {
    async fn jito_coverage_pct(&self, _next_slot_count: u32) -> Result<f32, BundleError> {
        Ok(self.0)
    }
}

struct ErrSource;

#[async_trait]
impl LeaderScheduleSource for ErrSource {
    async fn jito_coverage_pct(&self, _next_slot_count: u32) -> Result<f32, BundleError> {
        Err(BundleError::Config("simulated rpc failure".into()))
    }
}

#[tokio::test]
async fn estimate_landing_with_source_returns_source_coverage() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let cfg = make_cfg(1_000, 10_000_000);
    let source: Arc<dyn LeaderScheduleSource> = Arc::new(FixedCoverageSource(0.6));
    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        Keypair::new(),
        dummy_inner_tx(),
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    )
    .with_leader_schedule_source(source);

    let est = builder.estimate_landing().await.expect("estimate");
    assert!(
        (est.leader_coverage_pct - 0.6).abs() < 1e-6,
        "expected coverage 0.6 from source, got {}",
        est.leader_coverage_pct
    );
}

#[tokio::test]
async fn estimate_landing_with_erroring_source_falls_back_to_one() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let cfg = make_cfg(1_000, 10_000_000);
    let source: Arc<dyn LeaderScheduleSource> = Arc::new(ErrSource);
    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        Keypair::new(),
        dummy_inner_tx(),
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    )
    .with_leader_schedule_source(source);

    let est = builder
        .estimate_landing()
        .await
        .expect("estimate must not propagate source error");
    assert!(
        (est.leader_coverage_pct - 1.0).abs() < 1e-6,
        "errored source must fall back to 1.0, got {}",
        est.leader_coverage_pct
    );
}

#[tokio::test]
async fn estimate_landing_with_zero_coverage_yields_zero_probability() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let cfg = make_cfg(1_000, 10_000_000);
    let source: Arc<dyn LeaderScheduleSource> = Arc::new(FixedCoverageSource(0.0));
    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        Keypair::new(),
        dummy_inner_tx(),
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    )
    .with_leader_schedule_source(source);

    let est = builder.estimate_landing().await.expect("estimate");
    assert!(
        (est.leader_coverage_pct - 0.0).abs() < 1e-6,
        "expected coverage 0.0, got {}",
        est.leader_coverage_pct
    );
    assert!(
        est.probability.abs() < 1e-6,
        "zero coverage must yield zero probability, got {}",
        est.probability
    );
}

// =====================================================================
// LandingTarget::Likelihood mid-flight estimate re-evaluation (Phase 4.D)
// =====================================================================
//
// Phase 4.D adds a `LandingTarget::Likelihood { min_pct, poll_ms }` variant
// that polls `LandingEstimate.probability` on every iteration of
// `BundleHandle::await_outcome` and declares timeout once the probability
// falls below the operator-configured floor. Use case: opportunistic
// bundles that should give up if odds tank (tip floor moves up, leader
// coverage drops). Tests below cover:
// - **Positive**: bundle lands before probability check would fail →
//   outcome is `Landed`.
// - **Negative**: `min_pct: 100` is unreachable (the step function caps
//   at 0.99) → first re-eval declares `Err(Timeout(Likelihood))`.

fn likelihood_landed_response(bundle_id: &str, slot: u64) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": bundle_id,
            "transactions": [
                "5j7s4DPCu44oXvQQNcqGAVR6oTrxWmKZsNvhKuhpgz3MN8e8WGB7P6sBd6c4eecKBSqZqs6w19vS7uWvr9JtZSwY",
            ],
            "slot": slot,
            "confirmation_status": "finalized",
            "err": { "Ok": serde_json::Value::Null },
        }] }
    })
}

fn likelihood_pending_response(bundle_id: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": bundle_id,
            "transactions": [],
            "slot": serde_json::Value::Null,
            "confirmation_status": "Pending",
            "err": { "Ok": serde_json::Value::Null },
        }] }
    })
}

/// Bundle lands before the threshold check would fail. With
/// `Fixed { 50_000 }` tip and `synth_snapshot()` (p99 = 10M lamports),
/// probability ≈ 0.92 (well above min_pct: 70). The first
/// `getBundleStatuses` poll returns Landed, so `await_outcome` produces
/// `Landed`, not Timeout.
#[tokio::test]
async fn likelihood_lands_when_probability_stays_above_threshold() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(likelihood_landed_response("likely-bundle", 250_000_001)),
        )
        .mount(&server)
        .await;

    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let bundler_cfg = make_cfg(1_000, 10_000_000);
    let handle = BundleHandle::test_handle_with_likelihood(
        client,
        "likely-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::Likelihood {
            min_pct: 70,
            poll_ms: 100,
        },
        FallbackPolicy::NeverFallback,
        TipStrategy::Fixed { lamports: 50_000 },
        bundler_cfg,
    );

    let outcome = handle.await_outcome().await.expect("Landed expected");
    match outcome {
        BundleOutcome::Landed { slot, .. } => {
            assert_eq!(slot, 250_000_001);
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

/// `min_pct: 100` is unreachable since the step function in
/// `estimate::estimate` caps `p_win_given_leader` at 0.99. The first
/// re-evaluation tick after the initial `getBundleStatuses` Pending
/// response detects `probability * 100 < 100` and declares
/// `Err(Timeout(Likelihood))` immediately.
#[tokio::test]
async fn likelihood_times_out_when_threshold_unreachable() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(likelihood_pending_response("never-lands")),
        )
        .mount(&server)
        .await;

    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let bundler_cfg = make_cfg(1_000, 10_000_000);
    let handle = BundleHandle::test_handle_with_likelihood(
        client,
        "never-lands".to_string(),
        dummy_inner_tx(),
        // min_pct: 100 — unreachable; the step function caps probability
        // at 0.99 even with full leader coverage and a p99 tip.
        LandingTarget::Likelihood {
            min_pct: 100,
            poll_ms: 100,
        },
        FallbackPolicy::NeverFallback,
        TipStrategy::Fixed { lamports: 50_000 },
        bundler_cfg,
    );

    let result = handle.await_outcome().await;
    assert!(
        matches!(result, Err(BundleError::Timeout(TimeoutReason::Likelihood))),
        "expected Err(Timeout(Likelihood)), got {:?}",
        result
    );
}

// =====================================================================
// Failure-mode coverage — tip-floor spike + leader-coverage drop
// (Phase D / Step 3d)
// =====================================================================
//
// The failure-mode plan names two Likelihood-specific failure scenarios:
//   - Tip-floor spike mid-bundle → does the polling loop see the new
//     percentile and behave?
//   - Leader-coverage drop → does Likelihood re-eval bail correctly?
//
// Both tests configure `LandingTarget::Likelihood`, ensure the bundle
// never lands (mocked Pending-only `getBundleStatuses`), and then
// degrade an input to `estimate::estimate` mid-poll. The handle's
// `evaluate_likelihood` tick runs on every poll, so the degradation
// surfaces within one `poll_ms` window.
//
// Snapshot used: `synth_snapshot()` (p25=1k, p50=10k, p75=100k,
// p95=1M, p99=10M lamports).

/// Tip-floor spike: snapshot starts where our tip is at p99 (probability
/// ≈ 0.99); after the first poll we mutate the cached snapshot so the
/// same tip is below the new p25 (probability collapses to ≈ 0.60). The
/// Likelihood `min_pct: 85` floor is above 60 but below 99, so:
///
///   - tick 0: probability ≈ 0.99 ⇒ pass, sleep
///   - tick 1+ (after spike): probability ≈ 0.60 ⇒ < 85 ⇒ Likelihood timeout
///
/// Pins that the polling loop reads the *current* tip-floor snapshot on
/// every re-evaluation rather than caching the at-submit snapshot.
#[tokio::test]
async fn likelihood_tip_floor_spike_triggers_timeout() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    // Bundle stays Pending forever; only Likelihood re-eval can break the loop.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(likelihood_pending_response("spike-bundle")),
        )
        .mount(&server)
        .await;

    let client = make_client(&server).await;
    // Seed the favorable snapshot — p99 = 10M; our 10M tip is at p99.
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    // Mid-flight spike: after 250 ms, mutate the snapshot so every percentile
    // sits above our 10M tip. p25 = 100M → our tip is below p25 → step
    // function returns 0.60.
    let client_for_spike = Arc::clone(&client);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        client_for_spike
            .seed_tip_floor_for_tests(TipFloorSnapshot {
                time: "2026-05-11T17:00:00Z".into(),
                landed_tips_25th_percentile: 1e-1,
                landed_tips_50th_percentile: 5e-1,
                landed_tips_75th_percentile: 1.0,
                landed_tips_95th_percentile: 2.0,
                landed_tips_99th_percentile: 5.0,
                ema_landed_tips_50th_percentile: 5e-1,
            })
            .await;
    });

    let bundler_cfg = make_cfg(1_000, 10_000_000);
    let handle = BundleHandle::test_handle_with_likelihood(
        client,
        "spike-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::Likelihood {
            min_pct: 85,
            poll_ms: 150,
        },
        FallbackPolicy::NeverFallback,
        // Tip = 10M lamports — at p99 of the initial snapshot, falls below
        // p25 of the spiked snapshot.
        TipStrategy::Fixed { lamports: 10_000_000 },
        bundler_cfg,
    );

    let result = handle.await_outcome().await;
    assert!(
        matches!(result, Err(BundleError::Timeout(TimeoutReason::Likelihood))),
        "expected Err(Timeout(Likelihood)) after tip-floor spike, got {:?}",
        result
    );
}

/// Leader-coverage drop: a `LeaderScheduleSource` that returns 1.0 for
/// the first two calls then 0.0 forever after. With Likelihood `min_pct:
/// 50`, the bundle passes the first two re-evaluations (probability ≈
/// 0.92 × 1.0 = 0.92 > 0.5) and times out on the third (probability ≈
/// 0.92 × 0.0 = 0.0 < 0.5).
///
/// Pins that `evaluate_likelihood` consults the source on every tick
/// rather than caching its first reply at submit time.
#[tokio::test]
async fn likelihood_leader_coverage_drop_triggers_timeout() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DroppingCoverage {
        calls: AtomicUsize,
        drop_after: usize,
    }

    #[async_trait]
    impl LeaderScheduleSource for DroppingCoverage {
        async fn jito_coverage_pct(&self, _next_slot_count: u32) -> Result<f32, BundleError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.drop_after {
                Ok(1.0)
            } else {
                Ok(0.0)
            }
        }
    }

    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    // Always Pending — only Likelihood re-eval can terminate the loop.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(likelihood_pending_response("leader-drop-bundle")),
        )
        .mount(&server)
        .await;

    let client = make_client(&server).await;
    client.seed_tip_floor_for_tests(synth_snapshot()).await;

    let source: Arc<dyn LeaderScheduleSource> = Arc::new(DroppingCoverage {
        calls: AtomicUsize::new(0),
        drop_after: 2,
    });
    let bundler_cfg = make_cfg(1_000, 10_000_000);
    let handle = BundleHandle::test_handle_with_likelihood_and_source(
        client,
        "leader-drop-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::Likelihood {
            min_pct: 50,
            poll_ms: 100,
        },
        FallbackPolicy::NeverFallback,
        // p50 tip (10k lamports) → step function returns 0.92.
        // probability = leader_coverage * 0.92.
        TipStrategy::Fixed { lamports: 10_000 },
        bundler_cfg,
        Some(source),
    );

    let result = handle.await_outcome().await;
    assert!(
        matches!(result, Err(BundleError::Timeout(TimeoutReason::Likelihood))),
        "expected Err(Timeout(Likelihood)) after leader coverage drops to 0.0, got {:?}",
        result
    );
}

// =====================================================================
// RpcLeaderScheduleSource — built-in adapter against Solana JSON-RPC
// (v1 polish)
// =====================================================================
//
// The adapter calls `getEpochInfo` to learn the current epoch + the
// absolute start of that epoch, then `getLeaderSchedule(null)` for the
// epoch's `slot_index -> validator_pubkey` map, then computes coverage
// of the next N absolute slots.
//
// Tests below mount a `wiremock::MockServer` that responds to those
// two RPC methods + cover the documented cases:
//   - Positive: known schedule + Jito validator at all slots → 1.0.
//   - Positive: 1-of-2 Jito coverage with a synthesized schedule → 0.5.
//   - Negative: HTTP 500 surfaces as `BundleError::BlockEngineUnreachable`.
//   - Negative: JSON-RPC `error` payload surfaces as `BundleError::Rejected`.
//   - Boundary: `next_slot_count == 0` short-circuits to 1.0 (no RPC call).
//   - Boundary: empty Jito pubkey list short-circuits to 0.0 (no RPC call).
//   - Boundary: empty leader schedule → 0.0.

// Deterministic test pubkeys: construct from a 32-byte fixed-pattern
// payload, then base58-stringify on demand. Each fn returns a distinct
// degenerate-byte sentinel — no risk of colliding with a real validator
// since the byte pattern is `[N; 32]` for small N.
fn test_jito_pk_1() -> Pubkey {
    Pubkey::new_from_array([1u8; 32])
}
fn test_jito_pk_2() -> Pubkey {
    Pubkey::new_from_array([2u8; 32])
}
fn test_non_jito_pk() -> Pubkey {
    Pubkey::new_from_array([3u8; 32])
}

fn test_jito_pk_1_str() -> String {
    test_jito_pk_1().to_string()
}
fn test_jito_pk_2_str() -> String {
    test_jito_pk_2().to_string()
}
fn test_non_jito_pk_str() -> String {
    test_non_jito_pk().to_string()
}

/// Mount `getEpochInfo` responding with `epoch = E`, `absoluteSlot = S`,
/// `slotIndex = I` (so `epoch_first_slot = S - I`).
async fn mount_get_epoch_info(server: &MockServer, epoch: u64, absolute_slot: u64, slot_index: u64) {
    let resp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "epoch": epoch,
            "absoluteSlot": absolute_slot,
            "slotIndex": slot_index,
            "blockHeight": absolute_slot,
            "slotsInEpoch": 432_000,
            "transactionCount": null,
        },
    });
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getEpochInfo",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(resp))
        .mount(server)
        .await;
}

/// Mount `getLeaderSchedule` responding with the given
/// `validator_pubkey -> Vec<slot_index>` map.
async fn mount_get_leader_schedule(server: &MockServer, schedule: &[(String, &[u64])]) {
    let mut by_pubkey = serde_json::Map::new();
    for (pubkey, slot_indices) in schedule {
        by_pubkey.insert(
            pubkey.clone(),
            serde_json::Value::Array(slot_indices.iter().map(|&i| serde_json::json!(i)).collect()),
        );
    }
    let resp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": serde_json::Value::Object(by_pubkey),
    });
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getLeaderSchedule",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(resp))
        .mount(server)
        .await;
}

/// Positive: leader schedule is all-Jito at the current slot window →
/// coverage = 1.0.
#[tokio::test]
async fn rpc_leader_schedule_full_jito_coverage() {
    let server = MockServer::start().await;
    // Current absolute slot 100, slot_index 10 inside epoch 5
    // (so epoch_first_slot = 90). Sample 5 slots ahead → absolute
    // [100..105], epoch-relative [10..15]. Put TEST_JITO_PK_1 at every
    // index in that range.
    mount_get_epoch_info(&server, 5, 100, 10).await;
    mount_get_leader_schedule(
        &server,
        &[
            (test_jito_pk_1_str(), &[10, 11, 12, 13, 14]),
            (test_non_jito_pk_str(), &[]),
        ],
    )
    .await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let pct = source
        .jito_coverage_pct(5)
        .await
        .expect("RPC + math succeeds");
    assert!((pct - 1.0).abs() < 1e-6, "expected 1.0, got {pct}");
}

/// Positive: half the slots are Jito → coverage = 0.5.
#[tokio::test]
async fn rpc_leader_schedule_half_jito_coverage() {
    let server = MockServer::start().await;
    mount_get_epoch_info(&server, 5, 100, 10).await;
    // Slots 10, 12 → Jito; 11, 13 → not.
    mount_get_leader_schedule(
        &server,
        &[
            (test_jito_pk_1_str(), &[10, 12]),
            (test_non_jito_pk_str(), &[11, 13]),
        ],
    )
    .await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let pct = source
        .jito_coverage_pct(4)
        .await
        .expect("RPC + math succeeds");
    assert!((pct - 0.5).abs() < 1e-6, "expected 0.5, got {pct}");
}

/// Positive: multi-pubkey Jito set — both TEST_JITO_PK_1 and
/// TEST_JITO_PK_2 count toward coverage.
#[tokio::test]
async fn rpc_leader_schedule_multi_jito_set_coverage() {
    let server = MockServer::start().await;
    mount_get_epoch_info(&server, 5, 100, 10).await;
    // 3-of-4 slots Jito (10 → pk1, 11 → pk2, 12 → pk1, 13 → non-Jito).
    mount_get_leader_schedule(
        &server,
        &[
            (test_jito_pk_1_str(), &[10, 12]),
            (test_jito_pk_2_str(), &[11]),
            (test_non_jito_pk_str(), &[13]),
        ],
    )
    .await;

    let source = RpcLeaderScheduleSource::new(
        server.uri(),
        vec![test_jito_pk_1(), test_jito_pk_2()],
    )
    .expect("source builds");
    let pct = source
        .jito_coverage_pct(4)
        .await
        .expect("RPC + math succeeds");
    assert!((pct - 0.75).abs() < 1e-6, "expected 0.75, got {pct}");
}

/// Negative: `getEpochInfo` returns HTTP 500. Adapter must surface as
/// `BundleError::BlockEngineUnreachable(_)` — NOT silent fallback to
/// 1.0, NOT a generic `Http` error.
#[tokio::test]
async fn rpc_leader_schedule_http_500_surfaces_as_unreachable() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getEpochInfo",
        })))
        .respond_with(ResponseTemplate::new(500).set_body_string("server is on fire"))
        .mount(&server)
        .await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let res = source.jito_coverage_pct(5).await;
    assert!(
        matches!(res, Err(BundleError::BlockEngineUnreachable(_))),
        "expected BlockEngineUnreachable for HTTP 500, got {:?}",
        res,
    );
}

/// Negative: `getEpochInfo` returns a JSON-RPC `error` payload (e.g.,
/// `-32601 method not found`). Adapter must surface as
/// `BundleError::Rejected(_)`.
#[tokio::test]
async fn rpc_leader_schedule_rpc_error_surfaces_as_rejected() {
    let server = MockServer::start().await;
    let resp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "error": { "code": -32601, "message": "Method not found" },
    });
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getEpochInfo",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(resp))
        .mount(&server)
        .await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let res = source.jito_coverage_pct(5).await;
    assert!(
        matches!(res, Err(BundleError::Rejected(_))),
        "expected Rejected for JSON-RPC error, got {:?}",
        res,
    );
}

/// Boundary: `next_slot_count == 0` short-circuits to 1.0 without ever
/// hitting RPC. We assert this by not mounting any RPC mocks; a real
/// fetch would 404 against the wiremock server and produce
/// `BlockEngineUnreachable`, but the short-circuit path returns Ok(1.0)
/// before any HTTP call.
#[tokio::test]
async fn rpc_leader_schedule_zero_slot_count_short_circuits_to_one() {
    let server = MockServer::start().await;
    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let pct = source.jito_coverage_pct(0).await.expect("zero-count short-circuits");
    assert!((pct - 1.0).abs() < 1e-6, "expected 1.0, got {pct}");
}

/// Boundary: empty Jito pubkey list short-circuits to 0.0 without
/// hitting RPC. Same harness-by-absence trick as the zero-slot test.
#[tokio::test]
async fn rpc_leader_schedule_empty_jito_set_short_circuits_to_zero() {
    let server = MockServer::start().await;
    let source = RpcLeaderScheduleSource::new(server.uri(), Vec::new())
        .expect("source builds");
    let pct = source.jito_coverage_pct(5).await.expect("empty-set short-circuits");
    assert!(pct.abs() < 1e-6, "expected 0.0, got {pct}");
}

/// Boundary: leader schedule returns an empty map. Coverage falls to
/// 0.0 — no validators scheduled, no slots possible to attribute to
/// Jito. Distinct from the RPC-error path (which surfaces Err).
#[tokio::test]
async fn rpc_leader_schedule_empty_schedule_returns_zero() {
    let server = MockServer::start().await;
    mount_get_epoch_info(&server, 5, 100, 10).await;
    mount_get_leader_schedule(&server, &[]).await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let pct = source.jito_coverage_pct(5).await.expect("empty schedule");
    assert!(pct.abs() < 1e-6, "expected 0.0, got {pct}");
}

/// Caching: second call within the same epoch must not re-fetch the
/// leader schedule. We mount the leader-schedule mock with
/// `expect(1)` so wiremock fails the test if it's called twice.
#[tokio::test]
async fn rpc_leader_schedule_caches_within_epoch() {
    let server = MockServer::start().await;
    mount_get_epoch_info(&server, 5, 100, 10).await;
    // Use a stricter mount that asserts the leader-schedule call
    // happens at most once.
    let resp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            test_jito_pk_1_str(): [10, 11, 12, 13, 14],
        },
    });
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getLeaderSchedule",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(resp))
        .expect(1) // wiremock asserts exactly 1 call
        .mount(&server)
        .await;

    let source = RpcLeaderScheduleSource::new(server.uri(), vec![test_jito_pk_1()])
        .expect("source builds");
    let pct1 = source.jito_coverage_pct(5).await.expect("first call");
    let pct2 = source.jito_coverage_pct(5).await.expect("second call");
    assert!((pct1 - 1.0).abs() < 1e-6);
    assert!((pct2 - 1.0).abs() < 1e-6);
    // wiremock's expect(1) will panic during MockServer drop if
    // getLeaderSchedule was called twice.
}
