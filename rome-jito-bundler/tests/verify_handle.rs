//! State-machine tests for `BundleHandle::await_outcome`.
//!
//! Each test starts its own `wiremock::MockServer` mounted at the Block Engine
//! path so that `JitoBundleClient`'s polling loop hits a deterministic
//! response sequence. Two paths covered in JB2:
//!
//! 1. **Landed.** The very first poll receives a status with `err: { Ok: null }`
//!    and a slot number. `await_outcome` returns `BundleOutcome::Landed`.
//!
//! 2. **NeverFallback timeout.** All polls return `null` (pending). The
//!    landing target is `BySlots { slots: 1 }` (~400ms wall-clock) so the
//!    timeout fires fast. `FallbackPolicy::NeverFallback` causes
//!    `await_outcome` to return `Err(BundleError::Timeout(TimeoutReason::Slots))`.
//!
//! `BundleHandle::test_handle` is a `#[cfg(test)]` constructor that bypasses
//! `BundleBuilder::submit` so the test can pin every input precisely.

use rome_jito_bundler::{
    handle::BundleHandle, BundleError, BundleOutcome, BundlerConfig, Cluster, FallbackPolicy,
    JitoBundleClient, LandingTarget, TimeoutReason, TipStrategy,
};
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
use std::sync::Arc;
use wiremock::{
    matchers::{body_partial_json, method, path},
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

fn tip_accounts_response() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": TIP_ACCOUNTS_B58.to_vec(),
    })
}

async fn mount_get_tip_accounts(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getTipAccounts",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(tip_accounts_response()))
        .mount(server)
        .await;
}

fn test_defaults() -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: None,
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
    }
}

async fn make_client_pointing_at(server: &MockServer) -> Arc<JitoBundleClient> {
    let cfg = BundlerConfig {
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        ..test_defaults()
    };
    JitoBundleClient::new(&cfg).await.unwrap()
}

/// Build a minimal valid `VersionedTransaction` for use as `inner_tx` in the
/// test handle. We don't actually submit it on-chain; the value just needs to
/// be a real `VersionedTransaction` so the handle can plumb it to the fallback.
fn dummy_inner_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

fn landed_response(bundle_id: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": bundle_id,
            "transactions": [
                "5j7s4DPCu44oXvQQNcqGAVR6oTrxWmKZsNvhKuhpgz3MN8e8WGB7P6sBd6c4eecKBSqZqs6w19vS7uWvr9JtZSwY",
            ],
            "slot": 250_000_000u64,
            "confirmation_status": "finalized",
            "err": { "Ok": null },
        }] }
    })
}

fn pending_response() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [null] }
    })
}

#[tokio::test]
async fn handle_landed_outcome() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    let bundle_id = "abc123";
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(landed_response(bundle_id)))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        bundle_id.to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );
    let outcome = handle.await_outcome().await.unwrap();
    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot,
            tip_requested_lamports,
        } => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(slot, 250_000_000);
            assert_eq!(tip_requested_lamports, 50_000);
        }
        other => panic!("expected Landed, got {:?}", other),
    }
}

#[tokio::test]
async fn handle_never_fallback_returns_timeout() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    // 1-slot budget = ~400ms wall-clock; short enough to keep the test fast.
    let handle = BundleHandle::test_handle(
        client,
        "abc".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );
    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Timeout(TimeoutReason::Slots))),
        "expected Err(Timeout(Slots)), got {:?}",
        res
    );
}

#[tokio::test]
async fn handle_fallback_without_tower_returns_config_error() {
    // Coverage for the seam: FallbackPolicy::FallbackToSequential is set, but
    // no SequentialFallback is wired (operator forgot, or feature disabled).
    // We expect a clean BundleError::Config rather than a panic.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        "abc".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::FallbackToSequential,
        50_000,
        None, // no tower wired
    );
    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Config(_))),
        "expected Err(Config(_)), got {:?}",
        res
    );
}

/// Multi-tx Landed: when Jito reports N+1 transaction signatures (N
/// inner + 1 tip), the SDK must surface all of them in
/// `BundleOutcome::Landed.sigs`. Pins that the multi-tx Phase 2 work
/// passes through the full sigs vec without truncating to the first.
#[tokio::test]
async fn handle_multi_tx_landed_returns_all_signatures() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    let bundle_id = "multi-tx-landed";
    let sigs_b58 = [
        "5j7s4DPCu44oXvQQNcqGAVR6oTrxWmKZsNvhKuhpgz3MN8e8WGB7P6sBd6c4eecKBSqZqs6w19vS7uWvr9JtZSwY",
        "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM7TY6c4Bg7B5VL9HMuGsAQB8GyptrZbFazdnJgdAk5Tx9b",
        "3TLWpNT7AkdVDmHm8DoQXPv7HAZpGu5sWZJgbA2YdvXEBzhRvpqf4cKaqwoxZWCfdj3pj8nehvJTmJyobDoLB6cJ",
        "2W1FN9Jb9bGYwYNnpYoEEN4XaLyrYpr2JpyUdDKozBnDS6F26P4HEJK4XXnHS9hAdYpzDmTzCB4yMo3PPg9Mn3Ng",
    ];
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "value": [{
                "bundle_id": bundle_id,
                "transactions": sigs_b58.to_vec(),
                "slot": 250_000_000u64,
                "confirmation_status": "finalized",
                "err": { "Ok": null },
            }] }
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        bundle_id.to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );
    let outcome = handle.await_outcome().await.expect("Landed expected");
    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot,
            tip_requested_lamports,
        } => {
            assert_eq!(
                sigs.len(),
                4,
                "expected 4 signatures (3 inner + 1 tip); got {}",
                sigs.len()
            );
            assert_eq!(slot, 250_000_000);
            assert_eq!(tip_requested_lamports, 50_000);
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

// =====================================================================
// FallbackPolicy::RetryAsBundle execution (Phase 5-T-4)
// =====================================================================
//
// Phase 2.D scaffolded the variant with construction-time validation.
// Phase 5-T-4 implements the actual retry-with-fresh-bundle loop. On
// budget exhaustion under RetryAsBundle, BundleHandle resubmits the
// captured `txs_b58` payload via sendBundle (new bundle_id, fresh
// budget) up to `max_attempts` times before declaring Timeout.
//
// Why same content on retry: the inner txs were already signed against
// a recent blockhash (Solana's ~150-slot validity window). Within
// typical retry budgets (a few seconds), blockhash stays valid; new
// bundle_id is what unlocks another auction shot.

fn pending_response_for(bundle_id: &str) -> serde_json::Value {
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

fn landed_response_for(bundle_id: &str, slot: u64) -> serde_json::Value {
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

/// Positive: first attempt times out, second attempt lands → Landed.
///
/// Mocks: sendBundle catch-all returns "retry-bundle". First Pending
/// poll uses up_to_n_times(1); subsequent polls hit catch-all Landed.
/// LandingTarget = 1 slot (~400ms) so timeout fires fast.
/// RetryAsBundle { max_attempts: 1 }: 1 retry allowed = 2 total attempts.
#[tokio::test]
async fn retry_as_bundle_succeeds_on_second_attempt() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "result": "retry-bundle",
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(pending_response_for("retry-bundle")),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(landed_response_for("retry-bundle", 250_000_001)),
        )
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle_with_retry(
        client,
        "retry-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::RetryAsBundle { max_attempts: 1 },
        50_000,
        vec!["base58tx_inner".into(), "base58tx_tip".into()],
    );

    let outcome = handle
        .await_outcome()
        .await
        .expect("retry should succeed on second attempt");
    match outcome {
        BundleOutcome::Landed { slot, .. } => {
            assert_eq!(
                slot, 250_000_001,
                "should land at the configured slot after retry"
            );
        }
        other => panic!("expected Landed after retry, got {other:?}"),
    }
}

/// Negative: all retries exhausted → `Err(Timeout)`.
/// `max_attempts: 2` means up to 2 retries = 3 total attempts. All polls
/// return Pending forever.
#[tokio::test]
async fn retry_as_bundle_exhausts_returns_timeout() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "result": "exhaust-bundle",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(pending_response_for("exhaust-bundle")),
        )
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle_with_retry(
        client,
        "exhaust-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::RetryAsBundle { max_attempts: 2 },
        50_000,
        vec!["base58tx_inner".into(), "base58tx_tip".into()],
    );

    let result = handle.await_outcome().await;
    assert!(
        matches!(result, Err(BundleError::Timeout(TimeoutReason::Slots))),
        "expected Err(Timeout(Slots)) after retries exhausted, got {:?}",
        result
    );
}

/// `RetryAsBundle { max_attempts: 1 }` exhausted (no initial Landed,
/// retry also Pending) → `Err(Timeout)`. Pins that the retry counter
/// strictly limits resubmission.
#[tokio::test]
async fn retry_as_bundle_max_attempts_one_exhausts_after_one_retry() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "result": "always-pending",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(pending_response_for("always-pending")),
        )
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle_with_retry(
        client,
        "always-pending".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::RetryAsBundle { max_attempts: 1 },
        50_000,
        vec!["base58tx_inner".into(), "base58tx_tip".into()],
    );

    let result = handle.await_outcome().await;
    assert!(
        matches!(result, Err(BundleError::Timeout(_))),
        "expected Err(Timeout), got {:?}",
        result
    );
}

// =====================================================================
// Failure-mode coverage (Phase D / Step 3d)
// =====================================================================
//
// Failure-mode question: "Block Engine outage during await_outcome →
// does await_outcome surface the right error?" The test below pins the
// observed behavior: a getBundleStatuses HTTP failure propagates as
// `BundleError::BlockEngineUnreachable` (distinct from `Timeout(Slots)`),
// so callers can distinguish "BE was reachable but bundle didn't land"
// from "BE became unreachable mid-poll" and retry / alert sensibly.
//
// Configured FallbackPolicy is intentionally `NeverFallback` here:
// FallbackToSequential's contract is "the BE returned an answer; the
// bundle just missed budget" — firing it on a transient BE outage would
// be inappropriate (the inner tx hasn't been confirmed unreachable, just
// that we couldn't poll the status). This test pins that distinction.

#[tokio::test]
async fn handle_be_outage_mid_poll_surfaces_unreachable() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    // First getBundleStatuses call: pending (200 OK).
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // Subsequent getBundleStatuses calls: HTTP 500 — simulates BE outage
    // mid-poll. Wiremock matches against this mock after the up_to_n_times(1)
    // mock above has exhausted.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    // 5-slot budget = ~2 s wall-clock. The 500ms poll cadence gives us at
    // least one Pending poll then a 500 — well inside the budget so the
    // outage error doesn't race with a timeout.
    let handle = BundleHandle::test_handle(
        client,
        "be-outage-bundle".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::BlockEngineUnreachable(_))),
        "expected Err(BlockEngineUnreachable(_)), got {:?}",
        res
    );
}

// =====================================================================
// `getInflightBundleStatuses` probe (Tier-2 polling fix)
// =====================================================================
//
// `getBundleStatuses` returns the FINALIZED state of a bundle. Empirically
// (JB7b 2026-05-11): when the Block Engine marks an in-flight bundle as
// `status: Failed` (relay attempts exhausted), `getBundleStatuses` returns
// empty — so the bundler's poll loop would otherwise keep waiting until
// the budget expires and surface `Timeout(Slots)` for a bundle that is
// already terminally rejected. The fix: after each `getBundleStatuses`
// poll that doesn't deliver a Landed/Failed outcome, probe
// `getInflightBundleStatuses`; if it reports `Failed` / `Invalid`, short-
// circuit `await_outcome` with `BundleError::Rejected`. Inflight probe
// errors are soft-fail (warn + continue) so a transient outage on the
// inflight endpoint doesn't break a polling session.

fn inflight_failed_response(bundle_id: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": bundle_id,
            "status": "Failed",
            "landed_slot": serde_json::Value::Null,
        }] }
    })
}

fn inflight_pending_response(bundle_id: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": bundle_id,
            "status": "Pending",
            "landed_slot": serde_json::Value::Null,
        }] }
    })
}

/// `getBundleStatuses` keeps returning pending; `getInflightBundleStatuses`
/// reports `status: Failed` mid-flight. The handle short-circuits with
/// `BundleError::Rejected` rather than waiting for budget exhaustion to
/// emit `Timeout(Slots)`.
///
/// This is the bug fix at the heart of this change: previously the bundler
/// would let a 20-slot budget run out (~8 s) on a bundle the Block Engine
/// had already marked terminally Failed.
#[tokio::test]
async fn handle_inflight_failed_returns_rejected() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    // Finalized view: pending — never resolves.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    // Inflight view: Failed.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getInflightBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(inflight_failed_response("inflight-failed")),
        )
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        "inflight-failed".to_string(),
        dummy_inner_tx(),
        // Generous budget — if the inflight probe didn't fire, we'd time out
        // on `Slots` instead of returning the explicit `Rejected`.
        LandingTarget::BySlots { slots: 30 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Rejected(_))),
        "expected Err(Rejected(_)) from inflight Failed probe, got {:?}",
        res
    );
}

/// The inflight probe is an optimization, not a correctness contract.
/// If the inflight endpoint is unreachable (HTTP 5xx), the handle must
/// keep polling the finalized endpoint rather than crash. With finalized
/// stuck on pending and inflight 5xx, the handle should eventually surface
/// `Timeout(Slots)` from the normal budget-exhaustion path.
#[tokio::test]
async fn handle_inflight_probe_unreachable_continues_polling() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getInflightBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        "inflight-down".to_string(),
        dummy_inner_tx(),
        // Tight budget — finalized stays pending, inflight 5xx is soft-failed,
        // so the loop runs to budget and emits Timeout(Slots).
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Timeout(TimeoutReason::Slots))),
        "expected Err(Timeout(Slots)) when inflight probe is unreachable, got {:?}",
        res
    );
}

/// `getInflightBundleStatuses` reports `Pending` — same effective signal
/// as the finalized view. The handle continues polling until budget
/// exhaustion (no premature Rejected, no early Landed). Pins that the
/// inflight probe distinguishes Pending from Failed correctly.
#[tokio::test]
async fn handle_inflight_pending_does_not_terminate() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getInflightBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(inflight_pending_response("inflight-pending")),
        )
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        "inflight-pending".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Timeout(TimeoutReason::Slots))),
        "expected Err(Timeout(Slots)) when inflight is Pending, got {:?}",
        res
    );
}

/// `getInflightBundleStatuses` reports `Invalid` — empirically (Phase E1
/// 2026-05-11) this is a *transient* state during initial BE ingestion,
/// not a terminal one. A bundle that just landed via
/// `Rome::send_via_bundle_explicit` against a testnet Rome chain reported `Invalid`
/// on the first inflight probe within ~100 ms of submit, then resolved
/// to `Pending` → `Landed` within a couple seconds. Treating Invalid as
/// terminal would spuriously reject newly-submitted bundles that just
/// haven't been ingested yet.
///
/// This test pins that the handle does NOT short-circuit on `Invalid`:
/// the budget runs out and surfaces `Timeout(Slots)` (same as if inflight
/// had returned `Pending`).
#[tokio::test]
async fn handle_inflight_invalid_does_not_terminate() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_response()))
        .mount(&server)
        .await;

    let invalid_response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [{
            "bundle_id": "transient-invalid",
            "status": "Invalid",
            "landed_slot": serde_json::Value::Null,
        }] }
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getInflightBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(invalid_response))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let handle = BundleHandle::test_handle(
        client,
        "transient-invalid".to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let res = handle.await_outcome().await;
    assert!(
        matches!(res, Err(BundleError::Timeout(TimeoutReason::Slots))),
        "Invalid is transient and must not short-circuit to Rejected; \
         expected Err(Timeout(Slots)), got {:?}",
        res
    );
}
