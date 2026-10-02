//! Regression tests for two JB7a-era bugs caught during integration
//! testing against a jito-fork validator + stub Block Engine
//! (2026-05-08).
//!
//! Wiremock fixtures pre-fix had jumped straight to Landed in a single
//! response and missed the multi-poll Pending state — letting both bugs
//! through. These tests pin the fixes:
//!
//! ## Bug A: `BundleStatusValue.slot` panicked on Jito's `slot: null`
//!
//! Pre-fix `slot` was typed `u64`. When Jito returned a status with
//! `confirmation_status: "Pending"` and `slot: null` (the documented
//! Pending-state shape), serde panicked at `null → u64`. The panic
//! happened inside `BundleHandle::await_outcome`'s polling loop, taking
//! the entire submitter task down on every Pending poll.
//!
//! **Fix**: `slot: u64 → slot: Option<u64>`.
//! `is_landed()` was tightened to additionally require `slot.is_some()`
//! so a Pending-but-`err: Ok` status doesn't mis-classify as Landed.
//!
//! ## Bug B: `await_outcome` returned `Landed` prematurely on Pending+err Ok
//!
//! Pre-fix `await_outcome` checked only `status.err_is_ok()` to decide if
//! the bundle landed. But Jito's documented Pending state can carry
//! `err: { Ok: null }` (no error yet, but also not yet sequenced). The
//! polling loop saw `err_is_ok() == true`, returned `Landed` with
//! `slot.unwrap_or(0)` → builders thought the bundle landed at slot 0,
//! while the bundle was actually still in Jito's queue.
//!
//! **Fix**: `BundleStatusValue::is_landed()` now requires
//! `err_is_ok() AND slot.is_some()`. `await_outcome` keeps polling past
//! Pending until `slot` becomes a real number.

use rome_jito_bundler::{
    handle::BundleHandle, BundleOutcome, BundleStatusValue, BundlerConfig, Cluster,
    FallbackPolicy, JitoBundleClient, LandingTarget, TipStrategy,
};
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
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

fn cfg(server: &MockServer) -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
        default_landing_target: LandingTarget::BySlots { slots: 10 },
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    }
}

async fn mount_get_tip_accounts(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getTipAccounts",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": TIP_ACCOUNTS_B58.to_vec(),
        })))
        .mount(server)
        .await;
}

fn dummy_inner_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

/// Pending response with `err: { Ok: null }` and `slot: null`. This is
/// the exact shape that mis-classified as Landed pre-fix.
fn pending_err_ok_no_slot(bundle_id: &str) -> serde_json::Value {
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

fn landed_response(bundle_id: &str, slot: u64) -> serde_json::Value {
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

// =====================================================================
// Bug A: BundleStatusValue.slot must accept null (Pending state)
// =====================================================================

#[test]
fn bug_a_pending_response_with_null_slot_deserializes_cleanly() {
    let pending = serde_json::json!({
        "bundle_id": "abc123",
        "transactions": [
            "5j7s4DPCu44oXvQQNcqGAVR6oTrxWmKZsNvhKuhpgz3MN8e8WGB7P6sBd6c4eecKBSqZqs6w19vS7uWvr9JtZSwY",
        ],
        "slot": serde_json::Value::Null,
        "confirmation_status": "Pending",
        "err": { "Ok": serde_json::Value::Null },
    });

    let v: BundleStatusValue =
        serde_json::from_value(pending).expect("Pending with slot:null must deserialize");

    assert!(v.slot.is_none(), "slot must be None for Pending state");
    assert!(
        !v.is_landed(),
        "is_landed() must be false during Pending (slot is None)"
    );
}

#[test]
fn bug_a_pending_response_with_missing_slot_field_also_deserializes() {
    // Defensive: if Jito ever omits the `slot` field entirely (instead
    // of emitting null), serde with `#[serde(default)]` on `slot` should
    // still produce `None`. Pinning so the field's `default` attr isn't
    // accidentally removed.
    let no_slot = serde_json::json!({
        "bundle_id": "abc123",
        "transactions": [],
        "confirmation_status": "Pending",
        "err": { "Ok": serde_json::Value::Null },
    });

    let v: BundleStatusValue =
        serde_json::from_value(no_slot).expect("Pending without slot field must still deserialize");
    assert!(v.slot.is_none());
    assert!(!v.is_landed());
}

#[test]
fn bug_a_landed_response_with_slot_number_classifies_as_landed() {
    // Positive case for the post-fix invariant: only `err: Ok` AND
    // `slot.is_some()` together produce is_landed() == true.
    let landed = serde_json::json!({
        "bundle_id": "abc123",
        "transactions": [],
        "slot": 250_000_000u64,
        "confirmation_status": "Finalized",
        "err": { "Ok": serde_json::Value::Null },
    });
    let v: BundleStatusValue =
        serde_json::from_value(landed).expect("Landed shape must deserialize");
    assert_eq!(v.slot, Some(250_000_000));
    assert!(v.is_landed());
}

#[test]
fn bug_a_err_ok_without_slot_does_not_count_as_landed() {
    // Negative case for the post-fix invariant: `err: Ok` alone is NOT
    // sufficient — slot must also be present. This is the exact
    // mis-classification the JB7a fix was guarding against.
    let err_ok_no_slot = serde_json::json!({
        "bundle_id": "abc123",
        "transactions": [],
        "slot": serde_json::Value::Null,
        "confirmation_status": "Pending",
        "err": { "Ok": serde_json::Value::Null },
    });
    let v: BundleStatusValue = serde_json::from_value(err_ok_no_slot).expect("must deserialize");
    assert!(v.err_is_ok(), "err: Ok is the documented success encoding");
    assert!(
        !v.is_landed(),
        "is_landed() requires BOTH err Ok AND slot.is_some()"
    );
}

// =====================================================================
// Bug B: await_outcome must NOT return Landed prematurely on Pending+err Ok
// =====================================================================

#[tokio::test]
async fn bug_b_pending_with_err_ok_then_real_landed_returns_correct_slot() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    let bundle_id = "regression-jb7a-pending-then-landed";

    // First poll: Pending with err: Ok and null slot — pre-fix this
    // would incorrectly return Landed { slot: 0 }. `up_to_n_times(1)`
    // serves this once, then the second mount takes over.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_err_ok_no_slot(bundle_id)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // Subsequent polls: real Landed.
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(landed_response(bundle_id, 250_000_000)),
        )
        .mount(&server)
        .await;

    let client = JitoBundleClient::new(&cfg(&server)).await.unwrap();
    let handle = BundleHandle::test_handle(
        client,
        bundle_id.to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 10 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let outcome = handle.await_outcome().await.expect("Landed expected");
    match outcome {
        BundleOutcome::Landed { slot, .. } => {
            // Post-fix: slot must be the real Landed slot (250M), NOT 0.
            assert_eq!(
                slot, 250_000_000,
                "slot must come from the real Landed response, not the Pending-with-Ok poll"
            );
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

#[tokio::test]
async fn bug_b_pending_only_response_never_returns_landed() {
    // Negative case: if Jito only ever returns Pending with err Ok, the
    // handle MUST eventually time out, NOT return Landed.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    let bundle_id = "regression-jb7a-pending-only";
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending_err_ok_no_slot(bundle_id)))
        .mount(&server)
        .await;

    let client = JitoBundleClient::new(&cfg(&server)).await.unwrap();
    let handle = BundleHandle::test_handle(
        client,
        bundle_id.to_string(),
        dummy_inner_tx(),
        // 1 slot ≈ 400ms wall-clock — short timeout to make the test fast.
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
    );

    let result = handle.await_outcome().await;
    assert!(
        result.is_err(),
        "Pending-only sequence must time out, not return Landed; got {:?}",
        result
    );
}
