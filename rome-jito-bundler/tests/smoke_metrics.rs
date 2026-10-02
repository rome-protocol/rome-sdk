//! Smoke tests for the metrics callsites in `BundleHandle::await_outcome` and
//! `BundleBuilder::submit`.
//!
//! These tests don't try to *read back* the Prometheus values — under
//! `--no-default-features` the calls are no-ops, and under
//! `--features metrics` the values land in the default Prometheus registry
//! which is process-global and shared with whatever else the test harness
//! has registered. We verify only that:
//!
//! 1. The callsites exist and don't panic across the full state machine.
//! 2. The `network` label is computed from the bundler's `Cluster` (we can
//!    spot-check this via the public `metrics::network_label` API).
//!
//! Numerical assertions for the histograms / counters live in v2 (Phase JB7)
//! when we run a real Block Engine + a real `gather_text` scrape.

use rome_jito_bundler::{
    config::Cluster, handle::BundleHandle, metrics::network_label, BundleError, BundleOutcome,
    BundlerConfig, FallbackPolicy, JitoBundleClient, LandingTarget, TimeoutReason, TipStrategy,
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

fn cfg_for(server_uri: &str) -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(format!("{}/api/v1/bundles", server_uri)),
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

fn dummy_inner_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

fn pending_response() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "value": [null] }
    })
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

/// Exercises the **Landed branch** end-to-end through the metrics callsites.
/// Verifies no panic — the actual value-recording is feature-gated.
#[tokio::test]
async fn landed_branch_fires_metrics_without_panic() {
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

    let cfg = cfg_for(&server.uri());
    let client = JitoBundleClient::new(&cfg).await.unwrap();

    let handle = BundleHandle::test_handle_with_cluster(
        client,
        bundle_id.to_string(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
        Cluster::Mainnet,
    );
    let outcome = handle.await_outcome().await.unwrap();
    assert!(matches!(outcome, BundleOutcome::Landed { .. }));
}

/// Exercises the **Timeout(NeverFallback) branch**: should fire
/// `dropped(network, "slots")` and return `BundleError::Timeout(Slots)`.
#[tokio::test]
async fn timeout_never_fallback_fires_dropped_metric() {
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

    let cfg = cfg_for(&server.uri());
    let client = JitoBundleClient::new(&cfg).await.unwrap();

    // 1-slot budget = 400ms — fast enough to not slow the test suite.
    let handle = BundleHandle::test_handle_with_cluster(
        Arc::clone(&client),
        "abc".into(),
        dummy_inner_tx(),
        LandingTarget::BySlots { slots: 1 },
        FallbackPolicy::NeverFallback,
        50_000,
        None,
        Cluster::Devnet,
    );
    let res = handle.await_outcome().await;
    assert!(matches!(res, Err(BundleError::Timeout(TimeoutReason::Slots))));
}

/// Sanity: the `network_label` API is part of the public surface so callers
/// (rome-sdk JB3, rome-apps proxy JB6) can stamp the same label on their own
/// telemetry.
#[test]
fn network_label_is_stable_for_each_cluster() {
    assert_eq!(network_label(&Cluster::Mainnet), "mainnet");
    assert_eq!(network_label(&Cluster::Testnet), "testnet");
    assert_eq!(network_label(&Cluster::Devnet), "devnet");
    assert_eq!(network_label(&Cluster::Disabled), "disabled");
}
