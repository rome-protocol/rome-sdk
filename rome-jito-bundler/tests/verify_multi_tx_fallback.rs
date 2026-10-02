//! Multi-tx fallback safety tests.
//!
//! Phase 2.D semantics: for N>1 inner-tx bundles, atomicity IS the point —
//! falling back to sequential tower submission silently breaks the
//! invariant the builder is paying for. So:
//!
//! 1. `FallbackPolicy::FallbackToSequential` is REJECTED at builder
//!    construction when `inner_txs.len() > 1`. Caller must use
//!    `NeverFallback` or the new `RetryAsBundle`.
//!
//! 2. New `FallbackPolicy::RetryAsBundle { max_attempts }` variant
//!    re-submits the bundle (with a fresh tip tx) up to `max_attempts`
//!    times on bundle timeout. Preserves atomicity.
//!
//! 3. Single-tx (N=1) bundles can still use `FallbackToSequential`
//!    — backwards-compatible with rome-sdk's existing dispatch path.

use rome_jito_bundler::{
    BundleBuilder, BundleError, BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient,
    LandingTarget, TipStrategy,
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

fn cfg(server: &MockServer) -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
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

async fn primed_client(server: &MockServer) -> Arc<JitoBundleClient> {
    JitoBundleClient::new(&cfg(server)).await.unwrap()
}

fn dummy_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

#[tokio::test]
async fn from_txs_rejects_fallback_to_sequential_for_multi_tx() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        cfg(&server),
        payer,
        vec![dummy_tx(), dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::FallbackToSequential, // INVALID for N>1
        None,
        Hash::default(),
    );
    let err = result.err().expect("multi-tx + FallbackToSequential must error");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant"
    );
    let msg = format!("{}", err);
    assert!(
        msg.contains("FallbackToSequential") || msg.contains("multi-tx"),
        "error message should explain the invalid combination, got: {msg}"
    );
}

#[tokio::test]
async fn from_txs_accepts_fallback_to_sequential_for_single_tx() {
    // Backwards compat: existing rome-sdk callers use single-tx +
    // FallbackToSequential. Must keep working.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        cfg(&server),
        payer,
        vec![dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::FallbackToSequential,
        None, // sequential_fallback wired separately; None is OK at construction
        Hash::default(),
    );
    assert!(result.is_ok(), "single-tx + FallbackToSequential must construct");
}

#[tokio::test]
async fn from_txs_accepts_never_fallback_for_multi_tx() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        cfg(&server),
        payer,
        vec![dummy_tx(), dummy_tx(), dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    assert!(result.is_ok(), "multi-tx + NeverFallback must construct");
}

#[tokio::test]
async fn from_txs_accepts_retry_as_bundle_for_multi_tx() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        cfg(&server),
        payer,
        vec![dummy_tx(), dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::RetryAsBundle { max_attempts: 2 },
        None,
        Hash::default(),
    );
    assert!(result.is_ok(), "multi-tx + RetryAsBundle must construct");
}

#[tokio::test]
async fn retry_as_bundle_with_zero_attempts_rejected() {
    // max_attempts=0 means "no retry, just fail." That's NeverFallback —
    // reject as a misconfiguration to avoid silent confusion.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        cfg(&server),
        payer,
        vec![dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::RetryAsBundle { max_attempts: 0 },
        None,
        Hash::default(),
    );
    let err = result
        .err()
        .expect("RetryAsBundle { max_attempts: 0 } must error");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant"
    );
}
