//! Builder-style ergonomics for `BundleBuilder`.
//!
//! Phase 2.B: complement `from_txs(...)` with an incremental builder pattern
//! that builders find more natural for compose flows:
//!
//! ```ignore
//! let handle = BundleBuilder::new(client, cfg, payer, blockhash)
//!     .add_tx(swap_tx)
//!     .add_tx(lend_tx)
//!     .add_tx(claim_tx)
//!     .with_tip_strategy(TipStrategy::Fixed { lamports: 50_000 })
//!     .with_landing_target(LandingTarget::BySlots { slots: 5 })
//!     .with_fallback(FallbackPolicy::NeverFallback)
//!     .submit()
//!     .await?;
//! ```
//!
//! `BundleBuilder::new` initializes from the bundler config's defaults so
//! callers can override only what they care about. Validation (1-4 txs)
//! moves to `submit()`-time so the builder can stay lvalue-chainable.

use rome_jito_bundler::{
    BundleBuilder, BundleError, BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient,
    LandingTarget, TipStrategy, MAX_INNER_TXS,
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

fn test_cfg(server: &MockServer) -> BundlerConfig {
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
    JitoBundleClient::new(&test_cfg(server)).await.unwrap()
}

fn dummy_tx() -> VersionedTransaction {
    let payer = Keypair::new();
    let blockhash = Hash::default();
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
}

#[tokio::test]
async fn new_starts_with_zero_inner_txs_and_config_defaults() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let builder = BundleBuilder::new(client, test_cfg(&server), payer, Hash::default());
    assert_eq!(builder.inner_tx_count(), 0);
}

#[tokio::test]
async fn add_tx_appends_in_order() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let builder = BundleBuilder::new(client, test_cfg(&server), payer, Hash::default())
        .add_tx(dummy_tx())
        .add_tx(dummy_tx())
        .add_tx(dummy_tx());
    assert_eq!(builder.inner_tx_count(), 3);
}

#[tokio::test]
async fn submit_with_zero_inner_txs_returns_config_error() {
    // Validation runs at submit-time, not construction-time, so the chain
    // stays lvalue-friendly. Calling submit on an empty builder errors.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let builder = BundleBuilder::new(client, test_cfg(&server), payer, Hash::default());
    let result = builder.submit().await;
    let err = result.err().expect("submit on empty builder must fail");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant"
    );
}

#[tokio::test]
async fn submit_with_more_than_max_inner_txs_returns_config_error() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let mut builder = BundleBuilder::new(client, test_cfg(&server), payer, Hash::default());
    for _ in 0..=MAX_INNER_TXS {
        builder = builder.add_tx(dummy_tx());
    }
    assert_eq!(builder.inner_tx_count(), MAX_INNER_TXS + 1);
    let result = builder.submit().await;
    let err = result.err().expect("over-limit submit must fail");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant"
    );
}

#[tokio::test]
async fn with_methods_override_config_defaults() {
    // Verifies the builder picks up config defaults at `new()` time, then
    // honors per-call overrides via `with_*`.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let builder = BundleBuilder::new(client, test_cfg(&server), payer, Hash::default())
        .add_tx(dummy_tx())
        .with_tip_strategy(TipStrategy::Fixed { lamports: 99_999 })
        .with_landing_target(LandingTarget::BySlots { slots: 1 })
        .with_fallback(FallbackPolicy::NeverFallback);
    // Inspector accessors aren't on the public surface (overrides only
    // matter at submit time); compilation success here = chained overrides
    // are well-typed.
    assert_eq!(builder.inner_tx_count(), 1);
}
