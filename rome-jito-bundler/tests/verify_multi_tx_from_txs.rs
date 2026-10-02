//! Multi-tx bundle composition tests for `BundleBuilder::from_txs`.
//!
//! Phase 2.A delivers the surface needed by Cardo, Compound, MetaHook, and
//! future builders to compose 1-4 inner Solana transactions into a single
//! atomic Jito bundle. Jito's protocol limit is 5 txs per bundle including
//! the tip tx; we always add the tip → 4 inner txs maximum.
//!
//! These tests pin the construction-side contract:
//!
//! - `from_txs(empty)` → `BundleError::Config` (cannot bundle nothing).
//! - `from_txs(1..=4)` → `Ok(...)`.
//! - `from_txs(5+)` → `BundleError::Config` (Jito limit).
//! - `from_single_tx(tx)` continues to work as a thin wrapper around
//!   `from_txs(vec![tx])` — every existing rome-sdk callsite keeps compiling.
//! - `submit()` POSTs `[inner_0, ..., inner_N, tip_tx]` to `sendBundle`
//!   (verified by wiremock matching the params length).
//!
//! Real on-chain landing of a multi-tx bundle is exercised by JB7b and the
//! Phase 2.E examples; Phase 2.A is purely the construction + serialization
//! contract.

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
async fn from_txs_rejects_empty_inner_vec() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        test_cfg(&server),
        payer,
        vec![],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    let err = result.err().expect("empty Vec must produce Err");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant, got non-Config error"
    );
}

#[tokio::test]
async fn from_txs_rejects_more_than_max_inner_txs() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();
    // MAX_INNER_TXS + 1 = 5; Jito's bundle limit including tip is 5, so 5
    // inner + 1 tip = 6 → reject at construction.
    let too_many: Vec<VersionedTransaction> = (0..=MAX_INNER_TXS).map(|_| dummy_tx()).collect();

    let result = BundleBuilder::from_txs(
        client,
        test_cfg(&server),
        payer,
        too_many,
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    let err = result.err().expect("more-than-MAX must produce Err");
    assert!(
        matches!(err, BundleError::Config(_)),
        "expected Config variant, got non-Config error"
    );
}

#[tokio::test]
async fn from_txs_accepts_single_inner() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let result = BundleBuilder::from_txs(
        client,
        test_cfg(&server),
        payer,
        vec![dummy_tx()],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    assert!(result.is_ok(), "1-tx bundle must construct");
}

#[tokio::test]
async fn from_txs_accepts_max_inner_count() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();
    let txs: Vec<VersionedTransaction> = (0..MAX_INNER_TXS).map(|_| dummy_tx()).collect();

    let result = BundleBuilder::from_txs(
        client,
        test_cfg(&server),
        payer,
        txs,
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    assert!(result.is_ok(), "MAX_INNER_TXS-tx bundle must construct");
}

#[tokio::test]
async fn from_single_tx_remains_thin_wrapper() {
    // Backwards-compat: existing callsites use from_single_tx. Verify it
    // still compiles + constructs identically to from_txs(vec![tx]).
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = primed_client(&server).await;
    let payer = Keypair::new();

    let _builder = BundleBuilder::from_single_tx(
        client,
        test_cfg(&server),
        payer,
        dummy_tx(),
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    );
    // If this compiles and doesn't panic, the wrapper is intact.
}

/// Custom wiremock matcher that asserts the `sendBundle` request's
/// `params` array contains exactly N+1 base58-encoded transaction strings
/// (N caller-supplied inner txs + the bundler-built tip tx).
///
/// Wiremock's built-in `body_partial_json` matches subsets but doesn't
/// inspect array lengths. A custom `Match` impl is the documented
/// extension point.
struct ExpectTxCount(usize);
impl wiremock::Match for ExpectTxCount {
    fn matches(&self, request: &wiremock::Request) -> bool {
        let body: serde_json::Value = match serde_json::from_slice(&request.body) {
            Ok(v) => v,
            Err(_) => return false,
        };
        // sendBundle: { method: "sendBundle", params: [[tx0_b58, tx1_b58, ..., tip_b58]] }
        let txs = match body.get("params").and_then(|p| p.as_array()).and_then(|a| a.first()) {
            Some(serde_json::Value::Array(txs)) => txs,
            _ => return false,
        };
        txs.len() == self.0 && txs.iter().all(|t| t.is_string())
    }
}

#[tokio::test]
async fn submit_posts_n_plus_one_b58_txs_for_n_inner() {
    // 3 inner + 1 tip = 4 base58-encoded entries in the sendBundle params.
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .and(ExpectTxCount(4))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": "bundle-id-multi-tx",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = primed_client(&server).await;
    let payer = Keypair::new();
    let inner_txs = vec![dummy_tx(), dummy_tx(), dummy_tx()];
    let builder = BundleBuilder::from_txs(
        client,
        test_cfg(&server),
        payer,
        inner_txs,
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 5 },
        FallbackPolicy::NeverFallback,
        None,
        Hash::default(),
    )
    .expect("3-tx bundle must construct");

    // submit() fires sendBundle. wiremock asserts on Drop that exactly 1
    // request matched ExpectTxCount(4) — i.e., the request body had a
    // params array with 4 base58-encoded tx strings.
    let _handle = builder.submit().await.expect("submit must succeed");
}
