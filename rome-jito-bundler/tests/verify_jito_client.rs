//! HTTP-level integration tests for `JitoBundleClient` against a wiremock
//! Block Engine. Each test starts its own `MockServer` to avoid cross-test
//! state. The `getTipAccounts` mount is required on every server because
//! `JitoBundleClient::new` primes the tip-account cache during construction.

use rome_jito_bundler::{
    BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient, LandingTarget, TipStrategy,
};
use std::sync::Arc;
use wiremock::{
    matchers::{body_partial_json, method, path},
    Mock, MockServer, ResponseTemplate,
};

/// Eight Jito tip-account pubkeys (base58, valid ed25519 32-byte keys). These
/// are the canonical Jito tip accounts from `docs.jito.wtf`; using them keeps
/// the mock close to the real wire format.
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

/// Build the canonical `getTipAccounts` JSON-RPC response for use as the
/// default mount on every test server (since `JitoBundleClient::new` primes
/// the cache during construction).
fn tip_accounts_response() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": TIP_ACCOUNTS_B58.to_vec(),
    })
}

/// Mount the `getTipAccounts` JSON-RPC matcher on the server. Returned mock
/// scope has higher specificity than the catch-all sendBundle / getBundleStatuses
/// mounts so wiremock prefers it for `getTipAccounts` payloads.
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

/// Sane test defaults with `cluster: Disabled` so any default-driven submission
/// path is forced through the explicit `block_engine_url` we override per-test.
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

/// Construct a `JitoBundleClient` whose Block Engine URL points at the given
/// mock server. The server must already have `getTipAccounts` mounted.
async fn make_client_pointing_at(server: &MockServer) -> Arc<JitoBundleClient> {
    let cfg = BundlerConfig {
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        ..test_defaults()
    };
    JitoBundleClient::new(&cfg).await.unwrap()
}

#[tokio::test]
async fn send_bundle_round_trip() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": "deadbeef00000000",
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let bundle_id = client
        .send_bundle(vec!["base58tx1".into(), "base58tx2".into()])
        .await
        .unwrap();
    assert_eq!(bundle_id, "deadbeef00000000");
}

#[tokio::test]
async fn get_bundle_statuses_pending_then_landed() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "value": [{
                "bundle_id": "abc",
                "transactions": ["sig1"],
                "slot": 250000000u64,
                "confirmation_status": "finalized",
                "err": { "Ok": null },
            }] }
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let statuses = client.get_bundle_statuses(&["abc".into()]).await.unwrap();
    assert_eq!(statuses.len(), 1);
    let status = statuses[0].as_ref().expect("landed status present");
    assert_eq!(status.confirmation_status, "finalized");
    assert_eq!(status.bundle_id, "abc");
    assert_eq!(status.transactions, vec!["sig1".to_string()]);
    assert_eq!(status.slot, Some(250_000_000));
    assert!(status.err_is_ok());
    // Terminal `finalized` + populated slot + err Ok -> Landed.
    assert!(status.is_landed());
}

#[tokio::test]
async fn get_bundle_statuses_pending_returns_none() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "value": [null] }
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let statuses = client.get_bundle_statuses(&["abc".into()]).await.unwrap();
    assert_eq!(statuses.len(), 1);
    assert!(statuses[0].is_none());
}

#[tokio::test]
async fn pick_tip_account_returns_one_of_cached() {
    use solana_sdk::pubkey::Pubkey;
    use std::str::FromStr;

    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    let client = make_client_pointing_at(&server).await;

    let cached: Vec<Pubkey> = TIP_ACCOUNTS_B58
        .iter()
        .map(|s| Pubkey::from_str(s).unwrap())
        .collect();

    let picked = client.pick_tip_account().await;
    assert!(
        cached.contains(&picked),
        "picked {} not in cached set",
        picked
    );
}

// ---- Negative cases on the wire (5-T-2 gap closure) ----
//
// Every positive case above gets a paired failure case below. Per the
// test-taxonomy rule, public APIs must demonstrate they handle the wire
// failure modes, not just the happy path.

/// `JitoBundleClient::new` MUST fail when the Block Engine returns 5xx
/// during the priming `getTipAccounts` call. Operators get a clear
/// startup-time error instead of a half-initialized client.
#[tokio::test]
async fn jito_bundle_client_new_fails_on_block_engine_500() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getTipAccounts",
        })))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let cfg = BundlerConfig {
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        ..test_defaults()
    };
    let res = JitoBundleClient::new(&cfg).await;
    assert!(
        res.is_err(),
        "Block Engine 500 during priming MUST surface as Err"
    );
}

/// `JitoBundleClient::new` MUST fail when `getTipAccounts` returns an
/// empty result array. Without tip accounts the client cannot pick one
/// for the tip tx; failing fast is safer than letting `pick_tip_account`
/// panic later.
#[tokio::test]
async fn jito_bundle_client_new_fails_on_empty_tip_accounts() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getTipAccounts",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": [],
        })))
        .mount(&server)
        .await;

    let cfg = BundlerConfig {
        block_engine_url: Some(format!("{}/api/v1/bundles", server.uri())),
        block_engine_url_per_chain: Default::default(),
        ..test_defaults()
    };
    let res = JitoBundleClient::new(&cfg).await;
    assert!(
        res.is_err(),
        "empty tip-accounts list MUST fail constructor (operator misconfig)"
    );
}

/// `send_bundle` MUST surface a Block Engine error response (`error`
/// instead of `result` in the JSON-RPC envelope) as `BundleError`,
/// rather than silently returning a malformed bundle id.
#[tokio::test]
async fn send_bundle_returns_error_on_jsonrpc_error_response() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "error": {
                "code": -32602,
                "message": "Invalid params: bundle exceeds max transactions",
            },
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let res = client
        .send_bundle(vec!["base58tx1".into(), "base58tx2".into()])
        .await;
    assert!(
        res.is_err(),
        "JSON-RPC error response MUST surface as Err, got Ok: {:?}",
        res
    );
}

/// `send_bundle` MUST surface a 503 Service Unavailable from the Block
/// Engine as an Err. Important during incident scenarios where the
/// engine is degraded but reachable; we don't want to confuse the
/// builder with a phantom "successful" submission.
#[tokio::test]
async fn send_bundle_returns_error_on_http_503() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "sendBundle",
        })))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let res = client
        .send_bundle(vec!["base58tx1".into(), "base58tx2".into()])
        .await;
    assert!(res.is_err(), "HTTP 503 MUST surface as Err");
}

/// `get_bundle_statuses` for an unknown bundle id MUST return `Ok(vec
/// of None)`, NOT an error — Jito returns this shape during the queue
/// phase where the engine hasn't yet sequenced the bundle. The polling
/// loop interprets `None` as "still pending" and re-polls.
#[tokio::test]
async fn get_bundle_statuses_unknown_id_returns_ok_with_none_value() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "value": [null] }
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let statuses = client
        .get_bundle_statuses(&["unknown-bundle-id".into()])
        .await
        .unwrap();
    assert_eq!(statuses.len(), 1);
    assert!(
        statuses[0].is_none(),
        "unknown bundle id MUST yield None (pending), not error"
    );
}

/// `get_bundle_statuses` MUST surface a malformed JSON-RPC response
/// (missing `result` field, no `error` either) as Err. Defends against
/// silently treating garbage as "no statuses".
#[tokio::test]
async fn get_bundle_statuses_returns_error_on_malformed_response() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        // Response is valid JSON but missing both `result` and `error`.
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let res = client
        .get_bundle_statuses(&["abc".into()])
        .await;
    assert!(
        res.is_err(),
        "malformed response (no result, no error) MUST surface as Err, got Ok: {:?}",
        res
    );
}

/// `get_bundle_statuses` MUST surface a status carrying a non-`Ok` `err`
/// — e.g., on-chain execution failure — distinctly from a Pending
/// status. The `err_is_ok()` helper is the seam the polling loop uses
/// to decide between "keep polling" and "report Failed".
#[tokio::test]
async fn get_bundle_statuses_with_on_chain_err_classifies_as_not_ok() {
    let server = MockServer::start().await;
    mount_get_tip_accounts(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bundles"))
        .and(body_partial_json(serde_json::json!({
            "method": "getBundleStatuses",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "value": [{
                "bundle_id": "abc",
                "transactions": ["sig1"],
                "slot": 250_000_000u64,
                "confirmation_status": "finalized",
                "err": { "Custom": 6087 },
            }] }
        })))
        .mount(&server)
        .await;

    let client = make_client_pointing_at(&server).await;
    let statuses = client
        .get_bundle_statuses(&["abc".into()])
        .await
        .unwrap();
    let status = statuses[0].as_ref().expect("status present");
    assert!(
        !status.err_is_ok(),
        "Custom err variant MUST classify as not-ok"
    );
    assert!(
        !status.is_landed(),
        "is_landed() MUST be false when err is non-Ok"
    );
}
