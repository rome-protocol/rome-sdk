//! Live-cluster end-to-end integration tests for `rome-jito-bundler`.
//!
//! These tests run **against a live test cluster** — a real
//! `solana-test-validator` (Jito fork) plus a
//! stub Block Engine that subscribes the validator's `BundleStage` over
//! gRPC for atomicity. They exercise the full submit → await_outcome
//! state machine end-to-end against an actual JSON-RPC Block Engine and
//! a real validator landing the bundle on-chain. Wiremock-based unit
//! tests can't validate this because they don't enforce the gRPC
//! atomicity invariant or land bundles on a real chain.
//!
//! ## Why `#[ignore]`
//!
//! All tests in this file are gated with `#[ignore]` so the default
//! `cargo test` (which is what CI runs) doesn't hit a live cluster.
//! Run them explicitly:
//!
//! ```bash
//! cargo test --test local_cluster_e2e -- --ignored --nocapture
//! ```
//!
//! Endpoint URLs are read from the env vars `JITO_TEST_VM_BUNDLE_URL`
//! (Block Engine bundle endpoint, e.g. `http://<host>:9077/api/v1/bundles`)
//! and `JITO_TEST_VM_SOLANA_RPC` (validator JSON-RPC, e.g.
//! `http://<host>:8899`). There are no defaults: when either is unset the
//! test prints a message and returns early (see [`vm_endpoints`]).
//!
//! ## Stub limitations to keep in mind when reading test assertions
//!
//! - `getTipAccounts` returns 8 placeholder pubkeys (System Program,
//!   sysvars, etc.). Tip transfers go to those addresses but the stub's
//!   BundleStage does NOT enforce real tip-payment validation here, so
//!   bundles land regardless of the tip recipient. We assert on
//!   `tip_requested_lamports` (the lamport value the bundler computed),
//!   not on the actual on-chain tip recipient balance.
//! - `getTipFloor` (added 2026-05-08 to the stub's JSON-RPC surface)
//!   returns a synthetic distribution: p25=6e-6, p50=1e-5, p75=3.6e-5,
//!   p95=1.45e-3, p99=1e-2 SOL. So `Percentile { p: 50 }` resolves to
//!   ~10_000 lamports before clamping.
//! - `getNextScheduledLeader.currentSlot` is hardcoded to 0 — don't
//!   trust it for any leader-schedule logic.
//! - 100% bundle landing rate (single-validator, no auction
//!   competition).
//!
//! ## Tip-floor poller mismatch
//!
//! `tip_floor::spawn_poller` issues an HTTP GET to
//! `https://bundles.jito.wtf/api/v1/bundles/tip_floor` (the public Jito
//! REST URL). The stub on the VM serves `getTipFloor` only over the
//! JSON-RPC POST path; it does not implement the GET REST shape. So the
//! poller as shipped today cannot pull tip-floor data from the VM.
//!
//! The percentile test uses [`JitoBundleClient::seed_tip_floor_for_tests`]
//! — the documented `#[doc(hidden)]` test seam — to inject the same
//! synthetic snapshot the stub would return over POST. End result is the
//! identical lamport value the production poller path would compute. A
//! production-equivalent poller test against a real Block Engine HTTP
//! GET endpoint is JB7b's job.

use rome_jito_bundler::{
    handle::BundleOutcome, BundleBuilder, BundleError, BundlerConfig, Cluster, FallbackPolicy,
    JitoBundleClient, LandingTarget, TipFloorSnapshot, TipStrategy,
};
use solana_client::nonblocking::rpc_client::RpcClient;
use solana_commitment_config::CommitmentConfig;
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    native_token::LAMPORTS_PER_SOL,
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
use solana_system_interface::instruction as system_ix;
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read VM endpoints from `JITO_TEST_VM_BUNDLE_URL` and
/// `JITO_TEST_VM_SOLANA_RPC`. Returns `None` (after printing a skip
/// message) when either is unset, so callers can return early.
fn vm_endpoints() -> Option<(String, String)> {
    match (
        std::env::var("JITO_TEST_VM_BUNDLE_URL"),
        std::env::var("JITO_TEST_VM_SOLANA_RPC"),
    ) {
        (Ok(bundle_url), Ok(rpc_url)) => Some((bundle_url, rpc_url)),
        _ => {
            eprintln!(
                "skipping: set JITO_TEST_VM_BUNDLE_URL and JITO_TEST_VM_SOLANA_RPC \
                 to run the live-cluster e2e tests"
            );
            None
        }
    }
}

/// Generate a fresh ephemeral keypair, request an airdrop on the VM RPC,
/// and poll `getBalance` until the keypair holds ≥ `lamports`. Returns
/// the funded keypair on success.
///
/// Hard-fails after 30s; the VM's airdrop typically funds within ~5s
/// so this is a generous ceiling. Used to make every test independent
/// of any pre-funded test wallet on the VM.
async fn airdrop_payer(rpc: &RpcClient, lamports: u64) -> Keypair {
    let kp = Keypair::new();
    let pk = kp.pubkey();

    let _sig = rpc
        .request_airdrop(&pk, lamports)
        .await
        .expect("airdrop request");

    // Poll balance — confirmation latency on the VM is ~5s; we wait up to
    // 30s with a 500ms cadence.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let balance = rpc.get_balance(&pk).await.unwrap_or(0);
        if balance >= lamports {
            return kp;
        }
        if Instant::now() >= deadline {
            panic!(
                "airdrop did not fund {} within 30s (last balance: {})",
                pk, balance
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Build a v0 `VersionedTransaction` carrying a single System-program
/// self-transfer of 1 lamport. The transaction is fully signed by `payer`
/// and ready to drop into a Jito bundle as the inner work tx.
async fn make_inner_tx(rpc: &RpcClient, payer: &Keypair) -> VersionedTransaction {
    let blockhash: Hash = rpc
        .get_latest_blockhash()
        .await
        .expect("get_latest_blockhash");
    let pk = payer.pubkey();
    // 1-lamport self-transfer — minimal valid System-program instruction.
    let ix = system_ix::transfer(&pk, &pk, 1);
    let message = v0::Message::try_compile(&pk, &[ix], &[], blockhash).expect("compile inner_tx");
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer]).expect("sign inner_tx")
}

/// Build a `BundlerConfig` pointed at the VM's Block Engine. `cluster`
/// is `Cluster::Devnet` because the local cluster isn't a real Solana
/// cluster variant — but `block_engine_url: Some(_)` overrides the
/// per-cluster default URL anyway, so the cluster choice only drives
/// the `network` Prometheus label here.
fn bundler_config_for_vm(bundle_url: String) -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(bundle_url),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
        default_landing_target: LandingTarget::BySlots { slots: 10 },
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 5_000,
        evm_priority_fee_threshold_wei: None,
    }
}

/// The synthetic distribution served by the stub's `getTipFloor`. Used
/// to seed `JitoBundleClient::seed_tip_floor_for_tests` since the poller
/// can't talk to the stub's POST-only `getTipFloor` shape (see module
/// doc).
fn stub_tip_floor_snapshot() -> TipFloorSnapshot {
    TipFloorSnapshot {
        time: "stub".into(),
        landed_tips_25th_percentile: 6e-6,
        landed_tips_50th_percentile: 1e-5,
        landed_tips_75th_percentile: 3.6e-5,
        landed_tips_95th_percentile: 1.45e-3,
        landed_tips_99th_percentile: 1e-2,
        ema_landed_tips_50th_percentile: 1.1e-5,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Submit a bundle with a `Fixed { 50_000 }` tip strategy and
/// `BySlots(10)` (~4s) landing budget against the live test cluster.
/// Asserts the bundle lands with the expected tip lamports + non-empty
/// signature list.
#[tokio::test]
#[ignore]
async fn bundle_lands_with_fixed_tip() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url.clone());

    eprintln!("vm_endpoints: bundle={} rpc={}", bundle_url, rpc_url);
    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");
    eprintln!("primed tip-account cache via getTipAccounts");

    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;
    eprintln!("airdrop funded: {}", payer.pubkey());

    let inner_tx = make_inner_tx(&rpc, &payer).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        payer.insecure_clone(),
        inner_tx,
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 10 },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    );

    let submit_started = Instant::now();
    let handle = builder.submit().await.expect("submit");
    eprintln!("bundle submitted in {:.2?}", submit_started.elapsed());

    let outcome = handle.await_outcome().await.expect("await_outcome");
    let total_elapsed = submit_started.elapsed();
    eprintln!("bundle terminal in {:.2?}: {:?}", total_elapsed, outcome);

    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot,
            tip_requested_lamports,
        } => {
            assert!(!sigs.is_empty(), "expected ≥1 sig in Landed outcome");
            assert_eq!(tip_requested_lamports, 50_000);
            assert!(slot > 0, "slot must be non-zero");
            eprintln!("Landed: sigs={:?} slot={}", sigs, slot);
        }
        other => panic!("expected Landed, got {:?}", other),
    }
}

/// Submit a bundle with a `Percentile { p: 50 }` strategy. The tip-floor
/// snapshot is seeded via the test seam (`seed_tip_floor_for_tests`) — see
/// module doc for why we don't use `tip_floor::spawn_poller` against the
/// stub. Expected computed tip ≈ 1e-5 SOL × 1e9 = 10_000 lamports;
/// asserts the requested tip falls within the configured clamp range.
#[tokio::test]
#[ignore]
async fn bundle_lands_with_percentile_tip_strategy() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url.clone());

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");

    // Seed the tip-floor snapshot directly. See module doc — the
    // production poller's URL doesn't match the stub's serving shape.
    client.seed_tip_floor_for_tests(stub_tip_floor_snapshot()).await;
    eprintln!("seeded tip-floor snapshot (synthetic stub distribution)");

    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;
    eprintln!("airdrop funded: {}", payer.pubkey());

    let inner_tx = make_inner_tx(&rpc, &payer).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        payer.insecure_clone(),
        inner_tx,
        TipStrategy::Percentile { p: 50 },
        LandingTarget::BySlots { slots: 10 },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    );

    let submit_started = Instant::now();
    let handle = builder.submit().await.expect("submit");
    eprintln!("bundle submitted in {:.2?}", submit_started.elapsed());

    let outcome = handle.await_outcome().await.expect("await_outcome");
    eprintln!(
        "bundle terminal in {:.2?}: {:?}",
        submit_started.elapsed(),
        outcome
    );

    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot: _,
            tip_requested_lamports,
        } => {
            assert!(!sigs.is_empty());
            // Computed tip from the snapshot: 1e-5 SOL × 1e9 = 10_000
            // lamports — well inside the [1_000, 10_000_000] clamp.
            assert!(
                tip_requested_lamports >= 1_000,
                "tip below configured min_tip_lamports: {}",
                tip_requested_lamports
            );
            assert!(
                tip_requested_lamports <= 10_000_000,
                "tip above configured max_tip_lamports: {}",
                tip_requested_lamports
            );
            // Tighter check: matches the synthetic p50 (~10_000 lamports)
            // — confirms the percentile path took, not the clamp floor.
            assert_eq!(
                tip_requested_lamports, 10_000,
                "expected 10_000 lamports from p50 of stub distribution, got {}",
                tip_requested_lamports
            );
        }
        other => panic!("expected Landed, got {:?}", other),
    }
}

/// Submit with a `BySlots(0)` (already-expired) budget +
/// `NeverFallback`. We expect `BundleError::Timeout` on `await_outcome`
/// because the first `budget_exhausted()` check fires before the first
/// poll completes.
#[tokio::test]
#[ignore]
async fn tight_budget_returns_timeout_with_never_fallback() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url.clone());

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");

    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;
    let inner_tx = make_inner_tx(&rpc, &payer).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    // ByDeadline with a deadline already in the past — the deadline
    // path produces `TimeoutReason::Deadline` on first budget check.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let deadline_secs = now_secs.saturating_sub(1); // 1 second ago

    let builder = BundleBuilder::from_single_tx(
        client,
        cfg,
        payer.insecure_clone(),
        inner_tx,
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::ByDeadline {
            deadline_unix_secs: deadline_secs,
        },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    );

    let submit_started = Instant::now();
    let handle = builder.submit().await.expect("submit");
    eprintln!("bundle submitted in {:.2?}", submit_started.elapsed());

    let res = handle.await_outcome().await;
    eprintln!(
        "bundle terminal in {:.2?}: {:?}",
        submit_started.elapsed(),
        res
    );

    // Expect Timeout. The bundle would land if we polled (single
    // validator + 100% land rate) but our budget check fires first.
    assert!(
        matches!(res, Err(BundleError::Timeout(_))),
        "expected Err(Timeout(_)), got {:?}",
        res
    );
}

// =====================================================================
// Multi-tx e2e (Phase 5-T-5)
// =====================================================================
//
// Phase 2 shipped `BundleBuilder::from_txs(1-4 inner)` + `add_tx()`
// builder pattern. These tests exercise those paths against the real
// Jito-fork validator + stub Block Engine for two builder-relevant
// shapes:
//
// - **2-tx bundle** — Compound atomic-liquidate + collateral-claim shape
// - **3-tx bundle** — Cardo / MetaHook composition shape
//
// 4-tx (max-inner) is left to JB7b (real-testnet); the local stub
// doesn't add value over wiremock once we've proven the wire shape on
// 2 + 3.

/// Build a self-transfer of `lamports` lamports for unique tx bytes.
async fn make_self_transfer(
    rpc: &RpcClient,
    payer: &Keypair,
    lamports: u64,
) -> VersionedTransaction {
    let blockhash: Hash = rpc
        .get_latest_blockhash()
        .await
        .expect("get_latest_blockhash");
    let pk = payer.pubkey();
    let ix = system_ix::transfer(&pk, &pk, lamports);
    let message = v0::Message::try_compile(&pk, &[ix], &[], blockhash).expect("compile");
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer]).expect("sign")
}

/// 2-tx multi-tx bundle: two distinct self-transfers + builder-added tip
/// → 3 base58 entries to `sendBundle`. Asserts BundleOutcome::Landed
/// surfaces 3 signatures.
#[tokio::test]
#[ignore]
async fn multi_tx_two_inner_lands_with_three_sigs() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url.clone());

    eprintln!("vm_endpoints: bundle={} rpc={}", bundle_url, rpc_url);
    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");

    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;
    eprintln!("airdrop funded: {}", payer.pubkey());

    let inner_a = make_self_transfer(&rpc, &payer, 1).await;
    let inner_b = make_self_transfer(&rpc, &payer, 2).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let builder = BundleBuilder::from_txs(
        client,
        cfg,
        payer.insecure_clone(),
        vec![inner_a, inner_b],
        TipStrategy::Fixed { lamports: 50_000 },
        LandingTarget::BySlots { slots: 10 },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    )
    .expect("2-tx from_txs constructs");

    let submit_started = Instant::now();
    let handle = builder.submit().await.expect("submit");
    eprintln!("2-tx bundle submitted in {:.2?}", submit_started.elapsed());

    let outcome = handle.await_outcome().await.expect("await_outcome");
    eprintln!(
        "2-tx bundle terminal in {:.2?}: {:?}",
        submit_started.elapsed(),
        outcome
    );

    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot,
            tip_requested_lamports,
        } => {
            assert_eq!(
                sigs.len(),
                3,
                "expected 3 sigs (2 inner + 1 tip), got {}",
                sigs.len()
            );
            assert_eq!(tip_requested_lamports, 50_000, "fixed-tip should match");
            assert!(slot > 0, "landed slot must be non-zero");
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

/// 3-tx multi-tx bundle via the builder-pattern API: validates that
/// `BundleBuilder::new(...).add_tx(...).add_tx(...).add_tx(...).submit()`
/// works end-to-end with a real Block Engine. 3 inner + 1 tip = 4 sigs.
#[tokio::test]
#[ignore]
async fn multi_tx_three_inner_via_builder_pattern_lands_with_four_sigs() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url.clone());

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");

    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;
    eprintln!("airdrop funded: {}", payer.pubkey());

    let tx_a = make_self_transfer(&rpc, &payer, 1).await;
    let tx_b = make_self_transfer(&rpc, &payer, 2).await;
    let tx_c = make_self_transfer(&rpc, &payer, 3).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    // Builder-pattern composition with explicit per-call overrides.
    let builder = BundleBuilder::new(client, cfg, payer.insecure_clone(), blockhash)
        .add_tx(tx_a)
        .add_tx(tx_b)
        .add_tx(tx_c)
        .with_tip_strategy(TipStrategy::Fixed { lamports: 75_000 })
        .with_landing_target(LandingTarget::BySlots { slots: 10 })
        .with_fallback(FallbackPolicy::NeverFallback);

    assert_eq!(builder.inner_tx_count(), 3, "builder accumulates 3 inner txs");

    let submit_started = Instant::now();
    let handle = builder.submit().await.expect("submit");
    eprintln!("3-tx bundle submitted in {:.2?}", submit_started.elapsed());

    let outcome = handle.await_outcome().await.expect("await_outcome");
    eprintln!(
        "3-tx bundle terminal in {:.2?}: {:?}",
        submit_started.elapsed(),
        outcome
    );

    match outcome {
        BundleOutcome::Landed {
            sigs,
            slot,
            tip_requested_lamports,
        } => {
            assert_eq!(
                sigs.len(),
                4,
                "expected 4 sigs (3 inner + 1 tip), got {}",
                sigs.len()
            );
            assert_eq!(
                tip_requested_lamports, 75_000,
                "fixed-tip override should win"
            );
            assert!(slot > 0, "landed slot must be non-zero");
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

// =====================================================================
// Examples-as-tests (Phase 5-T-5)
// =====================================================================
//
// Per the test-taxonomy rule: "Examples must double as #[ignore] e2e
// tests so they have an automation handle, not just a manual `cargo
// run` path." Each test below mirrors the pattern of one of the
// `examples/*.rs` files. The examples remain run-able as docs but now
// there's also an automated check that the patterns still produce
// `Landed` outcomes against a real Block Engine.

/// **Mirrors `examples/cardo_compose.rs`** — 3-tx atomic compose flow
/// (swap + lend + claim shape) using `BundleBuilder::new(...).add_tx()`
/// chain. The example uses RetryAsBundle policy; this test uses
/// NeverFallback so the assertion stays simple on the 100%-land VM.
#[tokio::test]
#[ignore]
async fn example_cardo_compose_pattern_lands() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url);

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");
    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;

    let swap_tx = make_self_transfer(&rpc, &payer, 1).await;
    let lend_tx = make_self_transfer(&rpc, &payer, 2).await;
    let claim_tx = make_self_transfer(&rpc, &payer, 3).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let handle = BundleBuilder::new(client, cfg, payer.insecure_clone(), blockhash)
        .add_tx(swap_tx)
        .add_tx(lend_tx)
        .add_tx(claim_tx)
        .with_tip_strategy(TipStrategy::Fixed { lamports: 100_000 })
        .with_landing_target(LandingTarget::BySlots { slots: 10 })
        .with_fallback(FallbackPolicy::NeverFallback)
        .submit()
        .await
        .expect("cardo compose submit");

    let outcome = handle.await_outcome().await.expect("cardo await_outcome");
    match outcome {
        BundleOutcome::Landed { sigs, .. } => {
            assert_eq!(sigs.len(), 4, "cardo: 3 inner + 1 tip = 4 sigs");
        }
        other => panic!("cardo: expected Landed, got {other:?}"),
    }
}

/// **Mirrors `examples/compound_liquidate.rs`** — 2-tx atomic
/// liquidate + collateral-claim flow. Uses `BundleBuilder::from_txs`
/// with `NeverFallback` (lost race = move on for liquidations). The
/// example uses a Custom tip closure (p95 with 100k floor); we pin
/// Fixed here so the test asserts a concrete tip value.
#[tokio::test]
#[ignore]
async fn example_compound_liquidate_pattern_lands() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url);

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");
    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;

    let liquidate_tx = make_self_transfer(&rpc, &payer, 1).await;
    let claim_collateral_tx = make_self_transfer(&rpc, &payer, 2).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let handle = BundleBuilder::from_txs(
        client,
        cfg,
        payer.insecure_clone(),
        vec![liquidate_tx, claim_collateral_tx],
        TipStrategy::Fixed { lamports: 100_000 },
        LandingTarget::BySlots { slots: 10 },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    )
    .expect("compound liquidate constructs")
    .submit()
    .await
    .expect("compound submit");

    let outcome = handle.await_outcome().await.expect("compound await_outcome");
    match outcome {
        BundleOutcome::Landed {
            sigs,
            tip_requested_lamports,
            ..
        } => {
            assert_eq!(sigs.len(), 3, "compound: 2 inner + 1 tip = 3 sigs");
            assert_eq!(tip_requested_lamports, 100_000);
        }
        other => panic!("compound: expected Landed, got {other:?}"),
    }
}

/// **Mirrors `examples/metahook_callback.rs`** — 3-tx hook execution
/// (transfer + EVM callback + post-update). Uses builder-pattern;
/// the example uses Percentile tip + RetryAsBundle, this test
/// substitutes Fixed tip + NeverFallback so the assertion is concrete.
#[tokio::test]
#[ignore]
async fn example_metahook_callback_pattern_lands() {
    let Some((bundle_url, rpc_url)) = vm_endpoints() else {
        return;
    };
    let rpc = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
    let cfg = bundler_config_for_vm(bundle_url);

    let client: Arc<JitoBundleClient> = JitoBundleClient::new(&cfg)
        .await
        .expect("JitoBundleClient::new");
    let payer = airdrop_payer(&rpc, LAMPORTS_PER_SOL).await;

    let transfer_tx = make_self_transfer(&rpc, &payer, 1).await;
    let metahook_callback_tx = make_self_transfer(&rpc, &payer, 2).await;
    let post_update_tx = make_self_transfer(&rpc, &payer, 3).await;
    let blockhash = rpc.get_latest_blockhash().await.expect("blockhash");

    let handle = BundleBuilder::new(client, cfg, payer.insecure_clone(), blockhash)
        .add_tx(transfer_tx)
        .add_tx(metahook_callback_tx)
        .add_tx(post_update_tx)
        .with_landing_target(LandingTarget::BySlots { slots: 10 })
        .with_fallback(FallbackPolicy::NeverFallback)
        .submit()
        .await
        .expect("metahook submit");

    let outcome = handle.await_outcome().await.expect("metahook await_outcome");
    match outcome {
        BundleOutcome::Landed { sigs, .. } => {
            assert_eq!(sigs.len(), 4, "metahook: 3 inner + 1 tip = 4 sigs");
        }
        other => panic!("metahook: expected Landed, got {other:?}"),
    }
}
