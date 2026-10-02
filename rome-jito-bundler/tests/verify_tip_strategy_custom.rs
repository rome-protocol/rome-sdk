//! `TipStrategy::Custom` lets builders supply a closure that computes the
//! tip from `(TipFloorSnapshot, BundlerConfig) -> u64` (lamports).
//!
//! This unlocks builder-defined tip curves (fee-per-CU, congestion-adaptive,
//! per-account-priority) without forcing every variant into the enum. The
//! variant is `#[serde(skip)]`-ed so operators can't accidentally configure
//! it from a JSON file — Custom is for code-side construction, not config.
//!
//! Returned lamports are still clamped by `BundlerConfig.min/max_tip_lamports`
//! at the caller (`BundleBuilder::compute_tip`).

use rome_jito_bundler::{
    BundlerConfig, Cluster, FallbackPolicy, LandingTarget, TipFloorSnapshot, TipStrategy,
};
use std::sync::Arc;

fn synthetic_snapshot() -> TipFloorSnapshot {
    TipFloorSnapshot {
        time: "2026-05-09T00:00:00Z".to_string(),
        landed_tips_25th_percentile: 500e-9,
        landed_tips_50th_percentile: 1_000e-9,
        landed_tips_75th_percentile: 5_000e-9,
        landed_tips_95th_percentile: 50_000e-9,
        landed_tips_99th_percentile: 100_000e-9,
        ema_landed_tips_50th_percentile: 1_000e-9,
    }
}

fn synthetic_config() -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: None,
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
        default_landing_target: LandingTarget::BySlots { slots: 5 },
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 1_000,
        evm_priority_fee_threshold_wei: None,
    }
}

#[test]
fn custom_tip_strategy_evaluates_closure() {
    // Builder-defined: tip = max(p50, 12_345 lamports).
    let tip_fn: Arc<dyn Fn(&TipFloorSnapshot, &BundlerConfig) -> u64 + Send + Sync> =
        Arc::new(|snap, _cfg| snap.percentile_lamports(50).max(12_345));
    let strategy = TipStrategy::Custom(tip_fn);

    match &strategy {
        TipStrategy::Custom(f) => {
            let lamports = f(&synthetic_snapshot(), &synthetic_config());
            // p50 = 1_000 lamports < floor 12_345 → returns 12_345.
            assert_eq!(lamports, 12_345);
        }
        _ => panic!("expected Custom variant"),
    }
}

#[test]
fn custom_tip_strategy_clones() {
    // Closures wrapped in Arc must be Clone — needed because BundleBuilder
    // takes TipStrategy by value but the strategy is also stored in
    // BundlerConfig.default_tip_strategy and may be cloned there.
    let tip_fn: Arc<dyn Fn(&TipFloorSnapshot, &BundlerConfig) -> u64 + Send + Sync> =
        Arc::new(|_snap, _cfg| 7_777);
    let strategy = TipStrategy::Custom(tip_fn);
    let cloned = strategy.clone();
    match cloned {
        TipStrategy::Custom(f) => {
            assert_eq!(f(&synthetic_snapshot(), &synthetic_config()), 7_777);
        }
        _ => panic!("expected Custom variant after clone"),
    }
}

#[test]
fn custom_tip_strategy_debug_does_not_leak_closure_internals() {
    // Debug impl prints `Custom(<fn>)` rather than trying to render the
    // closure body. Ensures the Debug impl is non-panicking + bounded.
    let tip_fn: Arc<dyn Fn(&TipFloorSnapshot, &BundlerConfig) -> u64 + Send + Sync> =
        Arc::new(|_, _| 42);
    let strategy = TipStrategy::Custom(tip_fn);
    let debug = format!("{:?}", strategy);
    assert!(debug.contains("Custom"), "Debug output should contain 'Custom', got {debug}");
}

#[test]
fn fixed_and_percentile_variants_still_work() {
    // Backwards-compat: the Custom addition must not break Fixed/Percentile.
    let _: TipStrategy = TipStrategy::Fixed { lamports: 50_000 };
    let _: TipStrategy = TipStrategy::Percentile { p: 75 };
}
