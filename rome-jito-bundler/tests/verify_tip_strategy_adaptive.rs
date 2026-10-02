//! `TipStrategy::Adaptive` self-tuning tip variant.
//!
//! Phase 4.C: scaffolds an adaptive tip strategy that scales tip up by
//! `step_factor` when recent landed-rate falls below `target_landed_pct`,
//! otherwise stays at `base_lamports`. Production tuning (curve shape,
//! smoothing, hysteresis) is deferred to v2 after JB7b yields real
//! testnet baselines; v1 ships the scaffolding so builders can opt in.
//!
//! ```ignore
//! TipStrategy::Adaptive {
//!     base_lamports: 50_000,
//!     target_landed_pct: 0.85,  // 85%
//!     step_factor: 2.0,
//! }
//! ```
//!
//! The closure-with-counters seam (`recent_landed_n` / `recent_attempted_n`)
//! is gated behind the `metrics` feature — when enabled, `compute_tip`
//! reads live counters from the prometheus registry; when disabled, the
//! adaptive strategy effectively returns `base_lamports` (no signal to
//! tune from).

use rome_jito_bundler::TipStrategy;

#[test]
fn adaptive_variant_constructs() {
    let s = TipStrategy::Adaptive {
        base_lamports: 50_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    match s {
        TipStrategy::Adaptive {
            base_lamports,
            target_landed_pct,
            step_factor,
        } => {
            assert_eq!(base_lamports, 50_000);
            assert!((target_landed_pct - 0.85).abs() < 1e-9);
            assert!((step_factor - 2.0).abs() < 1e-9);
        }
        _ => panic!("expected Adaptive variant"),
    }
}

#[test]
fn adaptive_clones() {
    let s = TipStrategy::Adaptive {
        base_lamports: 25_000,
        target_landed_pct: 0.80,
        step_factor: 1.5,
    };
    let cloned = s.clone();
    match cloned {
        TipStrategy::Adaptive { base_lamports, .. } => {
            assert_eq!(base_lamports, 25_000);
        }
        _ => panic!("expected Adaptive variant after clone"),
    }
}

#[test]
fn adaptive_serializes_via_serde_kebab_case() {
    // External operators can configure Adaptive in JSON / YAML config:
    // { "kind": "adaptive", "base_lamports": 50000, "target_landed_pct": 0.85, "step_factor": 2.0 }
    let s = TipStrategy::Adaptive {
        base_lamports: 50_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    let v = serde_json::to_value(&s).expect("Adaptive must serialize");
    let back: TipStrategy = serde_json::from_value(v).expect("Adaptive must round-trip");
    match back {
        TipStrategy::Adaptive {
            base_lamports,
            target_landed_pct,
            step_factor,
        } => {
            assert_eq!(base_lamports, 50_000);
            assert!((target_landed_pct - 0.85).abs() < 1e-9);
            assert!((step_factor - 2.0).abs() < 1e-9);
        }
        _ => panic!("expected Adaptive variant after round-trip"),
    }
}

// ---- LandingEstimate algorithm exercise ----
//
// `estimate()` is the pure-math entry that BOTH `BundleBuilder::compute_tip`
// and `BundleBuilder::estimate_landing` defer to for Adaptive. The tests
// below pin the algorithm directly on `estimate()` rather than on a live
// builder — keeps the scope tight and avoids needing a JitoBundleClient
// fixture.

use rome_jito_bundler::{
    BundlerConfig, Cluster, FallbackPolicy, LandingTarget, TipFloorSnapshot,
    estimate as estimate_fn,
};

fn snap_for_estimate() -> TipFloorSnapshot {
    TipFloorSnapshot {
        time: "synth".into(),
        landed_tips_25th_percentile: 1e-6, // 1_000 lamports
        landed_tips_50th_percentile: 1e-5, // 10_000
        landed_tips_75th_percentile: 1e-4, // 100_000
        landed_tips_95th_percentile: 1e-3, // 1_000_000
        landed_tips_99th_percentile: 1e-2, // 10_000_000
        ema_landed_tips_50th_percentile: 1e-5,
    }
}

fn cfg_for_estimate() -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: None,
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 0 },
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
fn adaptive_uses_base_when_below_cold_start_threshold() {
    // recent_attempted_n < 5 → use base_lamports regardless of landed rate.
    let s = TipStrategy::Adaptive {
        base_lamports: 50_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    let est = estimate_fn(&s, &snap_for_estimate(), &cfg_for_estimate(), 1.0, 0, 4);
    // tip_percentile of 50_000 → between p50 (10_000) and p75 (100_000)
    // ≈ between 50.0 and 75.0. Pin it's NOT 75+ (which would mean step
    // applied: 50_000 * 2 = 100_000, exactly p75).
    assert!(
        est.tip_percentile < 75.0,
        "expected base tip (50k) percentile < 75, got {}",
        est.tip_percentile
    );
}

#[test]
fn adaptive_stays_at_base_when_landed_rate_meets_target() {
    // 85 / 100 = 85% rate, target 0.85 → no step.
    let s = TipStrategy::Adaptive {
        base_lamports: 50_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    let est = estimate_fn(&s, &snap_for_estimate(), &cfg_for_estimate(), 1.0, 85, 100);
    assert!(
        est.tip_percentile < 75.0,
        "expected base tip (no step), got percentile {}",
        est.tip_percentile
    );
}

#[test]
fn adaptive_steps_up_when_landed_rate_below_target() {
    // 70 / 100 = 70%, target 0.85 → step: 50_000 * 2.0 = 100_000 = p75.
    let s = TipStrategy::Adaptive {
        base_lamports: 50_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    let est = estimate_fn(&s, &snap_for_estimate(), &cfg_for_estimate(), 1.0, 70, 100);
    assert!(
        (est.tip_percentile - 75.0).abs() < 0.01,
        "expected stepped tip (100k = p75), got percentile {}",
        est.tip_percentile
    );
}

#[test]
fn adaptive_clamps_to_max_tip() {
    // base 9M, step 2x = 18M, max_tip 10M → clamp to 10M (= p99).
    let s = TipStrategy::Adaptive {
        base_lamports: 9_000_000,
        target_landed_pct: 0.85,
        step_factor: 2.0,
    };
    let est = estimate_fn(&s, &snap_for_estimate(), &cfg_for_estimate(), 1.0, 50, 100);
    // After clamp to max_tip 10M = p99, tip_percentile == 99.0.
    assert!(
        (est.tip_percentile - 99.0).abs() < 0.01,
        "expected clamp to max_tip (p99), got percentile {}",
        est.tip_percentile
    );
}

