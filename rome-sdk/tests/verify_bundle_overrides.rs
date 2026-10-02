//! `BundleOverrides` shape + resolve-against-config precedence tests.
//!
//! Phase 3 lets builders tune tip / landing / fallback per call without
//! mutating the shared `BundlerConfig`. This is the surface Cardo /
//! Compound / MetaHook reach for when one orchestration step needs a
//! different tip strategy than the other (e.g., a competitive liquidation
//! step inside an otherwise-ordinary compose flow).
//!
//! Coverage:
//! - **Type shape** (3): default-is-all-None, builder chain returns Self,
//!   partial chain only sets one field.
//! - **Resolve precedence positive + negative** (5-T-3 gap closure): each
//!   field, when overridden, takes precedence over the corresponding
//!   `default_*` in `BundlerConfig`. Negative companions: each field unset
//!   → `default_*` used. Plus a non-mutation pin.
//!
//! End-to-end "overrides actually flow into `BundleBuilder` and into the
//! sendBundle wire payload" is covered by Tier 2 against the test VM.

use rome_sdk::rome_jito_bundler::{
    BundlerConfig, Cluster, FallbackPolicy, LandingTarget, TipStrategy,
};
use rome_sdk::BundleOverrides;

// ---- Shape tests ----

#[test]
fn bundle_overrides_default_is_all_none() {
    // Default = no override on any axis = use BundlerConfig's defaults.
    let o = BundleOverrides::default();
    assert!(o.tip_strategy.is_none());
    assert!(o.landing_target.is_none());
    assert!(o.fallback.is_none());
}

#[test]
fn bundle_overrides_builder_methods_chain() {
    // Each `with_*` method returns Self so callers can chain.
    let o = BundleOverrides::default()
        .with_tip_strategy(TipStrategy::Fixed { lamports: 99_999 })
        .with_landing_target(LandingTarget::BySlots { slots: 1 })
        .with_fallback(FallbackPolicy::NeverFallback);
    assert!(o.tip_strategy.is_some());
    assert!(o.landing_target.is_some());
    assert!(o.fallback.is_some());
}

#[test]
fn bundle_overrides_partial_chain_only_sets_one_field() {
    let o = BundleOverrides::default()
        .with_tip_strategy(TipStrategy::Fixed { lamports: 12_345 });
    assert!(o.tip_strategy.is_some());
    assert!(o.landing_target.is_none());
    assert!(o.fallback.is_none());
}

// ---- Resolve-against-config precedence (5-T-3 gap closure) ----
//
// `Rome::send_and_confirm_with_overrides` and `Rome::send_via_bundle_explicit`
// both delegate to `BundleOverrides::resolve_against` for picking
// (tip, landing, fallback). Tests pin the precedence rules so future
// changes can't silently flip the precedence.

fn defaults_config() -> BundlerConfig {
    BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: None,
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        // The "default" values these tests verify are passed through:
        default_tip_strategy: TipStrategy::Fixed { lamports: 11_111 },
        default_landing_target: LandingTarget::BySlots { slots: 33 },
        default_fallback_policy: FallbackPolicy::FallbackToSequential,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    }
}

#[test]
fn resolve_with_all_none_overrides_returns_config_defaults() {
    // Negative case for each field: no override → config default.
    let cfg = defaults_config();
    let overrides = BundleOverrides::default();
    let (tip, landing, fallback) = overrides.resolve_against(&cfg);
    assert!(matches!(tip, TipStrategy::Fixed { lamports: 11_111 }));
    assert!(matches!(landing, LandingTarget::BySlots { slots: 33 }));
    assert!(matches!(fallback, FallbackPolicy::FallbackToSequential));
}

#[test]
fn resolve_with_tip_override_takes_precedence() {
    let cfg = defaults_config();
    let overrides = BundleOverrides::default()
        .with_tip_strategy(TipStrategy::Fixed { lamports: 99_999 });
    let (tip, landing, fallback) = overrides.resolve_against(&cfg);
    assert!(matches!(tip, TipStrategy::Fixed { lamports: 99_999 }));
    // Other axes still fall through to defaults.
    assert!(matches!(landing, LandingTarget::BySlots { slots: 33 }));
    assert!(matches!(fallback, FallbackPolicy::FallbackToSequential));
}

#[test]
fn resolve_with_landing_override_takes_precedence() {
    let cfg = defaults_config();
    let overrides = BundleOverrides::default().with_landing_target(LandingTarget::ByDeadline {
        deadline_unix_secs: 9_999_999,
    });
    let (tip, landing, fallback) = overrides.resolve_against(&cfg);
    assert!(matches!(tip, TipStrategy::Fixed { lamports: 11_111 }));
    assert!(matches!(
        landing,
        LandingTarget::ByDeadline {
            deadline_unix_secs: 9_999_999
        }
    ));
    assert!(matches!(fallback, FallbackPolicy::FallbackToSequential));
}

#[test]
fn resolve_with_fallback_override_takes_precedence() {
    let cfg = defaults_config();
    let overrides = BundleOverrides::default().with_fallback(FallbackPolicy::NeverFallback);
    let (tip, landing, fallback) = overrides.resolve_against(&cfg);
    assert!(matches!(tip, TipStrategy::Fixed { lamports: 11_111 }));
    assert!(matches!(landing, LandingTarget::BySlots { slots: 33 }));
    assert!(matches!(fallback, FallbackPolicy::NeverFallback));
}

#[test]
fn resolve_with_all_overrides_takes_all_precedence() {
    let cfg = defaults_config();
    let overrides = BundleOverrides::default()
        .with_tip_strategy(TipStrategy::Percentile { p: 95 })
        .with_landing_target(LandingTarget::BySlots { slots: 7 })
        .with_fallback(FallbackPolicy::RetryAsBundle { max_attempts: 2 });
    let (tip, landing, fallback) = overrides.resolve_against(&cfg);
    assert!(matches!(tip, TipStrategy::Percentile { p: 95 }));
    assert!(matches!(landing, LandingTarget::BySlots { slots: 7 }));
    assert!(matches!(
        fallback,
        FallbackPolicy::RetryAsBundle { max_attempts: 2 }
    ));
}

#[test]
fn resolve_does_not_mutate_overrides_or_config() {
    // Defensive: resolve_against takes &self + &BundlerConfig — neither
    // should be visibly mutated. Pin this so a future refactor that
    // accidentally uses `mut` on either ref gets caught.
    let cfg = defaults_config();
    let overrides = BundleOverrides::default()
        .with_tip_strategy(TipStrategy::Fixed { lamports: 7_777 });
    let _ = overrides.resolve_against(&cfg);
    let _ = overrides.resolve_against(&cfg); // call twice
    // Original `overrides` still has tip_strategy set.
    assert!(overrides.tip_strategy.is_some());
    // Config still has its original default.
    assert!(matches!(
        cfg.default_tip_strategy,
        TipStrategy::Fixed { lamports: 11_111 }
    ));
}
