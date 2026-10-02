//! Provisional v1 landing-probability estimator.
//!
//! Composes two known-shape inputs into a `LandingEstimate`:
//!
//! 1. The percentile our caller's tip would land at, given a [`TipFloorSnapshot`]
//!    of recent landed-tip percentiles. The snapshot is sourced from Jito's
//!    `getTipFloor` REST endpoint and cached by the tip-floor poller (JB1).
//! 2. The fraction of the next N slots that are scheduled to be produced by a
//!    Jito-eligible leader (`leader_coverage_pct`). Phase 4.A shipped a
//!    pluggable [`crate::leader_schedule::LeaderScheduleSource`] async trait —
//!    callers wire a Solana-RPC-backed source via
//!    `BundleBuilder::with_leader_schedule_source`. When no source is wired,
//!    the value falls back to `1.0` (overestimates). Source errors also fall
//!    back to `1.0` with a `tracing::warn!` (estimate is informational;
//!    degraded > broken).
//!
//! ## Probability formula
//!
//! ```text
//! p_win_given_leader = step_function(tip_percentile)
//! probability        = leader_coverage_pct × p_win_given_leader
//! ```
//!
//! The step function — `0.99` at p≥95, `0.97` at p≥75, `0.92` at p≥50, `0.80`
//! at p≥25, `0.60` below — comes from public Jito quotes (v1 heuristic).
//! v2 replaces it with a measured curve from a mainnet data-collection campaign.
//!
//! ## Network applicability — mainnet-only
//!
//! **This estimator is meaningful on Solana mainnet only.** Two structural reasons:
//!
//! 1. **`getTipFloor` is mainnet-only.** Solana testnet's Jito Block Engine returns
//!    `-32601 method not found`, so the [`TipFloorSnapshot`] input is undefined.
//!    `TipStrategy::Percentile` / `Custom` are blind on testnet.
//! 2. **Testnet has minimal Jito auction pressure.** Empirically measured during
//!    JB7b on 2026-05-11: landing rate is statistically flat at 92–98% across two
//!    orders of magnitude of tip (1K–100K lamports), against the step function's
//!    predicted 60→99% curve. With no real auction, tip percentile is not the
//!    dominant driver of landing rate.
//!
//! Treat `LandingEstimate.probability` as unreliable on testnet.
//!
//! ## Why the formula is "deliberately simple"
//!
//! This is explicitly provisional. Callers (Cardo, Compound
//! liquidator, MEV) tell us in v2 review what fields are decision-useful,
//! then we revise. Phase 4.D shipped
//! [`crate::strategy::LandingTarget::Likelihood`] which DOES gate submission
//! on this estimate — `BundleHandle::await_outcome` calls
//! [`estimate`] on every poll and declares timeout once
//! `probability * 100 < min_pct`. Operators picking Likelihood need to know
//! the formula's coarseness.

use crate::{client::TipFloorSnapshot, config::BundlerConfig, strategy::TipStrategy};

/// Provisional estimate of how likely a bundle is to land, plus the
/// percentile-shaped tip metadata that informed the estimate.
///
/// Caller decides what to do with the value: gate submission, log it for
/// post-hoc analysis, surface it in a UI dropdown ("you'll probably land in
/// the next 5 slots"), etc. The bundler itself does not consume this struct.
#[derive(Debug, Clone)]
pub struct LandingEstimate {
    /// `[0.0, 1.0]` — provisional v1 estimate. Multiplies `leader_coverage_pct`
    /// by a step-function lookup against `tip_percentile`.
    pub probability: f32,
    /// Where our resolved tip falls inside the snapshot's percentile buckets,
    /// linear-interpolated between the 5 known boundaries (25/50/75/95/99).
    /// Below p25 returns a value < 25.0; above p99 returns 99.0.
    pub tip_percentile: f32,
    /// Recent landed bundle count. Backed by the
    /// `rome_jito_bundle_landed_total{network}` Prometheus counter when the
    /// `metrics` feature is enabled; `0` otherwise. Used by
    /// `TipStrategy::Adaptive`'s cold-start guard.
    pub recent_landed_n: u32,
    /// Recent attempted bundle count. Backed by the
    /// `rome_jito_bundle_submitted_total{network}` Prometheus counter when
    /// the `metrics` feature is enabled; `0` otherwise.
    pub recent_attempted_n: u32,
    /// Fraction of the immediate-future slots produced by Jito-eligible
    /// leaders. Sourced from
    /// [`crate::leader_schedule::LeaderScheduleSource::jito_coverage_pct`]
    /// when a source is wired via `BundleBuilder::with_leader_schedule_source`;
    /// `1.0` when no source is wired or the source returned `Err` (degraded
    /// fallback — overestimates).
    pub leader_coverage_pct: f32,
    /// Convenience copy of `tip_p50` — exposed because some consumers expect a
    /// "median tip" key in their telemetry path.
    pub recent_median_tip: u64,
    /// Direct reads from the snapshot.
    pub tip_p50: u64,
    pub tip_p75: u64,
    /// Linear interpolation between p75 and p95. Jito only publishes 5
    /// percentiles (25/50/75/95/99); p90 is computed here.
    pub tip_p90: u64,
    pub tip_p95: u64,
}

/// Resolve `tip_strategy` to a concrete lamport value (clamped to
/// `[bundler_config.min_tip_lamports, bundler_config.max_tip_lamports]`),
/// then build a [`LandingEstimate`].
///
/// Pure function — no async, no I/O, no clock reads. Lets tests pass
/// synthetic snapshots in directly. `&BundlerConfig` is required because
/// `TipStrategy::Custom` closures take it; for `Fixed` / `Percentile`
/// only `min/max_tip_lamports` are read off it.
pub fn estimate(
    tip_strategy: &TipStrategy,
    snapshot: &TipFloorSnapshot,
    bundler_config: &BundlerConfig,
    leader_coverage_pct: f32,
    recent_landed_n: u32,
    recent_attempted_n: u32,
) -> LandingEstimate {
    let min_tip = bundler_config.min_tip_lamports;
    let max_tip = bundler_config.max_tip_lamports;
    let our_tip = match tip_strategy {
        TipStrategy::Fixed { lamports } => (*lamports).clamp(min_tip, max_tip),
        TipStrategy::Percentile { p } => snapshot.percentile_lamports(*p).clamp(min_tip, max_tip),
        TipStrategy::Custom(f) => f(snapshot, bundler_config).clamp(min_tip, max_tip),
        TipStrategy::Adaptive {
            base_lamports,
            target_landed_pct,
            step_factor,
        } => {
            // Mirror BundleBuilder::compute_tip's Adaptive arm so estimate
            // and submission stay aligned: cold-start guard at 5 attempts,
            // step up when recent rate falls below target.
            let resolved = if recent_attempted_n < 5 {
                *base_lamports
            } else {
                let landed_rate = (recent_landed_n as f32) / (recent_attempted_n as f32);
                if landed_rate >= *target_landed_pct {
                    *base_lamports
                } else {
                    (*base_lamports as f32 * step_factor.max(1.0)) as u64
                }
            };
            resolved.clamp(min_tip, max_tip)
        }
    };
    let tip_percentile = percentile_of(our_tip, snapshot);
    // Mainnet-tuned step function from public Jito quotes (spec §"v1 heuristic").
    // JB7b 2026-05-11 testnet sweep showed this curve does NOT match testnet
    // empirics (flat 92–98% across 1K–100K-lamport tips vs predicted 60→99%);
    // the mismatch is structural (no auction pressure on testnet) and not
    // tunable from testnet data — see module-level docstring.
    let p_win_given_leader: f32 = if tip_percentile >= 95.0 {
        0.99
    } else if tip_percentile >= 75.0 {
        0.97
    } else if tip_percentile >= 50.0 {
        0.92
    } else if tip_percentile >= 25.0 {
        0.80
    } else {
        0.60
    };
    let probability = (leader_coverage_pct * p_win_given_leader).min(1.0);
    let p50 = snapshot.percentile_lamports(50);
    LandingEstimate {
        probability,
        tip_percentile,
        recent_landed_n,
        recent_attempted_n,
        leader_coverage_pct,
        recent_median_tip: p50,
        tip_p50: p50,
        tip_p75: snapshot.percentile_lamports(75),
        tip_p90: interpolate_p90(snapshot),
        tip_p95: snapshot.percentile_lamports(95),
    }
}

/// Map `lamports` into the 5-bucket percentile space of `s`. Linear-interpolate
/// between adjacent buckets:
///
/// - `lamports < p25`  → linearly interpolated below 25.0 (clamped at 0.0).
/// - `lamports == p25` → 25.0.
/// - `p25 < lamports < p50` → in `[25.0, 50.0]`.
/// - … and so on through p99.
/// - `lamports >= p99` → 99.0.
///
/// Pure; no panics; bucket-equal-zero edges fall through to the bucket
/// boundary (e.g., `p50 == p75 == 0` in a quiet market all map to 99.0
/// because every reading is "at or above the highest known bucket").
pub(crate) fn percentile_of(lamports: u64, s: &TipFloorSnapshot) -> f32 {
    let buckets: [(f32, u64); 5] = [
        (25.0, s.percentile_lamports(25)),
        (50.0, s.percentile_lamports(50)),
        (75.0, s.percentile_lamports(75)),
        (95.0, s.percentile_lamports(95)),
        (99.0, s.percentile_lamports(99)),
    ];

    // Below the first bucket: linearly interpolate from 0 to 25 against
    // `lamports / p25`.
    let (lo_p, lo_lamports) = buckets[0];
    if lamports < lo_lamports {
        if lo_lamports == 0 {
            return lo_p;
        }
        let frac = lamports as f32 / lo_lamports as f32;
        return frac * lo_p;
    }

    // Walk pairs of adjacent buckets; if `lamports` falls between, linearly
    // interpolate.
    for window in buckets.windows(2) {
        let (lo_p, lo_lamports) = window[0];
        let (hi_p, hi_lamports) = window[1];
        if lamports >= lo_lamports && lamports <= hi_lamports {
            if hi_lamports == lo_lamports {
                return hi_p; // degenerate bucket; bucket boundary
            }
            let span_lamports = (hi_lamports - lo_lamports) as f32;
            let frac = (lamports - lo_lamports) as f32 / span_lamports;
            return lo_p + frac * (hi_p - lo_p);
        }
    }

    // Above p99 (the highest known bucket): saturate at 99.0.
    99.0
}

/// Interpolate p90 between p75 and p95.
///
/// p90 is 75% of the way from p75 to p95 in percentile-space (p75 + 15 = p90,
/// p95 - 5 = p90, so p90 - p75 = 15 and p95 - p75 = 20, giving 15/20 = 0.75).
/// Linear-interpolate the lamport value with the same fraction.
pub(crate) fn interpolate_p90(s: &TipFloorSnapshot) -> u64 {
    let p75 = s.percentile_lamports(75);
    let p95 = s.percentile_lamports(95);
    if p95 <= p75 {
        return p75;
    }
    p75 + (p95 - p75) * 75 / 100
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{FallbackPolicy, LandingTarget};
    use crate::config::Cluster;

    /// A snapshot with realistic Jito-shaped percentile values (lamports
    /// ~1k → 1M across the curve). Numbers chosen so each test can pin a tip
    /// at a known percentile.
    fn synth_snapshot() -> TipFloorSnapshot {
        TipFloorSnapshot {
            time: "synth".into(),
            // p25 = 1_000 lamports = 1e-6 SOL
            landed_tips_25th_percentile: 1e-6,
            // p50 = 10_000 lamports = 1e-5 SOL
            landed_tips_50th_percentile: 1e-5,
            // p75 = 100_000 lamports = 1e-4 SOL
            landed_tips_75th_percentile: 1e-4,
            // p95 = 1_000_000 lamports = 1e-3 SOL
            landed_tips_95th_percentile: 1e-3,
            // p99 = 10_000_000 lamports = 1e-2 SOL
            landed_tips_99th_percentile: 1e-2,
            ema_landed_tips_50th_percentile: 1e-5,
        }
    }

    /// Tests use this to construct the `&BundlerConfig` parameter required
    /// by `estimate()`. The min/max tip values are the bounds the test
    /// cases were originally written against; other config fields are
    /// irrelevant to landing-estimate math.
    fn synth_cfg(min_tip: u64, max_tip: u64) -> BundlerConfig {
        BundlerConfig {
            cluster: Cluster::Devnet,
            block_engine_url: None,
            block_engine_url_per_chain: Default::default(),
            enable_for_cross_rollup: true,
            default_tip_strategy: TipStrategy::Fixed { lamports: 0 },
            default_landing_target: LandingTarget::BySlots { slots: 5 },
            default_fallback_policy: FallbackPolicy::NeverFallback,
            min_tip_lamports: min_tip,
            max_tip_lamports: max_tip,
            poll_interval_ms: 5_000,
            http_timeout_ms: 1_000,
            evm_priority_fee_threshold_wei: None,
        }
    }

    #[test]
    fn high_percentile_tip_yields_high_probability() {
        // Tip at p99 (10M lamports) with full leader coverage → ≥ 0.99.
        let est = estimate(
            &TipStrategy::Fixed { lamports: 10_000_000 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            1.0,    // 100% leader coverage
            0,
            0,
        );
        assert!(
            est.probability >= 0.99,
            "expected probability >= 0.99, got {}",
            est.probability
        );
        assert!(
            est.tip_percentile >= 95.0,
            "expected tip_percentile >= 95.0, got {}",
            est.tip_percentile
        );
    }

    #[test]
    fn low_leader_coverage_caps_probability() {
        // p99 tip × 10% leader coverage ≈ 0.099; assert below 0.15 ceiling.
        let est = estimate(
            &TipStrategy::Fixed { lamports: 10_000_000 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            0.10,
            0,
            0,
        );
        assert!(
            est.probability < 0.15,
            "expected probability < 0.15 (capped by 10% leader coverage), got {}",
            est.probability
        );
    }

    #[test]
    fn min_tip_clamp_visible_in_estimate() {
        // Caller asks for 100 lamports; min_tip = 1_000. The clamp should
        // promote the effective tip to 1_000, which sits at the p25 boundary
        // → tip_percentile == 25.0 (not the percentile we'd get at 100, which
        // is < p25).
        let est = estimate(
            &TipStrategy::Fixed { lamports: 100 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            1.0,
            0,
            0,
        );
        assert!(
            (est.tip_percentile - 25.0).abs() < 0.01,
            "expected tip_percentile == 25.0 after clamp to 1_000, got {}",
            est.tip_percentile
        );
        // Also assert the win-given-leader floor for ≥ p25 is 0.80.
        assert!(
            (est.probability - 0.80).abs() < 0.01,
            "expected probability ≈ 0.80 at p25, got {}",
            est.probability
        );
    }

    #[test]
    fn max_tip_clamp_caps_effective_tip_at_p99() {
        // Tip raw = 100_000_000 lamports (above the snapshot's p99 = 10M).
        // max_tip = 10_000_000 → effective tip = 10M, which is the p99 boundary.
        let est = estimate(
            &TipStrategy::Fixed { lamports: 100_000_000 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            1.0,
            0,
            0,
        );
        assert!(
            (est.tip_percentile - 99.0).abs() < 0.01,
            "expected tip_percentile == 99.0 (capped by max_tip), got {}",
            est.tip_percentile
        );
    }

    #[test]
    fn percentile_strategy_walks_buckets() {
        // TipStrategy::Percentile { p: 95 } → snapshot.percentile_lamports(95)
        // → 1M, which sits at the p95 boundary → tip_percentile == 95.0.
        let est = estimate(
            &TipStrategy::Percentile { p: 95 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            1.0,
            0,
            0,
        );
        assert!(
            (est.tip_percentile - 95.0).abs() < 0.01,
            "expected tip_percentile == 95.0, got {}",
            est.tip_percentile
        );
        // p_win_given_leader = 0.99 above p95.
        assert!(
            (est.probability - 0.99).abs() < 0.01,
            "expected probability ≈ 0.99, got {}",
            est.probability
        );
    }

    #[test]
    fn p90_interpolated_between_p75_and_p95() {
        let s = synth_snapshot();
        let p90 = interpolate_p90(&s);
        let p75 = s.percentile_lamports(75); // 100_000
        let p95 = s.percentile_lamports(95); // 1_000_000
        // p75 + 75% * (p95 - p75) = 100_000 + 0.75 * 900_000 = 775_000
        assert_eq!(p90, 775_000);
        assert!(p90 > p75 && p90 < p95);
    }

    #[test]
    fn percentile_of_below_p25_returns_below_25() {
        // 500 lamports is half of p25 (1_000) → 12.5.
        let s = synth_snapshot();
        let p = percentile_of(500, &s);
        assert!(
            (p - 12.5).abs() < 0.01,
            "expected ≈ 12.5, got {}",
            p
        );
    }

    #[test]
    fn percentile_of_above_p99_saturates_at_99() {
        let s = synth_snapshot();
        let p = percentile_of(1_000_000_000, &s);
        assert!((p - 99.0).abs() < 0.01, "expected 99.0, got {}", p);
    }

    #[test]
    fn percentile_of_at_p50_returns_50() {
        let s = synth_snapshot();
        let p = percentile_of(s.percentile_lamports(50), &s);
        assert!(
            (p - 50.0).abs() < 0.01,
            "expected 50.0, got {}",
            p
        );
    }

    #[test]
    fn estimate_carries_through_recent_counts_and_p50_metadata() {
        let est = estimate(
            &TipStrategy::Fixed { lamports: 5_000 },
            &synth_snapshot(),
            &synth_cfg(1_000, 10_000_000),
            0.5,
            42,
            100,
        );
        assert_eq!(est.recent_landed_n, 42);
        assert_eq!(est.recent_attempted_n, 100);
        assert!((est.leader_coverage_pct - 0.5).abs() < 0.01);
        assert_eq!(est.tip_p50, 10_000);
        assert_eq!(est.recent_median_tip, est.tip_p50);
        assert_eq!(est.tip_p75, 100_000);
        assert_eq!(est.tip_p95, 1_000_000);
        assert_eq!(est.tip_p90, 775_000);
    }
}
