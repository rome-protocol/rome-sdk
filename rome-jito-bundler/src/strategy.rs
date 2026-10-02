//! Bundle strategy enums.
//!
//! `TipStrategy` controls how a per-bundle tip is computed.
//! `LandingTarget` controls how long the handle waits before declaring timeout.
//! `FallbackPolicy` controls what happens on timeout.
//!
//! The struct-variant shape (`Fixed { lamports }`, `BySlots { slots }`,
//! `ByDeadline { deadline_unix_secs }`) is used in v1 to keep serde-tagged
//! deserialization stable across config files. Tuple variants would force
//! a numeric-positional JSON shape that's harder to evolve. The deadline is
//! a unix-seconds `u64` because `std::time::SystemTime` does not have a
//! `Serialize`/`Deserialize` impl.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::{client::TipFloorSnapshot, config::BundlerConfig};

/// Builder-defined tip-computation closure shape.
///
/// `Send + Sync` so the strategy can be cloned across tasks. Returned
/// lamports are clamped by `BundlerConfig.min/max_tip_lamports` at the
/// `BundleBuilder::compute_tip` callsite — closures cannot bypass operator
/// safety bounds.
pub type CustomTipFn = Arc<dyn Fn(&TipFloorSnapshot, &BundlerConfig) -> u64 + Send + Sync>;

/// How a bundle's tip is computed before submission.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TipStrategy {
    /// Operator-configured fixed lamports per bundle.
    Fixed { lamports: u64 },
    /// Tip = N-th percentile of recent landed tips (one of 25, 50, 75, 95, 99).
    /// Floor at `BundlerConfig.min_tip_lamports`,
    /// cap at `BundlerConfig.max_tip_lamports`.
    Percentile { p: u8 },
    /// Builder-defined closure `(TipFloorSnapshot, BundlerConfig) -> u64`.
    /// `#[serde(skip)]` because closures don't (de)serialize — operators
    /// MUST use `Fixed` / `Percentile` in JSON/YAML config; builders
    /// construct `Custom` programmatically. Used by Cardo / Compound /
    /// MetaHook for fee-per-CU, congestion-adaptive, and per-account-priority
    /// tip curves that don't fit the closed `Fixed` / `Percentile` set.
    #[serde(skip)]
    Custom(CustomTipFn),
    /// Self-tuning tip. Reads live `rome_jito_bundle_landed_total` and
    /// `rome_jito_bundle_submitted_total` counters (under the `metrics`
    /// feature) to decide if recent landing rate justifies bumping the
    /// tip. v1 algorithm:
    ///
    /// ```text
    /// landed_rate = recent_landed_n / max(1, recent_attempted_n)
    /// tip = if recent_attempted_n < 5 OR landed_rate >= target_landed_pct {
    ///     base_lamports
    /// } else {
    ///     base_lamports * step_factor
    /// }
    /// ```
    ///
    /// `recent_attempted_n < 5` is the cold-start guard — without enough
    /// data we don't have a reliable signal to tune from. The result is
    /// still clamped by `BundlerConfig.min/max_tip_lamports`.
    ///
    /// Without the `metrics` feature the strategy degrades to
    /// `base_lamports` (no counter signal to tune from). v2 will refine
    /// the curve shape (smoothing, hysteresis, decay) based on JB7b
    /// testnet data.
    Adaptive {
        base_lamports: u64,
        /// Target landing rate (`0.0..=1.0`). When recent rate stays at
        /// or above this, tip stays at `base_lamports`.
        target_landed_pct: f32,
        /// Multiplier applied to `base_lamports` when recent rate dips
        /// below the target. e.g. `2.0` doubles the tip.
        step_factor: f32,
    },
}

impl std::fmt::Debug for TipStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TipStrategy::Fixed { lamports } => f
                .debug_struct("Fixed")
                .field("lamports", lamports)
                .finish(),
            TipStrategy::Percentile { p } => {
                f.debug_struct("Percentile").field("p", p).finish()
            }
            // Closures aren't Debug; print a placeholder so logs stay
            // bounded and the Debug impl is non-panicking.
            TipStrategy::Custom(_) => write!(f, "Custom(<fn>)"),
            TipStrategy::Adaptive {
                base_lamports,
                target_landed_pct,
                step_factor,
            } => f
                .debug_struct("Adaptive")
                .field("base_lamports", base_lamports)
                .field("target_landed_pct", target_landed_pct)
                .field("step_factor", step_factor)
                .finish(),
        }
    }
}

/// How long a `BundleHandle` waits for the bundle to land before declaring
/// timeout (and triggering the configured `FallbackPolicy`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LandingTarget {
    /// Wait at most `slots` slots (~400ms each) for the bundle to land.
    BySlots { slots: u32 },
    /// Wait until wall-clock deadline (Unix seconds since epoch).
    /// Useful for proxy: `deadline = now + json_rpc_budget`.
    ByDeadline { deadline_unix_secs: u64 },
    /// Continuously re-evaluate `LandingEstimate.probability`. Declare
    /// timeout as soon as `probability * 100 < min_pct`. `poll_ms`
    /// drives the re-evaluation cadence — independent of the
    /// `BundlerConfig.poll_interval_ms` (which still controls the
    /// `getBundleStatuses` cadence). Use case: opportunistic bundles
    /// that should give up if odds tank (e.g., tip floor moves up,
    /// or leader coverage drops).
    Likelihood { min_pct: u8, poll_ms: u64 },
}

/// What happens when a bundle misses its landing target.
///
/// Serde shape: externally-tagged enum (default). Unit variants serialize
/// as their kebab-case names (`"fallback-to-sequential"`,
/// `"never-fallback"`); the struct variant serializes as
/// `{"retry-as-bundle": {"max_attempts": N}}`. This preserves backwards
/// compatibility with existing operator config files that use the unit-
/// variant string form.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FallbackPolicy {
    /// On bundle timeout, resubmit the same inner tx via
    /// `SolanaTower::send_and_confirm`. Loses atomicity guarantee —
    /// only safe for single-tx bundles. Builder construction REJECTS
    /// this for multi-tx (N>1) bundles; use `RetryAsBundle` instead.
    FallbackToSequential,
    /// Bundle-or-error. Returns `BundleError::Timeout` on miss. For callers
    /// that need atomic-or-nothing semantics (Cardo atomic intents, MEV
    /// searchers, liquidator bots).
    NeverFallback,
    /// On bundle timeout, rebuild the tip tx and resubmit the same inner
    /// txs as a fresh bundle (new `bundle_id`, possibly different tip
    /// account). Preserves atomicity — the only fallback variant safe
    /// for multi-tx bundles. `max_attempts` caps the retries; `0` is
    /// rejected at construction (use `NeverFallback` instead).
    /// Reasonable values: 1-3 for production.
    RetryAsBundle { max_attempts: u8 },
    // DualPath — v2.
}
