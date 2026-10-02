//! Six Prometheus metrics for the bundle submit/await path.
//!
//! Behind the `metrics` cargo feature (default-on). When disabled, all six
//! callsites compile to no-op shims so callers can wire them unconditionally.
//!
//! The `metrics` feature pulls `rome-obs` with its `prometheus` feature, which
//! re-exports the `prometheus` crate. We register against the **default
//! Prometheus registry**; services using the `prometheus` feature in
//! `rome-obs` scrape via `rome_obs::prom::gather_text()` from a `/metrics`
//! HTTP handler.
//!
//! ## The six metrics
//!
//! | Metric | Type | Labels | When fired |
//! |---|---|---|---|
//! | `rome_jito_bundle_submitted_total` | counter | `network` | every successful `BundleBuilder::submit` |
//! | `rome_jito_bundle_landed_total` | counter | `network` | `BundleHandle::await_outcome` Landed branch |
//! | `rome_jito_bundle_dropped_total` | counter | `network`, `reason` | `BundleHandle::await_outcome` timeout (Slots / Deadline) |
//! | `rome_jito_bundle_fell_back_total` | counter | `network` | timeout + `FallbackPolicy::FallbackToSequential` |
//! | `rome_jito_bundle_landing_seconds` | histogram | `network` | seconds between submit and Landed |
//! | `rome_jito_bundle_tip_lamports` | histogram | `network` | requested tip on every Landed bundle |
//!
//! ## Network label
//!
//! See [`network_label`] — `Cluster::Mainnet` → `"mainnet"`, `Cluster::Testnet`
//! → `"testnet"`, `Cluster::Devnet` → `"devnet"`, `Cluster::Disabled` →
//! `"disabled"` (the `Disabled` label exists for completeness; in practice
//! `submit()` short-circuits before any metric fires when the cluster is
//! disabled).

use crate::config::Cluster;

/// Stable string label for a [`Cluster`]. Used as the `network` Prometheus
/// label on every bundle metric. Stable across releases; renaming would
/// fragment Prometheus historical series.
pub fn network_label(cluster: &Cluster) -> &'static str {
    match cluster {
        Cluster::Mainnet => "mainnet",
        Cluster::Testnet => "testnet",
        Cluster::Devnet => "devnet",
        Cluster::Disabled => "disabled",
    }
}

#[cfg(feature = "metrics")]
pub use enabled::*;
#[cfg(not(feature = "metrics"))]
pub use shim::*;

#[cfg(feature = "metrics")]
mod enabled {
    use rome_obs::prometheus::{
        register_histogram_vec, register_int_counter_vec, HistogramVec, IntCounterVec,
    };
    use std::sync::OnceLock;

    fn submitted_counter() -> &'static IntCounterVec {
        static M: OnceLock<IntCounterVec> = OnceLock::new();
        M.get_or_init(|| {
            register_int_counter_vec!(
                "rome_jito_bundle_submitted_total",
                "Total bundles submitted to the Jito Block Engine.",
                &["network"]
            )
            .expect("register rome_jito_bundle_submitted_total")
        })
    }

    fn landed_counter() -> &'static IntCounterVec {
        static M: OnceLock<IntCounterVec> = OnceLock::new();
        M.get_or_init(|| {
            register_int_counter_vec!(
                "rome_jito_bundle_landed_total",
                "Total bundles that landed on-chain via Jito's auction.",
                &["network"]
            )
            .expect("register rome_jito_bundle_landed_total")
        })
    }

    fn dropped_counter() -> &'static IntCounterVec {
        static M: OnceLock<IntCounterVec> = OnceLock::new();
        M.get_or_init(|| {
            register_int_counter_vec!(
                "rome_jito_bundle_dropped_total",
                "Total bundles that timed out (or were rejected) before landing.",
                &["network", "reason"]
            )
            .expect("register rome_jito_bundle_dropped_total")
        })
    }

    fn fell_back_counter() -> &'static IntCounterVec {
        static M: OnceLock<IntCounterVec> = OnceLock::new();
        M.get_or_init(|| {
            register_int_counter_vec!(
                "rome_jito_bundle_fell_back_total",
                "Total bundles that timed out and were resubmitted via SolanaTower.",
                &["network"]
            )
            .expect("register rome_jito_bundle_fell_back_total")
        })
    }

    fn landing_seconds_histogram() -> &'static HistogramVec {
        static M: OnceLock<HistogramVec> = OnceLock::new();
        M.get_or_init(|| {
            register_histogram_vec!(
                "rome_jito_bundle_landing_seconds",
                "Wall-clock seconds from submit to Landed terminal state.",
                &["network"],
                vec![0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0]
            )
            .expect("register rome_jito_bundle_landing_seconds")
        })
    }

    fn tip_lamports_histogram() -> &'static HistogramVec {
        static M: OnceLock<HistogramVec> = OnceLock::new();
        M.get_or_init(|| {
            register_histogram_vec!(
                "rome_jito_bundle_tip_lamports",
                "Requested tip (lamports) on every Landed bundle.",
                &["network"],
                // Buckets aligned to Jito's published tip-floor percentiles
                // (1k=p25 floor, 10M=max default cap).
                vec![
                    1_000.0, 5_000.0, 10_000.0, 50_000.0, 100_000.0, 500_000.0, 1_000_000.0,
                    5_000_000.0, 10_000_000.0,
                ]
            )
            .expect("register rome_jito_bundle_tip_lamports")
        })
    }

    pub fn submitted(network: &str) {
        submitted_counter().with_label_values(&[network]).inc();
    }
    pub fn landed(network: &str) {
        landed_counter().with_label_values(&[network]).inc();
    }
    pub fn dropped(network: &str, reason: &str) {
        dropped_counter()
            .with_label_values(&[network, reason])
            .inc();
    }
    pub fn fell_back(network: &str) {
        fell_back_counter().with_label_values(&[network]).inc();
    }
    pub fn record_latency_ms(network: &str, ms: f64) {
        landing_seconds_histogram()
            .with_label_values(&[network])
            .observe(ms / 1000.0);
    }
    pub fn record_tip(network: &str, lamports: u64) {
        tip_lamports_histogram()
            .with_label_values(&[network])
            .observe(lamports as f64);
    }

    /// Read the current `(landed, submitted)` counter values for a given
    /// `network` label. Used by `LandingEstimate` and
    /// `TipStrategy::Adaptive` to make decisions based on recent landing
    /// rate.
    ///
    /// Both counters are monotonic; "recent" rate is a coarse approximation
    /// (lifetime ratio). v2 will swap in a windowed accumulator (e.g.,
    /// last 5 minutes) once we have testnet baselines to calibrate the
    /// window size against.
    ///
    /// Returns `(0, 0)` if the counters haven't been registered yet
    /// (process startup before any submit). Callers MUST handle this
    /// cold-start case — division by zero would panic.
    pub fn read_landed_submitted(network: &str) -> (u64, u64) {
        let landed = landed_counter()
            .get_metric_with_label_values(&[network])
            .map(|c| c.get())
            .unwrap_or(0);
        let submitted = submitted_counter()
            .get_metric_with_label_values(&[network])
            .map(|c| c.get())
            .unwrap_or(0);
        (landed, submitted)
    }
}

#[cfg(not(feature = "metrics"))]
mod shim {
    /// No-op when the `metrics` feature is disabled. Keeps callsites in
    /// `BundleBuilder::submit` and `BundleHandle::await_outcome` unconditional.
    pub fn submitted(_network: &str) {}
    pub fn landed(_network: &str) {}
    pub fn dropped(_network: &str, _reason: &str) {}
    pub fn fell_back(_network: &str) {}
    pub fn record_latency_ms(_network: &str, _ms: f64) {}
    pub fn record_tip(_network: &str, _lamports: u64) {}
    /// Returns `(0, 0)` when metrics are disabled — degrades
    /// `TipStrategy::Adaptive` and `LandingEstimate.recent_*_n` to their
    /// cold-start branches (use `base_lamports`, no signal).
    pub fn read_landed_submitted(_network: &str) -> (u64, u64) {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cluster;

    #[test]
    fn network_label_matches_cluster() {
        assert_eq!(network_label(&Cluster::Mainnet), "mainnet");
        assert_eq!(network_label(&Cluster::Devnet), "devnet");
        assert_eq!(network_label(&Cluster::Disabled), "disabled");
    }

    /// Smoke test: every metric callsite compiles and executes under the
    /// active feature set without panicking. Catches mis-wired registrations
    /// (duplicate name, label mismatch) on either feature configuration.
    #[test]
    fn all_six_metric_calls_run_without_panic() {
        submitted("mainnet");
        landed("mainnet");
        dropped("mainnet", "slots");
        dropped("mainnet", "deadline");
        fell_back("mainnet");
        record_latency_ms("mainnet", 250.0);
        record_tip("mainnet", 50_000);
    }
}
