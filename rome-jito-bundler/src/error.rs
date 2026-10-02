//! Bundler error enum.
//!
//! `BundleError` is the public error type returned across the crate. It is
//! `From<reqwest::Error>` so the HTTP client (Task 2) can use `?`. It carries
//! the originating `Cluster` for `Disabled` so callers can distinguish
//! intentional disable (local validator) from a configuration mishap.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("Jito rejected bundle: {0}")]
    Rejected(String),
    #[error("Bundle timed out before landing: {0:?}")]
    Timeout(TimeoutReason),
    #[error("Block Engine unreachable: {0}")]
    BlockEngineUnreachable(String),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Sequential fallback failed: {0}")]
    FallbackFailed(String),
    #[error("Configuration: {0}")]
    Config(String),
    #[error("Bundler disabled by cluster: {0:?}")]
    Disabled(crate::config::Cluster),
}

/// Why a `BundleHandle` declared timeout. Surfaced inside
/// `BundleError::Timeout` and inside `BundleOutcome::FellBackToSequential`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutReason {
    /// `LandingTarget::BySlots` window exhausted.
    Slots,
    /// `LandingTarget::ByDeadline` wall-clock deadline elapsed.
    Deadline,
    /// `LandingTarget::Likelihood` re-evaluation produced
    /// `probability * 100 < min_pct`.
    Likelihood,
}
