//! `rome-jito-bundler` — Jito Block Engine bundle plumbing for the
//! `rome-sdk` workspace.
//!
//! ## Surface
//!
//! - **Configuration**: [`BundlerConfig`] (per-cluster + per-chain
//!   `block_engine_url` resolution), [`Cluster`] (`Mainnet` / `Testnet` /
//!   `Devnet` / `Disabled`), [`BundleError`], [`TimeoutReason`].
//! - **HTTP client**: [`JitoBundleClient`] — `sendBundle`,
//!   `getBundleStatuses`, `getInflightBundleStatuses`, `getTipAccounts`,
//!   and a `current_tip_floor` accessor. Async; shared via `Arc`.
//! - **Tip-floor poller**: `tip_floor::spawn_poller` + [`TipFloorSnapshot`] +
//!   [`TipFloorSnapshot::percentile_lamports`]. Mainnet-only data source.
//! - **Tip-account selector**: `tip_accounts::pick_random` over the cached
//!   8-pubkey set returned by `getTipAccounts`.
//! - **Submission state machine**: [`BundleBuilder`] (1–4 inner txs + 1 tip)
//!   → [`BundleHandle`]; [`BundleHandle::await_outcome`] polls Jito until
//!   terminal and dispatches the configured [`FallbackPolicy`].
//! - **Tip strategies**: [`TipStrategy`] — `Fixed` / `Percentile` / `Custom` /
//!   `Adaptive`.
//! - **Landing targets**: [`LandingTarget`] — `BySlots`, `ByDeadline`
//!   (serialized as `u64 unix_secs` for serde compat), `Likelihood` (mid-flight re-evaluation via
//!   [`estimate()`](fn@estimate)).
//! - **Fallback policies**: [`FallbackPolicy`] — `NeverFallback`,
//!   `FallbackToSequential` (single-tx only; backed by the
//!   `SolanaTowerFallback` adapter in the `fallback` module, always
//!   compiled), `RetryAsBundle { max_attempts }`.
//! - **Landing estimator**: [`BundleBuilder::estimate_landing`] returns
//!   [`LandingEstimate`]; the pure [`estimate()`](fn@estimate) function
//!   lets tests pass synthetic snapshots in directly.
//! - **Leader-coverage seam**: [`LeaderScheduleSource`] async trait. Default
//!   (no source wired) = `1.0` (overestimates); operators wire a Solana-RPC
//!   source via `BundleBuilder::with_leader_schedule_source`. Source `Err`
//!   also falls back to `1.0` with a `tracing::warn!`.
//! - **Tip-instruction builder**: [`build_tip_ix`] — System-program transfer
//!   from the bundle payer to a Jito tip account.
//! - **Metrics**: six Prometheus counters / histograms behind the `metrics`
//!   Cargo feature (`rome_jito_bundle_{submitted,landed,dropped,fell_back}_total`
//!   + `rome_jito_bundle_landing_seconds` + `rome_jito_bundle_tip_lamports`).
//!   No-op shims when the feature is off.
//!
//! ## Default-off contract
//!
//! Every Rome consumer treats the bundler as opt-in via [`BundlerConfig`].
//! No other crate auto-creates a [`JitoBundleClient`] at startup; operators
//! must wire it explicitly. See `rome-sdk`'s `Rome::send_via_bundle_explicit`
//! for the integration callsite.
//!

pub mod builder;
pub mod client;
pub mod config;
pub mod error;
pub mod estimate;
pub mod fallback;
pub mod handle;
pub mod ix;
pub mod leader_schedule;
pub mod leader_schedule_rpc;
pub mod metrics;
pub mod policy;
pub mod strategy;
pub mod tip_accounts;
pub mod tip_floor;

pub use builder::{BundleBuilder, MAX_INNER_TXS};
pub use client::{BundleStatusValue, InflightBundleStatus, JitoBundleClient, TipFloorSnapshot};
pub use config::{BundlerConfig, Cluster};
pub use error::{BundleError, TimeoutReason};
pub use estimate::{estimate, LandingEstimate};
pub use fallback::SolanaTowerFallback;
pub use handle::{BundleHandle, BundleOutcome, SequentialFallback};
pub use ix::build_tip_ix;
pub use leader_schedule::LeaderScheduleSource;
pub use leader_schedule_rpc::RpcLeaderScheduleSource;
pub use strategy::{CustomTipFn, FallbackPolicy, LandingTarget, TipStrategy};
