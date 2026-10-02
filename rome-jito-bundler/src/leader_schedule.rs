//! `LeaderScheduleSource` — pluggable Jito-eligible leader-coverage
//! provider for [`crate::estimate::LandingEstimate`].
//!
//! v1's `LandingEstimate` stubbed `leader_coverage_pct` at `1.0`. This
//! module gives operators the seam to compute a real value: the
//! fraction of upcoming slots scheduled for Jito-eligible leaders.
//! Bundles can only land in slots produced by Jito-fork validators, so
//! coverage directly scales the landing probability.
//!
//! The bundler doesn't pull a Solana RPC client into its dep graph;
//! instead it accepts an `Arc<dyn LeaderScheduleSource>` from the
//! caller. The typical implementation:
//!
//! 1. Calls `getLeaderSchedule` on a Solana RPC for the upcoming epoch.
//! 2. Cross-references each scheduled leader pubkey against an
//!    operator-supplied list of Jito-eligible validator pubkeys.
//! 3. Returns the ratio
//!    `count(jito_in_next_n_slots) / next_n_slots`.
//!
//! Implementations should cache the schedule (it changes per epoch,
//! ~2 days) and refresh on epoch boundary.
//!
//! ## Why a trait, not a concrete impl
//!
//! Operators have different validator-list sources (config file,
//! Jito's published list, custom subset for Rome-operated chains).
//! They also typically have an RPC client already wired up via
//! `rome-solana` or their own setup. Forcing a single concrete
//! implementation would require pulling rome-solana / solana-client
//! into the bundler's dep graph and limit operator choice.
//!
//! ## Failure policy
//!
//! [`crate::builder::BundleBuilder::estimate_landing`] catches any
//! `Err` from the source and falls back to `1.0`. `LandingEstimate`
//! is informational; a degraded (slightly-optimistic) estimate is
//! better than propagating an error and breaking the caller's flow.

use crate::error::BundleError;
use async_trait::async_trait;

/// Async source of "what fraction of the next N slots are produced by
/// Jito-eligible leaders". Implemented by callers that have access to
/// a Solana RPC client and an operator-supplied Jito-validator list.
///
/// `Send + Sync` so the source can be shared across tasks via `Arc`.
#[async_trait]
pub trait LeaderScheduleSource: Send + Sync {
    /// Return the fraction (clamped to `[0.0, 1.0]` by the caller) of
    /// the next `next_slot_count` slots scheduled for Jito-eligible
    /// leaders.
    ///
    /// `next_slot_count` is a hint of how many slots ahead the caller
    /// is interested in (typically the bundler's `LandingTarget`
    /// budget, e.g., 5–10 slots for `BySlots`). Implementors may
    /// average over a wider window if their schedule cache makes that
    /// cheaper; the result still represents "near-term coverage" so
    /// the choice is implementation-defined.
    async fn jito_coverage_pct(
        &self,
        next_slot_count: u32,
    ) -> Result<f32, BundleError>;
}
