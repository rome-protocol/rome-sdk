//! `SolanaTowerFallback` — `SequentialFallback` adapter backed by
//! `rome_solana::tower::SolanaTower`.
//!
//! Always compiled (there is no feature gate). [`SequentialFallback`] is a
//! trait seam; this module fills that
//! seam with a real implementation that resubmits the inner
//! `VersionedTransaction` through the standard tower path on bundle timeout.
//!
//! ## Why an adapter (not `impl SequentialFallback for SolanaTower`)
//!
//! `SolanaTower` lives in `rome-solana`; the trait lives here. A blanket
//! `impl` on the upstream type either (a) requires reaching back from
//! rome-solana into rome-jito-bundler (a layering inversion, since the
//! bundler is the higher-layer crate), or (b) introduces a third coordination
//! crate. The adapter pattern keeps rome-solana free of bundler types and
//! all wiring localized to this file.
//!
//! ## What the adapter sends
//!
//! The bundle path's inner_tx is a fully-signed `VersionedTransaction`. On
//! timeout we resubmit via `SolanaRpcClient::send_and_confirm_transaction`
//! (the same RPC path the tower uses internally). On success, the existing
//! commitment-config of the underlying client is honored.

use {
    crate::{error::BundleError, handle::SequentialFallback},
    async_trait::async_trait,
    rome_solana::tower::SolanaTower,
    solana_sdk::{signature::Signature, transaction::VersionedTransaction},
};

/// `SequentialFallback` impl that resubmits the inner `VersionedTransaction`
/// via Rome's `SolanaTower`. Constructed once at `Rome::new_with_config_*`
/// and shared as `Arc<dyn SequentialFallback>` across every
/// `BundleBuilder::from_single_tx` invocation.
pub struct SolanaTowerFallback {
    tower: SolanaTower,
}

impl SolanaTowerFallback {
    /// Wrap a `SolanaTower` for use as a sequential fallback. Cheap — clones
    /// the inner `Arc<dyn SolanaRpcClient>` reference.
    pub fn new(tower: SolanaTower) -> Self {
        Self { tower }
    }
}

#[async_trait]
impl SequentialFallback for SolanaTowerFallback {
    async fn submit(&self, tx: VersionedTransaction) -> Result<Signature, BundleError> {
        self.tower
            .client()
            .send_and_confirm_transaction(&tx)
            .await
            .map_err(|e| BundleError::FallbackFailed(format!("tower send: {}", e)))
    }
}
