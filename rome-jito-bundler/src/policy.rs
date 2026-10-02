//! Per-cluster default policy.
//!
//! The Block Engine URL table maps `Cluster` -> public Jito Block Engine HTTP
//! endpoint. Operators can override via `BundlerConfig.block_engine_url` (or
//! `BundlerConfig.block_engine_url_per_chain` for per-chain selection); this
//! table only kicks in when both overrides resolve to `None`.
//!
//! Jito serves Solana **mainnet** and Solana **testnet** Block Engine endpoints.
//! There is no public Solana-devnet endpoint — `Cluster::Devnet` therefore
//! resolves to `None`. A Rome chain anchored to Solana devnet that wants
//! bundling must either point at a self-hosted Block Engine via the override
//! or use `Cluster::Disabled` to skip bundling entirely.

use crate::config::Cluster;

/// Default Block Engine URL for the given cluster, or `None` if bundling is
/// disabled for that cluster (no public Jito endpoint available, or
/// `Cluster::Disabled`).
pub fn default_block_engine_url(cluster: &Cluster) -> Option<&'static str> {
    match cluster {
        Cluster::Mainnet => Some("https://mainnet.block-engine.jito.wtf/api/v1/bundles"),
        Cluster::Testnet => Some("https://testnet.block-engine.jito.wtf/api/v1/bundles"),
        // Jito has no public Solana-devnet endpoint.
        Cluster::Devnet => None,
        Cluster::Disabled => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_resolves_to_jito_mainnet_be() {
        assert_eq!(
            default_block_engine_url(&Cluster::Mainnet),
            Some("https://mainnet.block-engine.jito.wtf/api/v1/bundles"),
        );
    }

    #[test]
    fn testnet_resolves_to_jito_testnet_be() {
        assert_eq!(
            default_block_engine_url(&Cluster::Testnet),
            Some("https://testnet.block-engine.jito.wtf/api/v1/bundles"),
        );
    }

    #[test]
    fn devnet_resolves_to_none() {
        // Jito has no Solana-devnet Block Engine. Devnet must explicitly
        // override `block_engine_url` (e.g., self-hosted) or pick a different
        // cluster.
        assert_eq!(default_block_engine_url(&Cluster::Devnet), None);
    }

    #[test]
    fn disabled_resolves_to_none() {
        assert_eq!(default_block_engine_url(&Cluster::Disabled), None);
    }
}
