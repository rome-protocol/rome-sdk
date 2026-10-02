//! Bundler configuration types.
//!
//! `BundlerConfig` is a deserializable settings struct loaded from
//! per-environment JSON / YAML. The `Cluster` enum drives default Block Engine
//! URLs (see `policy::default_block_engine_url`) and disables bundle submission
//! on local validator / CI.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::policy;
use crate::strategy::{FallbackPolicy, LandingTarget, TipStrategy};

/// Top-level bundler configuration.
///
/// Loaded from rome-apps proxy / hercules / rhea config and threaded into
/// `Rome::new(...)` once `Option<RomeBundler>` wiring lands (Task 4).
///
/// Implements [`Default`] so that downstream callers constructing this struct
/// via the struct-literal syntax can fill any future-added field with
/// `..Default::default()` — see the `struct_literal_compiles_without_per_chain_field_via_default`
/// regression test for the contract this pins down. The `Default` cluster is
/// [`Cluster::Disabled`] so a zero-arg construction stays inert until the
/// caller explicitly opts in to a real cluster.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundlerConfig {
    /// Solana cluster the bundles target. Drives default Block Engine URL,
    /// default tip floor, and disabled-mode behavior on local validator.
    pub cluster: Cluster,

    /// Block Engine endpoint URL applied to every chain unless a per-chain
    /// override in [`Self::block_engine_url_per_chain`] takes precedence.
    /// `None` here AND no per-chain entry => use the per-cluster default from
    /// `policy::default_block_engine_url`.
    ///
    /// Operator override lands here when Rome operates a single Block Engine
    /// (or routes every chain through one Rome-operated jito-solana validator).
    #[serde(default)]
    pub block_engine_url: Option<String>,

    /// Per-chain Block Engine override, keyed by Rome chain id (`u64`). Takes
    /// precedence over [`Self::block_engine_url`] and the per-cluster default.
    ///
    /// Use when Rome chains anchored to the same Solana cluster want different
    /// Block Engines — e.g., one chain prefers the public Jito BE, another
    /// routes through a partner's self-hosted BE. Most deployments leave this
    /// empty and let every chain inherit `block_engine_url` / the cluster
    /// default. Omitted from serialization when empty so existing config files
    /// stay byte-identical.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub block_engine_url_per_chain: HashMap<u64, String>,

    /// Bundle the cross-rollup compose paths by default. Other entry points
    /// remain on `SolanaTower`.
    #[serde(default = "default_true")]
    pub enable_for_cross_rollup: bool,

    /// Default tip strategy. Caller can override per `BundleBuilder`.
    pub default_tip_strategy: TipStrategy,

    /// Default landing target if caller doesn't specify.
    #[serde(default = "default_landing_target")]
    pub default_landing_target: LandingTarget,

    /// Default fallback policy if caller doesn't specify.
    #[serde(default = "default_fallback_policy")]
    pub default_fallback_policy: FallbackPolicy,

    /// Min tip in lamports. Default 1_000 (Jito's documented floor).
    #[serde(default = "default_min_tip")]
    pub min_tip_lamports: u64,

    /// Max tip in lamports. Default 10_000_000 (~$2 USD at $200 SOL).
    /// Hard cap defending against runaway congestion costs.
    #[serde(default = "default_max_tip")]
    pub max_tip_lamports: u64,

    /// How often to poll `getTipFloor`. Default 5_000 ms.
    /// Only relevant when at least one `TipStrategy::Percentile` is in play.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,

    /// HTTP timeout for `getTipFloor` + `sendBundle` + `getBundleStatuses`.
    /// Default 2_000 ms.
    #[serde(default = "default_http_timeout_ms")]
    pub http_timeout_ms: u64,

    /// EVM `maxPriorityFeePerGas` threshold (in wei per gas) above which
    /// rome-apps proxy promotes a single-rollup `RheaTx` to bundle path.
    /// `None` = never auto-promote single-rollup txs.
    /// Default: `None` in v1; operators tune after Phase JB7 measurement.
    #[serde(default)]
    pub evm_priority_fee_threshold_wei: Option<u128>,
}

impl BundlerConfig {
    /// Resolve the Block Engine URL for `chain_id`, applying overrides in
    /// precedence order (highest first):
    ///
    /// 1. `block_engine_url_per_chain[chain_id]` — per-chain override.
    /// 2. `block_engine_url` — per-config override (applies to every chain).
    /// 3. `policy::default_block_engine_url(cluster)` — per-cluster default.
    ///
    /// Returns `None` only when every tier is `None` (e.g., `Cluster::Devnet`
    /// or `Cluster::Disabled` with no overrides). `JitoBundleClient::new`
    /// surfaces this as a `BundleError::Config` at construction time.
    ///
    /// `chain_id = None` is a valid call shape for back-compat with callers
    /// that don't yet plumb chain context (proxy single-chain mode, examples,
    /// tests); it skips tier 1 and consults tiers 2 + 3 only.
    pub fn resolve_block_engine_url(&self, chain_id: Option<u64>) -> Option<String> {
        chain_id
            .and_then(|cid| self.block_engine_url_per_chain.get(&cid).cloned())
            .or_else(|| self.block_engine_url.clone())
            .or_else(|| policy::default_block_engine_url(&self.cluster).map(String::from))
    }
}

/// Manual [`Default`] so downstream struct-literal callers (e.g., rome-apps
/// proxy tests pre-dating the newer fields) can fill any new field via
/// `..Default::default()` without breaking. Values mirror the per-field
/// `#[serde(default)]` fallbacks above so a struct-literal-with-update and a
/// serde-deserialized config converge on the same shape.
///
/// `cluster` defaults to [`Cluster::Disabled`] — submission is gated off
/// until the operator picks a real cluster, matching the JB6 default-off
/// contract. `block_engine_url` is `None`, so unless the operator overrides
/// the cluster (or supplies an explicit URL), `resolve_block_engine_url`
/// returns `None` and `JitoBundleClient::new` errors at construction — the
/// safest possible default.
impl Default for BundlerConfig {
    fn default() -> Self {
        Self {
            cluster: Cluster::Disabled,
            block_engine_url: None,
            block_engine_url_per_chain: HashMap::new(),
            enable_for_cross_rollup: default_true(),
            // No safe runtime default for `default_tip_strategy` exists —
            // every cluster has different sensible tips. Pick `Fixed(0)` as
            // the inert zero-cost default; operators opting into a real
            // cluster must override.
            default_tip_strategy: TipStrategy::Fixed { lamports: 0 },
            default_landing_target: default_landing_target(),
            default_fallback_policy: default_fallback_policy(),
            min_tip_lamports: default_min_tip(),
            max_tip_lamports: default_max_tip(),
            poll_interval_ms: default_poll_interval_ms(),
            http_timeout_ms: default_http_timeout_ms(),
            evm_priority_fee_threshold_wei: None,
        }
    }
}

/// Solana cluster the bundler targets. Selects per-cluster defaults and
/// gates submission entirely on local validator / CI (`Disabled`).
///
/// Variant naming follows Solana's cluster names (mainnet / testnet / devnet).
/// Rome's deployment-environment naming is one layer above: a chain in Rome's
/// `real-testnet` env anchors on **Solana
/// testnet** and so picks [`Cluster::Testnet`]; a chain in Rome's `devnet`
/// env anchors on Solana devnet and picks [`Cluster::Devnet`].
///
/// Jito Block Engine has no Solana-devnet endpoint — `Devnet` exists so a
/// Rome chain anchored to Solana devnet can be declared without enabling
/// bundling. With no `block_engine_url` override, `Devnet` resolves to `None`
/// in [`crate::policy::default_block_engine_url`] and `JitoBundleClient::new`
/// errors at construction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Cluster {
    Mainnet,
    Testnet,
    Devnet,
    /// Disabled — used for local validator and CI. `submit()` returns a
    /// sentinel error rather than attempting any HTTP call.
    Disabled,
}

fn default_true() -> bool {
    true
}
fn default_min_tip() -> u64 {
    1_000
}
fn default_max_tip() -> u64 {
    10_000_000
}
fn default_poll_interval_ms() -> u64 {
    5_000
}
fn default_http_timeout_ms() -> u64 {
    2_000
}
fn default_landing_target() -> LandingTarget {
    LandingTarget::BySlots { slots: 5 }
}
fn default_fallback_policy() -> FallbackPolicy {
    FallbackPolicy::FallbackToSequential
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundler_config_roundtrips_through_serde() {
        let json = serde_json::json!({
            "cluster": "devnet",
            "block_engine_url": null,
            "enable_for_cross_rollup": true,
            "default_tip_strategy": { "kind": "fixed", "lamports": 50_000 },
            "default_landing_target": { "kind": "by-slots", "slots": 5 },
            "default_fallback_policy": "fallback-to-sequential",
            "min_tip_lamports": 1_000,
            "max_tip_lamports": 10_000_000,
            "poll_interval_ms": 5_000,
            "http_timeout_ms": 2_000,
            "evm_priority_fee_threshold_wei": null,
        });
        let cfg: BundlerConfig = serde_json::from_value(json.clone()).unwrap();
        let back = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json, back);
    }

    #[test]
    fn bundler_config_disabled_for_local() {
        let json = serde_json::json!({
            "cluster": "disabled",
            "default_tip_strategy": { "kind": "fixed", "lamports": 0 },
        });
        let cfg: BundlerConfig = serde_json::from_value(json).unwrap();
        assert!(matches!(cfg.cluster, Cluster::Disabled));
    }

    /// Minimal config used as scaffolding for the resolve-precedence tests.
    /// Caller mutates `cluster`, `block_engine_url`, and
    /// `block_engine_url_per_chain` per test.
    fn base_config() -> BundlerConfig {
        BundlerConfig {
            cluster: Cluster::Testnet,
            block_engine_url: None,
            block_engine_url_per_chain: HashMap::new(),
            enable_for_cross_rollup: true,
            default_tip_strategy: TipStrategy::Fixed { lamports: 0 },
            default_landing_target: LandingTarget::BySlots { slots: 5 },
            default_fallback_policy: FallbackPolicy::FallbackToSequential,
            min_tip_lamports: 1_000,
            max_tip_lamports: 10_000_000,
            poll_interval_ms: 5_000,
            http_timeout_ms: 2_000,
            evm_priority_fee_threshold_wei: None,
        }
    }

    #[test]
    fn resolve_falls_back_to_cluster_default_when_no_overrides() {
        let cfg = base_config();
        assert_eq!(
            cfg.resolve_block_engine_url(None).as_deref(),
            Some("https://testnet.block-engine.jito.wtf/api/v1/bundles"),
        );
    }

    #[test]
    fn resolve_uses_per_config_url_over_cluster_default() {
        let mut cfg = base_config();
        cfg.block_engine_url = Some("https://operator-be.example.com/api/v1/bundles".into());
        assert_eq!(
            cfg.resolve_block_engine_url(None).as_deref(),
            Some("https://operator-be.example.com/api/v1/bundles"),
        );
    }

    #[test]
    fn resolve_uses_per_chain_url_over_per_config() {
        let mut cfg = base_config();
        cfg.block_engine_url = Some("https://shared-be.example.com/api/v1/bundles".into());
        cfg.block_engine_url_per_chain.insert(
            30001,
            "https://partner-be.example.com/api/v1/bundles".into(),
        );
        assert_eq!(
            cfg.resolve_block_engine_url(Some(30001)).as_deref(),
            Some("https://partner-be.example.com/api/v1/bundles"),
        );
        // Other chains still get the per-config URL.
        assert_eq!(
            cfg.resolve_block_engine_url(Some(40000)).as_deref(),
            Some("https://shared-be.example.com/api/v1/bundles"),
        );
    }

    #[test]
    fn resolve_skips_per_chain_when_chain_id_is_none() {
        // chain-agnostic callers (proxy single-chain mode, examples) skip the
        // per-chain tier even if entries exist.
        let mut cfg = base_config();
        cfg.block_engine_url = Some("https://operator-be.example.com/api/v1/bundles".into());
        cfg.block_engine_url_per_chain.insert(
            30001,
            "https://partner-be.example.com/api/v1/bundles".into(),
        );
        assert_eq!(
            cfg.resolve_block_engine_url(None).as_deref(),
            Some("https://operator-be.example.com/api/v1/bundles"),
        );
    }

    #[test]
    fn resolve_returns_none_when_every_tier_is_empty() {
        // Cluster::Devnet has no public Jito endpoint and no override is set.
        let mut cfg = base_config();
        cfg.cluster = Cluster::Devnet;
        assert!(cfg.resolve_block_engine_url(None).is_none());
        assert!(cfg.resolve_block_engine_url(Some(999)).is_none());
    }

    #[test]
    fn per_chain_map_omitted_when_empty_in_serialized_form() {
        let cfg = base_config();
        let v = serde_json::to_value(&cfg).unwrap();
        assert!(
            v.get("block_engine_url_per_chain").is_none(),
            "empty map should not serialize; got {v}"
        );
    }

    #[test]
    fn per_chain_map_round_trips_when_populated() {
        let mut cfg = base_config();
        cfg.block_engine_url_per_chain
            .insert(30001, "https://partner-be.example.com/api/v1/bundles".into());
        let serialized = serde_json::to_value(&cfg).unwrap();
        let restored: BundlerConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(
            restored
                .block_engine_url_per_chain
                .get(&30001)
                .map(String::as_str),
            Some("https://partner-be.example.com/api/v1/bundles"),
        );
    }

    /// Downstream consumer compatibility — `rome-apps` (and any external
    /// crate that pre-dates the newer fields) constructs `BundlerConfig` via the
    /// struct-literal syntax **without** `block_engine_url_per_chain`. The
    /// field's `#[serde(default)]` covers the deserialization path, but
    /// struct-literal callers need `..Default::default()` to fill the
    /// missing field. This regression pins the contract: rome-apps's
    /// earlier struct literal must compile against current rome-sdk.
    ///
    /// If this test stops compiling, `BundlerConfig` has gained a new
    /// non-defaulted field (or `Default` was removed) — either teach
    /// downstream callers about `..Default::default()` in their construction,
    /// or restore the manual `Default` impl on `BundlerConfig`.
    ///
    /// Failure mode this test pins:
    ///   error[E0063]: missing field `block_engine_url_per_chain` in
    ///                 initializer of `rome_jito_bundler::BundlerConfig`
    #[test]
    fn struct_literal_compiles_without_per_chain_field_via_default() {
        // Mirrors the rome-apps proxy test pattern at proxy/src/proxy.rs:197 +
        // proxy/src/proxy.rs:254 — every non-`block_engine_url_per_chain`
        // field set explicitly, the new field filled via Default.
        let cfg = BundlerConfig {
            cluster: Cluster::Devnet,
            block_engine_url: Some("http://127.0.0.1:1/api/v1/bundles".to_string()),
            enable_for_cross_rollup: true,
            default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
            default_landing_target: LandingTarget::BySlots { slots: 5 },
            default_fallback_policy: FallbackPolicy::FallbackToSequential,
            min_tip_lamports: 1_000,
            max_tip_lamports: 10_000_000,
            poll_interval_ms: 5_000,
            http_timeout_ms: 100,
            evm_priority_fee_threshold_wei: None,
            ..Default::default()
        };
        // Per-chain map is populated by `Default` (empty).
        assert!(cfg.block_engine_url_per_chain.is_empty());
        // Resolution still works — falls through to the `block_engine_url`.
        assert_eq!(
            cfg.resolve_block_engine_url(None).as_deref(),
            Some("http://127.0.0.1:1/api/v1/bundles"),
        );
    }

    /// Companion test: `Default::default()` builds a usable `BundlerConfig`
    /// in isolation. `cluster` defaults to `Disabled` so submission is
    /// gated off until the caller explicitly picks a cluster — matches
    /// the JB6 default-off contract.
    #[test]
    fn default_impl_yields_safe_disabled_config() {
        let cfg = BundlerConfig::default();
        assert!(matches!(cfg.cluster, Cluster::Disabled));
        assert!(cfg.block_engine_url.is_none());
        assert!(cfg.block_engine_url_per_chain.is_empty());
        // Disabled cluster + no override => no resolvable URL.
        assert!(cfg.resolve_block_engine_url(None).is_none());
    }

    /// Deserialization stays back-compat: a config file that pre-dates the
    /// per-chain field still parses. Pinned alongside the struct-literal
    /// regression because both paths share the same `#[serde(default)]`
    /// + `Default` contract.
    #[test]
    fn pre_per_chain_field_config_still_deserializes() {
        let json = serde_json::json!({
            "cluster": "testnet",
            "block_engine_url": "https://testnet.block-engine.jito.wtf/api/v1/bundles",
            "enable_for_cross_rollup": true,
            "default_tip_strategy": { "kind": "fixed", "lamports": 50_000 },
            "default_landing_target": { "kind": "by-slots", "slots": 5 },
            "default_fallback_policy": "fallback-to-sequential",
            "min_tip_lamports": 1_000,
            "max_tip_lamports": 10_000_000,
            "poll_interval_ms": 5_000,
            "http_timeout_ms": 2_000,
            "evm_priority_fee_threshold_wei": null,
            // NOTE: no `block_engine_url_per_chain` field.
        });
        let cfg: BundlerConfig = serde_json::from_value(json).unwrap();
        assert!(cfg.block_engine_url_per_chain.is_empty());
    }
}
