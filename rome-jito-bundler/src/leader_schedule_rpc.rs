//! `RpcLeaderScheduleSource` — built-in
//! [`crate::leader_schedule::LeaderScheduleSource`] adapter backed by
//! Solana JSON-RPC `getLeaderSchedule` + `getSlot` + `getEpochInfo`.
//!
//! ## How it works
//!
//! 1. Call `getEpochInfo` to learn the epoch's first absolute slot and
//!    its current slot index (the offset of "now" inside the epoch).
//! 2. Call `getLeaderSchedule(slot: None)` for the **current epoch** —
//!    response shape is `HashMap<validator_pubkey, Vec<slot_index>>` where
//!    `slot_index` is the offset of each leader slot inside the epoch.
//! 3. Build a `slot_index → validator_pubkey` reverse map.
//! 4. Walk slots `[current_slot, current_slot + N)`. For each slot,
//!    convert to its epoch-relative `slot_index = absolute_slot -
//!    epoch_first_slot`. Look up the leader; if the leader pubkey is in
//!    the operator-supplied `jito_validator_pubkeys` set, count it.
//! 5. Return `jito_slot_count as f32 / next_slot_count as f32`.
//!
//! ## Error policy
//!
//! On any RPC error (HTTP non-2xx, JSON-RPC `error`, missing `result`,
//! malformed shape), the adapter returns `Err(BundleError::*)` rather
//! than silently falling back to `1.0`. The trait's default-no-source
//! behavior IS the silent-fallback path; this adapter exists to give
//! consumers a real signal, so its failures should be observable. The
//! `BundleBuilder::estimate_landing` layer catches these errors and
//! still falls back to `1.0` for the estimate, but it also emits a
//! `tracing::warn!` so operators can see the degradation.
//!
//! ## Boundary cases
//!
//! - `next_slot_count == 0` short-circuits to `Ok(1.0)` (no slots to
//!   sample; nothing to disagree with the default-no-source policy).
//! - Empty `jito_validator_pubkeys` always returns `Ok(0.0)` — no
//!   validators in the Jito set means zero coverage.
//! - If the leader schedule doesn't cover the future window (e.g.,
//!   we're at epoch end and N slots cross into the next epoch), the
//!   adapter samples only the slots covered by the current epoch's
//!   schedule and divides by the requested `next_slot_count`. This
//!   under-reports coverage at epoch boundaries; v1.x improvement is
//!   to fetch the next epoch's schedule when the boundary is crossed.
//!
//! ## Why raw `reqwest` instead of `solana-client`
//!
//! `solana-client` pulls in a large Solana dependency tree
//! (`solana-rpc-client`, `solana-rpc-client-api`, `solana-pubsub-client`,
//! `solana-quic-client`, `solana-tpu-client`, etc.) which dwarfs the
//! bundler's own surface. We already speak JSON-RPC for Jito's Block
//! Engine endpoints in [`crate::client::JitoBundleClient`]; the same
//! pattern works for Solana's RPC. Keeps the bundler's main build graph
//! minimal and the adapter trivially testable with `wiremock` (mirrors
//! the existing test scaffolding for `JitoBundleClient`).

use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use reqwest::Client as HttpClient;
use serde::Deserialize;
use serde_json::{json, Value};
use solana_sdk::pubkey::Pubkey;
use tokio::sync::RwLock;

use crate::{error::BundleError, leader_schedule::LeaderScheduleSource};

/// Default HTTP request timeout (matches `BundlerConfig::http_timeout_ms`
/// for symmetry with the rest of the bundler's HTTP surface).
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 2_000;

/// Solana JSON-RPC backed [`LeaderScheduleSource`].
///
/// Caches the per-epoch leader schedule (`HashMap<pubkey, Vec<slot_index>>`)
/// between calls — leader schedules change once per epoch (~2 days on
/// mainnet, ~1 hr on testnet), so re-fetching every poll wastes RPC
/// bandwidth. Cache is invalidated when a `jito_coverage_pct` call
/// detects we've crossed into a new epoch (`epoch != cached_epoch`).
///
/// Cheap to clone via `Arc` (the only owned state is the cached
/// schedule + the operator-supplied Jito validator pubkey set).
pub struct RpcLeaderScheduleSource {
    http: HttpClient,
    rpc_url: String,
    /// Operator-supplied list of Jito-eligible validator pubkeys. Pubkeys
    /// are base58-string-comparable against the `getLeaderSchedule`
    /// response keys (which are themselves base58 strings).
    jito_validator_pubkeys: Vec<String>,
    /// Cached per-epoch leader schedule. `None` until first successful
    /// fetch; invalidated when epoch boundary is detected.
    cache: Arc<RwLock<Option<EpochCache>>>,
}

#[derive(Debug, Clone)]
struct EpochCache {
    epoch: u64,
    /// Map `slot_index_in_epoch -> base58 validator pubkey`.
    by_slot_index: HashMap<u64, String>,
}

/// Minimal slice of `getEpochInfo` we need: which epoch and where in it.
#[derive(Debug, Deserialize)]
struct EpochInfo {
    epoch: u64,
    #[serde(rename = "absoluteSlot")]
    absolute_slot: u64,
    #[serde(rename = "slotIndex")]
    slot_index: u64,
}

impl RpcLeaderScheduleSource {
    /// Build a new RPC-backed source.
    ///
    /// `rpc_url` is a standard Solana JSON-RPC endpoint (e.g.,
    /// `https://api.mainnet-beta.solana.com` or `http://127.0.0.1:8899`).
    /// `jito_validator_pubkeys` is the operator-supplied list of
    /// Jito-eligible validator pubkeys as base58 strings.
    ///
    /// Construction is fallible only on `reqwest::Client::builder` HTTP
    /// configuration — typically OS-level resource exhaustion. Most
    /// callers can `.expect("client builder")` safely.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::Http`] if the underlying `reqwest::Client`
    /// builder fails (very rare; OS-level resource issue).
    pub fn new(rpc_url: String, jito_validator_pubkeys: Vec<Pubkey>) -> Result<Self, BundleError> {
        let pubkey_strings = jito_validator_pubkeys
            .iter()
            .map(|pk| pk.to_string())
            .collect();
        let http = HttpClient::builder()
            .timeout(Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS))
            .build()?;
        Ok(Self {
            http,
            rpc_url,
            jito_validator_pubkeys: pubkey_strings,
            cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Build a new source with a caller-supplied HTTP timeout. Useful for
    /// operators on a slow / high-jitter RPC who want a longer budget
    /// than the default 2s. Otherwise mirrors [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::Http`] if the underlying `reqwest::Client`
    /// builder fails.
    pub fn new_with_timeout(
        rpc_url: String,
        jito_validator_pubkeys: Vec<Pubkey>,
        http_timeout_ms: u64,
    ) -> Result<Self, BundleError> {
        let pubkey_strings = jito_validator_pubkeys
            .iter()
            .map(|pk| pk.to_string())
            .collect();
        let http = HttpClient::builder()
            .timeout(Duration::from_millis(http_timeout_ms))
            .build()?;
        Ok(Self {
            http,
            rpc_url,
            jito_validator_pubkeys: pubkey_strings,
            cache: Arc::new(RwLock::new(None)),
        })
    }

    /// POST a JSON-RPC request and return the `result` JSON value. Maps
    /// HTTP/JSON-RPC errors onto `BundleError` consistently with the
    /// rest of the crate.
    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, BundleError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self.http.post(&self.rpc_url).json(&body).send().await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(BundleError::BlockEngineUnreachable(format!(
                "solana RPC {} HTTP error: {}",
                method, txt
            )));
        }
        let v: Value = resp.json().await?;
        if let Some(err) = v.get("error") {
            return Err(BundleError::Rejected(format!(
                "solana RPC {} returned error: {}",
                method, err
            )));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| BundleError::Rejected(format!("solana RPC {} missing result", method)))
    }

    /// Call `getEpochInfo` and return the typed slice we need.
    async fn fetch_epoch_info(&self) -> Result<EpochInfo, BundleError> {
        let result = self.rpc_call("getEpochInfo", json!([])).await?;
        serde_json::from_value::<EpochInfo>(result).map_err(|e| {
            BundleError::Rejected(format!("getEpochInfo response parse: {}", e))
        })
    }

    /// Call `getLeaderSchedule(slot: None)` for the current epoch and
    /// transform the response into a `slot_index → pubkey` map.
    async fn fetch_leader_schedule(&self) -> Result<HashMap<u64, String>, BundleError> {
        // Pass `null` for the slot argument (current epoch). Some Jito-
        // adjacent RPC providers require the explicit `null` instead of
        // an empty params list, so we send `[null]` rather than `[]` for
        // safety.
        let result = self
            .rpc_call("getLeaderSchedule", json!([Value::Null]))
            .await?;
        if result.is_null() {
            // Cluster reports no schedule for this epoch (early epoch start,
            // or warmup). Treat as empty map; coverage falls to 0.0 for all
            // slots, which the polling consumer can interpret as "no signal
            // yet, fall back to default behavior".
            return Ok(HashMap::new());
        }
        let by_pubkey: HashMap<String, Vec<u64>> =
            serde_json::from_value(result).map_err(|e| {
                BundleError::Rejected(format!("getLeaderSchedule response parse: {}", e))
            })?;
        // Reverse: each (pubkey, [slot_indices]) → many (slot_index → pubkey).
        let mut by_slot_index = HashMap::with_capacity(by_pubkey.values().map(|v| v.len()).sum());
        for (pubkey, slot_indices) in by_pubkey {
            for idx in slot_indices {
                by_slot_index.insert(idx, pubkey.clone());
            }
        }
        Ok(by_slot_index)
    }

    /// Return the cached schedule for the current `epoch`, refetching
    /// (and replacing the cache) if the epoch has changed since the last
    /// fetch. Returns the schedule by clone so the lock isn't held
    /// across `jito_coverage_pct`'s arithmetic.
    async fn schedule_for_epoch(&self, epoch: u64) -> Result<HashMap<u64, String>, BundleError> {
        {
            // Fast path: cache hit.
            let guard = self.cache.read().await;
            if let Some(cache) = guard.as_ref() {
                if cache.epoch == epoch {
                    return Ok(cache.by_slot_index.clone());
                }
            }
        }
        // Slow path: fetch + atomically replace.
        let by_slot_index = self.fetch_leader_schedule().await?;
        {
            let mut guard = self.cache.write().await;
            *guard = Some(EpochCache {
                epoch,
                by_slot_index: by_slot_index.clone(),
            });
        }
        Ok(by_slot_index)
    }
}

#[async_trait]
impl LeaderScheduleSource for RpcLeaderScheduleSource {
    async fn jito_coverage_pct(&self, next_slot_count: u32) -> Result<f32, BundleError> {
        // Boundary: caller asked for a zero-slot window. Nothing to
        // sample; report "full coverage" so the caller's downstream
        // multiplier is a no-op. Matches the default-no-source semantics.
        if next_slot_count == 0 {
            return Ok(1.0);
        }
        // Boundary: empty Jito pubkey list. Zero validators in the Jito
        // set means zero coverage by definition; no point hitting RPC.
        if self.jito_validator_pubkeys.is_empty() {
            return Ok(0.0);
        }
        let info = self.fetch_epoch_info().await?;
        let by_slot_index = self.schedule_for_epoch(info.epoch).await?;
        // Empty schedule (rare; epoch warmup edge): coverage is undefined.
        // Report 0.0 — the polling consumer treats this as "no signal" and
        // can fall back to default-no-source policy at the BundleBuilder
        // level.
        if by_slot_index.is_empty() {
            return Ok(0.0);
        }
        let epoch_first_slot = info.absolute_slot - info.slot_index;
        let start = info.absolute_slot;
        let end = start.saturating_add(next_slot_count as u64);
        let jito_set: std::collections::HashSet<&String> =
            self.jito_validator_pubkeys.iter().collect();
        let mut jito_count: u64 = 0;
        for absolute_slot in start..end {
            // Convert absolute slot → epoch-relative slot_index. If the
            // requested slot is before the epoch's first slot, skip it
            // (impossible by construction since `start >= absolute_slot`).
            // If it's after the epoch's last covered slot, skip — boundary
            // case where N slots cross an epoch boundary.
            let slot_index = match absolute_slot.checked_sub(epoch_first_slot) {
                Some(idx) => idx,
                None => continue,
            };
            if let Some(leader) = by_slot_index.get(&slot_index) {
                if jito_set.contains(leader) {
                    jito_count = jito_count.saturating_add(1);
                }
            }
        }
        // Divide by the requested count (not the covered count); slots
        // that fell outside the current epoch's schedule are treated as
        // "no Jito coverage" rather than excluded. Under-reports during
        // epoch-boundary windows; documented in the module-level
        // docstring.
        Ok((jito_count as f32) / (next_slot_count as f32))
    }
}
