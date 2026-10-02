//! `JitoBundleClient` — HTTP wrapper for Jito Block Engine JSON-RPC.
//!
//! Owns a `reqwest::Client` configured with `BundlerConfig.http_timeout_ms`,
//! the resolved Block Engine URL, the cached tip-account list, and the
//! latest `TipFloorSnapshot`. Three responsibilities:
//!
//! 1. JSON-RPC `sendBundle` / `getBundleStatuses` against the Block Engine.
//! 2. `getTipAccounts` once at construction; refresh on bundle rejection.
//! 3. Read accessor for the current tip-floor snapshot (writer is the
//!    `tip_floor::spawn_poller` background task, owned by Rome::new_with_config).
//!
//! All HTTP failure modes map to `BundleError`:
//! - Non-2xx response → `BundleError::BlockEngineUnreachable(body)`
//! - JSON-RPC `error` field present → `BundleError::Rejected(stringified-error)`
//! - Result missing → `BundleError::Rejected("missing result")`
//! - reqwest transport error → `BundleError::Http` via `From`

use {
    crate::{config::BundlerConfig, error::BundleError},
    reqwest::Client as HttpClient,
    serde::{Deserialize, Serialize},
    solana_sdk::pubkey::Pubkey,
    std::{sync::Arc, time::Duration},
    tokio::sync::RwLock,
};

/// HTTP wrapper over the Jito Block Engine. Cheap to clone via `Arc`.
pub struct JitoBundleClient {
    http: HttpClient,
    bundle_url: String,
    tip_accounts: Arc<RwLock<Vec<Pubkey>>>,
    tip_floor: Arc<RwLock<Option<TipFloorSnapshot>>>,
}

/// Snapshot of `getTipFloor` percentiles. Values are in **SOL units** as
/// returned by Jito's REST endpoint; convert via [`Self::percentile_lamports`].
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TipFloorSnapshot {
    pub time: String,
    pub landed_tips_25th_percentile: f64,
    pub landed_tips_50th_percentile: f64,
    pub landed_tips_75th_percentile: f64,
    pub landed_tips_95th_percentile: f64,
    pub landed_tips_99th_percentile: f64,
    pub ema_landed_tips_50th_percentile: f64,
}

impl TipFloorSnapshot {
    /// Convert the requested percentile to lamports. Unknown percentiles fall
    /// through to `landed_tips_50th_percentile` (the documented v1 default —
    /// keeps the API total without panicking on caller drift).
    pub fn percentile_lamports(&self, p: u8) -> u64 {
        let sol = match p {
            25 => self.landed_tips_25th_percentile,
            50 => self.landed_tips_50th_percentile,
            75 => self.landed_tips_75th_percentile,
            95 => self.landed_tips_95th_percentile,
            99 => self.landed_tips_99th_percentile,
            _ => self.landed_tips_50th_percentile,
        };
        (sol * 1e9) as u64
    }
}

/// Per-bundle status object returned by `getBundleStatuses`.
///
/// Two cases produce `Option::None` at the array slot upstream of this
/// type: (a) Jito doesn't know the bundle id; (b) the bundle is queued
/// but not yet sequenced. For (a)+(b) the SDK returns `None` at that
/// slot so callers can keep polling.
///
/// When Jito returns a `Some(value)`, the `confirmation_status` field
/// drives lifecycle: `"Pending"` means the bundle has been received by
/// the Block Engine but not yet landed (slot is `null` in this state),
/// while `"Processed"` / `"Confirmed"` / `"Finalized"` are terminal
/// landed states and carry a populated `slot`. The polling state machine
/// in [`crate::handle::BundleHandle::await_outcome`] uses
/// [`Self::is_landed`] to make the terminal-state decision.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BundleStatusValue {
    pub bundle_id: String,
    pub transactions: Vec<String>,
    /// `None` during the `Pending` confirmation state; `Some(slot)` once
    /// the bundle has actually been sequenced into a slot.
    #[serde(default)]
    pub slot: Option<u64>,
    pub confirmation_status: String,
    pub err: serde_json::Value,
}

/// Per-bundle status object returned by `getInflightBundleStatuses`.
///
/// Lifecycle tracking by the Block Engine itself, distinct from the
/// finalized-on-chain view in [`BundleStatusValue`]. The `status` field
/// is a string-enum: `"Pending"` while the BE is still relaying to
/// leaders, `"Landed"` (with `landed_slot` populated) once a slot
/// includes the bundle, `"Failed"` once the BE gives up after
/// exhausting relay attempts (typically 5-30 s of pending), and
/// `"Invalid"` — empirically a *transient* state during initial BE
/// ingestion (verified Phase E1 2026-05-11) that resolves to `Pending`
/// within a few hundred ms; do not treat as terminal.
///
/// Use [`Self::is_failed`] to detect the terminal failure case — it
/// justifies returning `BundleError::Rejected` from `await_outcome`
/// instead of letting the budget run out and surfacing `Timeout(Slots)`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InflightBundleStatus {
    pub bundle_id: String,
    /// Jito's inflight-lifecycle enum, as a raw string.
    /// Known values: `"Pending"`, `"Landed"`, `"Failed"`, `"Invalid"`.
    pub status: String,
    /// `Some(slot)` once the BE has observed the bundle land in a block;
    /// `None` in `Pending`, `Failed`, and `Invalid` states. `Invalid` is
    /// typically a transient state during initial BE ingestion (verified
    /// 2026-05-11) and resolves to `Pending` within a few hundred ms.
    #[serde(default)]
    pub landed_slot: Option<u64>,
}

impl InflightBundleStatus {
    /// True iff the BE has marked the bundle as a terminal Failed state
    /// (`status: "Failed"`) — relay attempts exhausted, the bundle will
    /// never land. Justifies short-circuiting `BundleHandle::await_outcome`
    /// with `BundleError::Rejected` rather than continuing to poll until
    /// budget exhaustion.
    ///
    /// **NOT** triggered by `status: "Invalid"`: empirically (2026-05-11,
    /// on a testnet Rome chain via Solana testnet Jito BE) Invalid is a
    /// *transient* state that fires immediately after `sendBundle` while
    /// the BE is still ingesting the request, and resolves to `Pending`
    /// within a few hundred ms before the bundle ultimately lands. A truly-
    /// unknown bundle id would also report Invalid forever, but that path
    /// is rare enough that letting the configured budget run out
    /// (surfacing as `Timeout`) is the acceptable conservative behavior —
    /// better than spuriously rejecting newly-submitted bundles that just
    /// haven't been ingested yet.
    pub fn is_failed(&self) -> bool {
        self.status == "Failed"
    }
}

impl BundleStatusValue {
    /// True iff Jito reports on-chain success: `err: null` (no error) or
    /// `err: { "Ok": null }` (canonical Jito-side success encoding). False if
    /// `err` is a string / object with a non-Ok variant.
    pub fn err_is_ok(&self) -> bool {
        if self.err.is_null() {
            return true;
        }
        if let Some(obj) = self.err.as_object() {
            // `{ "Ok": null }` -> success per Jito's encoding
            if obj.contains_key("Ok") {
                return true;
            }
        }
        false
    }

    /// True iff the bundle has actually landed on-chain — both `err` is
    /// OK *and* the bundle has been sequenced into a slot. A bundle in
    /// `confirmation_status: "Pending"` returns `false` because the
    /// Block Engine hasn't sequenced it yet (slot is `null` in that
    /// state); once `slot` is populated, the bundle has been processed
    /// and we trust the `err` field as the success signal.
    ///
    /// Note `confirmation_status` is intentionally NOT consulted here.
    /// Mainnet Jito uses `"processed" | "confirmed" | "finalized"` for
    /// terminal landed bundles, but the local-cluster test-validator stub
    /// (per the documented limitations) reports `"Failed"` with
    /// `err: { Ok: null }` and a populated slot when a bundle's tip
    /// recipient isn't a real Jito tip account. In both ecosystems the
    /// "did the inner txs reach on-chain" question is answered by `err`
    /// + `slot.is_some()`, so that's what we condition on.
    pub fn is_landed(&self) -> bool {
        self.err_is_ok() && self.slot.is_some()
    }
}

impl JitoBundleClient {
    /// Build a chain-agnostic client. Resolves the Block Engine URL via
    /// [`BundlerConfig::resolve_block_engine_url`] with no chain context — so
    /// per-chain overrides in `block_engine_url_per_chain` are SKIPPED. Use
    /// [`Self::new_for_chain`] when chain context is available and per-chain
    /// overrides should apply.
    ///
    /// Primes the tip-account cache by calling `getTipAccounts` once. Returns
    /// `Arc<Self>` so the resulting client can be shared between the foreground
    /// HTTP path and the (optional) background tip-floor poller.
    pub async fn new(cfg: &BundlerConfig) -> Result<Arc<Self>, BundleError> {
        Self::new_for_chain_inner(cfg, None).await
    }

    /// Construct a client whose Block Engine URL is resolved with
    /// per-chain precedence. See [`BundlerConfig::resolve_block_engine_url`]
    /// for the resolution order. Use when a Rome chain anchored to the same
    /// Solana cluster as other chains wants a different Block Engine —
    /// otherwise [`Self::new`] (chain-agnostic) is the right entry point.
    pub async fn new_for_chain(
        cfg: &BundlerConfig,
        chain_id: u64,
    ) -> Result<Arc<Self>, BundleError> {
        Self::new_for_chain_inner(cfg, Some(chain_id)).await
    }

    async fn new_for_chain_inner(
        cfg: &BundlerConfig,
        chain_id: Option<u64>,
    ) -> Result<Arc<Self>, BundleError> {
        let bundle_url = cfg
            .resolve_block_engine_url(chain_id)
            .ok_or_else(|| BundleError::Config("no block_engine_url".into()))?;

        let http = HttpClient::builder()
            .timeout(Duration::from_millis(cfg.http_timeout_ms))
            .build()?;

        let me = Arc::new(Self {
            http,
            bundle_url,
            tip_accounts: Arc::new(RwLock::new(Vec::new())),
            tip_floor: Arc::new(RwLock::new(None)),
        });
        me.refresh_tip_accounts().await?;
        Ok(me)
    }

    /// Submit a fully-formed bundle. `txs_b58` is the ordered list of
    /// base58-encoded signed Solana transactions; the conventional last entry
    /// carries the tip ix. Returns the Jito-issued `bundle_id` (8-byte hex).
    pub async fn send_bundle(&self, txs_b58: Vec<String>) -> Result<String, BundleError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "sendBundle",
            "params": [txs_b58],
        });
        let resp = self.http.post(&self.bundle_url).json(&body).send().await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(BundleError::BlockEngineUnreachable(txt));
        }
        let v: serde_json::Value = resp.json().await?;
        if let Some(err) = v.get("error") {
            return Err(BundleError::Rejected(err.to_string()));
        }
        v.get("result")
            .and_then(|r| r.as_str())
            .map(String::from)
            .ok_or_else(|| BundleError::Rejected("missing result".into()))
    }

    /// Poll Jito for the terminal state of one or more bundles. Each slot in
    /// the returned `Vec` corresponds positionally to the `ids` input. A `None`
    /// at slot `i` means "still pending" (Jito returned `null` at that slot).
    pub async fn get_bundle_statuses(
        &self,
        ids: &[String],
    ) -> Result<Vec<Option<BundleStatusValue>>, BundleError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "getBundleStatuses",
            "params": [ids],
        });
        let resp = self.http.post(&self.bundle_url).json(&body).send().await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(BundleError::BlockEngineUnreachable(txt));
        }
        let v: serde_json::Value = resp.json().await?;
        if let Some(err) = v.get("error") {
            return Err(BundleError::Rejected(err.to_string()));
        }
        // Jito's response shape: { result: { value: [...] } }. Extract `result.value`.
        let value = v
            .get("result")
            .and_then(|r| r.get("value"))
            .ok_or_else(|| BundleError::Rejected("missing result.value".into()))?
            .clone();
        let statuses: Vec<Option<BundleStatusValue>> = serde_json::from_value(value)
            .map_err(|e| BundleError::Rejected(format!("bundle status parse: {}", e)))?;
        Ok(statuses)
    }

    /// Poll Jito for the **in-flight** state of one or more bundles. Unlike
    /// [`Self::get_bundle_statuses`] (which returns FINALIZED bundles only),
    /// this endpoint reports the Block Engine's live tracking state:
    /// `Pending` while the bundle is still being relayed to leaders,
    /// `Landed` (with `landed_slot`) once a slot includes it, `Failed` once
    /// the BE gives up after exhausting relay attempts, `Invalid` for an
    /// unknown `bundle_id`.
    ///
    /// Used by [`crate::handle::BundleHandle::await_outcome`] to catch
    /// terminal Failed/Invalid states earlier than `getBundleStatuses`
    /// could surface them (the BE marks an in-flight bundle Failed 5-30s
    /// before `getBundleStatuses` would reflect anything definitive).
    /// Each slot in the returned `Vec` corresponds positionally to the
    /// `ids` input; `None` means the BE has no record of that id.
    pub async fn get_inflight_bundle_statuses(
        &self,
        ids: &[String],
    ) -> Result<Vec<Option<InflightBundleStatus>>, BundleError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "getInflightBundleStatuses",
            "params": [ids],
        });
        let resp = self.http.post(&self.bundle_url).json(&body).send().await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(BundleError::BlockEngineUnreachable(txt));
        }
        let v: serde_json::Value = resp.json().await?;
        if let Some(err) = v.get("error") {
            return Err(BundleError::Rejected(err.to_string()));
        }
        let value = v
            .get("result")
            .and_then(|r| r.get("value"))
            .ok_or_else(|| BundleError::Rejected("missing result.value".into()))?
            .clone();
        let statuses: Vec<Option<InflightBundleStatus>> = serde_json::from_value(value)
            .map_err(|e| BundleError::Rejected(format!("inflight bundle status parse: {}", e)))?;
        Ok(statuses)
    }

    /// Pick one of the cached tip accounts uniformly at random. Reads behind
    /// the `RwLock`; cheap. Panics if the cache is empty (should not happen —
    /// `new()` primed it).
    pub async fn pick_tip_account(&self) -> Pubkey {
        let g = self.tip_accounts.read().await;
        crate::tip_accounts::pick_random(&g)
    }

    /// Snapshot of the latest tip-floor reading, if the poller has filled it.
    /// Returns `None` until the poller's first successful tick (or forever if
    /// no poller is running).
    pub async fn current_tip_floor(&self) -> Option<TipFloorSnapshot> {
        self.tip_floor.read().await.clone()
    }

    /// Internal handle to the tip-floor write slot, exposed crate-internally
    /// to `tip_floor::spawn_poller` so the poller can update the cached
    /// snapshot. Not part of the public API.
    pub(crate) fn tip_floor_slot(&self) -> Arc<RwLock<Option<TipFloorSnapshot>>> {
        Arc::clone(&self.tip_floor)
    }

    /// Test-only seam to seed the tip-floor cache directly. Bypasses the
    /// poller so integration tests can exercise the `current_tip_floor`-aware
    /// paths (`BundleBuilder::estimate_landing`, `BundleBuilder::compute_tip`
    /// with `TipStrategy::Percentile`) without spawning a real poller.
    ///
    /// Marked `#[doc(hidden)]` so it doesn't surface in user-facing docs but
    /// is callable from `tests/`. Production code should let the poller fill
    /// the slot.
    #[doc(hidden)]
    pub async fn seed_tip_floor_for_tests(&self, snapshot: TipFloorSnapshot) {
        *self.tip_floor.write().await = Some(snapshot);
    }

    /// Internal handle to the underlying `reqwest::Client`. Exposed
    /// crate-internally so the tip-floor poller can reuse the same connection
    /// pool + timeout. Not part of the public API.
    pub(crate) fn http_client(&self) -> HttpClient {
        self.http.clone()
    }

    /// Force a refresh of the tip-account cache. Called once during `new()`
    /// and again from the bundle-submission path on `InvalidAccountData`
    /// rejection (handled by callers in JB2+).
    pub async fn refresh_tip_accounts(self: &Arc<Self>) -> Result<(), BundleError> {
        let accounts =
            crate::tip_accounts::fetch_tip_accounts(&self.http, &self.bundle_url).await?;
        if accounts.is_empty() {
            return Err(BundleError::Rejected(
                "getTipAccounts returned empty list".into(),
            ));
        }
        *self.tip_accounts.write().await = accounts;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tip_floor_percentile_lamports_converts_sol_to_lamports() {
        let s = TipFloorSnapshot {
            time: "x".into(),
            landed_tips_25th_percentile: 6e-6,
            landed_tips_50th_percentile: 1e-5,
            landed_tips_75th_percentile: 3.6e-5,
            landed_tips_95th_percentile: 1.45e-3,
            landed_tips_99th_percentile: 1e-2,
            ema_landed_tips_50th_percentile: 1.1e-5,
        };
        // 1e-5 SOL × 1e9 = 10_000 lamports
        assert_eq!(s.percentile_lamports(50), 10_000);
        // 1.45e-3 SOL × 1e9 = 1_450_000 lamports
        assert_eq!(s.percentile_lamports(95), 1_450_000);
        // Unknown percentile falls through to p50.
        assert_eq!(s.percentile_lamports(42), 10_000);
    }

    #[test]
    fn bundle_status_err_is_ok_handles_three_shapes() {
        // null err -> ok
        let mut s = BundleStatusValue {
            bundle_id: "b".into(),
            transactions: vec![],
            slot: Some(1),
            confirmation_status: "finalized".into(),
            err: serde_json::Value::Null,
        };
        assert!(s.err_is_ok());

        // { "Ok": null } -> ok
        s.err = serde_json::json!({ "Ok": serde_json::Value::Null });
        assert!(s.err_is_ok());

        // { "InstructionError": [...] } -> not ok
        s.err = serde_json::json!({ "InstructionError": [0, "Custom"] });
        assert!(!s.err_is_ok());

        // String -> not ok
        s.err = serde_json::json!("AccountInUse");
        assert!(!s.err_is_ok());
    }

    /// Pending bundles return `slot: null` + `confirmation_status: Pending`
    /// from Jito's Block Engine even when `err: null`. `is_landed()` must
    /// reject these as still-pending so the polling state machine doesn't
    /// prematurely return Landed before the bundle actually sequences.
    #[test]
    fn bundle_status_is_landed_rejects_pending() {
        // Pending: err null, slot null, confirmation_status Pending.
        let s = BundleStatusValue {
            bundle_id: "b".into(),
            transactions: vec!["sig".into()],
            slot: None,
            confirmation_status: "Pending".into(),
            err: serde_json::Value::Null,
        };
        assert!(s.err_is_ok(), "err is null -> ok");
        assert!(!s.is_landed(), "Pending must not be landed");
    }

    /// Terminal-landed bundles carry a populated slot and an `err` of
    /// either null or `{Ok: null}`. The `confirmation_status` field is
    /// not consulted — both mainnet ("processed"/"confirmed"/"finalized")
    /// and the local-cluster stub ("Failed" but with `err: Ok`) are
    /// accepted, so long as the slot is set and err is OK. See the
    /// docstring on [`BundleStatusValue::is_landed`] for rationale.
    #[test]
    fn bundle_status_is_landed_accepts_any_status_when_slot_set_and_err_ok() {
        for cs in ["finalized", "Finalized", "Confirmed", "processed", "Failed"] {
            let s = BundleStatusValue {
                bundle_id: "b".into(),
                transactions: vec!["sig".into()],
                slot: Some(42),
                confirmation_status: cs.into(),
                err: serde_json::Value::Null,
            };
            assert!(s.is_landed(), "expected Landed for status={}", cs);
        }
    }

    /// A bundle that errored on-chain (err != Ok) is NOT landed even if
    /// the slot is populated and the confirmation status is finalized —
    /// the on-chain tx reverted, so the bundle outcome is failure.
    #[test]
    fn bundle_status_is_landed_rejects_errored_terminal() {
        let s = BundleStatusValue {
            bundle_id: "b".into(),
            transactions: vec!["sig".into()],
            slot: Some(42),
            confirmation_status: "finalized".into(),
            err: serde_json::json!({ "InstructionError": [0, "Custom"] }),
        };
        assert!(!s.is_landed());
    }
}
