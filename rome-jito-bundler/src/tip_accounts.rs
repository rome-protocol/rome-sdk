//! Tip-account fetcher + uniform-random selector.
//!
//! Jito's `getTipAccounts` returns 8 fixed pubkeys per cluster. The Block
//! Engine documents this list as stable (refreshed only on bundle rejection
//! with `InvalidAccountData`); `JitoBundleClient::new` calls `fetch_tip_accounts`
//! once at construction, then `refresh_tip_accounts` again on demand.
//!
//! `pick_random` is used by `JitoBundleClient::pick_tip_account` to spread
//! tip-tx writes across the 8 accounts (Jito recommends this to reduce
//! account-write contention during the leader's auction tick).

use {crate::error::BundleError, solana_sdk::pubkey::Pubkey, std::str::FromStr};

/// Fetch the documented 8 tip pubkeys via JSON-RPC `getTipAccounts`.
///
/// Returns an empty `Vec` only if Jito returns a response with `result: []`;
/// callers (`JitoBundleClient::refresh_tip_accounts`) treat empty as an error.
pub async fn fetch_tip_accounts(
    http: &reqwest::Client,
    url: &str,
) -> Result<Vec<Pubkey>, BundleError> {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "getTipAccounts", "params": [],
    });
    let resp = http.post(url).json(&body).send().await?;
    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(BundleError::BlockEngineUnreachable(txt));
    }
    let v: serde_json::Value = resp.json().await?;
    if let Some(err) = v.get("error") {
        return Err(BundleError::Rejected(err.to_string()));
    }
    let arr = v
        .get("result")
        .and_then(|r| r.as_array())
        .ok_or_else(|| BundleError::Rejected("getTipAccounts missing result".into()))?;
    arr.iter()
        .filter_map(|s| s.as_str())
        .map(|s| Pubkey::from_str(s).map_err(|e| BundleError::Config(e.to_string())))
        .collect()
}

/// Return one element of `accounts` chosen uniformly at random. Panics if the
/// slice is empty — callers (JitoBundleClient) ensure non-empty cache before
/// invoking.
pub fn pick_random(accounts: &[Pubkey]) -> Pubkey {
    use rand::seq::SliceRandom;
    *accounts
        .choose(&mut rand::thread_rng())
        .expect("tip-accounts cache non-empty")
}
