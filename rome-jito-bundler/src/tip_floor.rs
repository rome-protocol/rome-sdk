//! Background task that polls `getTipFloor` and refreshes the cached
//! `TipFloorSnapshot` on a `JitoBundleClient`.
//!
//! Decoupled from `JitoBundleClient::new` because Rome::new_with_config
//! decides whether to spawn the poller (only worth running if any reachable
//! `TipStrategy::Percentile` is in scope). The poller runs forever; cancel
//! by aborting the returned `JoinHandle` (or dropping the runtime).
//!
//! The endpoint is the public Jito tip-floor REST URL. Per Jito's docs it is
//! cluster-agnostic — values are derived from the operator's recent landed
//! bundles regardless of cluster, and tip-floor sampling is a global signal.

use {
    crate::client::{JitoBundleClient, TipFloorSnapshot},
    crate::error::BundleError,
    std::{sync::Arc, time::Duration},
    tokio::time::interval,
};

/// Public URL for Jito's tip-floor REST endpoint. Hardcoded because Jito only
/// publishes one canonical aggregator URL; operator overrides go through the
/// HTTP client's outbound proxy at the OS level.
pub const TIP_FLOOR_URL: &str = "https://bundles.jito.wtf/api/v1/bundles/tip_floor";

/// Spawn the tip-floor poller. The returned `JoinHandle` drops to `()` after
/// abort; on each successful `getTipFloor` response the snapshot inside the
/// referenced `JitoBundleClient` is refreshed. Errors retain the last good
/// snapshot (no-op).
///
/// Caller is responsible for deciding whether the poller is needed (only
/// worth running when at least one `TipStrategy::Percentile` is configured).
pub fn spawn_poller(
    client: Arc<JitoBundleClient>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let http = client.http_client();
    let snapshot_slot = client.tip_floor_slot();
    tokio::spawn(async move {
        let mut tick = interval(poll_interval);
        loop {
            tick.tick().await;
            match fetch_tip_floor(&http).await {
                Ok(s) => {
                    *snapshot_slot.write().await = Some(s);
                }
                Err(e) => {
                    // Retain last good snapshot; metrics counter (Task 5)
                    // marks the circuit open after 3 consecutive failures.
                    tracing::debug!(error = %e, "tip-floor fetch failed");
                }
            }
        }
    })
}

/// One-shot fetch of the latest `TipFloorSnapshot`. Public so unit tests can
/// exercise the parse path against a mock server without spawning the poller.
pub async fn fetch_tip_floor(http: &reqwest::Client) -> Result<TipFloorSnapshot, BundleError> {
    fetch_tip_floor_at(http, TIP_FLOOR_URL).await
}

/// Test seam — fetch the snapshot from a caller-supplied URL. Allows wiremock
/// tests to point the poller at a mock server.
pub async fn fetch_tip_floor_at(
    http: &reqwest::Client,
    url: &str,
) -> Result<TipFloorSnapshot, BundleError> {
    let resp = http.get(url).send().await?;
    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(BundleError::BlockEngineUnreachable(txt));
    }
    let arr: Vec<TipFloorSnapshot> = resp.json().await?;
    arr.into_iter()
        .next()
        .ok_or_else(|| BundleError::Rejected("tip_floor empty".into()))
}

