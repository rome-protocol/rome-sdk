//! Pluggable, config-selectable Solana confirmation backends, shared across all
//! in-flight txs: batched poll / program log-subscription / (later) gRPC Geyser.

use {
    crate::solana_rpc_client::SolanaRpcClient,
    async_trait::async_trait,
    futures_util::StreamExt,
    solana_client::rpc_config::{RpcTransactionLogsConfig, RpcTransactionLogsFilter},
    solana_commitment_config::CommitmentConfig,
    solana_pubsub_client::nonblocking::pubsub_client::PubsubClient,
    solana_sdk::{pubkey::Pubkey, signature::Signature},
    solana_transaction_status::TransactionStatus,
    std::{
        collections::HashMap,
        str::FromStr,
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc, Mutex,
        },
        time::Duration,
    },
    tokio::{
        sync::{mpsc, oneshot},
        time::Instant,
    },
};

/// Submit kind behind a signature — lets the hybrid backend route ws vs poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmContext {
    Single,
    SingleWithSigners,
    Parallel,
    Iterative,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigOutcome {
    Pending,
    Confirmed,
    Failed(String),
}

/// Confirmation backend selection + tuning. Rides in the proxy's `solana:`
/// config block; omitted => poll @ 200ms. The proxy permutes all of this via
/// config — no rebuilds to switch poll/ws/hybrid or retune.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ConfirmConfig {
    #[serde(default)]
    pub mode: ConfirmMode,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub ws_url: Option<String>,
    /// Multiple ws endpoints to fan confirmation streams in from (one
    /// `logsSubscribe` per node). Non-empty ⇒ takes precedence over `ws_url`;
    /// empty (default) ⇒ fall back to the single `ws_url`. Lets one proxy detect
    /// confirmations from every submit node instead of pinning detection to one.
    #[serde(default)]
    pub ws_urls: Vec<String>,
    #[serde(default = "default_ws_connections")]
    pub ws_connections: usize,
    #[serde(default)]
    pub on_ws_fail: OnWsFail,
    /// With `mode: ws` and `on_ws_fail: poll`: when every ws stream drops
    /// while a signature is being waited on, also poll `getSignatureStatuses`
    /// for it until the deadline, instead of riding the dead stream to the
    /// timeout. The poll goes through the (failover) client. Default `false`
    /// => a wait runs on the backend chosen at entry, as before.
    #[serde(default)]
    pub poll_on_ws_drop: bool,
    /// Hybrid: race ws + poll, first-wins. Takes precedence over `route`.
    #[serde(default)]
    pub race: bool,
    /// Hybrid (when `race` is false): per-context backend selection.
    #[serde(default)]
    pub route: ConfirmRoute,
}

/// A single confirmation backend, for hybrid routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Poll,
    Ws,
}

/// Per-`ConfirmContext` backend selection for the hybrid `route` mode. Unset
/// entries fall back to `default`, then to poll.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ConfirmRoute {
    #[serde(default)]
    pub single: Option<Backend>,
    #[serde(default)]
    pub parallel: Option<Backend>,
    #[serde(default)]
    pub iterative: Option<Backend>,
    #[serde(default)]
    pub default: Option<Backend>,
}

impl ConfirmRoute {
    fn pick(&self, ctx: ConfirmContext) -> Backend {
        let explicit = match ctx {
            ConfirmContext::Single | ConfirmContext::SingleWithSigners => self.single,
            ConfirmContext::Parallel => self.parallel,
            ConfirmContext::Iterative => self.iterative,
        };
        explicit.or(self.default).unwrap_or(Backend::Poll)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmMode {
    #[default]
    Poll,
    Ws,
    Hybrid,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnWsFail {
    #[default]
    Poll,
    Error,
}

fn default_poll_interval_ms() -> u64 {
    200
}
fn default_timeout_ms() -> u64 {
    30_000
}
fn default_ws_connections() -> usize {
    1
}

impl Default for ConfirmConfig {
    fn default() -> Self {
        Self {
            mode: ConfirmMode::default(),
            poll_interval_ms: default_poll_interval_ms(),
            timeout_ms: default_timeout_ms(),
            ws_url: None,
            ws_urls: Vec::new(),
            ws_connections: default_ws_connections(),
            on_ws_fail: OnWsFail::default(),
            poll_on_ws_drop: false,
            race: false,
            route: ConfirmRoute::default(),
        }
    }
}

impl ConfirmConfig {
    /// Effective ws endpoints to subscribe to: the multi-node `ws_urls` when
    /// non-empty, else the single `ws_url` (back-compat), else none.
    pub fn effective_ws_urls(&self) -> Vec<String> {
        if self.ws_urls.is_empty() {
            self.ws_url.iter().cloned().collect()
        } else {
            self.ws_urls.clone()
        }
    }
}

/// Await until `sig` reaches `confirmed` (Ok), fails (Err), or `deadline` passes (Err).
#[async_trait]
pub trait Confirmer: Send + Sync {
    async fn await_confirmed(
        &self,
        sig: Signature,
        ctx: ConfirmContext,
        deadline: Instant,
    ) -> anyhow::Result<()>;
}

/// In-flight signature waiters shared between a backend's resolve path and its
/// callers. Sole home of the invariant (never resolve before `confirmed`)
/// and lane-release (a timed-out waiter is removed, never leaked).
type WaiterMap = HashMap<Signature, (u64, oneshot::Sender<anyhow::Result<()>>)>;

#[derive(Clone, Default)]
struct WaiterRegistry {
    waiters: Arc<Mutex<WaiterMap>>,
    next_id: Arc<AtomicU64>,
}

/// Removes its waiter when the wait ends for any reason, including the future
/// being dropped (a `select!` loser, an aborted task): a cancelled wait leaks
/// no entry. The id keeps it from removing a newer waiter for the same sig.
struct WaiterGuard {
    waiters: Arc<Mutex<WaiterMap>>,
    sig: Signature,
    id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut map = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&self.sig).is_some_and(|(id, _)| *id == self.id) {
            map.remove(&self.sig);
        }
    }
}

impl WaiterRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, WaiterMap> {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn await_confirmed(&self, sig: Signature, deadline: Instant) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(sig, (id, tx));
        let _guard = WaiterGuard {
            waiters: self.waiters.clone(),
            sig,
            id,
        };
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err(anyhow::anyhow!("confirm waiter dropped for {sig}")),
            Err(_) => Err(anyhow::anyhow!("confirm timeout for {sig}")),
        }
    }

    async fn resolve(&self, sig: &Signature, outcome: SigOutcome) {
        let result = match outcome {
            SigOutcome::Pending => return,
            SigOutcome::Confirmed => Ok(()),
            SigOutcome::Failed(e) => Err(anyhow::anyhow!(e)),
        };
        let waiter = self.lock().remove(sig);
        if let Some((_, tx)) = waiter {
            let _ = tx.send(result);
        }
    }

    async fn pending_sigs(&self) -> Vec<Signature> {
        self.lock().keys().copied().collect()
    }
}

/// Per-batch status lookup for the poll backend; real impl delegates to the
/// SDK's batched `getSignatureStatuses`.
#[async_trait]
pub trait SignatureStatusSource: Send + Sync {
    async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>>;
}

/// Maps an SDK signature status to a `SigOutcome`. `None` (not seen) and
/// not-yet-`confirmed` are both `Pending`; an `err` is `Failed`.
fn map_status(status: Option<&TransactionStatus>, commitment: CommitmentConfig) -> SigOutcome {
    match status {
        None => SigOutcome::Pending,
        Some(s) if s.err.is_some() => {
            SigOutcome::Failed(format!("{:?}", s.err.as_ref().unwrap()))
        }
        Some(s) if s.satisfies_commitment(commitment) => SigOutcome::Confirmed,
        Some(_) => SigOutcome::Pending,
    }
}

/// Solana JSON-RPC caps `getSignatureStatuses` at 256 signatures per call;
/// passing more returns `-32602 Too many inputs provided; max 256` and
/// stalls the whole tick. Under proxy load `pending_sigs()` regularly exceeds
/// this, so the source chunks before dispatching.
const MAX_SIGS_PER_RPC_CALL: usize = 256;

/// Real poll source: batched `getSignatureStatuses` over a `SolanaRpcClient`.
pub struct RpcStatusSource {
    client: Arc<dyn SolanaRpcClient>,
}

impl RpcStatusSource {
    pub fn new(client: Arc<dyn SolanaRpcClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SignatureStatusSource for RpcStatusSource {
    async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>> {
        let commitment = self.client.commitment();
        let statuses = collect_statuses_chunked(sigs, MAX_SIGS_PER_RPC_CALL, |chunk| {
            let client = self.client.clone();
            async move { client.get_signature_statuses(&chunk).await }
        })
        .await
        .map_err(|e| anyhow::anyhow!("get_signature_statuses: {e}"))?;
        Ok(statuses
            .iter()
            .map(|s| map_status(s.as_ref(), commitment))
            .collect())
    }
}

/// Chunk `sigs` at `max_per_call` and call `fetch` per chunk, concatenating
/// results in input order. Sequential so a transient error short-circuits
/// like the single-call path used to.
async fn collect_statuses_chunked<F, Fut, E>(
    sigs: &[Signature],
    max_per_call: usize,
    fetch: F,
) -> Result<Vec<Option<TransactionStatus>>, E>
where
    F: Fn(Vec<Signature>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<Option<TransactionStatus>>, E>>,
{
    let chunk_size = max_per_call.max(1);
    let mut out = Vec::with_capacity(sigs.len());
    for chunk in sigs.chunks(chunk_size) {
        out.extend(fetch(chunk.to_vec()).await?);
    }
    Ok(out)
}

/// Construct the configured confirmation backend over `client`. Hybrid falls
/// back to poll (with a warning) until websocket confirmation lands; ws needs `ws_url` set.
pub fn build_confirmer(
    config: &ConfirmConfig,
    client: Arc<dyn SolanaRpcClient>,
    program_id: Pubkey,
) -> Arc<dyn Confirmer> {
    let poll = || -> Arc<dyn Confirmer> {
        Arc::new(BatchedPollConfirmer::new(
            Arc::new(RpcStatusSource::new(client.clone())),
            Duration::from_millis(config.poll_interval_ms),
        ))
    };
    // Build one log-sub source per effective ws endpoint, fanned into a single
    // confirmer, plus each source's health flag for the poll-fallback gate.
    let build_ws = |urls: Vec<String>| -> (Arc<dyn Confirmer>, Vec<Arc<AtomicBool>>) {
        let sources: Vec<Arc<WsLogStreamSource>> = urls
            .into_iter()
            .map(|url| Arc::new(WsLogStreamSource::new(url, program_id, client.commitment())))
            .collect();
        let healths: Vec<Arc<AtomicBool>> = sources.iter().map(|s| s.health()).collect();
        let log_sources: Vec<Arc<dyn LogStreamSource>> = sources
            .into_iter()
            .map(|s| s as Arc<dyn LogStreamSource>)
            .collect();
        let ws: Arc<dyn Confirmer> = Arc::new(ProgramLogSubConfirmer::new(log_sources));
        (ws, healths)
    };
    match config.mode {
        ConfirmMode::Poll => poll(),
        ConfirmMode::Ws => {
            let urls = config.effective_ws_urls();
            if urls.is_empty() {
                tracing::warn!("ws confirm mode but no ws_url/ws_urls set; using batched poll");
                poll()
            } else {
                let (ws, healths) = build_ws(urls);
                match config.on_ws_fail {
                    // ws primary, batched poll as the fallback when every stream drops
                    OnWsFail::Poll => Arc::new(
                        WsWithPollFallback::new(poll(), ws, healths)
                            .with_poll_on_ws_drop(config.poll_on_ws_drop),
                    ),
                    OnWsFail::Error => ws,
                }
            }
        }
        ConfirmMode::Hybrid => {
            let urls = config.effective_ws_urls();
            if urls.is_empty() {
                tracing::warn!("hybrid confirm mode but no ws_url/ws_urls set; using batched poll");
                poll()
            } else {
                let (ws, _healths) = build_ws(urls);
                Arc::new(HybridConfirmer::new(
                    poll(),
                    ws,
                    config.race,
                    config.route.clone(),
                ))
            }
        }
    }
}

/// One shared task batch-polls `getSignatureStatuses` for every in-flight sig
/// each `interval`. No infra dependency.
pub struct BatchedPollConfirmer {
    registry: WaiterRegistry,
}

impl BatchedPollConfirmer {
    pub fn new(source: Arc<dyn SignatureStatusSource>, interval: Duration) -> Self {
        let registry = WaiterRegistry::default();
        let loop_registry = registry.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let sigs = loop_registry.pending_sigs().await;
                if sigs.is_empty() {
                    continue;
                }
                let outcomes = match source.poll_statuses(&sigs).await {
                    Ok(o) => o,
                    Err(e) => {
                        tracing::warn!("confirm poll failed: {}", crate::redact::redact_urls_in(&e.to_string()));
                        continue;
                    }
                };
                for (sig, outcome) in sigs.iter().zip(outcomes) {
                    loop_registry.resolve(sig, outcome).await;
                }
            }
        });
        Self { registry }
    }
}

#[async_trait]
impl Confirmer for BatchedPollConfirmer {
    async fn await_confirmed(
        &self,
        sig: Signature,
        _ctx: ConfirmContext,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        self.registry.await_confirmed(sig, deadline).await
    }
}

/// Drives a program-scoped confirmation stream, pushing `(sig, outcome)` until
/// the sink closes; real impl = one `logsSubscribe` with mentions=[rome-evm].
#[async_trait]
pub trait LogStreamSource: Send + Sync {
    async fn run(&self, sink: mpsc::UnboundedSender<(Signature, SigOutcome)>);
}

/// Consumes one-or-more program-scoped streams (each `logsSubscribe` covers all
/// confirmations on its node; multiple nodes fan into one registry so detection
/// isn't pinned to a single node) and matches sigs to waiters. A cluster-wide
/// tx confirmed on N nodes fires N events for one sig — `WaiterRegistry`'s
/// remove-on-first resolve dedupes them for free.
pub struct ProgramLogSubConfirmer {
    registry: WaiterRegistry,
}

impl ProgramLogSubConfirmer {
    pub fn new(sources: Vec<Arc<dyn LogStreamSource>>) -> Self {
        let registry = WaiterRegistry::default();
        let (sink, mut rx) = mpsc::unbounded_channel::<(Signature, SigOutcome)>();
        for source in sources {
            let sink = sink.clone();
            tokio::spawn(async move { source.run(sink).await });
        }
        // Drop the template sender so `rx` closes once every source ends.
        drop(sink);
        let loop_registry = registry.clone();
        tokio::spawn(async move {
            while let Some((sig, outcome)) = rx.recv().await {
                loop_registry.resolve(&sig, outcome).await;
            }
        });
        Self { registry }
    }
}

#[async_trait]
impl Confirmer for ProgramLogSubConfirmer {
    async fn await_confirmed(
        &self,
        sig: Signature,
        _ctx: ConfirmContext,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        self.registry.await_confirmed(sig, deadline).await
    }
}

/// Real `LogStreamSource`: one `logsSubscribe` over ws with mentions=[program],
/// reconnecting on drop. A subscription at `confirmed` only delivers confirmed
/// txs, so a notification without `err` is a confirmation.
pub struct WsLogStreamSource {
    ws_url: String,
    program_id: Pubkey,
    commitment: CommitmentConfig,
    /// True while a `logsSubscribe` stream is live; false on connect/subscribe
    /// error or stream end. Read by `WsWithPollFallback` to route confirms.
    healthy: Arc<AtomicBool>,
}

impl WsLogStreamSource {
    pub fn new(ws_url: String, program_id: Pubkey, commitment: CommitmentConfig) -> Self {
        Self {
            ws_url,
            program_id,
            commitment,
            healthy: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Shared health flag for an `on_ws_fail = poll` fallback wrapper.
    pub fn health(&self) -> Arc<AtomicBool> {
        self.healthy.clone()
    }
}

#[async_trait]
impl LogStreamSource for WsLogStreamSource {
    async fn run(&self, sink: mpsc::UnboundedSender<(Signature, SigOutcome)>) {
        while !sink.is_closed() {
            let client = match PubsubClient::new(&self.ws_url).await {
                Ok(c) => c,
                Err(e) => {
                    self.healthy.store(false, Ordering::SeqCst);
                    tracing::warn!(
                        "pubsub connect {}: {}",
                        crate::redact::redact_url(&self.ws_url),
                        crate::redact::redact_urls_in(&e.to_string())
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let filter = RpcTransactionLogsFilter::Mentions(vec![self.program_id.to_string()]);
            let config = RpcTransactionLogsConfig {
                commitment: Some(self.commitment),
            };
            match client.logs_subscribe(filter, config).await {
                Ok((mut stream, _unsub)) => {
                    self.healthy.store(true, Ordering::SeqCst);
                    while let Some(log) = stream.next().await {
                        let resp = log.value;
                        let Ok(sig) = Signature::from_str(&resp.signature) else {
                            continue;
                        };
                        let outcome = match resp.err {
                            Some(e) => SigOutcome::Failed(format!("{e:?}")),
                            None => SigOutcome::Confirmed,
                        };
                        if sink.send((sig, outcome)).is_err() {
                            return;
                        }
                    }
                    self.healthy.store(false, Ordering::SeqCst);
                    tracing::warn!("logs stream ended; reconnecting");
                }
                Err(e) => {
                    self.healthy.store(false, Ordering::SeqCst);
                    tracing::warn!("logs_subscribe: {}", crate::redact::redact_urls_in(&e.to_string()));
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

/// Composes poll + ws. With `race`, awaits both and takes the first to resolve
/// (ws speed + poll safety-net); otherwise routes per `ConfirmContext`.
pub struct HybridConfirmer {
    poll: Arc<dyn Confirmer>,
    ws: Arc<dyn Confirmer>,
    race: bool,
    route: ConfirmRoute,
}

impl HybridConfirmer {
    pub fn new(
        poll: Arc<dyn Confirmer>,
        ws: Arc<dyn Confirmer>,
        race: bool,
        route: ConfirmRoute,
    ) -> Self {
        Self {
            poll,
            ws,
            race,
            route,
        }
    }
}

#[async_trait]
impl Confirmer for HybridConfirmer {
    async fn await_confirmed(
        &self,
        sig: Signature,
        ctx: ConfirmContext,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        if self.race {
            tokio::select! {
                r = self.ws.await_confirmed(sig, ctx, deadline) => r,
                r = self.poll.await_confirmed(sig, ctx, deadline) => r,
            }
        } else {
            match self.route.pick(ctx) {
                Backend::Ws => self.ws.await_confirmed(sig, ctx, deadline).await,
                Backend::Poll => self.poll.await_confirmed(sig, ctx, deadline).await,
            }
        }
    }
}

/// How often a ws wait checks whether every stream has dropped.
const WS_DROP_WATCH: Duration = Duration::from_millis(100);

/// `on_ws_fail = poll` backend: routes to ws while the shared `logsSubscribe`
/// stream is healthy, falls back to batched poll while it isn't. Health is read
/// at entry, and by default the backend chosen then runs to completion. With
/// `poll_on_ws_drop` a ws wait also starts a poll leg once every stream is
/// unhealthy, and the first leg to resolve wins; the losing leg is dropped and
/// its `WaiterRegistry` entry is removed by the drop guard. Steady-state
/// ws-healthy issues zero poll RPC calls either way.
pub struct WsWithPollFallback {
    poll: Arc<dyn Confirmer>,
    ws: Arc<dyn Confirmer>,
    /// One health flag per ws stream. Healthy = ANY stream live, so a single
    /// dead node degrades detection speed but never forces the whole proxy to
    /// poll while another node's stream is still delivering confirmations.
    healths: Vec<Arc<AtomicBool>>,
    poll_on_ws_drop: bool,
}

impl WsWithPollFallback {
    pub fn new(
        poll: Arc<dyn Confirmer>,
        ws: Arc<dyn Confirmer>,
        healths: Vec<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            poll,
            ws,
            healths,
            poll_on_ws_drop: false,
        }
    }

    /// Take over with a poll leg when every ws stream drops mid-wait.
    pub fn with_poll_on_ws_drop(mut self, on: bool) -> Self {
        self.poll_on_ws_drop = on;
        self
    }

    fn any_healthy(&self) -> bool {
        self.healths.iter().any(|h| h.load(Ordering::SeqCst))
    }

    async fn until_ws_dropped(&self) {
        while self.any_healthy() {
            tokio::time::sleep(WS_DROP_WATCH).await;
        }
    }
}

#[async_trait]
impl Confirmer for WsWithPollFallback {
    async fn await_confirmed(
        &self,
        sig: Signature,
        ctx: ConfirmContext,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        if !self.any_healthy() {
            return self.poll.await_confirmed(sig, ctx, deadline).await;
        }
        if !self.poll_on_ws_drop {
            return self.ws.await_confirmed(sig, ctx, deadline).await;
        }
        let takeover = async {
            self.until_ws_dropped().await;
            self.poll.await_confirmed(sig, ctx, deadline).await
        };
        tokio::select! {
            r = self.ws.await_confirmed(sig, ctx, deadline) => r,
            r = takeover => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::transaction::TransactionError;
    use solana_transaction_status::TransactionConfirmationStatus;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    fn status(cs: TransactionConfirmationStatus, err: Option<TransactionError>) -> TransactionStatus {
        TransactionStatus {
            slot: 1,
            confirmations: Some(1),
            status: err.clone().map_or(Ok(()), Err),
            err,
            confirmation_status: Some(cs),
        }
    }

    #[test]
    fn confirm_config_defaults_to_poll_200ms() {
        let cfg: ConfirmConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.mode, ConfirmMode::Poll);
        assert_eq!(cfg.poll_interval_ms, 200);
        assert_eq!(cfg.timeout_ms, 30_000);
        assert!(!cfg.race);
    }

    #[test]
    fn confirm_config_parses_overrides() {
        let cfg: ConfirmConfig =
            serde_json::from_str(r#"{"mode":"hybrid","poll_interval_ms":150,"race":true}"#).unwrap();
        assert_eq!(cfg.mode, ConfirmMode::Hybrid);
        assert_eq!(cfg.poll_interval_ms, 150);
        assert!(cfg.race);
    }

    #[test]
    fn confirm_config_ws_urls_defaults_empty() {
        let cfg: ConfirmConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.ws_urls.is_empty(), "absent ws_urls ⇒ empty (back-compat)");
    }

    #[test]
    fn confirm_config_parses_ws_urls() {
        let cfg: ConfirmConfig = serde_json::from_str(
            r#"{"mode":"ws","ws_urls":["wss://n1/ws","wss://n2/ws"]}"#,
        )
        .unwrap();
        assert_eq!(cfg.ws_urls, vec!["wss://n1/ws", "wss://n2/ws"]);
    }

    #[test]
    fn effective_ws_urls_prefers_multi_over_single() {
        let cfg: ConfirmConfig = serde_json::from_str(
            r#"{"ws_url":"wss://single/ws","ws_urls":["wss://n1/ws","wss://n2/ws"]}"#,
        )
        .unwrap();
        assert_eq!(
            cfg.effective_ws_urls(),
            vec!["wss://n1/ws".to_string(), "wss://n2/ws".to_string()],
            "non-empty ws_urls wins over ws_url"
        );
    }

    #[test]
    fn effective_ws_urls_falls_back_to_single() {
        let cfg: ConfirmConfig =
            serde_json::from_str(r#"{"ws_url":"wss://single/ws"}"#).unwrap();
        assert_eq!(
            cfg.effective_ws_urls(),
            vec!["wss://single/ws".to_string()],
            "empty ws_urls ⇒ fall back to the lone ws_url"
        );
    }

    #[test]
    fn effective_ws_urls_empty_when_neither_set() {
        let cfg: ConfirmConfig = serde_json::from_str("{}").unwrap();
        assert!(
            cfg.effective_ws_urls().is_empty(),
            "no ws_url and no ws_urls ⇒ no endpoints"
        );
    }

    #[test]
    fn map_status_none_is_pending() {
        assert_eq!(
            map_status(None, CommitmentConfig::confirmed()),
            SigOutcome::Pending
        );
    }

    #[test]
    fn map_status_confirmed_is_confirmed() {
        let s = status(TransactionConfirmationStatus::Confirmed, None);
        assert_eq!(
            map_status(Some(&s), CommitmentConfig::confirmed()),
            SigOutcome::Confirmed
        );
    }

    #[test]
    fn map_status_processed_is_still_pending() {
        let s = status(TransactionConfirmationStatus::Processed, None);
        assert_eq!(
            map_status(Some(&s), CommitmentConfig::confirmed()),
            SigOutcome::Pending
        );
    }

    #[test]
    fn map_status_errored_is_failed() {
        let s = status(
            TransactionConfirmationStatus::Confirmed,
            Some(TransactionError::AccountInUse),
        );
        assert!(matches!(
            map_status(Some(&s), CommitmentConfig::confirmed()),
            SigOutcome::Failed(_)
        ));
    }

    #[tokio::test]
    async fn collect_statuses_chunked_caps_at_max_per_call() {
        let sigs: Vec<Signature> = (0..600).map(|_| Signature::new_unique()).collect();
        let chunk_sizes: Arc<StdMutex<Vec<usize>>> = Arc::new(StdMutex::new(Vec::new()));
        let chunk_sizes_clone = chunk_sizes.clone();

        let out: Result<Vec<Option<TransactionStatus>>, std::convert::Infallible> =
            collect_statuses_chunked(&sigs, MAX_SIGS_PER_RPC_CALL, |chunk| {
                let sizes = chunk_sizes_clone.clone();
                async move {
                    sizes.lock().unwrap().push(chunk.len());
                    Ok(chunk.iter().map(|_| None).collect())
                }
            })
            .await;

        let sizes = chunk_sizes.lock().unwrap().clone();
        assert!(
            sizes.iter().all(|&n| n <= MAX_SIGS_PER_RPC_CALL),
            "chunk exceeded cap: {sizes:?}"
        );
        assert_eq!(sizes.iter().sum::<usize>(), sigs.len());
        assert_eq!(sizes, vec![256, 256, 88]);
        assert_eq!(out.unwrap().len(), sigs.len());
    }

    #[tokio::test]
    async fn collect_statuses_chunked_single_call_under_cap() {
        let sigs: Vec<Signature> = (0..MAX_SIGS_PER_RPC_CALL)
            .map(|_| Signature::new_unique())
            .collect();
        let calls = Arc::new(StdMutex::new(0usize));
        let calls_clone = calls.clone();

        let _: Result<_, std::convert::Infallible> =
            collect_statuses_chunked(&sigs, MAX_SIGS_PER_RPC_CALL, |chunk| {
                let c = calls_clone.clone();
                async move {
                    *c.lock().unwrap() += 1;
                    Ok(vec![None; chunk.len()])
                }
            })
            .await;

        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn collect_statuses_chunked_short_circuits_on_error() {
        let sigs: Vec<Signature> = (0..600).map(|_| Signature::new_unique()).collect();
        let calls = Arc::new(StdMutex::new(0usize));
        let calls_clone = calls.clone();

        let out: Result<Vec<Option<TransactionStatus>>, &'static str> =
            collect_statuses_chunked(&sigs, MAX_SIGS_PER_RPC_CALL, |_chunk| {
                let c = calls_clone.clone();
                async move {
                    let n = {
                        let mut g = c.lock().unwrap();
                        *g += 1;
                        *g
                    };
                    if n == 2 {
                        Err("boom")
                    } else {
                        Ok(vec![None; _chunk.len()])
                    }
                }
            })
            .await;

        assert!(out.is_err());
        assert_eq!(*calls.lock().unwrap(), 2);
    }

    struct ConfirmsOnSecondPoll {
        calls: StdMutex<usize>,
    }

    #[async_trait]
    impl SignatureStatusSource for ConfirmsOnSecondPoll {
        async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>> {
            let n = {
                let mut c = self.calls.lock().unwrap();
                *c += 1;
                *c
            };
            let outcome = if n >= 2 {
                SigOutcome::Confirmed
            } else {
                SigOutcome::Pending
            };
            Ok(sigs.iter().map(|_| outcome.clone()).collect())
        }
    }

    #[tokio::test]
    async fn resolves_when_signature_confirmed() {
        let source = Arc::new(ConfirmsOnSecondPoll {
            calls: StdMutex::new(0),
        });
        let confirmer = BatchedPollConfirmer::new(source, Duration::from_millis(10));
        let sig = Signature::new_unique();
        let deadline = Instant::now() + Duration::from_millis(400);

        let res = confirmer
            .await_confirmed(sig, ConfirmContext::Single, deadline)
            .await;

        assert!(res.is_ok(), "expected confirmed, got {res:?}");
    }

    struct AlwaysOutcome(SigOutcome);

    #[async_trait]
    impl SignatureStatusSource for AlwaysOutcome {
        async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>> {
            Ok(sigs.iter().map(|_| self.0.clone()).collect())
        }
    }

    #[tokio::test]
    async fn fails_when_signature_errs() {
        let source = Arc::new(AlwaysOutcome(SigOutcome::Failed("reverted".into())));
        let confirmer = BatchedPollConfirmer::new(source, Duration::from_millis(10));
        let deadline = Instant::now() + Duration::from_millis(400);

        let res = confirmer
            .await_confirmed(Signature::new_unique(), ConfirmContext::Single, deadline)
            .await;

        assert!(res.is_err(), "expected failure for an erroring tx");
        assert!(format!("{:?}", res.unwrap_err()).contains("reverted"));
    }

    #[tokio::test]
    async fn times_out_when_never_confirmed() {
        let source = Arc::new(AlwaysOutcome(SigOutcome::Pending));
        let confirmer = BatchedPollConfirmer::new(source, Duration::from_millis(10));
        let deadline = Instant::now() + Duration::from_millis(120);

        let res = confirmer
            .await_confirmed(Signature::new_unique(), ConfirmContext::Single, deadline)
            .await;

        assert!(res.is_err(), "a never-confirmed tx must not resolve Ok");
    }

    struct BatchRecorder {
        calls: StdMutex<usize>,
        max_batch: StdMutex<usize>,
    }

    #[async_trait]
    impl SignatureStatusSource for BatchRecorder {
        async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>> {
            {
                let mut m = self.max_batch.lock().unwrap();
                *m = (*m).max(sigs.len());
            }
            let n = {
                let mut c = self.calls.lock().unwrap();
                *c += 1;
                *c
            };
            let outcome = if n >= 2 {
                SigOutcome::Confirmed
            } else {
                SigOutcome::Pending
            };
            Ok(sigs.iter().map(|_| outcome.clone()).collect())
        }
    }

    #[tokio::test]
    async fn polls_all_in_flight_sigs_in_one_batch() {
        let source = Arc::new(BatchRecorder {
            calls: StdMutex::new(0),
            max_batch: StdMutex::new(0),
        });
        let confirmer =
            Arc::new(BatchedPollConfirmer::new(source.clone(), Duration::from_millis(20)));
        let deadline = Instant::now() + Duration::from_millis(800);

        let mut handles = Vec::new();
        for _ in 0..3 {
            let c = confirmer.clone();
            handles.push(tokio::spawn(async move {
                c.await_confirmed(Signature::new_unique(), ConfirmContext::Single, deadline)
                    .await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_ok());
        }
        let max_batch = *source.max_batch.lock().unwrap();
        assert!(
            max_batch >= 2,
            "expected a batched poll covering multiple sigs, max batch was {max_batch}"
        );
    }

    struct EmitsConfirm {
        sig: Signature,
    }

    #[async_trait]
    impl LogStreamSource for EmitsConfirm {
        async fn run(&self, sink: mpsc::UnboundedSender<(Signature, SigOutcome)>) {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = sink.send((self.sig, SigOutcome::Confirmed));
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        }
    }

    #[tokio::test]
    async fn logsub_resolves_when_program_tx_confirmed() {
        let sig = Signature::new_unique();
        let confirmer = ProgramLogSubConfirmer::new(vec![Arc::new(EmitsConfirm { sig })]);
        let deadline = Instant::now() + Duration::from_millis(400);

        let res = confirmer
            .await_confirmed(sig, ConfirmContext::Single, deadline)
            .await;

        assert!(res.is_ok(), "expected confirmed via log stream, got {res:?}");
    }

    #[tokio::test]
    async fn logsub_fans_in_multiple_sources() {
        // Each source confirms a different sig; both must reach the one shared
        // registry. sig_b is emitted ONLY by the second stream, so its
        // resolution proves the fan-in covers every node, not just the first.
        let sig_a = Signature::new_unique();
        let sig_b = Signature::new_unique();
        let confirmer = ProgramLogSubConfirmer::new(vec![
            Arc::new(EmitsConfirm { sig: sig_a }),
            Arc::new(EmitsConfirm { sig: sig_b }),
        ]);
        let deadline = Instant::now() + Duration::from_millis(400);

        let (ra, rb) = tokio::join!(
            confirmer.await_confirmed(sig_a, ConfirmContext::Single, deadline),
            confirmer.await_confirmed(sig_b, ConfirmContext::Single, deadline),
        );

        assert!(ra.is_ok(), "sig from source 1 must confirm, got {ra:?}");
        assert!(rb.is_ok(), "sig from source 2 must confirm, got {rb:?}");
    }

    #[tokio::test]
    async fn logsub_dedupes_when_two_sources_emit_same_sig() {
        // Both nodes see the same cluster-wide tx and each fire a confirmation.
        // remove-on-first in the registry makes the second a no-op: one clean
        // resolution, no double-send panic.
        let sig = Signature::new_unique();
        let confirmer = ProgramLogSubConfirmer::new(vec![
            Arc::new(EmitsConfirm { sig }),
            Arc::new(EmitsConfirm { sig }),
        ]);
        let deadline = Instant::now() + Duration::from_millis(400);

        let res = confirmer
            .await_confirmed(sig, ConfirmContext::Single, deadline)
            .await;

        assert!(res.is_ok(), "duplicate confirms must resolve cleanly once, got {res:?}");
    }

    struct MockConfirmer {
        ok: bool,
        delay_ms: u64,
        label: &'static str,
    }

    #[async_trait]
    impl Confirmer for MockConfirmer {
        async fn await_confirmed(
            &self,
            _sig: Signature,
            _ctx: ConfirmContext,
            _deadline: Instant,
        ) -> anyhow::Result<()> {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            if self.ok {
                Ok(())
            } else {
                Err(anyhow::anyhow!(self.label))
            }
        }
    }

    #[tokio::test]
    async fn hybrid_race_returns_first_to_resolve() {
        let ws = Arc::new(MockConfirmer { ok: true, delay_ms: 10, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: true, delay_ms: 500, label: "poll" });
        let hybrid = HybridConfirmer::new(poll, ws, true, ConfirmRoute::default());
        let t0 = Instant::now();

        let res = hybrid
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(2),
            )
            .await;

        assert!(res.is_ok());
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "race should resolve via the fast backend"
        );
    }

    #[tokio::test]
    async fn hybrid_route_uses_configured_backend() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let route = ConfirmRoute {
            single: Some(Backend::Ws),
            ..Default::default()
        };
        let hybrid = HybridConfirmer::new(poll, ws, false, route);

        let err = hybrid
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("ws"),
            "route single->ws must use the ws backend, got {err:?}"
        );
    }

    #[tokio::test]
    async fn hybrid_route_defaults_to_poll() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let hybrid = HybridConfirmer::new(poll, ws, false, ConfirmRoute::default());

        let err = hybrid
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Iterative,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("poll"),
            "unrouted ctx must default to poll, got {err:?}"
        );
    }

    // ---- Stage 0: WsWithPollFallback (on_ws_fail = poll) ----
    // Entry-only health check: route to ws while healthy, poll while not.
    // No mid-flight cancel (cancelling a ws wait would leak a WaiterRegistry
    // entry), so a sig in-flight at the instant ws dies rides to its deadline.

    struct CountingConfirmer {
        calls: Arc<AtomicUsize>,
        ok: bool,
        label: &'static str,
    }

    #[async_trait]
    impl Confirmer for CountingConfirmer {
        async fn await_confirmed(
            &self,
            _sig: Signature,
            _ctx: ConfirmContext,
            _deadline: Instant,
        ) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.ok {
                Ok(())
            } else {
                Err(anyhow::anyhow!(self.label))
            }
        }
    }

    #[tokio::test]
    async fn ws_fallback_routes_to_ws_when_healthy() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let health = Arc::new(AtomicBool::new(true));
        let c = WsWithPollFallback::new(poll, ws, vec![health]);

        let err = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("ws"),
            "healthy ws must route to the ws backend, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_fallback_routes_to_poll_when_unhealthy() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let health = Arc::new(AtomicBool::new(false));
        let c = WsWithPollFallback::new(poll, ws, vec![health]);

        let err = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("poll"),
            "unhealthy ws must fall back to the poll backend, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_fallback_returns_to_ws_after_recovery() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let health = Arc::new(AtomicBool::new(false));
        let c = WsWithPollFallback::new(poll, ws, vec![health.clone()]);

        let e1 = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(format!("{e1:?}").contains("poll"), "unhealthy must poll, got {e1:?}");

        health.store(true, Ordering::SeqCst);

        let e2 = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(
            format!("{e2:?}").contains("ws"),
            "after recovery must route back to ws, got {e2:?}"
        );
    }

    #[tokio::test]
    async fn ws_fallback_never_polls_in_steady_state() {
        let poll_calls = Arc::new(AtomicUsize::new(0));
        let poll = Arc::new(CountingConfirmer {
            calls: poll_calls.clone(),
            ok: false,
            label: "poll",
        });
        let ws = Arc::new(MockConfirmer { ok: true, delay_ms: 0, label: "ws" });
        let health = Arc::new(AtomicBool::new(true));
        let c = WsWithPollFallback::new(poll, ws, vec![health]);

        for _ in 0..5 {
            let _ = c
                .await_confirmed(
                    Signature::new_unique(),
                    ConfirmContext::Single,
                    Instant::now() + Duration::from_secs(1),
                )
                .await;
        }

        assert_eq!(
            poll_calls.load(Ordering::SeqCst),
            0,
            "ws-healthy steady state must never invoke the poll backend"
        );
    }

    #[tokio::test]
    async fn ws_fallback_healthy_if_any_source_healthy() {
        // One node's stream is down, the other is up. As long as ANY ws stream
        // is live the confirm rides ws — a single dead node can't force poll.
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let down = Arc::new(AtomicBool::new(false));
        let up = Arc::new(AtomicBool::new(true));
        let c = WsWithPollFallback::new(poll, ws, vec![down, up]);

        let err = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("ws"),
            "any healthy stream must route to ws, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_fallback_polls_when_all_sources_unhealthy() {
        let ws = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "ws" });
        let poll = Arc::new(MockConfirmer { ok: false, delay_ms: 0, label: "poll" });
        let c = WsWithPollFallback::new(
            poll,
            ws,
            vec![Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))],
        );

        let err = c
            .await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();

        assert!(
            format!("{err:?}").contains("poll"),
            "all streams down must fall back to poll, got {err:?}"
        );
    }

    // ---- poll_on_ws_drop ----

    /// Waits to the deadline, then fails: a ws stream that never delivers.
    struct SilentWs;

    #[async_trait]
    impl Confirmer for SilentWs {
        async fn await_confirmed(
            &self,
            _sig: Signature,
            _ctx: ConfirmContext,
            deadline: Instant,
        ) -> anyhow::Result<()> {
            tokio::time::sleep_until(deadline).await;
            Err(anyhow::anyhow!("ws timeout"))
        }
    }

    /// Confirms after `after`, counting how often it was asked.
    struct PollAfter {
        after: Duration,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Confirmer for PollAfter {
        async fn await_confirmed(
            &self,
            _sig: Signature,
            _ctx: ConfirmContext,
            _deadline: Instant,
        ) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.after).await;
            Ok(())
        }
    }

    fn drop_fixture(
        on: bool,
        healthy_at_start: bool,
    ) -> (Arc<WsWithPollFallback>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let health = Arc::new(AtomicBool::new(healthy_at_start));
        let calls = Arc::new(AtomicUsize::new(0));
        let poll = Arc::new(PollAfter {
            after: Duration::from_millis(30),
            calls: calls.clone(),
        });
        let c = WsWithPollFallback::new(poll, Arc::new(SilentWs), vec![health.clone()])
            .with_poll_on_ws_drop(on);
        (Arc::new(c), health, calls)
    }

    #[test]
    fn poll_on_ws_drop_defaults_off_and_parses() {
        let cfg: ConfirmConfig = serde_json::from_str("{}").unwrap();
        assert!(!cfg.poll_on_ws_drop);
        let cfg: ConfirmConfig =
            serde_json::from_str(r#"{"mode":"ws","poll_on_ws_drop":true}"#).unwrap();
        assert!(cfg.poll_on_ws_drop);
    }

    #[tokio::test]
    async fn an_in_flight_ws_wait_is_resolved_by_poll_when_the_stream_drops() {
        let (c, health, calls) = drop_fixture(true, true);
        let started = std::time::Instant::now();
        let waiter = tokio::spawn({
            let c = c.clone();
            async move {
                c.await_confirmed(
                    Signature::new_unique(),
                    ConfirmContext::Single,
                    Instant::now() + Duration::from_secs(10),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "ws healthy: no poll yet");
        health.store(false, Ordering::SeqCst);
        waiter.await.unwrap().expect("poll resolves the wait");
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn with_the_flag_off_a_ws_wait_rides_to_its_deadline() {
        let (c, health, calls) = drop_fixture(false, true);
        let waiter = tokio::spawn({
            let c = c.clone();
            async move {
                c.await_confirmed(
                    Signature::new_unique(),
                    ConfirmContext::Single,
                    Instant::now() + Duration::from_millis(600),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        health.store(false, Ordering::SeqCst);
        let err = waiter.await.unwrap().unwrap_err();
        assert!(format!("{err:?}").contains("ws timeout"), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "flag off: never polls mid-wait");
    }

    #[tokio::test]
    async fn with_the_flag_on_ws_never_healthy_polls_as_before() {
        let (c, _health, calls) = drop_fixture(true, false);
        c.await_confirmed(
            Signature::new_unique(),
            ConfirmContext::Single,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_healthy_ws_that_delivers_never_starts_a_poll_leg() {
        let health = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let poll = Arc::new(PollAfter {
            after: Duration::ZERO,
            calls: calls.clone(),
        });
        let ws = Arc::new(MockConfirmer { ok: true, delay_ms: 20, label: "ws" });
        let c = WsWithPollFallback::new(poll, ws, vec![health]).with_poll_on_ws_drop(true);
        for _ in 0..5 {
            c.await_confirmed(
                Signature::new_unique(),
                ConfirmContext::Single,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_cancelled_wait_leaks_no_waiter() {
        let registry = WaiterRegistry::default();
        let sig = Signature::new_unique();
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                registry
                    .await_confirmed(sig, Instant::now() + Duration::from_secs(60))
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(registry.pending_sigs().await, vec![sig]);
        task.abort();
        let _ = task.await;
        assert!(registry.pending_sigs().await.is_empty(), "entry left behind");

        // A timeout and a normal resolve leave nothing either.
        let timed_out = registry
            .await_confirmed(sig, Instant::now() + Duration::from_millis(20))
            .await;
        assert!(timed_out.is_err());
        assert!(registry.pending_sigs().await.is_empty());
        let r2 = registry.clone();
        let wait = tokio::spawn(async move {
            r2.await_confirmed(sig, Instant::now() + Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        registry.resolve(&sig, SigOutcome::Confirmed).await;
        wait.await.unwrap().unwrap();
        assert!(registry.pending_sigs().await.is_empty());
    }

    #[tokio::test]
    async fn a_guard_does_not_remove_a_newer_waiter_of_the_same_sig() {
        let registry = WaiterRegistry::default();
        let sig = Signature::new_unique();
        let first = tokio::spawn({
            let registry = registry.clone();
            async move { registry.await_confirmed(sig, Instant::now() + Duration::from_secs(60)).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let second = tokio::spawn({
            let registry = registry.clone();
            async move { registry.await_confirmed(sig, Instant::now() + Duration::from_secs(60)).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        // The first waiter's sender was replaced; it ends with "dropped".
        assert!(first.await.unwrap().is_err());
        assert_eq!(registry.pending_sigs().await, vec![sig], "second still registered");
        registry.resolve(&sig, SigOutcome::Confirmed).await;
        second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_losing_ws_leg_leaves_no_entry_in_the_real_registries() {
        struct NeverEmits;
        #[async_trait]
        impl LogStreamSource for NeverEmits {
            async fn run(&self, sink: mpsc::UnboundedSender<(Signature, SigOutcome)>) {
                sink.closed().await;
            }
        }
        struct ConfirmsAll;
        #[async_trait]
        impl SignatureStatusSource for ConfirmsAll {
            async fn poll_statuses(&self, sigs: &[Signature]) -> anyhow::Result<Vec<SigOutcome>> {
                Ok(vec![SigOutcome::Confirmed; sigs.len()])
            }
        }
        let ws = Arc::new(ProgramLogSubConfirmer::new(vec![Arc::new(NeverEmits)]));
        let poll = Arc::new(BatchedPollConfirmer::new(
            Arc::new(ConfirmsAll),
            Duration::from_millis(20),
        ));
        let health = Arc::new(AtomicBool::new(true));
        let c = Arc::new(
            WsWithPollFallback::new(poll.clone(), ws.clone(), vec![health.clone()])
                .with_poll_on_ws_drop(true),
        );
        let task = tokio::spawn({
            let c = c.clone();
            async move {
                c.await_confirmed(
                    Signature::new_unique(),
                    ConfirmContext::Single,
                    Instant::now() + Duration::from_secs(10),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        health.store(false, Ordering::SeqCst);
        task.await.unwrap().expect("poll resolves it");
        assert!(ws.registry.pending_sigs().await.is_empty(), "ws entry leaked");
        assert!(poll.registry.pending_sigs().await.is_empty(), "poll entry leaked");
    }
}
