//! Primary / fallback Solana RPC failover (default OFF).
//!
//! Rome's own node is the PRIMARY and takes all traffic while it is healthy.
//! A second URL (for example a hosted provider) is the FALLBACK: it is used
//! only while the primary fails, and the client goes back to the primary as
//! soon as the primary is healthy AND caught up.
//!
//! [`FailoverClient`] implements [`SolanaRpcClient`] and drops in where
//! [`crate::load_split_client::LoadSplitClient`] does
//! ([`crate::config::SolanaConfig::build_submit_client`]). One shared
//! [`FailoverState`] (`Up` = primary, `Down` = fallback) is read on EVERY call,
//! by the async client and by the blocking [`FailoverStorage`] alike, so the
//! process-lifetime account storage that the EVM client keeps follows a flip.
//!
//! Rules:
//! 1. `Up`: every call goes to the primary. The fallback gets no traffic.
//! 2. A call that fails with a transport failure (connect error, timeout, 5xx,
//!    io reset/refused, JSON-RPC -32005) is retried ONCE on the fallback, and
//!    counts as one consecutive failure of the primary. Application errors
//!    (bad params, tx errors, account not found) pass through and count as
//!    "the node answered".
//! 3. `Down` after `fail_to_switch` consecutive transport failures of the
//!    primary, or the same number of failed probes. While `Down`, a call goes
//!    to the first fallback; if that fails with a transport error the primary
//!    is tried once, then the next fallback, then the error is returned.
//! 4. A probe task asks the primary `getHealth` and `getSlot` every
//!    `probe_interval_up_ms` (`Up`) / `probe_interval_down_ms` (`Down`). A probe
//!    is healthy only if `getHealth` is ok AND the slot advanced since the last
//!    probe AND (while `Down`) the primary is at most `max_slot_lag` slots
//!    behind the fallback. `probe_ok_to_return` healthy probes in a row switch
//!    back; one failed probe resets the count. While `Down`, a probe counts
//!    toward the return only when it carries a slot-lag reading within
//!    `max_slot_lag`, or the fallback is dead (below).
//!    While `Down`, the fallback `getSlot` is bounded by an outer timeout of
//!    2 x `request_timeout_ms` and is classified so:
//!    - `Ok(slot)`: a lag reading;
//!    - HTTP 429 or any JSON-RPC error (including -32005): no reading. The
//!      probe is NOT healthy and blocks the return. A busy fallback is not a
//!      dead one;
//!    - a connect error, the fallback's own HTTP 5xx, an io reset, a timeout
//!      reported by the client for the request, or the outer bound expiring:
//!      the fallback is dead too, there is nothing to lag behind and the
//!      primary is the only node left, so a healthy primary returns without a
//!      lag reading ([`FallbackLag::Dead`]).
//!    A failed call to the primary resets the healthy-probe count when the primary is tried
//!    while `Down`. Switches are counted in `rome_solana_failover_switches_total` (alert on a
//!    sustained rate).
//! 5. Every node gets its own client with `request_timeout_ms`, so a black-holed
//!    primary flips in seconds, not after the 30 s default.
//! 6. The calls that carry transaction logs (`get_transaction_with_config`,
//!    `get_block_with_config`, `get_signatures_for_address_with_config`) and
//!    `get_first_available_block` (history depth differs per provider) go to
//!    the primary only. The proxy never uses them; the indexer has its own
//!    provider handling.
//!
//! Errors returned from here have provider URLs removed ([`sanitize_client_error`]),
//! and log lines carry the redacted host only.

use {
    crate::{
        redact::{redact_url, redact_urls_in, sanitize_client_error},
        solana_rpc_client::SolanaRpcClient,
    },
    async_trait::async_trait,
    futures_util::future::BoxFuture,
    prometheus::{IntCounterVec, IntGaugeVec, Opts},
    solana_client::{
        client_error::{reqwest, ClientError, ClientErrorKind, Result as ClientResult},
        nonblocking::rpc_client::RpcClient as AsyncRpcClient,
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
        rpc_request::RpcError,
        rpc_response::{Response, RpcConfirmedTransactionStatusWithSignature, RpcResult},
    },
    solana_commitment_config::CommitmentConfig,
    solana_sdk::{
        account::Account, clock::Slot, hash::Hash, pubkey::Pubkey, signature::Signature,
        transaction::VersionedTransaction,
    },
    solana_transaction_status::{
        EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
    },
    std::{
        fmt,
        sync::{
            atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
            Arc, Mutex, OnceLock,
        },
        time::{Duration, Instant},
    },
    url::Url,
};
#[cfg(feature = "emulator-inproc")]
use {
    emulator::account_storage::AccountStorage,
    rome_evm::error::{Result as RomeResult, RomeProgramError},
};

/// JSON-RPC code of "Node is unhealthy" / "Node is behind by N slots".
const RPC_NODE_UNHEALTHY: i64 = -32005;

fn default_probe_interval_up_ms() -> u64 {
    5_000
}
fn default_probe_interval_down_ms() -> u64 {
    1_000
}
fn default_fail_to_switch() -> u32 {
    2
}
fn default_probe_ok_to_return() -> u32 {
    2
}
fn default_max_slot_lag() -> u64 {
    25
}
fn default_request_timeout_ms() -> u64 {
    5_000
}

/// `solana.failover` settings (config-file only). Absent or `enabled: false`
/// leaves the client exactly as it was.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct FailoverConfig {
    /// Master switch. Default off.
    #[serde(default)]
    pub enabled: bool,
    /// Ordered fallback nodes, never the primary (`rpc_url`). Provider keys in
    /// the URL are redacted in every log line, metric and error.
    #[serde(default)]
    pub urls: Vec<Url>,
    /// Probe period while the primary is in use.
    #[serde(default = "default_probe_interval_up_ms")]
    pub probe_interval_up_ms: u64,
    /// Probe period while the fallback is in use.
    #[serde(default = "default_probe_interval_down_ms")]
    pub probe_interval_down_ms: u64,
    /// Consecutive transport failures (or failed probes) of the primary that
    /// switch to the fallback.
    #[serde(default = "default_fail_to_switch")]
    pub fail_to_switch: u32,
    /// Consecutive healthy probes that switch back to the primary.
    #[serde(default = "default_probe_ok_to_return")]
    pub probe_ok_to_return: u32,
    /// The primary may be at most this many slots behind the fallback to count
    /// as healthy again.
    #[serde(default = "default_max_slot_lag")]
    pub max_slot_lag: u64,
    /// Timeout of every request to every node.
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            urls: Vec::new(),
            probe_interval_up_ms: default_probe_interval_up_ms(),
            probe_interval_down_ms: default_probe_interval_down_ms(),
            fail_to_switch: default_fail_to_switch(),
            probe_ok_to_return: default_probe_ok_to_return(),
            max_slot_lag: default_max_slot_lag(),
            request_timeout_ms: default_request_timeout_ms(),
        }
    }
}

/// `Debug` prints the redacted host of each URL only: a provider key in a URL
/// must not reach a log through `{:?}` of the config.
impl fmt::Debug for FailoverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hosts: Vec<String> = self.urls.iter().map(|u| redact_url(u.as_str())).collect();
        f.debug_struct("FailoverConfig")
            .field("enabled", &self.enabled)
            .field("urls", &hosts)
            .field("probe_interval_up_ms", &self.probe_interval_up_ms)
            .field("probe_interval_down_ms", &self.probe_interval_down_ms)
            .field("fail_to_switch", &self.fail_to_switch)
            .field("probe_ok_to_return", &self.probe_ok_to_return)
            .field("max_slot_lag", &self.max_slot_lag)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .finish()
    }
}

/// Prometheus series of the failover. Registered in the default registry only
/// when a failover client is built, so a chain without the setting exposes
/// nothing.
pub struct FailoverMetrics {
    /// 1 for the node in use, 0 for the others (label `node` = index, 0 = primary).
    pub active: IntGaugeVec,
    /// Switches by `direction` (`to_fallback` / `to_primary`).
    pub switches: IntCounterVec,
    /// Transport failures by `node` and `class`.
    pub failures: IntCounterVec,
    /// Calls by `node` and `method`. One retry on the fallback while `Up` is
    /// expected; a sustained `node!="0"` rate while `active{node="0"}==1` means
    /// the fallback keeps being used while the primary is in use.
    pub calls: IntCounterVec,
    /// Probes by `result` (`ok` / `fail`).
    pub probes: IntCounterVec,
}

impl FailoverMetrics {
    fn build() -> Self {
        let gauge = |name: &str, help: &str, labels: &[&str]| {
            IntGaugeVec::new(Opts::new(name, help), labels).expect("valid gauge definition")
        };
        let counter = |name: &str, help: &str, labels: &[&str]| {
            IntCounterVec::new(Opts::new(name, help), labels).expect("valid counter definition")
        };
        Self {
            active: gauge(
                "rome_solana_failover_active",
                "1 for the Solana RPC node in use (node 0 = primary), 0 for the others",
                &["node"],
            ),
            switches: counter(
                "rome_solana_failover_switches_total",
                "Switches between the primary and the fallback Solana RPC node",
                &["direction"],
            ),
            failures: counter(
                "rome_solana_failover_call_failures_total",
                "Transport failures of Solana RPC calls by node and class",
                &["node", "class"],
            ),
            calls: counter(
                "rome_solana_failover_calls_total",
                "Solana RPC calls by node and method",
                &["node", "method"],
            ),
            probes: counter(
                "rome_solana_failover_probe_total",
                "Health probes of the primary Solana RPC node by result",
                &["result"],
            ),
        }
    }

    /// The process-wide set, registered in the default Prometheus registry on
    /// first use. A registration failure is logged and the series stay local.
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<FailoverMetrics>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let m = Self::build();
                let regs: [Box<dyn prometheus::core::Collector>; 5] = [
                    Box::new(m.active.clone()),
                    Box::new(m.switches.clone()),
                    Box::new(m.failures.clone()),
                    Box::new(m.calls.clone()),
                    Box::new(m.probes.clone()),
                ];
                for collector in regs {
                    if let Err(e) = prometheus::register(collector) {
                        tracing::warn!("solana failover: metric registration failed: {e}");
                    }
                }
                Arc::new(m)
            })
            .clone()
    }

    /// A private set that is not registered anywhere (tests).
    pub fn detached() -> Arc<Self> {
        Arc::new(Self::build())
    }
}

/// Class of a transport failure, or `None` when the error is an application
/// error (the node answered). Transport failures are the ones that make a
/// node look dead: connect errors, timeouts, 5xx, io errors and JSON-RPC
/// -32005.
pub fn transport_class(err: &ClientError) -> Option<&'static str> {
    match err.kind() {
        ClientErrorKind::Reqwest(e) => reqwest_class(e),
        ClientErrorKind::Io(e) => Some(io_class(e)),
        ClientErrorKind::Middleware(e) => {
            e.downcast_ref::<reqwest::Error>().and_then(reqwest_class)
        }
        ClientErrorKind::RpcError(RpcError::RpcResponseError { code, .. })
            if *code == RPC_NODE_UNHEALTHY =>
        {
            Some("node_unhealthy")
        }
        _ => None,
    }
}

/// True when the node could not be reached or gave no usable answer: a connect
/// error, a timeout, an io error, HTTP 5xx or HTTP 429. A JSON-RPC error answer
/// from the node (-32005 included) is an answer, so it is false.
pub fn no_answer_from_node(err: &ClientError) -> bool {
    if let ClientErrorKind::RpcError(RpcError::ForUser(text)) = err.kind() {
        return no_answer_in_account_read(text);
    }
    match transport_class(err) {
        Some("node_unhealthy") => false,
        Some(_) => true,
        None => {
            let status = match err.kind() {
                ClientErrorKind::Reqwest(e) => e.status(),
                ClientErrorKind::Middleware(e) => {
                    e.downcast_ref::<reqwest::Error>().and_then(|e| e.status())
                }
                _ => None,
            };
            status.is_some_and(|s| s.as_u16() == 429)
        }
    }
}

/// [`no_answer_from_node`] for an error that arrives only as the `Debug` text of
/// an `RpcClientError`: a panic inside the emulator, or an emulation failure that
/// was formatted into a message.
pub fn no_answer_text(text: &str) -> bool {
    if no_answer_in_account_read(text) {
        return true;
    }
    let Some((_, error)) = text.split_once("RpcClientError(") else {
        return false;
    };
    let Some((_, kind)) = error.split_once("kind: ") else {
        return false;
    };
    if kind.starts_with("Io(") {
        return true;
    }
    let Some(inner) = kind.strip_prefix("Reqwest(reqwest::Error { kind: ") else {
        return false;
    };
    match inner.strip_prefix("Status(") {
        Some(status) => {
            let digits: String = status.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u16>().is_ok_and(|c| c == 429 || c >= 500)
        }
        None => !inner.starts_with("Builder") && !inner.starts_with("Redirect"),
    }
}

/// `solana-rpc-client` turns every failed `getAccountInfo` into the text
/// `AccountNotFound: pubkey=..: <cause>`, and that is how the emulator reads one
/// account (see [`crate::account_reads`]). The cause is then only text: a request
/// that got no answer, or an HTTP 5xx or 429. An account that does not exist has
/// no cause, and a JSON-RPC error answer starts with `RPC response error`.
fn no_answer_in_account_read(text: &str) -> bool {
    let Some((_, rest)) = text.split_once("AccountNotFound: pubkey=") else {
        return false;
    };
    let Some((_, cause)) = rest.split_once(": ") else {
        return false;
    };
    [
        "error sending request",
        "request or response body error",
        "error decoding response body",
        "HTTP status server error",
        "HTTP status client error (429",
    ]
    .iter()
    .any(|start| cause.starts_with(start))
}

fn io_class(e: &std::io::Error) -> &'static str {
    if e.kind() == std::io::ErrorKind::TimedOut {
        "timeout"
    } else {
        "io"
    }
}

fn reqwest_class(e: &reqwest::Error) -> Option<&'static str> {
    if e.is_timeout() {
        return Some("timeout");
    }
    if let Some(status) = e.status() {
        // 4xx (incl. 429) is the node answering: not a failover reason.
        return status.is_server_error().then_some("http_5xx");
    }
    if e.is_connect() {
        return Some("connect");
    }
    if e.is_builder() || e.is_redirect() {
        return None;
    }
    Some("io")
}

/// True when an error of the fallback's `getSlot` shows the fallback itself is
/// down: a connect error, its own HTTP 5xx, an io failure or a timeout the
/// client reports for the request. A 429 or an RPC error (including -32005) is
/// the node answering: no reading, not dead.
fn fallback_is_dead(err: &ClientError) -> bool {
    matches!(
        transport_class(err),
        Some("connect") | Some("http_5xx") | Some("io") | Some("timeout")
    )
}

fn timeout_error(after: Duration) -> ClientError {
    ClientError::from(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("request timed out after {} ms", after.as_millis()),
    ))
}

/// Error text safe for a log line.
fn safe_err(e: ClientError) -> String {
    redact_urls_in(&sanitize_client_error(e).to_string())
}

/// What a probe knows about the primary's slot lag behind the fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackLag {
    /// The fallback's slot was read: the primary is this many slots behind
    /// (already within `max_slot_lag`).
    Behind(u64),
    /// The fallback's `getSlot` failed with a transport failure of the
    /// fallback itself (connect error, its own 5xx, a client-reported timeout,
    /// the outer bound expiring): both nodes are down and the primary is the
    /// only one left.
    Dead,
    /// No reading (probe taken while `Up`, or the fallback's `getSlot` gave an
    /// error that is not a transport failure: 429, RPC error). Never counts
    /// toward the return.
    Unread,
}

/// Which node serves, plus the counters that move it. Shared by the async
/// client, the blocking storage and the probe task. All synchronous.
pub struct FailoverState {
    n_nodes: usize,
    down: AtomicBool,
    call_failures: AtomicU32,
    probe_failures: AtomicU32,
    probe_oks: AtomicU32,
    last_primary_slot: AtomicU64,
    changed_at: Mutex<Instant>,
    fail_to_switch: u32,
    probe_ok_to_return: u32,
    hosts: Vec<String>,
    node_labels: Vec<String>,
    metrics: Arc<FailoverMetrics>,
}

impl FailoverState {
    fn new(
        hosts: Vec<String>,
        fail_to_switch: u32,
        probe_ok_to_return: u32,
        metrics: Arc<FailoverMetrics>,
    ) -> Self {
        let n_nodes = hosts.len();
        let node_labels: Vec<String> = (0..n_nodes).map(|i| i.to_string()).collect();
        for (i, label) in node_labels.iter().enumerate() {
            metrics
                .active
                .with_label_values(&[label])
                .set(if i == 0 { 1 } else { 0 });
        }
        Self {
            n_nodes,
            down: AtomicBool::new(false),
            call_failures: AtomicU32::new(0),
            probe_failures: AtomicU32::new(0),
            probe_oks: AtomicU32::new(0),
            last_primary_slot: AtomicU64::new(0),
            changed_at: Mutex::new(Instant::now()),
            fail_to_switch: fail_to_switch.max(1),
            probe_ok_to_return: probe_ok_to_return.max(1),
            hosts,
            node_labels,
            metrics,
        }
    }

    /// True while the fallback is in use.
    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }

    /// Index of the node in use: 0 (primary) or 1 (first fallback).
    pub fn active_node(&self) -> usize {
        if self.is_down() {
            1
        } else {
            0
        }
    }

    /// Nodes to try for one call, in order. `Up`: primary, then the first
    /// fallback (the one retry). `Down`: first fallback, the primary, then the
    /// remaining fallbacks. A pinned view tries its node only.
    pub fn order(&self, pin: Option<usize>) -> Vec<usize> {
        if let Some(i) = pin {
            return vec![i.min(self.n_nodes - 1)];
        }
        if self.n_nodes < 2 {
            return vec![0];
        }
        if self.is_down() {
            let mut order = vec![1, 0];
            order.extend(2..self.n_nodes);
            order
        } else {
            vec![0, 1]
        }
    }

    fn record_attempt(&self, idx: usize, method: &'static str) {
        self.metrics
            .calls
            .with_label_values(&[&self.node_labels[idx], method])
            .inc();
    }

    fn record_ok(&self, idx: usize) {
        if idx == 0 {
            self.call_failures.store(0, Ordering::SeqCst);
        }
    }

    /// The node answered with an application error: it is alive.
    fn record_app_error(&self, idx: usize) {
        self.record_ok(idx);
    }

    fn record_transport_failure(&self, idx: usize, class: &'static str) {
        self.metrics
            .failures
            .with_label_values(&[&self.node_labels[idx], class])
            .inc();
        if idx == 0 {
            let n = self.call_failures.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= self.fail_to_switch && !self.is_down() {
                self.go_down(&format!("{n} consecutive transport failures ({class})"));
            } else if self.is_down() {
                // The primary was tried while Down (the fallback failed the call
                // too): a failed call resets the healthy-probe count.
                self.probe_oks.store(0, Ordering::SeqCst);
            }
        }
    }

    /// Switch to the fallback. Returns true when this call made the switch.
    pub fn go_down(&self, reason: &str) -> bool {
        if self.n_nodes < 2
            || self
                .down
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return false;
        }
        self.probe_oks.store(0, Ordering::SeqCst);
        self.probe_failures.store(0, Ordering::SeqCst);
        let since = self.mark_change();
        self.metrics
            .switches
            .with_label_values(&["to_fallback"])
            .inc();
        self.metrics
            .active
            .with_label_values(&[&self.node_labels[0]])
            .set(0);
        self.metrics
            .active
            .with_label_values(&[&self.node_labels[1]])
            .set(1);
        tracing::warn!("{}", self.down_line(reason, since));
        true
    }

    /// Switch back to the primary. Returns true when this call made the switch.
    pub fn go_up(&self, slot_lag: Option<u64>) -> bool {
        if self
            .down
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        self.call_failures.store(0, Ordering::SeqCst);
        self.probe_failures.store(0, Ordering::SeqCst);
        self.probe_oks.store(0, Ordering::SeqCst);
        let since = self.mark_change();
        self.metrics
            .switches
            .with_label_values(&["to_primary"])
            .inc();
        self.metrics
            .active
            .with_label_values(&[&self.node_labels[0]])
            .set(1);
        for label in &self.node_labels[1..] {
            self.metrics.active.with_label_values(&[label]).set(0);
        }
        tracing::warn!("{}", self.up_line(slot_lag, since));
        true
    }

    /// Log line of a switch to the fallback: redacted hosts only.
    fn down_line(&self, reason: &str, since: Duration) -> String {
        format!(
            "solana failover: primary {} down ({reason}), using fallback {} (last switch {}s ago)",
            self.hosts[0],
            self.hosts[1],
            since.as_secs()
        )
    }

    /// Log line of the switch back to the primary: redacted hosts only.
    fn up_line(&self, slot_lag: Option<u64>, since: Duration) -> String {
        let lag = slot_lag
            .map(|l| l.to_string())
            .unwrap_or_else(|| "unknown".into());
        format!(
            "solana failover: primary {} healthy again (slot lag {lag}), back on primary (fallback used for {}s)",
            self.hosts[0],
            since.as_secs()
        )
    }

    fn mark_change(&self) -> Duration {
        let mut at = self.changed_at.lock().unwrap_or_else(|e| e.into_inner());
        let since = at.elapsed();
        *at = Instant::now();
        since
    }

    /// Feed one probe result of the primary into the state machine. While
    /// `Down`, a healthy probe counts toward the return only when `lag` is
    /// [`FallbackLag::Behind`] (the caller checked it against `max_slot_lag`)
    /// or [`FallbackLag::Dead`].
    pub fn on_probe(&self, healthy: bool, detail: &str, lag: FallbackLag) {
        self.metrics
            .probes
            .with_label_values(&[if healthy { "ok" } else { "fail" }])
            .inc();
        if !self.is_down() {
            if healthy {
                self.probe_failures.store(0, Ordering::SeqCst);
            } else {
                let n = self.probe_failures.fetch_add(1, Ordering::SeqCst) + 1;
                if n >= self.fail_to_switch {
                    self.go_down(&format!("{n} failed probes: {detail}"));
                }
            }
        } else if healthy {
            if lag == FallbackLag::Unread {
                // Probed as `Up` and a switch down landed meanwhile: no reading,
                // so no credit toward the return.
                return;
            }
            let n = self.probe_oks.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= self.probe_ok_to_return {
                self.go_up(match lag {
                    FallbackLag::Behind(l) => Some(l),
                    _ => None,
                });
            }
        } else {
            self.probe_oks.store(0, Ordering::SeqCst);
        }
    }
}

/// One RPC node of the failover: an async client for the trait calls, a typed
/// async client for the calls the trait wraps in untyped errors and for the
/// probes, and a blocking account storage.
struct Node {
    client: Arc<dyn SolanaRpcClient>,
    rpc: Arc<AsyncRpcClient>,
    #[cfg(feature = "emulator-inproc")]
    storage: Arc<dyn AccountStorage>,
}

struct Inner {
    nodes: Vec<Node>,
    state: Arc<FailoverState>,
    metrics: Arc<FailoverMetrics>,
    request_timeout: Duration,
    probe_up: Duration,
    probe_down: Duration,
    max_slot_lag: u64,
    probe_started: AtomicBool,
}

impl Inner {
    /// Run one call on the nodes of the current order. See the module docs.
    async fn route<'x, T: Send>(
        &'x self,
        pin: Option<usize>,
        method: &'static str,
        timed: bool,
        f: impl Fn(&'x Node) -> BoxFuture<'x, ClientResult<T>> + Send,
    ) -> ClientResult<T> {
        let mut last: Option<ClientError> = None;
        for idx in self.state.order(pin) {
            self.state.record_attempt(idx, method);
            let fut = f(&self.nodes[idx]);
            let res = if timed {
                match tokio::time::timeout(self.request_timeout, fut).await {
                    Ok(r) => r,
                    Err(_) => Err(timeout_error(self.request_timeout)),
                }
            } else {
                fut.await
            };
            match res {
                Ok(v) => {
                    self.state.record_ok(idx);
                    return Ok(v);
                }
                Err(e) => match transport_class(&e) {
                    Some(class) => {
                        self.state.record_transport_failure(idx, class);
                        last = Some(e);
                    }
                    None => {
                        self.state.record_app_error(idx);
                        return Err(sanitize_client_error(e));
                    }
                },
            }
        }
        Err(sanitize_client_error(
            last.expect("a call order always has a node"),
        ))
    }

    /// The same routing for the blocking account storage.
    #[cfg(feature = "emulator-inproc")]
    fn route_blocking<T>(
        &self,
        pin: Option<usize>,
        method: &'static str,
        f: impl Fn(&Node) -> RomeResult<T>,
    ) -> RomeResult<T> {
        let mut last: Option<RomeProgramError> = None;
        for idx in self.state.order(pin) {
            self.state.record_attempt(idx, method);
            match f(&self.nodes[idx]) {
                Ok(v) => {
                    self.state.record_ok(idx);
                    return Ok(v);
                }
                Err(e) => match rome_transport_class(&e) {
                    Some(class) => {
                        self.state.record_transport_failure(idx, class);
                        last = Some(e);
                    }
                    None => {
                        self.state.record_app_error(idx);
                        return Err(sanitize_rome_error(e));
                    }
                },
            }
        }
        Err(sanitize_rome_error(
            last.expect("a call order always has a node"),
        ))
    }

    /// One probe of the primary. See the module docs, rule 4.
    async fn probe_once(&self) {
        let t = self.request_timeout;
        let primary = &self.nodes[0].rpc;
        let verdict: Result<Slot, String> =
            match tokio::time::timeout(t, primary.get_health()).await {
                Err(_) => Err("getHealth timed out".to_string()),
                Ok(Err(e)) => Err(format!("getHealth failed: {}", safe_err(e))),
                Ok(Ok(())) => match tokio::time::timeout(t, primary.get_slot()).await {
                    Err(_) => Err("getSlot timed out".to_string()),
                    Ok(Err(e)) => Err(format!("getSlot failed: {}", safe_err(e))),
                    Ok(Ok(slot)) => Ok(slot),
                },
            };
        let slot = match verdict {
            Ok(slot) => slot,
            Err(why) => return self.state.on_probe(false, &why, FallbackLag::Unread),
        };
        let prev = self.state.last_primary_slot.swap(slot, Ordering::SeqCst);
        if slot <= prev {
            let why = format!("slot did not advance (slot {slot}, previous {prev})");
            return self.state.on_probe(false, &why, FallbackLag::Unread);
        }
        let mut lag = FallbackLag::Unread;
        if self.state.is_down() && self.nodes.len() > 1 {
            // The fallback is the node in use, so asking it costs nothing extra.
            // Outer bound: 2 x `request_timeout_ms` (see the module docs, rule 4).
            match tokio::time::timeout(t * 2, self.nodes[1].rpc.get_slot()).await {
                Ok(Ok(fallback_slot)) => {
                    let behind = fallback_slot.saturating_sub(slot);
                    if behind > self.max_slot_lag {
                        let why = format!(
                            "primary {behind} slots behind the fallback (max {})",
                            self.max_slot_lag
                        );
                        return self.state.on_probe(false, &why, FallbackLag::Unread);
                    }
                    lag = FallbackLag::Behind(behind);
                }
                // The outer bound expired: the fallback is dead too.
                Err(_) => lag = FallbackLag::Dead,
                // A transport failure of the fallback (connect error, its own
                // 5xx, io reset, a client-reported timeout): dead too.
                Ok(Err(e)) if fallback_is_dead(&e) => lag = FallbackLag::Dead,
                // Any other error (429, RPC error incl. -32005): no reading, so
                // the primary is not shown to be caught up.
                Ok(Err(e)) => {
                    let why = format!("fallback getSlot failed: {}", safe_err(e));
                    return self.state.on_probe(false, &why, FallbackLag::Unread);
                }
            }
        }
        self.state.on_probe(true, "ok", lag)
    }

    fn spawn_probe(self: &Arc<Self>) {
        if self.probe_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            // Started again by the first async call.
            self.probe_started.store(false, Ordering::SeqCst);
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else { break };
                inner.probe_once().await;
                let wait = if inner.state.is_down() {
                    inner.probe_down
                } else {
                    inner.probe_up
                };
                drop(inner);
                tokio::time::sleep(wait).await;
            }
        });
    }
}

/// Startup log line: redacted hosts only.
fn startup_line(cfg: &FailoverConfig, hosts: &[String]) -> String {
    format!(
        "solana.failover=enabled primary={} fallbacks=[{}] fail_to_switch={} probe_ok_to_return={} max_slot_lag={} request_timeout_ms={}",
        hosts[0],
        hosts[1..].join(", "),
        cfg.fail_to_switch.max(1),
        cfg.probe_ok_to_return.max(1),
        cfg.max_slot_lag,
        cfg.request_timeout_ms
    )
}

#[cfg(feature = "emulator-inproc")]
fn rome_transport_class(e: &RomeProgramError) -> Option<&'static str> {
    match e {
        RomeProgramError::RpcClientError(ce) => transport_class(ce),
        _ => None,
    }
}

#[cfg(feature = "emulator-inproc")]
fn sanitize_rome_error(e: RomeProgramError) -> RomeProgramError {
    match e {
        RomeProgramError::RpcClientError(ce) => {
            RomeProgramError::RpcClientError(sanitize_client_error(ce))
        }
        other => other,
    }
}

/// [`SolanaRpcClient`] over a primary node and ordered fallbacks. See the
/// module docs for the rules.
pub struct FailoverClient {
    inner: Arc<Inner>,
    /// `Some(i)`: a view bound to node `i` (see `pinned_read_client`); its
    /// calls try that node only but still report failures to the shared state.
    pin: Option<usize>,
}

impl FailoverClient {
    /// Build over `primary` (already the configured submit client) and
    /// `cfg.urls`. No connection is opened and no task is started. Metrics go
    /// to the process-wide set.
    pub fn new(cfg: &FailoverConfig, primary: Arc<dyn SolanaRpcClient>) -> Self {
        Self::with_metrics(cfg, primary, FailoverMetrics::global())
    }

    pub fn with_metrics(
        cfg: &FailoverConfig,
        primary: Arc<dyn SolanaRpcClient>,
        metrics: Arc<FailoverMetrics>,
    ) -> Self {
        let timeout = Duration::from_millis(cfg.request_timeout_ms.max(1));
        let commitment = primary.commitment();
        let primary_url = primary.url();
        let mut urls = vec![primary_url];
        urls.extend(cfg.urls.iter().map(|u| u.to_string()));
        let hosts: Vec<String> = urls.iter().map(|u| redact_url(u)).collect();

        let typed = |url: &str| -> Arc<AsyncRpcClient> {
            Arc::new(AsyncRpcClient::new_with_timeout_and_commitment(
                url.to_string(),
                timeout,
                commitment,
            ))
        };
        let mut nodes = Vec::with_capacity(urls.len());
        for (i, url) in urls.iter().enumerate() {
            let rpc = typed(url);
            let client: Arc<dyn SolanaRpcClient> =
                if i == 0 { primary.clone() } else { rpc.clone() };
            nodes.push(Node {
                client,
                rpc,
                #[cfg(feature = "emulator-inproc")]
                storage: Arc::new(crate::account_reads::MultiReadStorage::new(
                    solana_client::rpc_client::RpcClient::new_with_timeout_and_commitment(
                        url.clone(),
                        timeout,
                        commitment,
                    ),
                    commitment,
                )),
            });
        }
        tracing::info!("{}", startup_line(cfg, &hosts));
        let state = Arc::new(FailoverState::new(
            hosts,
            cfg.fail_to_switch,
            cfg.probe_ok_to_return,
            metrics.clone(),
        ));
        Self {
            inner: Arc::new(Inner {
                nodes,
                state,
                metrics,
                request_timeout: timeout,
                probe_up: Duration::from_millis(cfg.probe_interval_up_ms.max(1)),
                probe_down: Duration::from_millis(cfg.probe_interval_down_ms.max(1)),
                max_slot_lag: cfg.max_slot_lag,
                probe_started: AtomicBool::new(false),
            }),
            pin: None,
        }
    }

    /// The shared state (which node serves).
    pub fn state(&self) -> Arc<FailoverState> {
        self.inner.state.clone()
    }

    pub fn metrics(&self) -> Arc<FailoverMetrics> {
        self.inner.metrics.clone()
    }

    /// Start the probe task on the current tokio runtime (once). It stops by
    /// itself when the client and every view and storage taken from it are
    /// gone. Without a runtime this does nothing and the first async call
    /// tries again.
    pub fn start_probe(&self) {
        self.inner.spawn_probe();
    }

    fn primary(&self) -> &Arc<dyn SolanaRpcClient> {
        &self.inner.nodes[0].client
    }
}

#[async_trait]
impl SolanaRpcClient for FailoverClient {
    #[cfg(feature = "emulator-inproc")]
    fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
        Arc::new(FailoverStorage {
            inner: self.inner.clone(),
            pin: self.pin,
        })
    }

    /// A view bound to the node in use right now: one request reads all its
    /// accounts from one node. Failures still reach the shared state.
    fn pinned_read_client(&self) -> Option<Arc<dyn SolanaRpcClient>> {
        if self.pin.is_some() {
            return None;
        }
        Some(Arc::new(FailoverClient {
            inner: self.inner.clone(),
            pin: Some(self.inner.state.active_node()),
        }))
    }

    async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_latest_blockhash", true, |n| {
                n.client.get_latest_blockhash()
            })
            .await
    }

    async fn get_slot(&self) -> ClientResult<Slot> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_slot", true, |n| n.client.get_slot())
            .await
    }

    async fn send_and_confirm_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> ClientResult<Signature> {
        self.inner.spawn_probe();
        // Waits for confirmation: no request timeout.
        self.inner
            .route(self.pin, "send_and_confirm_transaction", false, |n| {
                n.client.send_and_confirm_transaction(tx)
            })
            .await
    }

    async fn send_and_confirm_transaction_with_spinner_and_config(
        &self,
        transaction: &VersionedTransaction,
        commitment: CommitmentConfig,
        config: RpcSendTransactionConfig,
    ) -> ClientResult<Signature> {
        self.inner.spawn_probe();
        self.inner
            .route(
                self.pin,
                "send_and_confirm_transaction_with_spinner_and_config",
                false,
                |n| {
                    n.client
                        .send_and_confirm_transaction_with_spinner_and_config(
                            transaction,
                            commitment,
                            config,
                        )
                },
            )
            .await
    }

    fn commitment(&self) -> CommitmentConfig {
        self.primary().commitment()
    }

    async fn get_first_available_block(&self) -> ClientResult<Slot> {
        self.primary().get_first_available_block().await
    }

    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
    ) -> ClientResult<UiConfirmedBlock> {
        self.primary().get_block_with_config(slot, config).await
    }

    async fn get_signatures_for_address_with_config(
        &self,
        address: &Pubkey,
        config: GetConfirmedSignaturesForAddress2Config,
    ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
        self.primary()
            .get_signatures_for_address_with_config(address, config)
            .await
    }

    async fn get_transaction_with_config(
        &self,
        signature: &Signature,
        config: RpcTransactionConfig,
    ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
        self.primary()
            .get_transaction_with_config(signature, config)
            .await
    }

    fn url(&self) -> String {
        self.primary().url()
    }

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_slot_with_commitment", true, |n| {
                n.client.get_slot_with_commitment(commitment_config)
            })
            .await
    }

    async fn get_minimum_balance_for_rent_exemption(&self, data_len: usize) -> ClientResult<u64> {
        self.inner.spawn_probe();
        self.inner
            .route(
                self.pin,
                "get_minimum_balance_for_rent_exemption",
                true,
                |n| n.client.get_minimum_balance_for_rent_exemption(data_len),
            )
            .await
    }

    /// Read through `getMultipleAccounts` for the one key: the plain
    /// `getAccountInfo` path wraps every error as "AccountNotFound", which
    /// would hide a transport failure from the failover.
    async fn get_account_with_commitment(
        &self,
        pubkey: &Pubkey,
        commitment_config: CommitmentConfig,
    ) -> RpcResult<Option<Account>> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_account_with_commitment", true, |n| {
                Box::pin(async move {
                    let r = n
                        .rpc
                        .get_multiple_accounts_with_commitment(&[*pubkey], commitment_config)
                        .await?;
                    Ok(Response {
                        context: r.context,
                        value: r.value.into_iter().next().flatten(),
                    })
                })
            })
            .await
    }

    async fn get_account_data(&self, pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_account_data", true, |n| {
                Box::pin(async move {
                    let r = n
                        .rpc
                        .get_multiple_accounts_with_commitment(&[*pubkey], n.rpc.commitment())
                        .await?;
                    match r.value.into_iter().next().flatten() {
                        Some(account) => Ok(account.data),
                        None => Err(
                            RpcError::ForUser(format!("AccountNotFound: pubkey={pubkey}")).into(),
                        ),
                    }
                })
            })
            .await
    }

    async fn get_multiple_accounts_sliced(
        &self,
        pubkeys: &[Pubkey],
        slice_len: usize,
    ) -> ClientResult<Vec<Option<Account>>> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_multiple_accounts_sliced", true, |n| {
                n.client.get_multiple_accounts_sliced(pubkeys, slice_len)
            })
            .await
    }

    async fn get_signature_statuses(
        &self,
        sigs: &[Signature],
    ) -> ClientResult<Vec<Option<TransactionStatus>>> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "get_signature_statuses", true, |n| {
                n.client.get_signature_statuses(sigs)
            })
            .await
    }

    /// A transport failure on one node re-sends the same signed bytes to the
    /// next; the cluster dedupes by signature.
    async fn send_transaction(&self, tx: &VersionedTransaction) -> ClientResult<Signature> {
        self.inner.spawn_probe();
        self.inner
            .route(self.pin, "send_transaction", true, |n| {
                n.client.send_transaction(tx)
            })
            .await
    }
}

/// Blocking account storage that picks its node from the shared
/// [`FailoverState`] on EVERY read, never when it is created: the EVM client
/// keeps one storage for the life of the process.
#[cfg(feature = "emulator-inproc")]
pub struct FailoverStorage {
    inner: Arc<Inner>,
    pin: Option<usize>,
}

#[cfg(feature = "emulator-inproc")]
impl AccountStorage for FailoverStorage {
    fn get_account(&self, pubkey: &Pubkey) -> RomeResult<Option<Account>> {
        self.inner
            .route_blocking(self.pin, "storage_get_account", |n| {
                n.storage.get_account(pubkey)
            })
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> RomeResult<Vec<Option<Account>>> {
        self.inner
            .route_blocking(self.pin, "storage_get_multiple_accounts", |n| {
                n.storage.get_multiple_accounts(pubkeys)
            })
    }
}

#[cfg(test)]
mod tests;
