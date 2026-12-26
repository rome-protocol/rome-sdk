//! Failover tests over loopback JSON-RPC stubs (no network).

use {
    super::*,
    serde_json::Value,
    std::{
        collections::HashMap,
        io::{Read, Write},
        net::TcpListener,
        sync::atomic::AtomicUsize,
    },
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Ok,
    Http(u16),
    /// 429 with `Retry-After: <seconds>`.
    Throttle(u64),
    Hang,
    RpcErr(i64),
}

struct StubState {
    mode: Mutex<Mode>,
    per_method: Mutex<HashMap<String, Mode>>,
    hits: Mutex<Vec<(String, Value)>>,
    connections: AtomicUsize,
    slot: AtomicU64,
    sig: Mutex<String>,
}

/// A JSON-RPC node on loopback. One thread per connection; `Hang` accepts and
/// never answers.
struct Stub {
    url: String,
    st: Arc<StubState>,
}

impl Stub {
    fn start() -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let st = Arc::new(StubState {
            mode: Mutex::new(Mode::Ok),
            per_method: Mutex::new(HashMap::new()),
            hits: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            slot: AtomicU64::new(1000),
            sig: Mutex::new(Signature::default().to_string()),
        });
        let st_in = Arc::clone(&st);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                st_in.connections.fetch_add(1, Ordering::SeqCst);
                let st = Arc::clone(&st_in);
                std::thread::spawn(move || handle(stream, st));
            }
        });
        Stub { url, st }
    }

    fn set(&self, mode: Mode) {
        *self.st.mode.lock().unwrap() = mode;
    }

    fn set_method(&self, method: &str, mode: Mode) {
        self.st
            .per_method
            .lock()
            .unwrap()
            .insert(method.to_string(), mode);
    }

    fn count(&self, method: &str) -> usize {
        self.st
            .hits
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .count()
    }

    fn total(&self) -> usize {
        self.st.hits.lock().unwrap().len()
    }

    fn conns(&self) -> usize {
        self.st.connections.load(Ordering::SeqCst)
    }

    fn params(&self, method: &str) -> Vec<Value> {
        self.st
            .hits
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, p)| p.clone())
            .collect()
    }
}

fn handle(mut stream: std::net::TcpStream, st: Arc<StubState>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let start = loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..start]).to_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < start + length {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body: Value = serde_json::from_slice(&buf[start..]).unwrap_or(Value::Null);
    let method = body["method"].as_str().unwrap_or("").to_string();
    let params = body["params"].clone();
    let id = body["id"].clone();
    st.hits
        .lock()
        .unwrap()
        .push((method.clone(), params.clone()));
    let mode = st
        .per_method
        .lock()
        .unwrap()
        .get(&method)
        .copied()
        .unwrap_or(*st.mode.lock().unwrap());
    let reply = match mode {
        Mode::Hang => {
            std::thread::sleep(Duration::from_secs(20));
            return;
        }
        Mode::Http(code) => {
            format!("HTTP/1.1 {code} Stub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        Mode::Throttle(secs) => format!(
            "HTTP/1.1 429 Stub\r\nRetry-After: {secs}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        Mode::RpcErr(code) => json_ok(&format!(
            r#"{{"jsonrpc":"2.0","error":{{"code":{code},"message":"stub error"}},"id":{id}}}"#
        )),
        Mode::Ok => json_ok(&format!(
            r#"{{"jsonrpc":"2.0","result":{},"id":{id}}}"#,
            result_for(&method, &params, &st)
        )),
    };
    let _ = stream.write_all(reply.as_bytes());
}

fn json_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn account_json() -> &'static str {
    r#"{"data":["","base64"],"executable":false,"lamports":7,"owner":"11111111111111111111111111111111","rentEpoch":0,"space":0}"#
}

fn result_for(method: &str, params: &Value, st: &StubState) -> String {
    let n = params[0].as_array().map(|a| a.len()).unwrap_or(0);
    match method {
        "getHealth" => "\"ok\"".into(),
        "getSlot" => st.slot.fetch_add(1, Ordering::SeqCst).to_string(),
        "getLatestBlockhash" => format!(
            r#"{{"context":{{"slot":1}},"value":{{"blockhash":"{}","lastValidBlockHeight":100}}}}"#,
            Hash::default()
        ),
        "getMinimumBalanceForRentExemption" => "890880".into(),
        "getMultipleAccounts" => format!(
            r#"{{"context":{{"slot":1}},"value":[{}]}}"#,
            vec![account_json(); n].join(",")
        ),
        "getSignatureStatuses" => format!(
            r#"{{"context":{{"slot":1}},"value":[{}]}}"#,
            vec!["null"; n].join(",")
        ),
        "getVersion" => r#"{"solana-core":"2.0.0","feature-set":1}"#.into(),
        "sendTransaction" => format!("\"{}\"", st.sig.lock().unwrap()),
        "getFirstAvailableBlock" => "0".into(),
        "getSignaturesForAddress" => "[]".into(),
        _ => "null".into(),
    }
}

fn cfg_for(fallback: &str) -> FailoverConfig {
    FailoverConfig {
        enabled: true,
        urls: vec![Url::parse(fallback).unwrap()],
        probe_interval_up_ms: 40,
        probe_interval_down_ms: 40,
        request_timeout_ms: 2_000,
        ..Default::default()
    }
}

/// Probes far apart: the first probe still runs once at start, then none.
fn quiet_cfg(fallback: &str) -> FailoverConfig {
    FailoverConfig {
        probe_interval_up_ms: 3_600_000,
        probe_interval_down_ms: 3_600_000,
        ..cfg_for(fallback)
    }
}

fn client_with(primary: &Stub, fallback: &str, cfg: FailoverConfig) -> FailoverClient {
    let p: Arc<dyn SolanaRpcClient> = Arc::new(AsyncRpcClient::new_with_commitment(
        primary.url.clone(),
        CommitmentConfig::confirmed(),
    ));
    let mut cfg = cfg;
    cfg.urls = vec![Url::parse(fallback).unwrap()];
    FailoverClient::with_metrics(&cfg, p, FailoverMetrics::detached())
}

fn client(primary: &Stub, fallback: &Stub) -> FailoverClient {
    client_with(primary, &fallback.url, cfg_for(&fallback.url))
}

fn quiet_client(primary: &Stub, fallback: &Stub) -> FailoverClient {
    client_with(primary, &fallback.url, quiet_cfg(&fallback.url))
}

/// Make the stubs answer `sendTransaction` with `tx`'s signature.
fn arm(stubs: &[&Stub], tx: &VersionedTransaction) {
    for s in stubs {
        *s.st.sig.lock().unwrap() = tx.signatures[0].to_string();
    }
}

fn signed_tx() -> VersionedTransaction {
    use solana_sdk::{
        message::Message, signature::Keypair, signer::Signer, transaction::Transaction,
    };
    let kp = Keypair::new();
    let msg = Message::new(&[], Some(&kp.pubkey()));
    VersionedTransaction::from(Transaction::new(&[&kp], msg, Hash::default()))
}

async fn wait_until(mut f: impl FnMut() -> bool, max_ms: u64) -> bool {
    let end = Instant::now() + Duration::from_millis(max_ms);
    while Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    f()
}

fn failures(c: &FailoverClient, node: &str, class: &str) -> u64 {
    c.metrics().failures.with_label_values(&[node, class]).get()
}

fn calls(c: &FailoverClient, node: &str, method: &str) -> u64 {
    c.metrics().calls.with_label_values(&[node, method]).get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_primary_never_touches_the_fallback() {
    let (p, f) = (Stub::start(), Stub::start());
    let c = client(&p, &f);
    c.start_probe();
    let tx = signed_tx();
    arm(&[&p, &f], &tx);
    let key = Pubkey::new_unique();
    for _ in 0..5 {
        c.get_slot().await.unwrap();
        c.get_latest_blockhash().await.unwrap();
        c.get_minimum_balance_for_rent_exemption(10).await.unwrap();
        c.get_multiple_accounts_sliced(&[key], 8).await.unwrap();
        c.get_signature_statuses(&[Signature::new_unique()])
            .await
            .unwrap();
        c.get_account_data(&key).await.unwrap();
        c.get_account_with_commitment(&key, CommitmentConfig::confirmed())
            .await
            .unwrap();
    }
    c.send_transaction(&tx).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        f.total(),
        0,
        "fallback saw a request while the primary was healthy"
    );
    assert_eq!(f.conns(), 0, "a connection was opened to the fallback");
    assert!(p.total() > 30);
    assert!(!c.state().is_down());
    assert_eq!(calls(&c, "1", "get_slot"), 0);
    assert!(p.count("getHealth") >= 2, "probes run on the primary");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_502_serves_from_the_fallback_and_flips_down() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set(Mode::Http(502));
    let c = quiet_client(&p, &f);
    let tx = signed_tx();
    arm(&[&p, &f], &tx);
    c.get_slot().await.unwrap();
    assert!(!c.state().is_down(), "one failure is not enough");
    c.get_latest_blockhash().await.unwrap();
    assert!(c.state().is_down(), "two consecutive failures flip");
    assert_eq!(
        c.metrics()
            .switches
            .with_label_values(&["to_fallback"])
            .get(),
        1
    );
    assert!(failures(&c, "0", "http_5xx") >= 2);
    assert_eq!(c.metrics().active.with_label_values(&["0"]).get(), 0);
    assert_eq!(c.metrics().active.with_label_values(&["1"]).get(), 1);

    let key = Pubkey::new_unique();
    c.get_slot().await.unwrap();
    c.get_minimum_balance_for_rent_exemption(10).await.unwrap();
    c.get_multiple_accounts_sliced(&[key], 8).await.unwrap();
    c.get_account_data(&key).await.unwrap();
    c.send_transaction(&tx).await.unwrap();
    for method in [
        "getMinimumBalanceForRentExemption",
        "getMultipleAccounts",
        "sendTransaction",
    ] {
        assert_eq!(
            p.count(method),
            0,
            "{method}: while Down the fallback answers first"
        );
    }
    assert_eq!(f.count("sendTransaction"), 1);
    assert!(calls(&c, "1", "get_slot") >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_recovers_and_the_fallback_stops_getting_traffic() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set(Mode::Http(502));
    let c = client(&p, &f);
    c.get_slot().await.unwrap();
    c.get_slot().await.unwrap();
    assert!(c.state().is_down());

    p.set(Mode::Ok);
    c.start_probe();
    let t0 = Instant::now();
    assert!(
        wait_until(|| !c.state().is_down(), 3_000).await,
        "did not return"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "took {:?}",
        t0.elapsed()
    );
    assert_eq!(
        c.metrics()
            .switches
            .with_label_values(&["to_primary"])
            .get(),
        1
    );
    assert_eq!(c.metrics().active.with_label_values(&["0"]).get(), 1);

    tokio::time::sleep(Duration::from_millis(150)).await;
    let fallback_total = f.total();
    for _ in 0..5 {
        c.get_slot().await.unwrap();
        c.get_latest_blockhash().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        f.total(),
        fallback_total,
        "fallback traffic continued after the return"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_primary_far_behind_the_fallback_stays_down() {
    let (p, f) = (Stub::start(), Stub::start());
    p.st.slot.store(1000, Ordering::SeqCst);
    f.st.slot.store(1200, Ordering::SeqCst);
    let c = client(&p, &f);
    assert!(c.state().go_down("test"));
    c.start_probe();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        c.state().is_down(),
        "a primary 200 slots behind must not return"
    );
    assert!(
        p.count("getHealth") >= 5,
        "the primary is probed healthy but behind"
    );

    p.st.slot.store(1300, Ordering::SeqCst);
    assert!(
        wait_until(|| !c.state().is_down(), 2_000).await,
        "caught up, so it returns"
    );
}

/// While `Down`, a probe with no slot-lag reading must not count toward the
/// return (the primary may still be catching up).
#[test]
fn a_probe_without_a_lag_reading_does_not_count_toward_the_return() {
    let hosts = vec!["http://a/".to_string(), "http://b/".to_string()];
    let s = FailoverState::new(hosts, 2, 2, FailoverMetrics::detached());
    assert!(s.go_down("test"));
    for _ in 0..10 {
        s.on_probe(true, "ok", FallbackLag::Unread);
    }
    assert!(s.is_down(), "probes with no reading never return");
    // A probe taken while Up, landing after the switch down, gets no credit.
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    s.on_probe(true, "ok", FallbackLag::Unread);
    assert!(s.is_down(), "an unread probe in between does not add up");
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    assert!(!s.is_down());
}

/// The fallback's `getSlot` answers 429: no lag reading, so the primary stays
/// out even though it is healthy and its slot advances. Once the reading is
/// there and the primary is caught up, it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_getslot_429_keeps_the_primary_out() {
    let (p, f) = (Stub::start(), Stub::start());
    p.st.slot.store(1000, Ordering::SeqCst);
    f.st.slot.store(1200, Ordering::SeqCst);
    f.set_method("getSlot", Mode::Http(429));
    // The Solana http sender retries a 429 with sleeps before it gives up.
    let cfg = FailoverConfig {
        request_timeout_ms: 20_000,
        ..cfg_for(&f.url)
    };
    let c = client_with(&p, &f.url, cfg);
    assert!(c.state().go_down("test"));
    c.start_probe();
    assert!(
        wait_until(
            || p.count("getHealth") >= 3 && f.count("getSlot") >= 3,
            30_000
        )
        .await,
        "the probe runs and asks the fallback"
    );
    assert!(
        c.state().is_down(),
        "a primary 200 slots behind with no lag reading must not return"
    );

    // The fallback answers again and the primary is still far behind: stays out.
    f.set_method("getSlot", Mode::Ok);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(c.state().is_down(), "a reading shows 200 behind");

    p.st.slot.store(1300, Ordering::SeqCst);
    assert!(
        wait_until(|| !c.state().is_down(), 5_000).await,
        "a reading within max_slot_lag returns"
    );
}

/// Rule 4 exception: a dead fallback (transport failure on `getSlot`) leaves
/// the primary as the only node, so a healthy primary returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_fallback_lets_a_healthy_primary_return() {
    let (p, f) = (Stub::start(), Stub::start());
    f.set_method("getSlot", Mode::Http(502));
    let c = client(&p, &f);
    assert!(c.state().go_down("test"));
    c.start_probe();
    assert!(
        wait_until(|| !c.state().is_down(), 5_000).await,
        "both nodes down: the primary takes the traffic again"
    );
    assert!(f.count("getSlot") >= 2, "the fallback was asked");
}

/// A busy-but-alive fallback: its `getSlot` answers 429 with `Retry-After: 1`,
/// and the Solana http sender retries five times, so one call takes about 5 s
/// (the DEFAULT `request_timeout_ms`) but ends inside the outer bound of 2 x
/// `request_timeout_ms`, with a 429. That is no reading, not a dead fallback:
/// a lagging primary stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_429_with_retry_after_under_the_default_timeout_keeps_a_lagging_primary_out() {
    let (p, f) = (Stub::start(), Stub::start());
    p.st.slot.store(1000, Ordering::SeqCst);
    f.st.slot.store(1200, Ordering::SeqCst);
    f.set_method("getSlot", Mode::Throttle(1));
    let cfg = FailoverConfig {
        request_timeout_ms: FailoverConfig::default().request_timeout_ms,
        ..cfg_for(&f.url)
    };
    assert_eq!(cfg.request_timeout_ms, 5_000, "the default timeout");
    let c = client_with(&p, &f.url, cfg);
    assert!(c.state().go_down("test"));
    c.start_probe();
    // Three probes started means two finished: enough for `probe_ok_to_return`.
    assert!(
        wait_until(|| p.count("getHealth") >= 3, 40_000).await,
        "the probes run"
    );
    assert!(
        f.count("getSlot") >= 6,
        "the fallback was asked and retried"
    );
    assert!(
        c.state().is_down(),
        "a 429 chain on the fallback is no reading: a lagging primary must stay out"
    );
    assert_eq!(
        c.metrics()
            .switches
            .with_label_values(&["to_primary"])
            .get(),
        0
    );

    // The fallback answers again, the primary is caught up: it returns.
    f.set_method("getSlot", Mode::Ok);
    p.st.slot.store(1300, Ordering::SeqCst);
    assert!(
        wait_until(|| !c.state().is_down(), 15_000).await,
        "a reading within max_slot_lag returns"
    );
}

/// A fallback that refuses connections is dead: the documented rule lets a
/// healthy primary return without a lag reading. Port 1 on loopback is never
/// bound (privileged, no service), so no other stub can take the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_fallback_lets_a_healthy_primary_return() {
    let p = Stub::start();
    let dead_url = "http://127.0.0.1:1/".to_string();
    let c = client_with(&p, &dead_url, cfg_for(&dead_url));
    assert!(c.state().go_down("test"));
    c.start_probe();
    assert!(
        wait_until(|| !c.state().is_down(), 5_000).await,
        "the fallback refuses connections: the primary takes the traffic again"
    );
}

/// A fallback whose `getSlot` hangs (accepts, never answers) is dead too: the
/// request times out, so a healthy primary returns without a lag reading even
/// though it is far behind the (silent) fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_fallback_getslot_lets_a_healthy_primary_return() {
    let (p, f) = (Stub::start(), Stub::start());
    p.st.slot.store(1000, Ordering::SeqCst);
    f.st.slot.store(5000, Ordering::SeqCst);
    f.set_method("getSlot", Mode::Hang);
    let cfg = FailoverConfig {
        request_timeout_ms: 300,
        ..cfg_for(&f.url)
    };
    let c = client_with(&p, &f.url, cfg);
    assert!(c.state().go_down("test"));
    c.start_probe();
    assert!(
        wait_until(|| !c.state().is_down(), 10_000).await,
        "a hung fallback getSlot is no reason to keep a healthy primary out"
    );
    assert!(f.count("getSlot") >= 2, "the fallback was asked");
}

/// A JSON-RPC -32005 from the fallback's `getSlot` is the node answering: no
/// reading, so a lagging primary stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_getslot_32005_keeps_a_lagging_primary_out() {
    let (p, f) = (Stub::start(), Stub::start());
    p.st.slot.store(1000, Ordering::SeqCst);
    f.st.slot.store(1200, Ordering::SeqCst);
    f.set_method("getSlot", Mode::RpcErr(RPC_NODE_UNHEALTHY));
    let c = client(&p, &f);
    assert!(c.state().go_down("test"));
    c.start_probe();
    assert!(
        wait_until(
            || p.count("getHealth") >= 4 && f.count("getSlot") >= 3,
            10_000
        )
        .await,
        "the probes run"
    );
    assert!(c.state().is_down(), "-32005 is no reading");
}

#[test]
fn only_a_transport_failure_or_timeout_of_the_fallback_is_dead() {
    let io = |k| ClientError::from(std::io::Error::new(k, "x"));
    assert!(fallback_is_dead(&io(std::io::ErrorKind::ConnectionReset)));
    assert!(fallback_is_dead(&io(std::io::ErrorKind::TimedOut)));
    let rpc = |code| {
        ClientError::from(ClientErrorKind::RpcError(RpcError::RpcResponseError {
            code,
            message: "m".into(),
            data: solana_client::rpc_request::RpcResponseErrorData::Empty,
        }))
    };
    assert!(!fallback_is_dead(&rpc(-32005)));
    assert!(!fallback_is_dead(&rpc(-32602)));
}

/// While `Down`, a failed call to the primary resets the healthy-probe count:
/// a primary that passes `getHealth`/`getSlot` but fails real calls must not
/// cycle Up and Down.
#[test]
fn a_failed_primary_call_while_down_resets_the_healthy_probe_count() {
    let hosts = vec!["http://a/".to_string(), "http://b/".to_string()];
    let s = FailoverState::new(hosts, 2, 2, FailoverMetrics::detached());
    assert!(s.go_down("test"));
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    s.record_transport_failure(0, "http_5xx");
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    assert!(
        s.is_down(),
        "the failed call cancelled the first healthy probe"
    );
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    assert!(
        !s.is_down(),
        "two healthy probes in a row since the failure"
    );
    // A failure of the fallback does not touch the count.
    assert!(s.go_down("test"));
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    s.record_transport_failure(1, "http_5xx");
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    assert!(!s.is_down());
}

/// The same through the client: probes driven by hand, a call that fails on
/// the fallback AND on the primary (the primary is tried while Down) in
/// between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_primary_tried_while_down_that_fails_a_call_does_not_return_on_the_old_probes() {
    let (p, f) = (Stub::start(), Stub::start());
    let c = quiet_client(&p, &f);
    c.inner.probe_started.store(true, Ordering::SeqCst); // no background task
    assert!(c.state().go_down("test"));
    // Down: a call tries the fallback first and the primary second. Both fail.
    p.set_method("getLatestBlockhash", Mode::Http(502));
    f.set_method("getLatestBlockhash", Mode::Http(502));
    c.inner.probe_once().await;
    assert!(c.state().is_down());
    assert!(c.get_latest_blockhash().await.is_err());
    assert!(p.count("getLatestBlockhash") >= 1, "the primary was tried");
    c.inner.probe_once().await;
    assert!(
        c.state().is_down(),
        "a healthy probe, a failed call, a healthy probe: no return"
    );
    c.inner.probe_once().await;
    assert!(
        !c.state().is_down(),
        "two healthy probes since the failed call"
    );
}

/// The proxy client starts while the primary is down (its first probe fails at
/// boot): calls are served by the fallback, and the client returns to the
/// primary once it is healthy and caught up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_starting_with_the_primary_down_uses_the_fallback_and_returns() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set(Mode::Http(502));
    let c = client(&p, &f);
    c.start_probe();
    // The very first call, with the primary refusing, is served by the fallback.
    c.get_latest_blockhash().await.unwrap();
    assert!(f.count("getLatestBlockhash") >= 1);
    assert!(
        wait_until(|| c.state().is_down(), 3_000).await,
        "failed probes at boot flip to the fallback"
    );
    let served = f.count("getLatestBlockhash");
    c.get_latest_blockhash().await.unwrap();
    assert_eq!(
        f.count("getLatestBlockhash"),
        served + 1,
        "down: the fallback serves"
    );

    p.set(Mode::Ok);
    assert!(
        wait_until(|| !c.state().is_down(), 5_000).await,
        "healthy and caught up: back on the primary"
    );
    let before = f.total();
    c.get_latest_blockhash().await.unwrap();
    assert_eq!(
        f.total(),
        before,
        "back on the primary: the fallback gets nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_probes_flip_down_without_any_call() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set_method("getHealth", Mode::RpcErr(RPC_NODE_UNHEALTHY));
    let c = client(&p, &f);
    c.start_probe();
    assert!(wait_until(|| c.state().is_down(), 3_000).await);
    assert!(c.metrics().probes.with_label_values(&["fail"]).get() >= 2);
}

#[test]
fn a_flapping_primary_does_not_return_on_one_healthy_probe() {
    let hosts = vec!["http://a/".to_string(), "http://b/".to_string()];
    let s = FailoverState::new(hosts, 2, 2, FailoverMetrics::detached());
    assert!(s.go_down("test"));
    for _ in 0..10 {
        s.on_probe(true, "ok", FallbackLag::Behind(0));
        assert!(s.is_down(), "one healthy probe must not flip");
        s.on_probe(false, "fail", FallbackLag::Unread);
    }
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    s.on_probe(true, "ok", FallbackLag::Behind(0));
    assert!(!s.is_down(), "two healthy probes in a row flip back");
    // Up again: one failed probe does not flip down, two do.
    s.on_probe(false, "fail", FallbackLag::Unread);
    assert!(!s.is_down());
    s.on_probe(true, "ok", FallbackLag::Unread);
    s.on_probe(false, "fail", FallbackLag::Unread);
    assert!(!s.is_down(), "a healthy probe resets the failed count");
    s.on_probe(false, "fail", FallbackLag::Unread);
    assert!(s.is_down());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_down_returns_a_redacted_error_without_a_retry_storm() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set(Mode::Http(502));
    f.set(Mode::Http(502));
    let canary = format!("canary{}", 4242);
    let fb_url = format!("{}?{}={}", f.url, "api-key", canary);
    let c = client_with(&p, &fb_url, quiet_cfg(&fb_url));
    let err = c.get_slot().await.unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains(&canary), "key leaked: {text}");
    assert_eq!(p.count("getSlot"), 1, "one try on the primary");
    assert_eq!(f.count("getSlot"), 1, "one retry on the fallback");

    let tx = signed_tx();
    arm(&[&p, &f], &tx);
    p.set_method("getVersion", Mode::Ok);
    f.set_method("getVersion", Mode::Ok);
    let err = c.send_transaction(&tx).await.unwrap_err();
    assert!(!format!("{err} {err:?}").contains(&canary));
    assert_eq!(p.count("sendTransaction"), 1);
    assert_eq!(f.count("sendTransaction"), 1);
    let err = c
        .get_multiple_accounts_sliced(&[Pubkey::new_unique()], 8)
        .await
        .unwrap_err();
    assert!(!format!("{err} {err:?}").contains(&canary));
    assert_eq!(p.count("getMultipleAccounts"), 1);
    assert_eq!(f.count("getMultipleAccounts"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_after_a_primary_502_reaches_the_fallback_once_with_the_same_bytes() {
    let (p, f) = (Stub::start(), Stub::start());
    let tx = signed_tx();
    let sig = tx.signatures[0].to_string();
    *p.st.sig.lock().unwrap() = sig.clone();
    *f.st.sig.lock().unwrap() = sig;
    p.set_method("sendTransaction", Mode::Http(502));
    let c = quiet_client(&p, &f);
    let got = c.send_transaction(&tx).await.unwrap();
    assert_eq!(got, tx.signatures[0]);
    assert_eq!(p.count("sendTransaction"), 1, "one send on the primary");
    assert_eq!(f.count("sendTransaction"), 1, "one send on the fallback");
    assert_eq!(
        p.params("sendTransaction")[0][0],
        f.params("sendTransaction")[0][0],
        "the same signed bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_application_error_does_not_fail_over() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set_method("getMultipleAccounts", Mode::RpcErr(-32602));
    let c = quiet_client(&p, &f);
    for _ in 0..3 {
        let err = c
            .get_multiple_accounts_sliced(&[Pubkey::new_unique()], 8)
            .await
            .unwrap_err();
        assert!(transport_class(&err).is_none(), "{err:?}");
    }
    assert_eq!(f.total(), 0);
    assert!(!c.state().is_down());
    assert_eq!(c.state().call_failures.load(Ordering::SeqCst), 0);

    // A missing account is an application answer too.
    p.set_method("getMultipleAccounts", Mode::Ok);
    c.get_account_data(&Pubkey::new_unique()).await.unwrap();
    assert_eq!(f.total(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_carrying_calls_never_reach_the_fallback() {
    let (p, f) = (Stub::start(), Stub::start());
    let c = quiet_client(&p, &f);
    for primary_mode in [Mode::Ok, Mode::Http(502)] {
        p.set(primary_mode);
        assert!(c.state().is_down() || c.state().go_down("test"));
        let _ = c
            .get_transaction_with_config(&Signature::new_unique(), Default::default())
            .await;
        let _ = c.get_block_with_config(1, Default::default()).await;
        let _ = c
            .get_signatures_for_address_with_config(&Pubkey::new_unique(), Default::default())
            .await;
        let _ = c.get_first_available_block().await;
    }
    assert_eq!(f.total(), 0, "a log-carrying call reached the fallback");
    assert!(p.count("getTransaction") >= 2);
    assert!(p.count("getBlock") >= 2);
    assert!(p.count("getSignaturesForAddress") >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_primary_flips_within_the_request_timeout() {
    let (p, f) = (Stub::start(), Stub::start());
    p.set(Mode::Hang);
    let mut cfg = quiet_cfg(&f.url);
    cfg.request_timeout_ms = 300;
    let c = client_with(&p, &f.url, cfg);
    let t0 = Instant::now();
    c.get_slot().await.unwrap();
    assert!(
        t0.elapsed() < Duration::from_millis(1500),
        "took {:?}",
        t0.elapsed()
    );
    c.get_slot().await.unwrap();
    assert!(c.state().is_down());
    assert!(failures(&c, "0", "timeout") >= 2);
    // Down: the fallback answers first, no wait on the hung primary.
    let t1 = Instant::now();
    c.get_slot().await.unwrap();
    assert!(t1.elapsed() < Duration::from_millis(250));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_view_uses_its_node_only_and_reports_failures() {
    let (p, f) = (Stub::start(), Stub::start());
    let c = quiet_client(&p, &f);
    let pinned = c.pinned_read_client().expect("a view");
    assert!(pinned.pinned_read_client().is_none());
    p.set(Mode::Http(502));
    assert!(
        pinned.get_slot().await.is_err(),
        "a pinned view does not fail over"
    );
    assert_eq!(f.total(), 0);
    let _ = pinned.get_slot().await;
    assert!(c.state().is_down(), "its failures reach the shared state");
    let again = c.pinned_read_client().unwrap();
    again.get_slot().await.unwrap();
    assert!(
        f.count("getSlot") >= 1,
        "a new view takes the node now in use"
    );
}

// ---- blocking storage (no tokio runtime: the blocking RpcClient owns one) ----

#[cfg(feature = "emulator-inproc")]
mod storage {
    use super::*;

    fn new_client(p: &Stub, f: &Stub) -> FailoverClient {
        client(p, f)
    }

    #[test]
    fn the_storage_routes_by_the_state_at_call_time() {
        let (p, f) = (Stub::start(), Stub::start());
        let c = new_client(&p, &f);
        // One storage, built while Up, kept for the life of the process.
        let storage = c.get_account_storage();
        let key = Pubkey::new_unique();
        assert_eq!(storage.get_account(&key).unwrap().unwrap().lamports, 7);
        assert_eq!((p.count("getMultipleAccounts"), f.total()), (1, 0));

        c.state().go_down("test");
        storage.get_account(&key).unwrap();
        storage.get_multiple_accounts(&[key, key]).unwrap();
        assert_eq!(
            p.count("getMultipleAccounts"),
            1,
            "Down: reads leave the primary"
        );
        assert_eq!(f.count("getMultipleAccounts"), 2);

        c.state().go_up(Some(0));
        storage.get_account(&key).unwrap();
        assert_eq!(
            p.count("getMultipleAccounts"),
            2,
            "Up again: back on the primary"
        );
        assert_eq!(f.count("getMultipleAccounts"), 2);
    }

    #[test]
    fn a_transport_error_on_a_read_goes_to_the_fallback_and_counts() {
        let (p, f) = (Stub::start(), Stub::start());
        p.set(Mode::Http(502));
        let c = new_client(&p, &f);
        let storage = c.get_account_storage();
        let key = Pubkey::new_unique();
        assert!(storage.get_account(&key).unwrap().is_some());
        assert!(!c.state().is_down());
        storage.get_account(&key).unwrap();
        assert!(
            c.state().is_down(),
            "two read failures flip the shared state"
        );
        assert_eq!(failures(&c, "0", "http_5xx"), 2);
    }

    #[test]
    fn an_application_error_on_a_read_is_not_a_failover() {
        let (p, f) = (Stub::start(), Stub::start());
        p.set_method("getMultipleAccounts", Mode::RpcErr(-32602));
        let c = new_client(&p, &f);
        let storage = c.get_account_storage();
        assert!(storage.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(f.total(), 0);
        assert!(!c.state().is_down());
    }

    #[test]
    fn both_down_reads_return_a_typed_redacted_error() {
        let (p, f) = (Stub::start(), Stub::start());
        p.set(Mode::Http(502));
        f.set(Mode::Http(503));
        let canary = format!("canary{}", 777);
        let fb_url = format!("{}?{}={}", f.url, "api-key", canary);
        let c = client_with(&p, &fb_url, cfg_for(&fb_url));
        let err = c
            .get_account_storage()
            .get_account(&Pubkey::new_unique())
            .unwrap_err();
        assert!(!format!("{err} {err:?}").contains(&canary));
        let RomeProgramError::RpcClientError(ce) = &err else {
            panic!("not a typed rpc error: {err:?}")
        };
        assert!(matches!(ce.kind(), ClientErrorKind::Reqwest(_)), "{ce:?}");
        assert_eq!((p.total(), f.total()), (1, 1));
    }

    #[test]
    fn a_hung_node_flips_the_storage_within_the_request_timeout() {
        let (p, f) = (Stub::start(), Stub::start());
        p.set(Mode::Hang);
        let mut cfg = cfg_for(&f.url);
        cfg.request_timeout_ms = 300;
        let c = client_with(&p, &f.url, cfg);
        let storage = c.get_account_storage();
        let t0 = Instant::now();
        assert!(storage
            .get_account(&Pubkey::new_unique())
            .unwrap()
            .is_some());
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "took {:?}",
            t0.elapsed()
        );
        assert_eq!(failures(&c, "0", "timeout"), 1);
    }
}

// ---- config + redaction ----

#[test]
fn config_defaults_and_parse() {
    let cfg: FailoverConfig = serde_json::from_str("{}").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.urls.is_empty());
    assert_eq!(
        (
            cfg.probe_interval_up_ms,
            cfg.probe_interval_down_ms,
            cfg.fail_to_switch,
            cfg.probe_ok_to_return,
            cfg.max_slot_lag,
            cfg.request_timeout_ms
        ),
        (5000, 1000, 2, 2, 25, 5000)
    );
    let cfg: FailoverConfig = serde_json::from_str(
        r#"{"enabled":true,"urls":["http://fb.test:8899/"],"max_slot_lag":10,"unknown_key":1}"#,
    )
    .unwrap();
    assert!(cfg.enabled);
    assert_eq!(cfg.urls.len(), 1);
    assert_eq!(cfg.max_slot_lag, 10);
}

#[test]
fn debug_of_the_config_prints_hosts_only() {
    let canary = format!("canary{}", 99);
    let url = format!("https://fb.test/?{}={}", "api-key", canary);
    let cfg = FailoverConfig {
        urls: vec![Url::parse(&url).unwrap()],
        ..Default::default()
    };
    let text = format!("{cfg:?}");
    assert!(!text.contains(&canary), "{text}");
    assert!(text.contains("fb.test"));
}

#[test]
fn transport_classification() {
    let timeout = timeout_error(Duration::from_millis(5));
    assert_eq!(transport_class(&timeout), Some("timeout"));
    let unhealthy: ClientError = ClientErrorKind::RpcError(RpcError::RpcResponseError {
        code: RPC_NODE_UNHEALTHY,
        message: "Node is unhealthy".into(),
        data: solana_client::rpc_request::RpcResponseErrorData::Empty,
    })
    .into();
    assert_eq!(transport_class(&unhealthy), Some("node_unhealthy"));
    let bad_params: ClientError = ClientErrorKind::RpcError(RpcError::RpcResponseError {
        code: -32602,
        message: "Invalid params".into(),
        data: solana_client::rpc_request::RpcResponseErrorData::Empty,
    })
    .into();
    assert_eq!(transport_class(&bad_params), None);
    let custom: ClientError = ClientErrorKind::Custom("x".into()).into();
    assert_eq!(transport_class(&custom), None);
}

#[test]
fn log_lines_carry_the_redacted_host_only() {
    let (p, f) = (Stub::start(), Stub::start());
    let canary = format!("canary{}", 31337);
    let fb_url = format!("{}?{}={}", f.url, "api-key", canary);
    let cfg = cfg_for(&fb_url);
    let c = client_with(&p, &fb_url, cfg.clone());
    let state = c.state();
    let hosts = vec![redact_url(&p.url), redact_url(&fb_url)];
    let lines = [
        startup_line(&cfg, &hosts),
        state.down_line(
            "2 consecutive transport failures (http_5xx)",
            Duration::from_secs(3),
        ),
        state.up_line(Some(3), Duration::from_secs(9)),
    ];
    for line in &lines {
        assert!(!line.contains(&canary), "key in the log line: {line}");
        assert!(
            line.contains("127.0.0.1"),
            "hosts are logged, redacted: {line}"
        );
    }
    assert!(lines[0].contains("solana.failover=enabled"));
    assert!(lines[1].contains("solana failover: primary") && lines[1].contains("down"));
    assert!(lines[2].contains("back on primary") && lines[2].contains("slot lag 3"));
    // The switch itself logs through the same builders.
    assert!(state.go_down("test"));
    assert!(state.go_up(Some(0)));
}

#[test]
fn the_global_metrics_register_in_the_default_registry() {
    let (p, f) = (Stub::start(), Stub::start());
    let p_arc: Arc<dyn SolanaRpcClient> = Arc::new(AsyncRpcClient::new_with_commitment(
        p.url.clone(),
        CommitmentConfig::confirmed(),
    ));
    let _c = FailoverClient::new(&cfg_for(&f.url), p_arc);
    let names: Vec<String> = prometheus::gather()
        .iter()
        .map(|m| m.get_name().to_string())
        .collect();
    assert!(
        names.iter().any(|n| n == "rome_solana_failover_active"),
        "{names:?}"
    );
}

/// `no_answer_from_node`: connect errors, timeouts, HTTP 5xx and 429 are a node that
/// gave no answer; a JSON-RPC error answer and other statuses are not. The same split
/// holds for the text form, which is what a panic in the emulator leaves.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_from_node_splits_no_answer_from_an_answer() {
    fn client(url: &str) -> AsyncRpcClient {
        AsyncRpcClient::new_with_timeout(url.to_string(), Duration::from_millis(500))
    }
    async fn error_from(url: &str) -> ClientError {
        client(url)
            .get_balance(&Pubkey::new_unique())
            .await
            .expect_err("the stub fails this call")
    }
    // The single-account read, which wraps its error as "AccountNotFound".
    async fn account_error_from(url: &str) -> ClientError {
        let e = client(url)
            .get_account_with_commitment(&Pubkey::new_unique(), CommitmentConfig::confirmed())
            .await
            .expect_err("the stub fails this call");
        assert!(e.to_string().starts_with("AccountNotFound: pubkey="), "{e}");
        e
    }
    fn split(e: ClientError, expected: bool) {
        let text = format!("error to get balance: RpcClientError({e:?})");
        assert_eq!(no_answer_from_node(&e), expected, "typed: {e:?}");
        assert_eq!(no_answer_text(&text), expected, "text: {text}");
        let e = sanitize_client_error(e);
        assert_eq!(no_answer_from_node(&e), expected, "sanitized: {e:?}");
    }

    let stub = Stub::start();
    for mode in [Mode::Http(500), Mode::Http(503), Mode::Throttle(0), Mode::Hang] {
        stub.set(mode);
        split(error_from(&stub.url).await, true);
        split(account_error_from(&stub.url).await, true);
    }
    for mode in [Mode::Http(400), Mode::RpcErr(-32002), Mode::RpcErr(-32005)] {
        stub.set(mode);
        split(error_from(&stub.url).await, false);
        split(account_error_from(&stub.url).await, false);
    }
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/", listener.local_addr().unwrap())
    };
    split(error_from(&closed).await, true);
    split(account_error_from(&closed).await, true);
    // An account that does not exist is an answer.
    split(
        ClientError::from(ClientErrorKind::RpcError(RpcError::ForUser(
            "AccountNotFound: pubkey=11111111111111111111111111111111".to_string(),
        ))),
        false,
    );
}
