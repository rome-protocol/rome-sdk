//! A price source that can have a fallback, and the fallback rule both pool types
//! (`rome_dex_pool`, and `meteora_damm_v1_pool` / `meteora_damm_v2_pool` when they sit
//! in a chain) share.
//!
//! The rule: after a failed read, once the last good price is older than one interval,
//! `rate()` serves the fallback (which applies its own rule, so a chain falls through as
//! far as needed); with no good price yet, the fallback; as soon as the source reads
//! again, its own price. A failed read is retried after `RETRY_DELAY`.

use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        price_manager::PriceManager,
    },
    async_trait::async_trait,
    futures::future::BoxFuture,
    std::{
        sync::{Arc, Mutex, MutexGuard, PoisonError},
        time::Duration,
    },
    tokio::{task::JoinHandle, time::Instant},
    tokio_util::sync::CancellationToken,
};

/// Same cadence as the Meteora and Rome DEX pool managers have always had.
pub(crate) const PRICE_UPDATE_INTERVAL_SEC: u64 = 15;
/// Wait after a failed read (or a failed fallback start) before trying again.
pub(crate) const RETRY_DELAY: Duration = Duration::from_secs(1);

fn interval() -> Duration {
    Duration::from_secs(PRICE_UPDATE_INTERVAL_SEC)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True (and `last` moves to `now`) when a failure may be logged: the first one at once,
/// then one per interval while it keeps failing.
fn log_due(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.map_or(true, |t| now.duration_since(t) >= interval()) {
        *last = Some(now);
        return true;
    }
    false
}

/// One read of the source's price (clamped and checked, ready to serve).
#[async_trait]
pub(crate) trait Reader: Send + Sync {
    async fn read(&self) -> ProgramResult<f64>;
}

/// Builds the manager a fallback config describes (the config's `init`).
pub(crate) type Starter =
    Arc<dyn Fn() -> BoxFuture<'static, ProgramResult<Option<Arc<dyn PriceManager>>>> + Send + Sync>;

/// The source below another one. It may not have started yet: a fallback that cannot
/// start at boot does not stop the proxy; its start is retried in the background and
/// the source above serves meanwhile.
pub struct Fallback {
    name: String,
    slot: Arc<Mutex<Option<Arc<dyn PriceManager>>>>,
    starter: Option<Starter>,
}

impl Fallback {
    /// A fallback that is already running.
    pub fn started(name: impl Into<String>, pm: Arc<dyn PriceManager>) -> Self {
        Self {
            name: name.into(),
            slot: Arc::new(Mutex::new(Some(pm))),
            starter: None,
        }
    }

    /// Tries to start the fallback once. `None` when there is nothing to start (the chain
    /// has no gas mint). A failure is not logged here: `execute` retries at once and logs it
    /// (first failure at once, then once per interval).
    pub(crate) async fn start(name: impl Into<String>, starter: Starter) -> Option<Self> {
        let started = match starter().await {
            Ok(Some(pm)) => Some(pm),
            Ok(None) => return None,
            Err(_) => None,
        };
        Some(Self {
            name: name.into(),
            slot: Arc::new(Mutex::new(started)),
            starter: Some(starter),
        })
    }

    fn current(&self) -> Option<Arc<dyn PriceManager>> {
        lock(&self.slot).clone()
    }

    /// Starts the fallback if it has not started (retrying every `RETRY_DELAY`), then runs it.
    /// The task ends when the fallback ends, which the source above treats as fatal.
    fn execute(&self, cancel: CancellationToken) -> JoinHandle<anyhow::Result<()>> {
        let (name, slot, starter) = (self.name.clone(), self.slot.clone(), self.starter.clone());
        tokio::spawn(async move {
            let mut last_log = None;
            let pm = loop {
                if let Some(pm) = lock(&slot).clone() {
                    break pm;
                }
                match &starter {
                    Some(start) => match start().await {
                        Ok(Some(pm)) => {
                            tracing::info!("Fallback {} started", name);
                            *lock(&slot) = Some(pm.clone());
                            break pm;
                        }
                        Ok(None) => {
                            cancel.cancelled().await;
                            return Ok(());
                        }
                        Err(e) => {
                            if log_due(&mut last_log, Instant::now()) {
                                tracing::error!(
                                    "Fallback {} could not start, retrying: {:?}",
                                    name,
                                    e
                                );
                            }
                        }
                    },
                    None => {
                        cancel.cancelled().await;
                        return Ok(());
                    }
                }
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(RETRY_DELAY) => {}
                }
            };
            let mut handle = pm.execute();
            tokio::select! {
                _ = cancel.cancelled() => {
                    handle.abort();
                    Ok(())
                }
                res = &mut handle => res.unwrap_or_else(|e| Err(e.into())),
            }
        })
    }
}

#[derive(Default)]
struct State {
    last_good: Option<(f64, Instant)>,
    /// A read has failed since the last good one.
    failing: bool,
    last_error_log: Option<Instant>,
    serving_fallback: bool,
}

struct Inner {
    label: String,
    reader: Arc<dyn Reader>,
    fallback: Option<Fallback>,
    state: Mutex<State>,
}

impl Inner {
    /// One read, recorded. `log`: log a failure (the caller that returns it does not).
    async fn refresh(&self, log: bool) -> ProgramResult<f64> {
        let r = self.reader.read().await;
        let now = Instant::now();
        let (log_error, recovered) = {
            let mut s = lock(&self.state);
            match &r {
                Ok(price) => {
                    let recovered = s.failing;
                    s.last_good = Some((*price, now));
                    s.failing = false;
                    s.last_error_log = None;
                    (false, recovered)
                }
                Err(_) => {
                    s.failing = true;
                    (log_due(&mut s.last_error_log, now), false)
                }
            }
        };
        if let (true, true, Err(e)) = (log, log_error, &r) {
            tracing::error!(
                "{}: failed to get price: {}",
                self.label,
                rome_solana::redact::redact_urls_in(&format!("{e:?}"))
            );
        }
        if recovered {
            tracing::info!("{}: reads again", self.label);
        }
        r
    }

    /// Logs once when the source that serves changes.
    fn note_serving(&self, fallback: bool) {
        let changed =
            std::mem::replace(&mut lock(&self.state).serving_fallback, fallback) != fallback;
        if !changed {
            return;
        }
        match (&self.fallback, fallback) {
            (Some(fb), true) => {
                tracing::info!("{}: now served by its fallback {}", self.label, fb.name)
            }
            _ => tracing::info!("{}: served by its own price again", self.label),
        }
    }
}

/// A pool source with an optional fallback: the shared implementation of the rule above.
pub struct ChainSource {
    inner: Arc<Inner>,
    cancellation_token: CancellationToken,
}

impl ChainSource {
    /// Reads the source once. With no fallback a failed first read is the error; with one,
    /// the source starts on the fallback and keeps retrying in the background.
    pub(crate) async fn start(
        label: impl Into<String>,
        reader: Arc<dyn Reader>,
        fallback: Option<Fallback>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Self> {
        let inner = Arc::new(Inner {
            label: label.into(),
            reader,
            fallback,
            state: Mutex::new(State::default()),
        });
        // With no fallback a failed first read is the caller's error, so it is not logged here.
        if let Err(e) = inner.refresh(inner.fallback.is_some()).await {
            if inner.fallback.is_none() {
                return Err(e);
            }
        }
        Ok(Self {
            inner,
            cancellation_token,
        })
    }
}

#[async_trait]
impl PriceManager for ChainSource {
    async fn rate(&self) -> ProgramResult<f64> {
        let inner = &self.inner;
        let (last_good, failing) = {
            let s = lock(&inner.state);
            (s.last_good, s.failing)
        };
        // Older than one interval after a failed read: the source is not being read.
        let stale = match last_good {
            Some((_, at)) => failing && at.elapsed() > interval(),
            None => true,
        };
        if stale {
            if let Some(fb) = inner.fallback.as_ref().and_then(Fallback::current) {
                match fb.rate().await {
                    Ok(price) => {
                        inner.note_serving(true);
                        return Ok(price);
                    }
                    // The fallback has no price to give: the source's own last good one is
                    // better than none.
                    Err(e) if last_good.is_none() => return Err(e),
                    Err(_) => {}
                }
            }
        }
        // Not stale, or no fallback that can serve: the source's own last good price.
        match last_good {
            Some((price, _)) => {
                if !stale {
                    inner.note_serving(false);
                }
                Ok(price)
            }
            None => Err(Custom(format!("{} price is not available", inner.label))),
        }
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        let inner = self.inner.clone();
        let cancellation_token = self.cancellation_token.clone();
        let mut fallback_handle = inner
            .fallback
            .as_ref()
            .map(|fb| fb.execute(cancellation_token.clone()));
        tokio::spawn(async move {
            while !cancellation_token.is_cancelled() {
                let wait = match inner.refresh(true).await {
                    Ok(price) => {
                        tracing::info!("{}: current Gas SPL Token price: {:?}", inner.label, price);
                        interval()
                    }
                    Err(_) => RETRY_DELAY,
                };
                // A fallback task that ends is as fatal as a source that ends: the proxy
                // watches this handle and restarts.
                let fallback_done = async {
                    match fallback_handle.as_mut() {
                        Some(h) => h.await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = cancellation_token.cancelled() => break,
                    res = fallback_done => {
                        if cancellation_token.is_cancelled() {
                            break;
                        }
                        anyhow::bail!("fallback price manager exited: {:?}", res);
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
            }
            if let Some(h) = fallback_handle {
                h.abort();
            }
            Ok(())
        })
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A source whose reads the test switches on and off.
    pub(crate) struct MockReader {
        pub price: f64,
        pub down: AtomicBool,
        pub calls: AtomicUsize,
    }

    impl MockReader {
        pub fn new(price: f64, down: bool) -> Arc<Self> {
            Arc::new(Self {
                price,
                down: AtomicBool::new(down),
                calls: AtomicUsize::new(0),
            })
        }
        pub fn set_down(&self, down: bool) {
            self.down.store(down, Ordering::SeqCst);
        }
        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Reader for MockReader {
        async fn read(&self) -> ProgramResult<f64> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(Custom("rpc down".to_string()));
            }
            Ok(self.price)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::MockReader, *};
    use crate::price_manager::FixedPriceManager;
    use futures::FutureExt;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn fixed(token: &CancellationToken, price: f64) -> Fallback {
        Fallback::started(
            "fixed",
            Arc::new(FixedPriceManager::new(price, token.clone())),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_chain_falls_through_and_hands_back() {
        let token = CancellationToken::new();
        let (top, mid) = (MockReader::new(1.0, false), MockReader::new(2.0, false));
        let mid_src =
            ChainSource::start("mid", mid.clone(), Some(fixed(&token, 3.0)), token.clone())
                .await
                .unwrap();
        let top_src = ChainSource::start(
            "top",
            top.clone(),
            Some(Fallback::started("mid", Arc::new(mid_src))),
            token.clone(),
        )
        .await
        .unwrap();
        let h = top_src.execute();
        assert_eq!(top_src.rate().await.unwrap(), 1.0);
        top.set_down(true);
        tokio::time::sleep(secs(10)).await;
        assert_eq!(top_src.rate().await.unwrap(), 1.0); // 10 s old: kept
        tokio::time::sleep(secs(7)).await; // t=17: older than one interval, reads failing
        assert_eq!(top_src.rate().await.unwrap(), 2.0);
        mid.set_down(true);
        tokio::time::sleep(secs(20)).await; // mid's last good read (t=15) is now stale too
        assert_eq!(top_src.rate().await.unwrap(), 3.0);
        mid.set_down(false);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(top_src.rate().await.unwrap(), 2.0);
        top.set_down(false);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(top_src.rate().await.unwrap(), 1.0);
        token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_source_starts_on_its_fallback_and_is_retried() {
        let token = CancellationToken::new();
        let r = MockReader::new(1.0, true);
        let none = ChainSource::start("x", r.clone(), None, token.clone()).await;
        assert!(none.is_err());
        let src = ChainSource::start("x", r.clone(), Some(fixed(&token, 3.0)), token.clone())
            .await
            .unwrap();
        assert_eq!(src.rate().await.unwrap(), 3.0);
        let h = src.execute();
        r.set_down(false);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(src.rate().await.unwrap(), 1.0);
        token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_read_is_retried_after_one_second_not_in_a_loop() {
        let token = CancellationToken::new();
        let r = MockReader::new(1.0, false);
        let src = ChainSource::start("x", r.clone(), Some(fixed(&token, 3.0)), token.clone())
            .await
            .unwrap();
        let h = src.execute();
        r.set_down(true);
        let before = r.calls();
        tokio::time::sleep(secs(60)).await;
        let n = r.calls() - before;
        assert!((55..=62).contains(&n), "{} reads in 60 s", n);
        token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_fallback_that_cannot_start_is_retried_then_used() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let token = CancellationToken::new();
        let (ok, tries) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let starter: Starter = {
            let (ok, tries, token) = (ok.clone(), tries.clone(), token.clone());
            Arc::new(move || {
                let (ok, tries, token) = (ok.clone(), tries.clone(), token.clone());
                async move {
                    tries.fetch_add(1, Ordering::SeqCst);
                    if ok.load(Ordering::SeqCst) {
                        Ok(Some(
                            Arc::new(FixedPriceManager::new(3.0, token)) as Arc<dyn PriceManager>
                        ))
                    } else {
                        Err(Custom("rpc down".to_string()))
                    }
                }
                .boxed()
            })
        };
        let fb = Fallback::start("fixed", starter).await.unwrap();
        assert_eq!(tries.load(Ordering::SeqCst), 1);
        let r = MockReader::new(1.0, false);
        let src = ChainSource::start("x", r.clone(), Some(fb), token.clone())
            .await
            .unwrap();
        let h = src.execute();
        // The source serves while the fallback is down, even past one interval.
        r.set_down(true);
        tokio::time::sleep(secs(20)).await;
        assert_eq!(src.rate().await.unwrap(), 1.0);
        assert!(tries.load(Ordering::SeqCst) > 10); // retried every second
        ok.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(src.rate().await.unwrap(), 3.0);
        let started = tries.load(Ordering::SeqCst);
        tokio::time::sleep(secs(10)).await;
        assert_eq!(tries.load(Ordering::SeqCst), started); // no more attempts once it runs
        token.cancel();
        h.await.unwrap().unwrap();
    }

    #[test]
    fn a_failure_is_logged_at_once_then_once_per_interval() {
        let t0 = Instant::now();
        let mut last = None;
        assert!(log_due(&mut last, t0));
        assert!(!log_due(&mut last, t0 + secs(1)));
        assert!(!log_due(&mut last, t0 + secs(14)));
        assert!(log_due(&mut last, t0 + secs(15)));
        assert!(!log_due(&mut last, t0 + secs(20)));
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_failures_log_one_error_per_interval_and_recovery_logs_info() {
        let cap = Capture::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(cap.clone())
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .finish(),
        );
        let token = CancellationToken::new();
        let r = MockReader::new(1.0, true);
        let src = ChainSource::start("pool", r.clone(), Some(fixed(&token, 3.0)), token.clone())
            .await
            .unwrap();
        let h = src.execute();
        tokio::time::sleep(secs(10)).await; // ~10 failed reads within one interval
        let text = |c: &Capture| String::from_utf8(lock(&c.0).clone()).unwrap();
        assert!(r.calls() >= 10);
        assert_eq!(text(&cap).matches("ERROR").count(), 1, "{}", text(&cap));
        tokio::time::sleep(secs(10)).await; // t=20: the interval has passed once
        assert_eq!(text(&cap).matches("ERROR").count(), 2, "{}", text(&cap));
        assert_eq!(src.rate().await.unwrap(), 3.0);
        assert!(text(&cap).contains("now served by its fallback fixed"));
        r.set_down(false);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(src.rate().await.unwrap(), 1.0);
        let t = text(&cap);
        assert_eq!(t.matches("pool: reads again").count(), 1, "{}", t);
        assert!(t.contains("served by its own price again"), "{}", t);
        token.cancel();
        h.await.unwrap().unwrap();
    }

    /// A starter whose manager is a source over `reader` with no fallback of its own.
    fn source_starter(reader: Arc<MockReader>, token: CancellationToken) -> Starter {
        Arc::new(move || {
            let (reader, token) = (reader.clone(), token.clone());
            async move {
                let src = ChainSource::start("Meteora pool X", reader, None, token).await?;
                Ok(Some(Arc::new(src) as Arc<dyn PriceManager>))
            }
            .boxed()
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_keeps_its_own_price_when_nothing_below_it_has_one() {
        let token = CancellationToken::new();
        // C cannot start; B has been unreadable since boot and has no price; A reads fine.
        let c_down = MockReader::new(3.0, true);
        let c = Fallback::start("C", source_starter(c_down, token.clone()))
            .await
            .unwrap();
        let b = ChainSource::start("B", MockReader::new(2.0, true), Some(c), token.clone())
            .await
            .unwrap();
        let a_reader = MockReader::new(1.0, false);
        let a = ChainSource::start(
            "A",
            a_reader.clone(),
            Some(Fallback::started("B", Arc::new(b))),
            token.clone(),
        )
        .await
        .unwrap();
        let h = a.execute();
        a_reader.set_down(true);
        tokio::time::sleep(secs(17)).await; // A's price is older than one interval
        assert_eq!(a.rate().await.unwrap(), 1.0);
        token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_fallback_that_cannot_start_logs_one_error_per_interval() {
        let cap = Capture::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(cap.clone())
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .finish(),
        );
        let token = CancellationToken::new();
        let fb = Fallback::start(
            "below",
            source_starter(MockReader::new(3.0, true), token.clone()),
        )
        .await
        .unwrap();
        let src = ChainSource::start("top", MockReader::new(1.0, false), Some(fb), token.clone())
            .await
            .unwrap();
        let h = src.execute();
        tokio::time::sleep(secs(30)).await; // ~30 failed starts
        let text = String::from_utf8(lock(&cap.0).clone()).unwrap();
        let errors = text.matches("ERROR").count();
        assert!((1..=3).contains(&errors), "{} errors:\n{}", errors, text);
        token.cancel();
        h.await.unwrap().unwrap();
    }
}
