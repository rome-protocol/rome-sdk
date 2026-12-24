use {
    crate::error::{ProgramResult, RomeEvmError},
    diesel::{r2d2::ConnectionManager, PgConnection},
    r2d2::Pool,
    std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    },
    tokio::sync::Semaphore,
};
pub mod config;
mod ethereum_block_storage;
mod solana_block_storage;
mod transaction_storage;
mod types;

pub type PgPool = Pool<ConnectionManager<PgConnection>>;
pub use {ethereum_block_storage::EthereumBlockStorage, solana_block_storage::SolanaBlockStorage};

/// Run pool work on a blocking thread instead of on a tokio worker.
///
/// Every query in this module is synchronous diesel over a blocking r2d2 pool.
/// Called straight from an `async fn`, both `pool.get()` and the query itself
/// block a tokio WORKER thread. On the proxy the pool size, the worker count and
/// the core count were all 16, so a handful of slow queries parked every worker:
/// the process stopped calling `accept()`, and a handler that returns a
/// hardcoded constant (`eth_chainId`) went from 0.0007s to 11.374s. Measured on
/// a devnet chain.
///
/// Resizing the pool does NOT fix this, which is worth stating because it is the
/// intuitive move: if the pool is larger than the worker count every worker can
/// still block inside a query, and if it is smaller they block waiting on
/// `get()`. The runtime dies either way. The fix is to not occupy workers at all.
///
/// `spawn_blocking` and not `block_in_place`: every storage test here is a bare
/// `#[tokio::test]`, i.e. a current-thread runtime, and `block_in_place` panics
/// on that flavour. `spawn_blocking` works on both.
///
/// Note this does not bound concurrency — the r2d2 pool still does that, and a
/// caller waiting on `get()` now waits on a blocking thread rather than a worker.
pub(crate) async fn with_conn<T, F>(pool: &PgPool, f: F) -> ProgramResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
{
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = pool.get()?;
        f(&mut conn)
    })
    .await
    .map_err(|e| RomeEvmError::Custom(format!("blocking storage task failed to join: {e}")))?
}

/// Run a read either the way the code always has or, when `off_workers` is set
/// (the `pg_reads_off_workers` setting, off by default), through `with_conn`.
///
/// Off: check a connection out and run `f` inline on the calling task, exactly as
/// each read did before this helper existed. On: the checkout and the query both
/// run on the blocking pool, so they do not occupy the tokio
/// workers. `f` must own what it uses (`'static`); that is the only cost of the
/// shared signature.
pub(crate) async fn read_conn<T, F>(pool: &PgPool, off_workers: bool, f: F) -> ProgramResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
{
    if off_workers {
        with_conn(pool, f).await
    } else {
        let mut conn = pool.get()?;
        f(&mut conn)
    }
}

/// Bounded admission for Postgres reads (the `pg_read_max_in_flight` setting, off by
/// default).
///
/// `with_conn` moves a read off the tokio workers; admission also bounds how many reads are
/// in flight, and does not run a read whose caller has already given up.
///
/// With admission on, a read first takes a permit with `try_acquire`: no permit means
/// an immediate error, never a wait. The permit is owned by the blocking closure and
/// is released only when that closure ends, so an abandoned read keeps counting
/// against the limit for as long as it really occupies a thread or a connection.
/// Before it checks a connection out and again before it runs, the closure looks at
/// two things and stops if either holds: the caller dropped the future (cancel flag),
/// or the read has already waited longer than `max_wait` (`pg_read_max_wait_ms`; the
/// checkout itself is bounded by what is left of that wait).
#[derive(Debug)]
pub struct ReadAdmission {
    permits: Arc<Semaphore>,
    max_in_flight: usize,
    max_wait: Option<Duration>,
}

/// Marker text of the overload error, for callers that map it to an RPC error.
pub const READ_OVERLOAD_MARKER: &str = "too many database reads in flight";

impl ReadAdmission {
    /// `None` when `max_in_flight` is 0 (admission off). `max_wait` of `None` or zero
    /// means a read may wait as long as the pool's own connection timeout.
    pub fn new(max_in_flight: usize, max_wait: Option<Duration>) -> Option<Arc<Self>> {
        (max_in_flight > 0).then(|| {
            Arc::new(Self {
                permits: Arc::new(Semaphore::new(max_in_flight)),
                max_in_flight,
                max_wait: max_wait.filter(|w| !w.is_zero()),
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    async fn run<T, F>(&self, pool: &PgPool, off_workers: bool, f: F) -> ProgramResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
    {
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            RomeEvmError::Custom(format!(
                "{READ_OVERLOAD_MARKER} (limit {}), retry shortly",
                self.max_in_flight
            ))
        })?;

        if !off_workers {
            // Inline on the calling task, as `read_conn` does with the setting off: the
            // permit lives for the length of the read.
            let _permit = permit;
            let mut conn = pool.get()?;
            return f(&mut conn);
        }

        let pool = pool.clone();
        let max_wait = self.max_wait;
        let submitted = Instant::now();
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(cancelled.clone());
        tokio::task::spawn_blocking(move || {
            // Released when the closure ends, whether it ran, gave up or panicked.
            let _permit = permit;
            let give_up = || -> Option<RomeEvmError> {
                if cancelled.load(Ordering::Acquire) {
                    return Some(RomeEvmError::Custom(
                        "storage read abandoned: the caller gave up before it started".to_string(),
                    ));
                }
                match max_wait {
                    Some(w) if submitted.elapsed() >= w => Some(RomeEvmError::Custom(format!(
                        "storage read abandoned: waited longer than {} ms for a database connection",
                        w.as_millis()
                    ))),
                    _ => None,
                }
            };
            if let Some(e) = give_up() {
                return Err(e);
            }
            let mut conn = match max_wait {
                Some(w) => pool.get_timeout(w.saturating_sub(submitted.elapsed()))?,
                None => pool.get()?,
            };
            if let Some(e) = give_up() {
                return Err(e);
            }
            f(&mut conn)
        })
        .await
        .map_err(|e| RomeEvmError::Custom(format!("blocking storage task failed to join: {e}")))?
    }
}

/// Sets the flag when the awaiting future is dropped (the caller timed out or was
/// cancelled), so a blocking closure that has not started can see it.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// `read_conn`, with bounded admission when `admission` is set. Without it this is
/// exactly `read_conn`.
pub(crate) async fn read_conn_admitted<T, F>(
    pool: &PgPool,
    off_workers: bool,
    admission: &Option<Arc<ReadAdmission>>,
    f: F,
) -> ProgramResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
{
    match admission {
        None => read_conn(pool, off_workers, f).await,
        Some(a) => a.run(pool, off_workers, f).await,
    }
}

/// `with_conn` (always on the blocking pool), with bounded admission when `admission`
/// is set. Without it this is exactly `with_conn`.
pub(crate) async fn with_conn_admitted<T, F>(
    pool: &PgPool,
    admission: &Option<Arc<ReadAdmission>>,
    f: F,
) -> ProgramResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
{
    match admission {
        None => with_conn(pool, f).await,
        Some(a) => a.run(pool, true, f).await,
    }
}

#[cfg(test)]
mod read_admission_tests {
    use {super::*, diesel::RunQueryDsl, std::sync::atomic::AtomicUsize};

    fn url_or_skip() -> Option<String> {
        std::env::var("HERCULES_TEST_DATABASE_URL").ok()
    }

    /// A pool that never connects (`build_unchecked`): a read that gets past admission
    /// fails at checkout, a read that admission refuses never reaches it.
    fn unconnected_pool() -> PgPool {
        Pool::builder()
            .max_size(1)
            .connection_timeout(Duration::from_millis(200))
            .build_unchecked(ConnectionManager::<PgConnection>::new(
                "postgres://nobody@127.0.0.1:1/none",
            ))
    }

    fn real_pool(url: &str, connections: u32) -> PgPool {
        crate::indexer::pg_storage::config::PgPoolConfig::from_url(url)
            .with_max_connections(connections)
            .init()
            .expect("init pool")
    }

    async fn sleep_read(
        pool: PgPool,
        admission: Option<Arc<ReadAdmission>>,
        secs: f64,
    ) -> ProgramResult<()> {
        with_conn_admitted(&pool, &admission, move |conn| {
            diesel::sql_query(format!("SELECT pg_sleep({secs})")).execute(conn)?;
            Ok(())
        })
        .await
    }

    async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
        for _ in 0..100 {
            if ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[test]
    fn zero_means_admission_off() {
        assert!(ReadAdmission::new(0, None).is_none());
        assert!(ReadAdmission::new(0, Some(Duration::from_secs(1))).is_none());
        assert!(ReadAdmission::new(1, None).is_some());
    }

    /// No database needed: with every permit taken the read is refused at once with the
    /// overload error; with one permit free it gets past admission and fails at the
    /// (unreachable) checkout instead. With admission off the read goes straight to the
    /// checkout.
    #[tokio::test]
    async fn read_is_refused_when_no_permit_is_free() {
        let pool = unconnected_pool();
        let admission = ReadAdmission::new(2, None).expect("on");
        let p1 = admission.permits.clone().try_acquire_owned().unwrap();
        let p2 = admission.permits.clone().try_acquire_owned().unwrap();

        for off_workers in [true, false] {
            let err = read_conn_admitted(&pool, off_workers, &Some(admission.clone()), |_| Ok(1u8))
                .await
                .expect_err("no permit free");
            assert!(
                format!("{err:?}").contains(READ_OVERLOAD_MARKER),
                "off_workers={off_workers}: {err:?}"
            );
        }
        let err = with_conn_admitted(&pool, &Some(admission.clone()), |_| Ok(1u8))
            .await
            .expect_err("no permit free");
        assert!(format!("{err:?}").contains(READ_OVERLOAD_MARKER), "{err:?}");

        drop(p1);
        let err = with_conn_admitted(&pool, &Some(admission.clone()), |_| Ok(1u8))
            .await
            .expect_err("no database behind the pool");
        assert!(
            !format!("{err:?}").contains(READ_OVERLOAD_MARKER),
            "a free permit must be admitted, then fail at checkout: {err:?}"
        );
        // The failed read gave its permit back.
        assert_eq!(admission.available_permits(), 1);
        drop(p2);

        // Off: no admission at all, the read reaches the checkout.
        let err = with_conn_admitted(&pool, &None, |_| Ok(1u8))
            .await
            .expect_err("no database behind the pool");
        assert!(
            !format!("{err:?}").contains(READ_OVERLOAD_MARKER),
            "{err:?}"
        );
    }

    /// Reads past the limit are refused immediately; a permit stays taken after the
    /// caller drops its future, until the blocking work really ends; then the limit
    /// is whole again.
    #[tokio::test]
    async fn permit_is_held_until_the_blocking_work_ends() {
        let Some(url) = url_or_skip() else {
            eprintln!("SKIP read admission test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = real_pool(&url, 4);
        let admission = ReadAdmission::new(2, None).expect("on");

        let a = tokio::spawn(sleep_read(pool.clone(), Some(admission.clone()), 1.5));
        let b = tokio::spawn(sleep_read(pool.clone(), Some(admission.clone()), 1.5));
        wait_for("both reads to hold a permit", || {
            admission.available_permits() == 0
        })
        .await;

        let started = Instant::now();
        let err = sleep_read(pool.clone(), Some(admission.clone()), 0.0)
            .await
            .expect_err("third read past a limit of 2");
        assert!(format!("{err:?}").contains(READ_OVERLOAD_MARKER), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "overload must be refused at once, took {:?}",
            started.elapsed()
        );

        // The caller gives up: the query is still running, so the permit stays taken.
        a.abort();
        let _ = a.await;
        assert_eq!(
            admission.available_permits(),
            0,
            "an abandoned read must keep its permit while its work runs"
        );
        b.await.unwrap().expect("second read finishes");
        wait_for("the abandoned read to release its permit", || {
            admission.available_permits() == 2
        })
        .await;
        sleep_read(pool, Some(admission), 0.0)
            .await
            .expect("admitted again once the work ended");
    }

    /// A read whose caller gave up while it waited for a connection must not run its
    /// query when the connection comes free.
    #[tokio::test]
    async fn abandoned_read_never_starts_its_query() {
        let Some(url) = url_or_skip() else {
            eprintln!("SKIP read admission test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = real_pool(&url, 1);
        let admission = ReadAdmission::new(4, None).expect("on");
        let held = pool.get().expect("take the only connection");

        let ran = Arc::new(AtomicUsize::new(0));
        let task = {
            let (pool, admission, ran) = (pool.clone(), admission.clone(), ran.clone());
            tokio::spawn(async move {
                with_conn_admitted(&pool, &Some(admission), move |_| {
                    ran.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
            })
        };
        wait_for("the read to take a permit", || {
            admission.available_permits() == 3
        })
        .await;
        // The closure is parked in pool.get(). The caller gives up.
        task.abort();
        let _ = task.await;
        drop(held);

        wait_for("the abandoned read to release its permit", || {
            admission.available_permits() == 4
        })
        .await;
        assert_eq!(
            ran.load(Ordering::SeqCst),
            0,
            "a read abandoned before its checkout must not run"
        );
    }

    /// `max_wait` bounds the wait for a connection: the read gives up after about that
    /// long instead of waiting out the pool's 60 s connection timeout.
    #[tokio::test]
    async fn read_gives_up_after_max_wait_for_a_connection() {
        let Some(url) = url_or_skip() else {
            eprintln!("SKIP read admission test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = real_pool(&url, 1);
        let admission = ReadAdmission::new(4, Some(Duration::from_millis(300))).expect("on");
        let held = pool.get().expect("take the only connection");

        let started = Instant::now();
        let err = sleep_read(pool.clone(), Some(admission.clone()), 0.0)
            .await
            .expect_err("no connection within the wait");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "must give up near max_wait, took {:?}",
            started.elapsed()
        );
        assert!(
            !format!("{err:?}").contains(READ_OVERLOAD_MARKER),
            "{err:?}"
        );
        assert_eq!(admission.available_permits(), 4, "permit released");
        drop(held);
        sleep_read(pool, Some(admission), 0.0)
            .await
            .expect("fine once a connection is free");
    }
}
