//! Ordered overlay emulation primitive.
//!
//! When the proxy packs N independent `DoTx` instructions into one Solana tx,
//! the on-chain program runs them **sequentially** — tx_{i+1} executes against
//! tx_i's post-state. Emulating each tx independently against the live base
//! state mispredicts whenever two packed txs touch shared account state (most
//! importantly the same sender's nonce), and the conflicting tx then reverts —
//! failing the whole atomic pack.
//!
//! [`OverlayStore`] wraps a base [`AccountStorage`] with an in-memory write
//! overlay. Reads resolve `overlay ?? base`; after emulating tx_i, the caller
//! merges tx_i's resulting accounts (Mollusk `resulting_accounts`) into the
//! overlay via [`OverlayStore::merge_writes`], so tx_{i+1}'s emulation reads
//! tx_i's writes. This is the same post-state threading the iterative VM driver
//! already does between iterations (`tx/iterative.rs`), applied per-pack.

//! TODO(emulator-rpc): `OverlayStore` implements the `AccountStorage` trait,
//! which has no `emulator-rpc` counterpart (see the `crate::AccountStorage`
//! alias doc in `lib.rs`) — this whole module stays `emulator-inproc`-only
//! until the pack path (`tx/pack.rs`) grows an RPC-backed overlay equivalent.

use {
    crate::AccountStorage,
    rome_evm::error::Result,
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::{
        collections::HashMap,
        sync::{Arc, RwLock},
        time::Duration,
    },
};

/// First backoff between retries of a transient base-storage read; doubles on
/// each further retry (50 ms, 100 ms, 200 ms).
pub const ACCOUNT_READ_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// Hard ceiling on retries per read, whatever `PackLimits::account_read_retries`
/// says: with the fixed backoff one read waits at most 50+100+200 = 350 ms extra.
pub const MAX_ACCOUNT_READ_RETRIES: u32 = 3;

/// True when `err` is a transient upstream RPC failure worth retrying, judged
/// structurally on the `ClientError` the program crate carries in
/// `RomeProgramError::RpcClientError`: an HTTP 502/503/504 status, a reqwest
/// connect error, or an io `ConnectionReset` / `ConnectionRefused` (anywhere in
/// the source chain). Everything else is NOT retried: other
/// `RomeProgramError` variants, JSON-RPC application errors, 429 (`HttpSender`
/// already retries it) and timeouts (a timeout retry would hold a blocking
/// thread and the payer for minutes).
pub fn is_transient_read_error(err: &rome_evm::error::RomeProgramError) -> bool {
    use solana_client::client_error::ClientErrorKind;
    let rome_evm::error::RomeProgramError::RpcClientError(client_err) = err else {
        return false;
    };
    match client_err.kind() {
        ClientErrorKind::Reqwest(e) => reqwest_is_transient(e),
        ClientErrorKind::Io(e) => io_is_transient(e),
        ClientErrorKind::Middleware(e) => e
            .downcast_ref::<solana_client::client_error::reqwest::Error>()
            .is_some_and(reqwest_is_transient),
        _ => false,
    }
}

fn io_is_transient(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    )
}

fn reqwest_is_transient(e: &solana_client::client_error::reqwest::Error) -> bool {
    if e.is_timeout() {
        return false;
    }
    if let Some(status) = e.status() {
        return matches!(status.as_u16(), 502 | 503 | 504);
    }
    if e.is_connect() {
        return true;
    }
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = src {
        if err.downcast_ref::<std::io::Error>().is_some_and(io_is_transient) {
            return true;
        }
        src = err.source();
    }
    false
}

/// Bounded-retry wrapper over a base [`AccountStorage`], used ONLY by the pack
/// path. A transient read failure (see [`is_transient_read_error`]) is
/// retried up to `retries` (clamped to [`MAX_ACCOUNT_READ_RETRIES`]) times with
/// a doubling backoff; any other error, or
/// exhausting the retries, returns the last error. Blocking `thread::sleep` is
/// fine: pack emulation runs on the blocking pool, never on an async worker.
pub struct RetryStorage {
    inner: Arc<dyn AccountStorage>,
    retries: u32,
    backoff: Duration,
}

impl RetryStorage {
    /// Wrap `inner`. `retries == 0` returns `inner` untouched (today's
    /// behaviour exactly); `retries` is clamped to [`MAX_ACCOUNT_READ_RETRIES`].
    pub fn wrap(inner: Arc<dyn AccountStorage>, retries: u32) -> Arc<dyn AccountStorage> {
        Self::wrap_with_backoff(inner, retries, ACCOUNT_READ_RETRY_BACKOFF)
    }

    pub fn wrap_with_backoff(
        inner: Arc<dyn AccountStorage>,
        retries: u32,
        backoff: Duration,
    ) -> Arc<dyn AccountStorage> {
        if retries == 0 {
            return inner;
        }
        Arc::new(Self {
            inner,
            retries: retries.min(MAX_ACCOUNT_READ_RETRIES),
            backoff,
        })
    }

    fn with_retry<T>(&self, mut read: impl FnMut() -> Result<T>) -> Result<T> {
        let mut attempt = 0u32;
        loop {
            match read() {
                Err(e) if attempt < self.retries && is_transient_read_error(&e) => {
                    std::thread::sleep(self.backoff.saturating_mul(1u32 << attempt));
                    attempt += 1;
                }
                other => return other,
            }
        }
    }
}

impl AccountStorage for RetryStorage {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        self.with_retry(|| self.inner.get_account(pubkey))
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        self.with_retry(|| self.inner.get_multiple_accounts(pubkeys))
    }
}

/// Overlay-first account storage: reads resolve the accumulating write overlay
/// before falling back to the base storage. Cheap to clone (all state is
/// behind `Arc`).
#[derive(Clone)]
pub struct OverlayStore {
    base: Arc<dyn AccountStorage>,
    overlay: Arc<RwLock<HashMap<Pubkey, Account>>>,
}

impl OverlayStore {
    /// Create an empty overlay over `base`.
    pub fn new(base: Arc<dyn AccountStorage>) -> Self {
        Self {
            base,
            overlay: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Merge a tx's resulting account states into the overlay (last-write-wins
    /// per pubkey, so a later tx's write of the same account supersedes an
    /// earlier one — modelling sequential execution).
    pub fn merge_writes<I>(&self, writes: I)
    where
        I: IntoIterator<Item = (Pubkey, Account)>,
    {
        let mut overlay = self.overlay.write().unwrap();
        for (pubkey, account) in writes {
            overlay.insert(pubkey, account);
        }
    }

    /// The account as merged into the overlay by [`Self::merge_writes`], if it
    /// was: only the overlay is consulted, the base storage is never read (the
    /// pre-instruction path resolves an account that no earlier instruction wrote
    /// from its own bounded read instead).
    pub fn get_written(&self, pubkey: &Pubkey) -> Option<Account> {
        self.overlay.read().unwrap().get(pubkey).cloned()
    }
}

impl AccountStorage for OverlayStore {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        if let Some(account) = self.overlay.read().unwrap().get(pubkey) {
            return Ok(Some(account.clone()));
        }
        self.base.get_account(pubkey)
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        // Resolve overlay hits in place; batch only the misses to the base in a
        // single call, preserving the requested order.
        let mut result: Vec<Option<Account>> = Vec::with_capacity(pubkeys.len());
        let mut miss_keys: Vec<Pubkey> = Vec::new();
        let mut miss_slots: Vec<usize> = Vec::new();
        {
            let overlay = self.overlay.read().unwrap();
            for (i, pubkey) in pubkeys.iter().enumerate() {
                match overlay.get(pubkey) {
                    Some(account) => result.push(Some(account.clone())),
                    None => {
                        result.push(None);
                        miss_keys.push(*pubkey);
                        miss_slots.push(i);
                    }
                }
            }
        }
        if !miss_keys.is_empty() {
            let fetched = self.base.get_multiple_accounts(&miss_keys)?;
            for (slot, account) in miss_slots.into_iter().zip(fetched) {
                result[slot] = account;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
    };

    /// In-memory `AccountStorage` that records how often it is queried, so tests
    /// can assert that overlay hits never reach the base.
    struct MockStore {
        accounts: HashMap<Pubkey, Account>,
        get_account_calls: AtomicUsize,
        multi_batches: Mutex<Vec<Vec<Pubkey>>>,
    }

    impl MockStore {
        fn new(accounts: Vec<(Pubkey, Account)>) -> Self {
            Self {
                accounts: accounts.into_iter().collect(),
                get_account_calls: AtomicUsize::new(0),
                multi_batches: Mutex::new(Vec::new()),
            }
        }
        fn get_account_calls(&self) -> usize {
            self.get_account_calls.load(Ordering::SeqCst)
        }
        fn last_multi_batch(&self) -> Option<Vec<Pubkey>> {
            self.multi_batches.lock().unwrap().last().cloned()
        }
    }

    impl AccountStorage for MockStore {
        fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
            self.get_account_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.accounts.get(pubkey).cloned())
        }
        fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
            self.multi_batches.lock().unwrap().push(pubkeys.to_vec());
            Ok(pubkeys.iter().map(|p| self.accounts.get(p).cloned()).collect())
        }
    }

    fn acct(lamports: u64) -> Account {
        Account {
            lamports,
            ..Default::default()
        }
    }

    #[test]
    fn overlay_hit_short_circuits_base() {
        let pk = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![(pk, acct(100))]));
        let store = OverlayStore::new(base.clone());

        store.merge_writes([(pk, acct(200))]);

        let got = store.get_account(&pk).unwrap().expect("present");
        assert_eq!(got.lamports, 200, "overlay value must win over base");
        assert_eq!(
            base.get_account_calls(),
            0,
            "an overlay hit must not query the base storage"
        );
    }

    #[test]
    fn get_written_sees_only_the_overlay() {
        let written = Pubkey::new_unique();
        let in_base = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![(in_base, acct(1))]));
        let store = OverlayStore::new(base.clone());
        store.merge_writes([(written, acct(2))]);

        assert_eq!(store.get_written(&written).unwrap().lamports, 2);
        assert!(store.get_written(&in_base).is_none(), "a base-only account is not 'written'");
        assert_eq!(base.get_account_calls(), 0, "never reads the base");
        assert!(base.last_multi_batch().is_none());
    }

    #[test]
    fn overlay_miss_falls_through_to_base() {
        let pk = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![(pk, acct(100))]));
        let store = OverlayStore::new(base.clone());

        let got = store.get_account(&pk).unwrap().expect("present");
        assert_eq!(got.lamports, 100, "base value returned on overlay miss");
        assert_eq!(base.get_account_calls(), 1, "miss queries base exactly once");
    }

    #[test]
    fn merge_writes_accumulates_and_overwrites() {
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![]));
        let store = OverlayStore::new(base.clone());

        store.merge_writes([(a, acct(1)), (b, acct(2))]);
        // A later tx re-writes `a` (e.g. nonce bumped again); `b` is untouched.
        store.merge_writes([(a, acct(9))]);

        assert_eq!(
            store.get_account(&a).unwrap().unwrap().lamports,
            9,
            "last write of a key wins (sequential post-state)"
        );
        assert_eq!(
            store.get_account(&b).unwrap().unwrap().lamports,
            2,
            "an earlier write to a different key is retained"
        );
        assert_eq!(base.get_account_calls(), 0);
    }

    #[test]
    fn get_multiple_overlay_first_only_misses_hit_base() {
        let a = Pubkey::new_unique(); // in overlay
        let b = Pubkey::new_unique(); // in base
        let d = Pubkey::new_unique(); // missing everywhere
        let base = Arc::new(MockStore::new(vec![(b, acct(20))]));
        let store = OverlayStore::new(base.clone());
        store.merge_writes([(a, acct(10))]);

        let res = store.get_multiple_accounts(&[a, b, d]).unwrap();

        assert_eq!(res.len(), 3, "one result slot per requested key");
        assert_eq!(res[0].as_ref().unwrap().lamports, 10, "a resolved from overlay");
        assert_eq!(res[1].as_ref().unwrap().lamports, 20, "b resolved from base");
        assert!(res[2].is_none(), "d missing everywhere");

        let batch = base.last_multi_batch().expect("base queried for the misses");
        assert_eq!(
            batch,
            vec![b, d],
            "only overlay-misses are batched to base, in request order"
        );
    }

    // --- RetryStorage: bounded retry of transient base-read errors ---

    use {
        rome_evm::error::RomeProgramError,
        solana_client::client_error::{reqwest, ClientError, ClientErrorKind},
        tokio::io::{AsyncReadExt, AsyncWriteExt},
    };

    /// Serves queued errors, one per read, then `account`.
    struct FlakyStore {
        errors: Mutex<Vec<RomeProgramError>>,
        calls: AtomicUsize,
        account: Account,
    }

    impl FlakyStore {
        fn read(&self) -> Result<Option<Account>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.errors.lock().unwrap().pop() {
                Some(e) => Err(e),
                None => Ok(Some(self.account.clone())),
            }
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl AccountStorage for FlakyStore {
        fn get_account(&self, _: &Pubkey) -> Result<Option<Account>> {
            self.read()
        }
        fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
            pubkeys.iter().map(|_| self.read()).collect()
        }
    }

    fn flaky(errors: Vec<RomeProgramError>) -> Arc<FlakyStore> {
        Arc::new(FlakyStore {
            errors: Mutex::new(errors),
            calls: AtomicUsize::new(0),
            account: acct(7),
        })
    }

    fn rpc_err(e: reqwest::Error) -> RomeProgramError {
        RomeProgramError::RpcClientError(ClientError::from(ClientErrorKind::Reqwest(e)))
    }

    /// A REAL reqwest HTTP-status error from a local one-shot server.
    async fn http_status_err(status: u16) -> RomeProgramError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let err = reqwest::Client::new()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap_err();
        rpc_err(err)
    }

    /// A REAL reqwest connect error (nothing listens on the port).
    async fn connect_refused_err() -> RomeProgramError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let err = reqwest::Client::new()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        rpc_err(err)
    }

    /// A REAL reqwest timeout (server accepts and never answers).
    async fn timeout_err() -> RomeProgramError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let err = reqwest::Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_timeout());
        rpc_err(err)
    }

    fn io_err(kind: std::io::ErrorKind) -> RomeProgramError {
        RomeProgramError::RpcClientError(ClientError::from(ClientErrorKind::Io(
            std::io::Error::from(kind),
        )))
    }

    #[tokio::test]
    async fn classifier_retries_502_503_504_connect_and_reset() {
        for status in [502u16, 503, 504] {
            assert!(is_transient_read_error(&http_status_err(status).await), "{status}");
        }
        assert!(is_transient_read_error(&connect_refused_err().await));
        assert!(is_transient_read_error(&io_err(std::io::ErrorKind::ConnectionReset)));
        assert!(is_transient_read_error(&io_err(std::io::ErrorKind::ConnectionRefused)));
    }

    #[tokio::test]
    async fn classifier_does_not_retry_timeouts_429_500_or_other_errors() {
        assert!(!is_transient_read_error(&timeout_err().await), "timeout");
        assert!(!is_transient_read_error(&http_status_err(429).await), "429");
        assert!(!is_transient_read_error(&http_status_err(500).await), "500");
        assert!(!is_transient_read_error(&http_status_err(404).await), "404");
        assert!(!is_transient_read_error(&io_err(std::io::ErrorKind::PermissionDenied)));
        // JSON-RPC application error inside an RpcClientError.
        let app = RomeProgramError::RpcClientError(ClientError::from(ClientErrorKind::RpcError(
            solana_client::rpc_request::RpcError::ForUser("node is behind".into()),
        )));
        assert!(!is_transient_read_error(&app));
        // Other variants never retry, even with a 503 in the text.
        assert!(!is_transient_read_error(&RomeProgramError::Custom(
            "rpc client error ... Status(503, None) ... ConnectionReset".into()
        )));
    }

    #[tokio::test]
    async fn retry_succeeds_after_two_503s_with_two_retries() {
        let base = flaky(vec![http_status_err(503).await, http_status_err(503).await]);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 2, Duration::from_millis(1));
        let got = store.get_account(&Pubkey::new_unique()).unwrap().expect("present");
        assert_eq!(got.lamports, 7);
        assert_eq!(base.calls(), 3, "2 failures + 1 success");
    }

    #[tokio::test]
    async fn zero_retries_is_todays_behaviour() {
        let base = flaky(vec![http_status_err(503).await, http_status_err(503).await]);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 0, Duration::from_millis(1));
        assert!(store.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(base.calls(), 1, "no retry when retries == 0");
    }

    #[tokio::test]
    async fn retries_are_bounded_by_the_configured_count() {
        let mut errs = Vec::new();
        for _ in 0..10 {
            errs.push(http_status_err(503).await);
        }
        let base = flaky(errs);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 2, Duration::from_millis(1));
        assert!(store.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(base.calls(), 3, "1 try + 2 retries, then give up");
    }

    #[tokio::test]
    async fn configured_17_is_clamped_to_3() {
        let mut errs = Vec::new();
        for _ in 0..30 {
            errs.push(http_status_err(503).await);
        }
        let base = flaky(errs);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 17, Duration::from_millis(1));
        assert!(store.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(base.calls(), 1 + MAX_ACCOUNT_READ_RETRIES as usize);
        assert_eq!(MAX_ACCOUNT_READ_RETRIES, 3);
    }

    #[tokio::test]
    async fn timeout_and_non_rpc_errors_are_not_retried() {
        let base = flaky(vec![timeout_err().await, timeout_err().await]);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 3, Duration::from_millis(1));
        assert!(store.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(base.calls(), 1);

        let base = flaky(vec![RomeProgramError::Custom("account data too small".into())]);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 3, Duration::from_millis(1));
        assert!(store.get_account(&Pubkey::new_unique()).is_err());
        assert_eq!(base.calls(), 1);
    }

    #[tokio::test]
    async fn retry_covers_get_multiple_accounts() {
        let base = flaky(vec![connect_refused_err().await]);
        let store = RetryStorage::wrap_with_backoff(base.clone(), 1, Duration::from_millis(1));
        let res = store.get_multiple_accounts(&[Pubkey::new_unique()]).unwrap();
        assert_eq!(res[0].as_ref().unwrap().lamports, 7);
    }

    // ---- A real 503 on a single-account read, through the SDK storage ----

    /// Loopback HTTP stub: connection N is answered with `responses[N]` (the last
    /// one repeats). Returns its URL.
    fn http_stub(responses: Vec<String>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut n = 0usize;
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let start = loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..read]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(at + 4);
                    }
                };
                let Some(start) = start else { continue };
                let head = String::from_utf8_lossy(&buf[..start]).to_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() < start + length {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..read]);
                }
                let response = &responses[n.min(responses.len() - 1)];
                n += 1;
                let _ = stream.write_all(response.as_bytes());
            }
        });
        url
    }

    const HTTP_503: &str =
        "HTTP/1.1 503 Service Temporarily Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn http_one_account() -> String {
        let body = r#"{"jsonrpc":"2.0","result":{"context":{"slot":1},"value":[{"data":["","base64"],"executable":false,"lamports":7,"owner":"11111111111111111111111111111111","rentEpoch":0,"space":0}]},"id":1}"#;
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn multi_read_storage(url: String) -> Arc<dyn AccountStorage> {
        let commitment = solana_commitment_config::CommitmentConfig::confirmed();
        Arc::new(rome_solana::account_reads::MultiReadStorage::new(
            solana_client::rpc_client::RpcClient::new_with_commitment(url, commitment),
            commitment,
        ))
    }

    #[test]
    fn a_single_account_503_is_transient_and_retried_once_then_succeeds() {
        let url = http_stub(vec![HTTP_503.to_string(), http_one_account()]);
        let store =
            RetryStorage::wrap_with_backoff(multi_read_storage(url), 1, Duration::from_millis(1));
        let account = store
            .get_account(&Pubkey::new_unique())
            .expect("one 503, then the account")
            .expect("the account exists");
        assert_eq!(account.lamports, 7);
    }

    #[test]
    fn a_single_account_503_is_classified_transient() {
        let url = http_stub(vec![HTTP_503.to_string()]);
        let err = multi_read_storage(url)
            .get_account(&Pubkey::new_unique())
            .expect_err("503");
        assert!(is_transient_read_error(&err), "{err:?}");
        assert!(!err.to_string().contains("AccountNotFound"), "{err}");
    }
}
