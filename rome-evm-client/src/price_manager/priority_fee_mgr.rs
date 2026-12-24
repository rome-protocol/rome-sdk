use {
    super::priority_fee_cfg::*,
    crate::{emulation_api::EmulationApi, error::ProgramResult},
    async_trait::async_trait,
    rome_solana::{types::AsyncAtomicRpcClient},
    solana_client::{
        client_error::{ClientError, ClientErrorKind},
        rpc_request::RpcError,
    },
    solana_sdk::pubkey::Pubkey,
    rome_evm::{state::pda::Pda, TREASURE_NUMBER},
    std::{
        collections::{HashMap, HashSet},
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    },
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

#[async_trait]
pub trait PriorityFeeMgr: Send + Sync {
    /// Cluster-wide price in µlamports per CU, from the background poll.
    fn cu_price(&self) -> u64;
    /// Price in µlamports per CU for a transaction that writes `writable` (known only after
    /// emulation). `cluster` is the cluster price (µlamports per CU) the caller already read
    /// before emulating; it is the answer when no per-account price applies, so a tx is
    /// priced from one read of the cluster poller.
    async fn cu_price_for(&self, _writable: &[Pubkey], cluster: u64) -> u64 {
        cluster
    }
    /// Whether transactions are priced from the accounts they write (and held to the signed
    /// gas limit); off, the send path is the cluster price alone.
    fn per_account(&self) -> bool {
        false
    }
    fn execute(&self) -> JoinHandle<anyhow::Result<()>>;
}

/// The Rome EVM program's SOL-only wallets for a chain: the 64 treasure PDAs and the sol
/// wallet. The system program owns them, so the owner rule cannot leave them out.
pub fn rome_wallets(program_id: &Pubkey, chain_id: u64) -> HashSet<Pubkey> {
    let pda = Pda::new_(program_id, chain_id);
    (0..TREASURE_NUMBER).map(|i| pda.treasure_wallet(i).0).chain([pda.sol_wallet().0]).collect()
}

/// Writable non-signer accounts of an emulation that the Rome EVM program does not own,
/// without the payer and the `rome_wallets`, sorted: the set whose recent prioritization
/// fees price the transaction. Rome's own accounts (balance PDAs, holders, storage and
/// state) are left out by owner, and its SOL wallets (the treasure PDAs, owned by the
/// system program) by derivation: every Rome transaction writes some of them, and they
/// differ between an estimate and a send, so they would only feed Rome's bids back to
/// itself. Owners come from the emulation's account data.
pub fn writable_keys(emu: &impl EmulationApi, payer: &Pubkey, program_id: &Pubkey, wallets: &HashSet<Pubkey>) -> Vec<Pubkey> {
    let mut keys: Vec<Pubkey> = emu
        .accounts_iter()
        .filter(|(pk, item)| {
            let a = item.account();
            a.writable() && !a.signer() && pk != payer && a.owner() != *program_id && !wallets.contains(pk)
        })
        .map(|(pk, _)| pk)
        .collect();
    keys.sort_unstable();
    keys
}

/// Recent prioritization fee samples (µlamports per CU) for the given accounts.
#[async_trait]
trait FeeSampler: Send + Sync {
    async fn samples(&self, keys: &[Pubkey]) -> Result<Vec<u64>, String>;
}

#[async_trait]
impl FeeSampler for AsyncAtomicRpcClient {
    async fn samples(&self, keys: &[Pubkey]) -> Result<Vec<u64>, String> {
        let fees = self.get_recent_prioritization_fees(keys).await.map_err(|e| rpc_error_category(&e))?;
        Ok(fees.iter().map(|f| f.prioritization_fee).collect())
    }
}

/// A bounded description of an RPC failure for logs: its kind and numeric code only. Never
/// the message or the request URL: an RPC URL can carry an API key in its query, and
/// `reqwest::Error` and RPC error messages can echo it.
fn rpc_error_category(e: &ClientError) -> String {
    match e.kind() {
        ClientErrorKind::Reqwest(r) => format!(
            "http error (timeout={}, connect={}, status={:?})",
            r.is_timeout(),
            r.is_connect(),
            r.status().map(|s| s.as_u16())
        ),
        ClientErrorKind::RpcError(RpcError::RpcResponseError { code, .. }) => format!("rpc response error (code={code})"),
        ClientErrorKind::RpcError(_) => "rpc error".to_string(),
        ClientErrorKind::Io(_) => "io error".to_string(),
        ClientErrorKind::SerdeJson(_) => "json error".to_string(),
        ClientErrorKind::TransactionError(_) => "transaction error".to_string(),
        _ => "other error".to_string(),
    }
}

const ACCOUNT_CACHE_MAX_ENTRIES: usize = 4_096;

/// Per-account price lookup: a TTL cache in front of one RPC call under a timeout.
struct AccountFees {
    cfg: PriFeeCfg,
    sampler: Arc<dyn FeeSampler>,
    /// sorted, de-duplicated account set -> (when, p90, bid), both in µlamports per CU
    cache: Mutex<HashMap<Vec<Pubkey>, (Instant, u64, u64)>>,
}

impl AccountFees {
    /// The bid in µlamports per CU for `writable`; `cluster` (µlamports per CU) when the
    /// switch is off (no log, no RPC), or when the lookup fails, times out or comes back empty.
    async fn price(&self, writable: &[Pubkey], cluster: u64) -> u64 {
        if !self.cfg.per_account {
            return cluster;
        }
        let mut key = writable.to_vec();
        key.sort_unstable();
        key.dedup();
        let ttl = Duration::from_millis(self.cfg.account_cache_ms);
        let hit = self.cache.lock().unwrap().get(&key).filter(|e| e.0.elapsed() < ttl).copied();
        let (source, p90, bid) = if let Some((_, p90, bid)) = hit {
            ("cache", Some(p90), bid)
        } else if key.is_empty() {
            ("cluster_fallback", None, cluster)
        } else {
            let timeout = Duration::from_millis(self.cfg.account_timeout_ms);
            match tokio::time::timeout(timeout, self.sampler.samples(&key)).await {
                Ok(Ok(samples)) if !samples.is_empty() => {
                    let p90 = percentile(samples.clone(), self.cfg.cu_price_percentile);
                    let bid = self.cfg.account_cu_price(samples);
                    let mut cache = self.cache.lock().unwrap();
                    cache.retain(|_, e| e.0.elapsed() < ttl);
                    if cache.len() < ACCOUNT_CACHE_MAX_ENTRIES {
                        cache.insert(key.clone(), (Instant::now(), p90, bid));
                    }
                    ("account", Some(p90), bid)
                }
                other => {
                    let reason = match &other {
                        Ok(Err(category)) => category.as_str(),
                        Ok(Ok(_)) => "empty reply",
                        Err(_) => "timeout",
                    };
                    tracing::warn!(reason, "per-account priority fee lookup unusable, using the cluster price");
                    ("cluster_fallback", None, cluster)
                }
            }
        };
        tracing::info!(source, accounts = key.len(), p90_microlamports_per_cu = ?p90, bid_microlamports_per_cu = bid, "priority fee lookup");
        bid
    }
}

pub struct RpcFeeMgr {
    cfg: PriFeeCfg,
    poll_interval: Duration,
    cu_price: Arc<AtomicU64>,
    cli: AsyncAtomicRpcClient,
    token: CancellationToken,
    accounts: AccountFees,
}

async fn poll_cu_price(cli: &AsyncAtomicRpcClient, cfg: &PriFeeCfg) -> ProgramResult<u64> {
    let fees = cli
        .get_recent_prioritization_fees(&[])
        .await
        .map_err(|e| crate::error::RomeEvmError::Custom(format!("getRecentPrioritizationFees: {}", rpc_error_category(&e))))?;

    let vec: Vec<u64> = fees.iter().map(|f| f.prioritization_fee).collect();

    Ok(cfg.cu_price(vec))
}

impl RpcFeeMgr {
    pub async fn new(
        cli: AsyncAtomicRpcClient,
        cfg: PriFeeCfg,
        poll_interval: Duration,
        token: CancellationToken,
    ) -> ProgramResult<Self> {

        let fallback = cfg.cap(cfg.min_microlamports);
        let fee = poll_cu_price(&cli, &cfg)
            .await
            .unwrap_or(fallback);

        let accounts = AccountFees {
            cfg,
            sampler: Arc::new(cli.clone()),
            cache: Mutex::new(HashMap::new()),
        };

        Ok(Self {
            cfg,
            poll_interval,
            cu_price: Arc::new(AtomicU64::new(fee)),
            cli,
            token,
            accounts,
        })
    }
}

#[async_trait]
impl PriorityFeeMgr for RpcFeeMgr {
    fn cu_price(&self) -> u64 {
        self.cu_price.load(Ordering::Relaxed)
    }

    async fn cu_price_for(&self, writable: &[Pubkey], cluster: u64) -> u64 {
        self.accounts.price(writable, cluster).await
    }

    fn per_account(&self) -> bool {
        self.cfg.per_account
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        let cfg = self.cfg;
        let poll_interval = self.poll_interval;
        let cu_price = self.cu_price.clone();
        let cli = self.cli.clone();
        let token = self.token.clone();
        let fallback = cfg.cap(cfg.min_microlamports);

        tokio::spawn(async  move {
            {
                let mut interval = tokio::time::interval(poll_interval);

                loop {
                    tokio::select! {
                        _ = token.cancelled() => {
                            tracing::info!("priority_fee_mgr shutdown");
                            break;
                        },
                        _ = interval.tick() => {
                                match poll_cu_price(&cli, &cfg).await {
                                    Ok(x) => cu_price.store(x, Ordering::Relaxed),
                                    Err(e) => {
                                        tracing::warn!(
                                            "priority-fee poll failed, keeping last cu_price: {}",
                                            rome_solana::redact::redact_urls_in(&format!("{e:?}"))
                                        );
                                        let _ = cu_price.compare_exchange(
                                            0, fallback, Ordering::Relaxed, Ordering::Relaxed,
                                        );
                                    }
                                }
                        }
                    }
                }

                Ok(())
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FakeSampler {
        calls: AtomicUsize,
        reply: Result<Vec<u64>, String>,
        delay: Duration,
    }

    #[async_trait]
    impl FeeSampler for FakeSampler {
        async fn samples(&self, _keys: &[Pubkey]) -> Result<Vec<u64>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.reply.clone()
        }
    }

    const CLUSTER: u64 = 3;

    fn fees(reply: Result<Vec<u64>, String>, delay_ms: u64, cfg: PriFeeCfg) -> (AccountFees, Arc<FakeSampler>) {
        let sampler = Arc::new(FakeSampler { calls: AtomicUsize::new(0), reply, delay: Duration::from_millis(delay_ms) });
        let fees = AccountFees { cfg, sampler: sampler.clone(), cache: Mutex::new(HashMap::new()) };
        (fees, sampler)
    }

    fn on(cache_ms: u64) -> PriFeeCfg {
        PriFeeCfg { per_account: true, account_cache_ms: cache_ms, account_timeout_ms: 200, ..PriFeeCfg::default() }
    }

    fn keys(n: usize) -> Vec<Pubkey> {
        (0..n).map(|_| Pubkey::new_unique()).collect()
    }

    fn calls(s: &FakeSampler) -> usize {
        s.calls.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn bids_the_p90_of_the_account_samples() {
        let samples: Vec<u64> = (1..=10).map(|i| i * 100).collect();
        let (f, s) = fees(Ok(samples), 0, on(60_000));
        assert_eq!(f.price(&keys(2), CLUSTER).await, 900);
        assert_eq!(calls(&s), 1);
    }

    #[tokio::test]
    async fn a_mostly_zero_window_bids_the_floor_and_the_cap_applies() {
        let mut quiet = vec![0; 9];
        quiet.push(9_000);
        let (f, _) = fees(Ok(quiet), 0, PriFeeCfg { min_microlamports: 5, ..on(60_000) });
        assert_eq!(f.price(&keys(1), CLUSTER).await, 5);
        let (f, _) = fees(Ok(vec![900_000; 10]), 0, PriFeeCfg { max_microlamports: 200_000, ..on(60_000) });
        assert_eq!(f.price(&keys(1), CLUSTER).await, 200_000);
    }

    #[tokio::test]
    async fn a_hit_inside_the_ttl_makes_no_call_and_ignores_account_order() {
        let (f, s) = fees(Ok(vec![40, 40]), 0, on(60_000));
        let set = keys(3);
        let mut reversed = set.clone();
        reversed.reverse();
        reversed.push(set[0]);
        assert_eq!(f.price(&set, CLUSTER).await, 40);
        assert_eq!(f.price(&reversed, CLUSTER).await, 40);
        assert_eq!(calls(&s), 1, "same set in another order, with a duplicate, is one cache key");
    }

    #[tokio::test]
    async fn a_miss_after_the_ttl_calls_again() {
        let (f, s) = fees(Ok(vec![40, 40]), 0, on(1));
        let set = keys(2);
        f.price(&set, CLUSTER).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        f.price(&set, CLUSTER).await;
        assert_eq!(calls(&s), 2);
        f.price(&keys(2), CLUSTER).await;
        assert_eq!(calls(&s), 3, "another account set is a miss");
    }

    #[tokio::test]
    async fn expired_entries_are_swept_on_insert() {
        let (f, _) = fees(Ok(vec![40]), 0, on(1));
        for _ in 0..5 {
            f.price(&keys(1), CLUSTER).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(f.cache.lock().unwrap().len() <= 2, "old entries must not pile up");
    }

    #[tokio::test]
    async fn falls_back_to_the_cluster_price_on_error_empty_reply_and_timeout() {
        for (reply, delay_ms) in [(Err("boom".to_string()), 0), (Ok(vec![]), 0), (Ok(vec![999]), 1_000)] {
            let cfg = PriFeeCfg { account_timeout_ms: 20, ..on(60_000) };
            let (f, s) = fees(reply, delay_ms, cfg);
            assert_eq!(f.price(&keys(2), CLUSTER).await, CLUSTER);
            assert_eq!(calls(&s), 1);
            assert!(f.cache.lock().unwrap().is_empty(), "a fallback is not cached");
        }
    }

    #[tokio::test]
    async fn with_per_account_off_no_call_is_made() {
        let (f, s) = fees(Ok(vec![40]), 0, PriFeeCfg { per_account: false, ..on(60_000) });
        assert_eq!(f.price(&keys(2), CLUSTER).await, CLUSTER);
        assert_eq!(calls(&s), 0);
    }

    #[cfg(feature = "emulator-inproc")]
    fn empty_emulation() -> crate::Emulation {
        use std::collections::{BTreeMap, HashMap};
        crate::Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls: 0,
            flow: emulator::Flow::Unknown,
        }
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn writable_keys_drops_signers_the_payer_and_sorts() {
        use crate::ItemInput;

        let mut emu = empty_emulation();
        let owner = solana_sdk_ids::system_program::ID;
        let rome = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let (signer, read_only) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut written = keys(3);
        emu.insert_account(payer, ItemInput::new(owner).with_writable(true));
        emu.insert_account(signer, ItemInput::new(owner).with_writable(true).with_signer(true));
        emu.insert_account(read_only, ItemInput::new(owner));
        for k in &written {
            emu.insert_account(*k, ItemInput::new(owner).with_writable(true));
        }
        let got = writable_keys(&emu, &payer, &rome, &HashSet::new());
        assert_eq!(got.len(), 3);
        assert!(got.windows(2).all(|w| w[0] < w[1]), "sorted");
        written.sort_unstable();
        assert!(written.iter().all(|k| got.contains(k)));
        assert!(!got.contains(&payer) && !got.contains(&signer) && !got.contains(&read_only));
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn writable_keys_leaves_out_accounts_the_rome_program_owns() {
        use crate::ItemInput;

        let mut emu = empty_emulation();
        let rome = Pubkey::new_unique();
        let (payer, pool, rome_owned) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        emu.insert_account(pool, ItemInput::new(solana_sdk_ids::system_program::ID).with_writable(true));
        emu.insert_account(rome_owned, ItemInput::new(rome).with_writable(true));
        assert_eq!(writable_keys(&emu, &payer, &rome, &HashSet::new()), vec![pool]);
    }

    /// The estimate and the send write different Rome accounts (the fee recipient's balance
    /// PDA, Rome-owned, and a treasure PDA picked by the signed bytes, a system-owned
    /// wallet), but must look up the same key.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn estimate_and_send_produce_the_same_key() {
        use crate::ItemInput;

        let rome = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let wallets = rome_wallets(&rome, 1);
        let pda = Pda::new_(&rome, 1);
        let (pool, mint) = (Pubkey::new_unique(), Pubkey::new_unique());
        let external = solana_sdk_ids::system_program::ID;
        let build = |treasure: Pubkey| {
            let mut emu = empty_emulation();
            emu.insert_account(pool, ItemInput::new(external).with_writable(true));
            emu.insert_account(mint, ItemInput::new(external).with_writable(true));
            emu.insert_account(treasure, ItemInput::new(external).with_lamports(1_000_000).with_writable(true));
            emu.insert_account(Pubkey::new_unique(), ItemInput::new(rome).with_writable(true));
            writable_keys(&emu, &payer, &rome, &wallets)
        };
        let (a, b) = (pda.treasure_wallet(3).0, pda.treasure_wallet(41).0);
        assert_ne!(a, b);
        let (estimate, send) = (build(a), build(b));
        let mut external_only = vec![pool, mint];
        external_only.sort_unstable();
        assert_eq!(estimate, send);
        assert_eq!(estimate, external_only);
    }

    /// The derived wallet set: 64 treasure wallets (indexes 0 to 63) and the sol wallet.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn rome_wallets_holds_every_treasure_wallet_and_the_sol_wallet() {
        let rome = Pubkey::new_unique();
        let pda = Pda::new_(&rome, 1);
        let wallets = rome_wallets(&rome, 1);
        assert_eq!(wallets.len(), 65);
        assert!(wallets.contains(&pda.treasure_wallet(0).0));
        assert!(wallets.contains(&pda.treasure_wallet(63).0));
        assert!(wallets.contains(&pda.sol_wallet().0));
    }

    /// A plain EVM transfer writes only the payer, the fee recipient's balance PDA and a
    /// treasure PDA: the key is empty, so the price is the cluster price and nothing is sampled.
    #[cfg(feature = "emulator-inproc")]
    #[tokio::test]
    async fn a_plain_transfer_has_an_empty_key_and_uses_the_cluster_price() {
        use crate::ItemInput;

        let rome = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let mut emu = empty_emulation();
        let treasure = Pda::new_(&rome, 1).treasure_wallet(7).0;
        emu.insert_account(payer, ItemInput::new(solana_sdk_ids::system_program::ID).with_writable(true));
        emu.insert_account(treasure, ItemInput::new(solana_sdk_ids::system_program::ID).with_lamports(1).with_writable(true));
        emu.insert_account(Pubkey::new_unique(), ItemInput::new(rome).with_writable(true));
        let key = writable_keys(&emu, &payer, &rome, &rome_wallets(&rome, 1));
        assert!(key.is_empty());
        let (f, s) = fees(Ok(vec![40]), 0, on(60_000));
        assert_eq!(f.price(&key, CLUSTER).await, CLUSTER);
        assert_eq!(calls(&s), 0);
    }

    /// A URL that carries the key in its query, built at run time.
    fn api_key_url(scheme: &str, host: &str, key: &str) -> String {
        format!("{scheme}://{host}/?api-key={key}")
    }

    /// Logs carry a bounded category and a numeric code, never the error's own text, which
    /// can echo the request URL and its credential. The host and token are synthetic.
    #[test]
    fn rpc_error_category_never_carries_the_message_or_url() {
        let secret = api_key_url("https", "rpc.invalid.example", "FAKE-KEY");
        let kinds = [
            ClientErrorKind::Custom(secret.clone()),
            ClientErrorKind::Io(std::io::Error::other(secret.clone())),
            ClientErrorKind::RpcError(RpcError::RpcResponseError {
                code: -32005,
                message: secret.clone(),
                data: solana_client::rpc_request::RpcResponseErrorData::Empty,
            }),
            ClientErrorKind::RpcError(RpcError::RpcRequestError(secret.clone())),
            ClientErrorKind::RpcError(RpcError::ParseError(secret.clone())),
            ClientErrorKind::RpcError(RpcError::ForUser(secret.clone())),
        ];
        for kind in kinds {
            let error = ClientError { request: None, kind: Box::new(kind) };
            let category = rpc_error_category(&error);
            assert!(!category.contains("FAKE-KEY") && !category.contains("invalid.example"), "leaked: {category}");
            assert!(category.len() < 64, "bounded: {category}");
        }
        let coded = ClientError {
            request: None,
            kind: Box::new(ClientErrorKind::RpcError(RpcError::RpcResponseError {
                code: -32005,
                message: secret.clone(),
                data: solana_client::rpc_request::RpcResponseErrorData::Empty,
            })),
        };
        assert_eq!(rpc_error_category(&coded), "rpc response error (code=-32005)");
    }

    #[test]
    fn a_manager_without_per_account_pricing_says_so() {
        struct Plain;
        #[async_trait]
        impl PriorityFeeMgr for Plain {
            fn cu_price(&self) -> u64 {
                1
            }
            fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
                unreachable!("not polled in this test")
            }
        }
        assert!(!Plain.per_account());
    }
}
