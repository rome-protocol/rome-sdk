use {
    crate::indexer::solana_client::LoadedBlocks,
    crate::{
        error::RomeEvmError::Custom,
        indexer::{
            solana_client::{GetConfirmedSignaturesForAddress2ConfigClone, SolanaClient},
            ProgramResult,
        },
    },
    rome_solana::solana_rpc_client::SolanaRpcClient,
    solana_client::{
        client_error::{ClientError, ClientErrorKind, Result as ClientResult},
        nonblocking::rpc_client::RpcClient,
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcTransactionConfig},
        rpc_request::RpcError,
        rpc_response::RpcConfirmedTransactionStatusWithSignature,
    },
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    solana_sdk::{clock::Slot, pubkey::Pubkey, signature::Signature},
    solana_transaction_status::{
        EncodedConfirmedTransactionWithStatusMeta, EncodedTransactionWithStatusMeta,
        TransactionDetails, UiConfirmedBlock, UiTransactionEncoding,
    },
    std::{
        collections::BTreeMap,
        future::Future,
        iter,
        str::FromStr,
        sync::{atomic::AtomicU64, Arc},
        time::{Duration, Instant},
    },
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

const JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE: i64 = -32004;
const JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY: i64 = -32005;
const JSON_RPC_SERVER_ERROR_SLOT_SKIPPED: i64 = -32007;
const JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED: i64 = -32009;
const JSON_RPC_SERVER_ERROR_TRANSACTION_HISTORY_NOT_AVAILABLE: i64 = -32011;
pub const JSON_RPC_SERVER_ERROR_BLOCK_STATUS_NOT_AVAILABLE_YET: i64 = -32014;
const JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_UNREACHABLE: i64 = -32019;

async fn plex<'a, T, F, Fut>(clients: &'a Vec<Arc<dyn SolanaRpcClient>>, op: F) -> ClientResult<T>
where
    F: Fn(&'a dyn SolanaRpcClient) -> Fut + Clone,
    Fut: Future<Output = ClientResult<T>>,
{
    let mut last_err = None;
    for client in clients {
        match op(client.as_ref()).await {
            Ok(res) => return Ok(res),
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap())
}

enum PlexResult<T> {
    Ok(Option<T>),
    MaybeRetry(String),
    ForceRetry(String),
    /// The node knows the slot but has no block for it yet (-32004). Transient by
    /// construction: it resolves into a block or into "skipped" within seconds.
    NotYetAvailable(String),
}

fn process_plex_result<T>(result: ClientResult<T>) -> PlexResult<T> {
    match result {
        Ok(val) => PlexResult::Ok(Some(val)),
        Err(ClientError { kind, .. }) => match *kind {
            ClientErrorKind::Reqwest(error) => {
                PlexResult::ForceRetry(format!("Reqwest error: {:?}", error))
            }
            ClientErrorKind::SerdeJson(err) => {
                PlexResult::ForceRetry(format!("SerdeJson error: {:?}", err))
            }
            ClientErrorKind::RpcError(err) => match err {
                RpcError::RpcResponseError { code, message, .. } => match code {
                    JSON_RPC_SERVER_ERROR_TRANSACTION_HISTORY_NOT_AVAILABLE => {
                        panic!("{:?}", message)
                    }

                    JSON_RPC_SERVER_ERROR_SLOT_SKIPPED
                    | JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED => {
                        tracing::info!(message);
                        PlexResult::Ok(None)
                    }

                    JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE => {
                        PlexResult::NotYetAvailable(message)
                    }

                    JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY
                    | JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_UNREACHABLE
                    | JSON_RPC_SERVER_ERROR_BLOCK_STATUS_NOT_AVAILABLE_YET => {
                        PlexResult::ForceRetry(message)
                    }

                    _ => PlexResult::MaybeRetry(message),
                },
                _ => PlexResult::Ok(None),
            },
            err => PlexResult::MaybeRetry(format!("{:?}", err)),
        },
    }
}

async fn plex_with_retries<'a, T, F, Fut>(
    providers: &'a Vec<Arc<dyn SolanaRpcClient>>,
    op_name: &str,
    num_retries: usize,
    retry_delay: Duration,
    op: F,
) -> ProgramResult<Option<T>>
where
    F: Fn(&'a dyn SolanaRpcClient) -> Fut + Clone,
    Fut: Future<Output = ClientResult<T>>,
{
    let mut retries_remaining = num_retries;

    if !providers.is_empty() {
        loop {
            let err = match process_plex_result(plex(providers, op.clone()).await) {
                PlexResult::Ok(res) => return Ok(res),
                PlexResult::MaybeRetry(err) => err,
                PlexResult::ForceRetry(err) => err,
                PlexResult::NotYetAvailable(err) => err,
            };

            tracing::debug!("Failed to run operation {:?}: {:?}", op_name, err);

            if retries_remaining > 0 {
                retries_remaining -= 1;
                tracing::debug!(
                    "plex_with_retries({:?}) will retry after {:?}",
                    op_name,
                    retry_delay
                );
                tokio::time::sleep(retry_delay).await;
                continue;
            } else {
                break Err(Custom(format!(
                    "Retries exhausted to execute request {:?}: {:?}",
                    op_name, err
                )));
            }
        }
    } else {
        Err(Custom(format!(
            "No providers to execute request {:?}",
            op_name
        )))
    }
}

async fn get_transaction_with_config(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    signature: Signature,
    config: RpcTransactionConfig,
    num_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<Option<EncodedConfirmedTransactionWithStatusMeta>> {
    plex_with_retries(
        providers,
        "get_transaction_with_config",
        num_retries,
        retry_delay,
        |client| async move { client.get_transaction_with_config(&signature, config).await },
    )
    .await
}

/// getTransaction config for every indexer per-signature fetch. Mirrors
/// `indexer_block_config` — same `max_supported_transaction_version` bump so a
/// v1 tx doesn't get RPC-rejected here either.
pub(crate) fn indexer_tx_config(commitment: CommitmentLevel) -> RpcTransactionConfig {
    RpcTransactionConfig {
        // Base64, not Base58: agave >= 4.3 rejects base58 outright when
        // max_supported_transaction_version >= 1. EncodedTransaction::decode()
        // handles either binary encoding, so this is transparent downstream.
        encoding: Some(UiTransactionEncoding::Base64),
        commitment: Some(CommitmentConfig { commitment }),
        max_supported_transaction_version: Some(1),
    }
}

#[tracing::instrument(skip(providers))]
async fn load_transaction(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    program_id: &Pubkey,
    signature: Signature,
    commitment: CommitmentLevel,
    tx_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<Option<EncodedConfirmedTransactionWithStatusMeta>> {
    if let Some(tx) = get_transaction_with_config(
        providers,
        signature,
        indexer_tx_config(commitment),
        tx_retries,
        retry_delay,
    )
    .await?
    {
        if let Some(vt) = tx.transaction.transaction.decode() {
            let accounts = vt.message.static_account_keys();
            for instruction in vt.message.instructions() {
                if accounts[instruction.program_id_index as usize] == *program_id {
                    return Ok(Some(tx));
                }
            }
        }
    }

    Ok(None)
}

async fn load_transactions(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    commitment: CommitmentLevel,
    program_id: &Pubkey,
    signatures: Vec<Signature>,
    tx_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<Option<Vec<EncodedTransactionWithStatusMeta>>> {
    let futures = signatures.into_iter().map(|signature| {
        load_transaction(
            providers,
            program_id,
            signature,
            commitment,
            tx_retries,
            retry_delay,
        )
    });

    let txs = futures_util::future::join_all(futures)
        .await
        .into_iter()
        .collect::<ProgramResult<Vec<Option<EncodedConfirmedTransactionWithStatusMeta>>>>()?
        .into_iter()
        .flatten()
        .map(|tx| tx.transaction)
        .collect::<Vec<_>>();

    if txs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(txs))
    }
}

async fn get_signatures_for_address_with_config(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    program_id: &Pubkey,
    config: GetConfirmedSignaturesForAddress2ConfigClone,
    num_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<Option<Vec<RpcConfirmedTransactionStatusWithSignature>>> {
    plex_with_retries(
        providers,
        "get_signatures_for_address_with_config",
        num_retries,
        retry_delay,
        |client| async move {
            // Doing all this copy-paste just because the default solana implementation does not support Clone trait
            client
                .get_signatures_for_address_with_config(
                    program_id,
                    GetConfirmedSignaturesForAddress2Config {
                        before: config.before,
                        until: config.until,
                        limit: config.limit,
                        commitment: config.commitment,
                    },
                )
                .await
        },
    )
    .await
}

async fn load_block_transactions(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    program_id: &Pubkey,
    mut block: UiConfirmedBlock,
    commitment: CommitmentLevel,
    tx_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<UiConfirmedBlock> {
    let before = block
        .signatures
        .as_ref()
        .map(|sigs| sigs.last())
        .and_then(|sig| sig.and_then(|sig| Signature::from_str(sig).ok()));

    let until = block
        .signatures
        .as_ref()
        .map(|sigs| sigs.first())
        .and_then(|sig| sig.and_then(|sig| Signature::from_str(sig).ok()));

    // not needed anymore
    block.signatures = None;

    if let (Some(before), Some(until)) = (before, until) {
        let tx_signatures = iter::once(before)
            .chain(
                get_signatures_for_address_with_config(
                    providers,
                    program_id,
                    GetConfirmedSignaturesForAddress2ConfigClone {
                        commitment: Some(CommitmentConfig { commitment }),
                        before: Some(before),
                        until: Some(until),
                        limit: None,
                    },
                    tx_retries,
                    retry_delay,
                )
                .await?
                .ok_or_else(|| Custom("Failed to get signatures for address".to_string()))?
                .into_iter()
                .filter_map(|status_with_signature| {
                    Signature::from_str(&status_with_signature.signature).ok()
                }),
            )
            .chain(iter::once(until))
            .rev()
            .collect();

        block.transactions = load_transactions(
            providers,
            commitment,
            program_id,
            tx_signatures,
            tx_retries,
            retry_delay,
        )
        .await?;
    }

    Ok(block)
}

/// Outcome of a head-mode block fetch: the block, an authoritative skip, or a slot the
/// RPC has not served yet.
enum HeadFetch<T> {
    Ready(Option<T>),
    NotYetAvailable,
}

/// `plex_with_retries` for the loader's head window: every error keeps the retry loop,
/// except "block not available", which is returned to the caller immediately so a slot
/// that has not landed does not stall the slots that have.
async fn plex_head<'a, T, F, Fut>(
    providers: &'a Vec<Arc<dyn SolanaRpcClient>>,
    op_name: &str,
    num_retries: usize,
    retry_delay: Duration,
    op: F,
) -> ProgramResult<HeadFetch<T>>
where
    F: Fn(&'a dyn SolanaRpcClient) -> Fut + Clone,
    Fut: Future<Output = ClientResult<T>>,
{
    let mut retries_remaining = num_retries;

    if providers.is_empty() {
        return Err(Custom(format!(
            "No providers to execute request {:?}",
            op_name
        )));
    }

    loop {
        let err = match process_plex_result(plex(providers, op.clone()).await) {
            PlexResult::Ok(res) => return Ok(HeadFetch::Ready(res)),
            PlexResult::NotYetAvailable(_) => return Ok(HeadFetch::NotYetAvailable),
            PlexResult::MaybeRetry(err) => err,
            PlexResult::ForceRetry(err) => err,
        };

        tracing::debug!("Failed to run operation {:?}: {:?}", op_name, err);

        if retries_remaining > 0 {
            retries_remaining -= 1;
            tokio::time::sleep(retry_delay).await;
        } else {
            break Err(Custom(format!(
                "Retries exhausted to execute request {:?}: {:?}",
                op_name, err
            )));
        }
    }
}

/// `load_block` for the head window, see `plex_head`.
async fn load_block_head(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    commitment: CommitmentLevel,
    program_id: &Pubkey,
    slot_number: Slot,
    block_retries: usize,
    tx_retries: usize,
    retry_int: Duration,
) -> ProgramResult<HeadFetch<Arc<UiConfirmedBlock>>> {
    let config = indexer_block_config(Some(TransactionDetails::Signatures), commitment);
    match plex_head(
        providers,
        "get_block_with_config",
        block_retries,
        retry_int,
        |client| async move { client.get_block_with_config(slot_number, config).await },
    )
    .await?
    {
        HeadFetch::NotYetAvailable => Ok(HeadFetch::NotYetAvailable),
        HeadFetch::Ready(None) => Ok(HeadFetch::Ready(None)),
        HeadFetch::Ready(Some(block)) => Ok(HeadFetch::Ready(Some(Arc::new(
            load_block_transactions(
                providers,
                program_id,
                block,
                commitment,
                tx_retries,
                retry_int,
            )
            .await?,
        )))),
    }
}

/// Fetches a sorted window of slots concurrently and returns the landed prefix: blocks
/// stop before the first slot the RPC has not made available yet (see `plex_head`), so
/// storing the result never creates a gap. Skipped slots are absent; any other fetch
/// failure below that point is an error, as before.
async fn load_blocks_with(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    slots: Vec<Slot>,
    commitment: CommitmentLevel,
    program_id: &Pubkey,
    block_retries: usize,
    tx_retries: usize,
    retry_int: Duration,
) -> ProgramResult<LoadedBlocks> {
    debug_assert!(slots.windows(2).all(|w| w[0] < w[1]));

    let futures = slots.iter().map(|slot_number| {
        load_block_head(
            providers,
            commitment,
            program_id,
            *slot_number,
            block_retries,
            tx_retries,
            retry_int,
        )
    });

    let mut results = BTreeMap::new();
    let mut failed = Vec::new();
    let mut not_yet_available_from = None;
    // Slots the RPC has not served yet. Whether such a slot is late or skipped is decided
    // by the next block that did load: its `parent_slot` names the last slot the cluster
    // produced before it. Every pending slot above that parent was skipped and needs no
    // waiting; a pending slot at or below it is a real block still in flight, and nothing
    // past it can be stored without breaking the parent chain.
    let mut pending: Vec<Slot> = Vec::new();
    for (slot, result) in slots
        .iter()
        .zip(futures_util::future::join_all(futures).await.into_iter())
    {
        match result {
            Ok(HeadFetch::NotYetAvailable) => pending.push(*slot),
            Ok(HeadFetch::Ready(Some(block))) => {
                if let Some(first_pending) = pending.first().copied() {
                    if first_pending <= block.parent_slot {
                        not_yet_available_from = Some(first_pending);
                        break;
                    }
                    pending.clear();
                }
                results.insert(*slot, block);
            }
            Ok(HeadFetch::Ready(None)) => {}
            Err(err) => {
                tracing::info!("Failed to load block on slot {:?}: {:?}", slot, err);
                failed.push(*slot);
            }
        }
    }
    if not_yet_available_from.is_none() {
        not_yet_available_from = pending.first().copied();
    }

    if !failed.is_empty() {
        Err(Custom(format!(
            "Failed to load blocks on slots {:?}",
            failed
        )))
    } else {
        Ok(LoadedBlocks { blocks: results, not_yet_available_from })
    }
}

async fn get_block_with_config(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    slot: Slot,
    config: RpcBlockConfig,
    num_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<Option<UiConfirmedBlock>> {
    plex_with_retries(
        providers,
        "get_block_with_config",
        num_retries,
        retry_delay,
        |client| async move { client.get_block_with_config(slot, config).await },
    )
    .await
}

/// getBlock config for every indexer fetch path. Excluding rewards is
/// load-bearing, not an optimization: the indexer never reads rewards, and
/// reward entries can carry variants newer than the pinned
/// solana-transaction-status knows (Agave 4.2.0-rc.1 introduced
/// `DeactivatedStake`) — leaving `rewards` at the server default (included)
/// makes the whole getBlock response undeserializable and wedges the indexer
/// at that slot permanently.
pub(crate) fn indexer_block_config(
    transaction_details: Option<TransactionDetails>,
    commitment: CommitmentLevel,
) -> RpcBlockConfig {
    RpcBlockConfig {
        // Base64, not Base58 — see indexer_tx_config.
        encoding: Some(UiTransactionEncoding::Base64),
        transaction_details,
        rewards: Some(false),
        commitment: Some(CommitmentConfig { commitment }),
        max_supported_transaction_version: Some(1),
    }
}

async fn load_block(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    commitment: CommitmentLevel,
    program_id: &Pubkey,
    slot_number: Slot,
    block_retries: usize,
    tx_retries: usize,
    retry_int: Duration,
) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
    Ok(
        if let Some(block) = get_block_with_config(
            providers,
            slot_number,
            indexer_block_config(Some(TransactionDetails::Signatures), commitment),
            block_retries,
            retry_int,
        )
        .await?
        {
            Some(Arc::new(
                load_block_transactions(
                    providers,
                    program_id,
                    block,
                    commitment,
                    tx_retries,
                    retry_int,
                )
                .await?,
            ))
        } else {
            None
        },
    )
}

#[derive(Clone)]
pub struct SolanaProvider {
    pub client: Arc<dyn SolanaRpcClient>,
    first_available_slot: Arc<AtomicU64>,
}

impl SolanaProvider {
    const CHECK_INTERVAL_SEC: u64 = 15;

    pub fn new(url: String, timeout: Option<Duration>) -> Self {
        let client = Arc::new(if let Some(timeout) = timeout {
            RpcClient::new_with_timeout(url, timeout)
        } else {
            RpcClient::new(url)
        });

        Self {
            client,
            first_available_slot: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }

    pub fn new_with_client(client: Arc<dyn SolanaRpcClient>) -> Self {
        Self {
            client,
            first_available_slot: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }

    pub fn start(&self, cancellation_token: CancellationToken) -> JoinHandle<()> {
        let client = self.client.clone();
        let first_available_slot = self.first_available_slot.clone();
        let check_int = Duration::from_secs(Self::CHECK_INTERVAL_SEC);
        tokio::spawn(async move {
            // Track whether we've ever observed the provider as online so we
            // can also surface initial-poll failures. Both transition checks
            // below (`swap == u64::MAX` for online and `swap != u64::MAX` for
            // offline) suppress logging on the first failure when the slot
            // starts at `u64::MAX`, which makes a chronically failing initial
            // probe invisible — the only outward symptom is a downstream
            // "No providers for slot N" error that has no apparent cause.
            let mut ever_online = false;
            while !cancellation_token.is_cancelled() {
                match client.get_first_available_block().await {
                    Ok(new_first_available) => {
                        if first_available_slot
                            .swap(new_first_available, std::sync::atomic::Ordering::Relaxed)
                            == u64::MAX
                        {
                            tracing::info!("Provider is online {}", redact_url(&client.url()));
                        }
                        ever_online = true;
                    }
                    Err(err) => {
                        let prev = first_available_slot
                            .swap(u64::MAX, std::sync::atomic::Ordering::Relaxed);
                        if prev != u64::MAX {
                            tracing::warn!(
                                "Provider is offline {}: {}",
                                redact_url(&client.url()),
                                redact_urls_in(&err.to_string()),
                            );
                        } else if !ever_online {
                            tracing::warn!(
                                "Provider initial probe failed {}: {}",
                                redact_url(&client.url()),
                                redact_urls_in(&err.to_string()),
                            );
                        }
                    }
                }

                tokio::time::sleep(check_int).await;
            }

            tracing::info!("Provider is exiting {}", redact_url(&client.url()));
        })
    }

    pub fn contains_slot(&self, slot_number: Slot) -> bool {
        slot_number
            >= self
                .first_available_slot
                .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl From<Arc<dyn SolanaRpcClient>> for SolanaProvider {
    fn from(value: Arc<dyn SolanaRpcClient>) -> Self {
        Self::new_with_client(value)
    }
}

/// Strip query string and userinfo from a single URL so provider API keys
/// don't end up in logs. Falls back to the input on parse failure.
fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            u.set_query(None);
            // url::Url returns Err(()) when the scheme cannot carry userinfo;
            // there's nothing to scrub in that case, so ignore.
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

/// Redact URLs embedded inside a free-form string (typically a formatted
/// `reqwest::Error`, whose `Display` impl interpolates the failing URL).
fn redact_urls_in(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("http") {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        if !(tail.starts_with("http://") || tail.starts_with("https://")) {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
            continue;
        }
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | '"' | '\'' | '<' | '>'))
            .unwrap_or(tail.len());
        out.push_str(&redact_url(&tail[..end]));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod block_config_tests {
    use super::*;

    /// The indexer must EXPLICITLY exclude rewards on every getBlock. Reward
    /// entries can carry variants newer than the pinned
    /// solana-transaction-status knows (`DeactivatedStake`, Agave 4.2.0-rc.1,
    /// 2026-08-06) — with rewards included, the whole response fails to
    /// deserialize and the indexer wedges at that slot.
    #[test]
    fn indexer_block_config_never_requests_rewards() {
        for details in [Some(TransactionDetails::Signatures), None] {
            let cfg = indexer_block_config(details, CommitmentLevel::Confirmed);
            assert_eq!(
                cfg.rewards,
                Some(false),
                "rewards must be explicitly excluded (server default is included)"
            );
        }
    }

    /// Stage 1 of the Solana v1-tx migration (read-halt): getBlock must not
    /// hard-error when the block contains a v1 transaction. Raising the accepted
    /// version is monotone-safe on current pins — a v1 tx the pinned solana-sdk
    /// cannot decode is skipped WITH A WARN by the block parser (see
    /// block_parser::parse_block_transactions), never turned into an RPC error
    /// that halts indexing at that slot.
    #[test]
    fn test_indexer_block_config_supports_v1() {
        for details in [Some(TransactionDetails::Signatures), None] {
            let cfg = indexer_block_config(details, CommitmentLevel::Confirmed);
            assert_eq!(
                cfg.max_supported_transaction_version,
                Some(1),
                "getBlock must accept v1 txs — Some(0) makes the RPC error on any \
                 block containing one, halting the indexer"
            );
        }
    }

    /// Stage 1 (authorized addition to the plan): `indexer_tx_config` — the
    /// getTransaction counterpart to `indexer_block_config` — must accept v1
    /// txs too, or per-signature fetches (`load_transaction`) halt on the same
    /// class of tx that the getBlock fix already tolerates.
    #[test]
    fn test_indexer_tx_config_supports_v1() {
        let cfg = indexer_tx_config(CommitmentLevel::Confirmed);
        assert_eq!(
            cfg.max_supported_transaction_version,
            Some(1),
            "getTransaction must accept v1 txs — Some(0) makes the RPC error on \
             any v1 tx fetch"
        );
    }

    /// The v1 bump above is only half the contract. agave >= 4.3 REJECTS base58
    /// whenever `maxSupportedTransactionVersion >= 1`:
    ///   -32602 "base58 encoding is not supported with maxSupportedTransactionVersion >= 1"
    /// so the encoding and the version must be chosen together. Shipping the
    /// pair stalled several devnet chains once the
    /// primary RPC reached 4.3.0-rc.1 — the chains kept running until then only
    /// because one emergency provider was still on an older agave, which is host
    /// redundancy without version redundancy.
    #[test]
    fn indexer_block_config_encoding_is_v1_compatible() {
        for details in [Some(TransactionDetails::Signatures), None] {
            let cfg = indexer_block_config(details, CommitmentLevel::Confirmed);
            assert_eq!(
                cfg.max_supported_transaction_version,
                Some(1),
                "this guard is vacuous unless the v1 bump is still in place"
            );
            assert_ne!(
                cfg.encoding,
                Some(UiTransactionEncoding::Base58),
                "agave >= 4.3 rejects base58 when maxSupportedTransactionVersion >= 1"
            );
        }
    }

    /// getTransaction counterpart — same incompatibility, same fix.
    #[test]
    fn indexer_tx_config_encoding_is_v1_compatible() {
        let cfg = indexer_tx_config(CommitmentLevel::Confirmed);
        assert_eq!(
            cfg.max_supported_transaction_version,
            Some(1),
            "this guard is vacuous unless the v1 bump is still in place"
        );
        assert_ne!(
            cfg.encoding,
            Some(UiTransactionEncoding::Base58),
            "agave >= 4.3 rejects base58 when maxSupportedTransactionVersion >= 1"
        );
    }

    /// Pin-drift canary for the `DeactivatedStake` reward variant. On
    /// solana-transaction-status 3.1.5 this variant failed to parse — the
    /// original motivation for excluding rewards in `indexer_block_config`.
    /// The 4.2.1 refloor's `Reward` type now parses it successfully (this
    /// test used to assert the opposite and went RED on the bump).
    ///
    /// The `rewards: Some(false)` exclusion in `indexer_block_config` stays
    /// regardless of this result: per its doc comment, it guards against ANY
    /// reward variant newer than the pinned solana-transaction-status knows
    /// (the indexer has no use for rewards either way), not specifically
    /// `DeactivatedStake`. This test only tracks whether *this* variant
    /// parses, so a future pin downgrade that reintroduces the parse failure
    /// is caught here rather than surfacing as a silent indexer wedge.
    #[test]
    fn deactivated_stake_reward_parses_on_current_pins() {
        let json = r#"{"pubkey":"11111111111111111111111111111111","lamports":-42,"postBalance":0,"rewardType":"DeactivatedStake","commission":null}"#;
        assert!(
            serde_json::from_str::<solana_transaction_status::Reward>(json).is_ok(),
            "current pins unexpectedly fail to parse DeactivatedStake — if \
             this regresses, the rewards exclusion in indexer_block_config \
             becomes load-bearing for this variant too (it already is for \
             unknown future variants)"
        );
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[test]
    fn redact_url_drops_query() {
        let s = "https://devnet.helius-rpc.com/?api-key=00000000-0000-0000-0000-000000000000";
        let r = redact_url(s);
        assert!(!r.contains("api-key"));
        assert!(!r.contains("00000000-0000"));
        assert!(r.starts_with("https://devnet.helius-rpc.com/"));
    }

    #[test]
    fn redact_url_drops_userinfo() {
        let r = redact_url("https://user:secret@example.com/path");
        assert!(!r.contains("secret"));
        assert!(!r.contains("user:"));
        assert!(r.contains("example.com/path"));
    }

    #[test]
    fn redact_url_passthrough_on_parse_failure() {
        // Not a parseable URL — return as-is rather than dropping context.
        assert_eq!(redact_url("not a url"), "not a url");
    }

    #[test]
    fn redact_url_preserves_path() {
        let r = redact_url("https://api.example.com/v1/foo?token=abc");
        assert_eq!(r, "https://api.example.com/v1/foo");
    }

    #[test]
    fn redact_urls_in_strips_embedded_urls() {
        // Mirrors a real reqwest::Error display from a 429 against Helius.
        let msg = "HTTP status client error (429 Too Many Requests) for url \
                   (https://devnet.helius-rpc.com/?api-key=00000000-0000-0000-0000-000000000000)";
        let r = redact_urls_in(msg);
        assert!(!r.contains("api-key"), "got: {r}");
        assert!(!r.contains("00000000-0000"), "got: {r}");
        assert!(r.contains("Too Many Requests"));
        assert!(r.contains("https://devnet.helius-rpc.com/"));
    }

    #[test]
    fn redact_urls_in_handles_multiple_urls() {
        let msg = "primary https://a.com/?k=1 failed, falling back to https://b.com/?k=2";
        let r = redact_urls_in(msg);
        assert!(!r.contains("k=1"));
        assert!(!r.contains("k=2"));
        assert!(r.contains("https://a.com/"));
        assert!(r.contains("https://b.com/"));
    }

    #[test]
    fn redact_urls_in_passes_through_when_no_url() {
        let s = "no url here, just text";
        assert_eq!(redact_urls_in(s), s);
    }
}

pub struct MultiplexedSolanaClient {
    pub providers: Vec<SolanaProvider>,
    pub emergency_providers: Vec<SolanaProvider>,
}

impl MultiplexedSolanaClient {
    /// Maximum time `get_providers` will wait for the polling tasks to populate
    /// at least one provider's `first_available_slot`. Hits when a service has
    /// just started and the providers' `getFirstAvailableBlock` probes haven't
    /// completed yet (commonly because of pod-startup network-readiness delays
    /// — DNS, NetworkPolicy, etc.). Without this wait, the indexer's first slot
    /// fetch races against polling and crashes the service with `No providers`.
    const GET_PROVIDERS_INIT_TIMEOUT: Duration = Duration::from_secs(30);
    const GET_PROVIDERS_CHECK_INTERVAL: Duration = Duration::from_millis(500);

    fn select_providers(&self, slot_number: Slot) -> Vec<Arc<dyn SolanaRpcClient>> {
        self.providers
            .iter()
            .filter(|provider| provider.contains_slot(slot_number))
            .map(|provider| provider.client.clone())
            .chain(
                self.emergency_providers
                    .iter()
                    .filter(|provider| provider.contains_slot(slot_number))
                    .map(|provider| provider.client.clone()),
            )
            .collect::<Vec<_>>()
    }

    pub async fn get_providers(
        &self,
        slot_number: Slot,
    ) -> ProgramResult<Vec<Arc<dyn SolanaRpcClient>>> {
        // Fast path: if providers are already available, return immediately.
        let providers = self.select_providers(slot_number);
        if !providers.is_empty() {
            return Ok(providers);
        }

        // Slow path: wait for at least one provider's first_available_slot to be
        // populated by the background polling task. Bounded by INIT_TIMEOUT so a
        // genuinely-broken provider list still fails the indexer eventually
        // rather than hanging forever.
        let deadline = Instant::now() + Self::GET_PROVIDERS_INIT_TIMEOUT;
        let mut warned = false;
        loop {
            tokio::time::sleep(Self::GET_PROVIDERS_CHECK_INTERVAL).await;
            let providers = self.select_providers(slot_number);
            if !providers.is_empty() {
                if warned {
                    tracing::info!(
                        "Provider list for slot {} populated after wait",
                        slot_number
                    );
                }
                return Ok(providers);
            }
            if !warned {
                tracing::warn!(
                    "No providers for slot {} yet — waiting for initial probe (timeout {:?})",
                    slot_number,
                    Self::GET_PROVIDERS_INIT_TIMEOUT
                );
                warned = true;
            }
            if Instant::now() >= deadline {
                return Err(Custom(format!(
                    "No providers for slot {:?} after waiting {:?}",
                    slot_number,
                    Self::GET_PROVIDERS_INIT_TIMEOUT
                )));
            }
        }
    }
}

#[async_trait::async_trait]
impl SolanaClient for MultiplexedSolanaClient {
    async fn get_block_with_config(
        &self,
        slot_number: Slot,
        config: RpcBlockConfig,
        num_retries: usize,
        retry_delay: Duration,
    ) -> ProgramResult<Option<UiConfirmedBlock>> {
        let providers = self.get_providers(slot_number).await?;

        plex_with_retries(
            &providers,
            "get_block_with_config",
            num_retries,
            retry_delay,
            |client| async move { client.get_block_with_config(slot_number, config).await },
        )
        .await
    }

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot> {
        // u64::MAX trivially satisfies contains_slot() against the initial
        // u64::MAX placeholder, so this returns immediately without entering
        // the wait loop in get_providers.
        let providers = self.get_providers(u64::MAX).await.unwrap();
        plex(&providers, |client| async move {
            client.get_slot_with_commitment(commitment_config).await
        })
        .await
    }

    async fn load_block(
        &self,
        slot_number: Slot,
        commitment: CommitmentLevel,
        program_id: &Pubkey,
        block_retries: usize,
        tx_retries: usize,
        retry_int: Duration,
    ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
        let providers = self.get_providers(slot_number).await?;

        load_block(
            &providers,
            commitment,
            program_id,
            slot_number,
            block_retries,
            tx_retries,
            retry_int,
        )
        .await
    }

    async fn load_blocks(
        &self,
        slots: Vec<Slot>, // @NOTE: Must be sorted in ascending order
        commitment: CommitmentLevel,
        program_id: &Pubkey,
        block_retries: usize,
        tx_retries: usize,
        retry_int: Duration,
    ) -> ProgramResult<LoadedBlocks> {
        if slots.is_empty() {
            tracing::warn!("No slots to load");
            return Ok(LoadedBlocks::default());
        }

        let providers = self.get_providers(*slots.first().unwrap()).await?;
        load_blocks_with(&providers, slots, commitment, program_id, block_retries, tx_retries, retry_int).await
    }

    fn start(&self, cancellation_token: CancellationToken) -> JoinHandle<ProgramResult<()>> {
        let providers = self.providers.clone();
        let emergency_providers = self.emergency_providers.clone();

        tokio::spawn(async move {
            tracing::info!("Starting multiplexed solana client...");
            futures::future::join_all(
                providers
                    .iter()
                    .chain(emergency_providers.iter())
                    .map(|provider| provider.start(cancellation_token.clone())),
            )
            .await;

            tracing::info!("Multiplexed solana client exited.");
            Ok(())
        })
    }
}

impl From<Arc<dyn SolanaRpcClient>> for MultiplexedSolanaClient {
    fn from(client: Arc<dyn SolanaRpcClient>) -> Self {
        Self {
            providers: vec![client.into()],
            emergency_providers: vec![],
        }
    }
}

#[cfg(test)]
mod head_fetch_tests {
    use {
        super::*,
        solana_client::{
            rpc_config::RpcSendTransactionConfig,
            rpc_request::RpcResponseErrorData,
            rpc_response::RpcResult,
        },
        solana_sdk::{account::Account, hash::Hash, transaction::VersionedTransaction},
        solana_transaction_status::TransactionStatus,
        std::sync::{atomic::{AtomicUsize, Ordering}, Mutex},
    };

    fn rpc_err(code: i64) -> ClientError {
        ClientError {
            request: None,
            kind: Box::new(ClientErrorKind::RpcError(RpcError::RpcResponseError {
                code,
                message: format!("code {code}"),
                data: RpcResponseErrorData::Empty,
            })),
        }
    }

    fn block(slot: Slot) -> UiConfirmedBlock {
        UiConfirmedBlock {
            previous_blockhash: format!("prev-{slot}"),
            blockhash: format!("hash-{slot}"),
            parent_slot: slot.saturating_sub(1),
            transactions: None,
            signatures: None,
            rewards: None,
            num_reward_partitions: None,
            block_time: Some(0),
            block_height: None,
        }
    }

    /// Answers getBlock per slot from a fixed script; every other method is unreachable.
    struct ScriptedRpc {
        answers: Mutex<BTreeMap<Slot, i64>>, // slot -> rpc error code; absent = a block
        parents: Mutex<BTreeMap<Slot, Slot>>, // slot -> parent_slot override (default slot - 1)
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SolanaRpcClient for ScriptedRpc {
        #[cfg(feature = "emulator-inproc")]
        fn get_account_storage(&self) -> Arc<dyn crate::AccountStorage> { unreachable!() }
        async fn get_latest_blockhash(&self) -> ClientResult<Hash> { unreachable!() }
        async fn get_slot(&self) -> ClientResult<Slot> { unreachable!() }
        async fn send_and_confirm_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> { unreachable!() }
        async fn send_and_confirm_transaction_with_spinner_and_config(
            &self, _tx: &VersionedTransaction, _commitment: CommitmentConfig, _config: RpcSendTransactionConfig,
        ) -> ClientResult<Signature> { unreachable!() }
        fn commitment(&self) -> CommitmentConfig { CommitmentConfig::confirmed() }
        async fn get_first_available_block(&self) -> ClientResult<Slot> { Ok(0) }
        async fn get_block_with_config(&self, slot: Slot, _config: RpcBlockConfig) -> ClientResult<UiConfirmedBlock> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.answers.lock().unwrap().get(&slot) {
                Some(code) => Err(rpc_err(*code)),
                None => {
                    let mut b = block(slot);
                    if let Some(p) = self.parents.lock().unwrap().get(&slot) {
                        b.parent_slot = *p;
                    }
                    Ok(b)
                }
            }
        }
        async fn get_signatures_for_address_with_config(
            &self, _address: &Pubkey, _config: GetConfirmedSignaturesForAddress2Config,
        ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> { Ok(vec![]) }
        async fn get_transaction_with_config(
            &self, _signature: &Signature, _config: RpcTransactionConfig,
        ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> { unreachable!() }
        fn url(&self) -> String { "scripted".to_string() }
        async fn get_slot_with_commitment(&self, _commitment_config: CommitmentConfig) -> ClientResult<Slot> { unreachable!() }
        async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> { unreachable!() }
        async fn get_account_with_commitment(&self, _pubkey: &Pubkey, _commitment_config: CommitmentConfig) -> RpcResult<Option<Account>> { unreachable!() }
        async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> { unreachable!() }
        async fn get_signature_statuses(&self, _sigs: &[Signature]) -> ClientResult<Vec<Option<TransactionStatus>>> { unreachable!() }
        async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> { unreachable!() }
    }

    fn providers(answers: &[(Slot, i64)]) -> (Arc<ScriptedRpc>, Vec<Arc<dyn SolanaRpcClient>>) {
        providers_with_parents(answers, &[])
    }

    fn providers_with_parents(answers: &[(Slot, i64)], parents: &[(Slot, Slot)]) -> (Arc<ScriptedRpc>, Vec<Arc<dyn SolanaRpcClient>>) {
        let rpc = Arc::new(ScriptedRpc {
            answers: Mutex::new(answers.iter().cloned().collect()),
            parents: Mutex::new(parents.iter().cloned().collect()),
            calls: AtomicUsize::new(0),
        });
        let dynrpc: Arc<dyn SolanaRpcClient> = rpc.clone();
        (rpc, vec![dynrpc])
    }

    fn classify<T>(code: i64) -> PlexResult<T> {
        process_plex_result::<T>(Err(rpc_err(code)))
    }

    /// -32004 is the only code that means "come back in a moment"; skips are final,
    /// node-unhealthy keeps the forced retry.
    #[test]
    fn block_not_available_is_classified_as_not_yet_available() {
        assert!(matches!(classify::<()>(JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE), PlexResult::NotYetAvailable(_)));
        assert!(matches!(classify::<()>(JSON_RPC_SERVER_ERROR_SLOT_SKIPPED), PlexResult::Ok(None)));
        assert!(matches!(classify::<()>(JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED), PlexResult::Ok(None)));
        assert!(matches!(classify::<()>(JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY), PlexResult::ForceRetry(_)));
    }

    /// A window whose head has not landed returns what did land, immediately, and names the
    /// first slot still outstanding. Slots past it are dropped even if they loaded.
    #[tokio::test]
    async fn load_blocks_returns_the_landed_prefix_without_sleeping_on_the_head() {
        let (rpc, providers) = providers(&[(12, JSON_RPC_SERVER_ERROR_SLOT_SKIPPED), (14, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE)]);
        let started = Instant::now();

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5))
            .await
            .unwrap();

        assert!(started.elapsed() < Duration::from_secs(1), "a not-yet-available slot must not enter the retry sleep");
        assert_eq!(loaded.blocks.keys().copied().collect::<Vec<_>>(), vec![10, 11, 13], "skipped slot absent, nothing past the hole");
        assert_eq!(loaded.not_yet_available_from, Some(14));
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 6, "one getBlock per slot, no retries");
    }

    /// Outside the head window nothing changes: the generic retry loop still treats
    /// "block not available" as a fault to retry, so the checker keeps its behaviour.
    #[tokio::test]
    async fn plex_with_retries_still_retries_block_not_available() {
        let (rpc, providers) = providers(&[(7, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE)]);
        let cfg = indexer_block_config(None, CommitmentLevel::Confirmed);

        let res = plex_with_retries(&providers, "get_block_with_config", 2, Duration::from_millis(0), |c| async move {
            c.get_block_with_config(7, cfg).await
        })
        .await;

        assert!(res.is_err(), "retries exhausted must surface as an error, not as a skipped slot");
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 3, "initial attempt plus two retries");
    }

    /// The chain says whether a "not available" slot is late or skipped: the next block
    /// that did load names its parent. A parent below the limbo slot means the cluster
    /// skipped it, so the window continues through the successor with no waiting.
    #[tokio::test]
    async fn load_blocks_infers_a_skipped_slot_from_the_successors_parent() {
        let (rpc, providers) = providers_with_parents(
            &[(14, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE)],
            &[(15, 13)], // 15's parent is 13: slot 14 was skipped
        );

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(loaded.blocks.keys().copied().collect::<Vec<_>>(), vec![10, 11, 12, 13, 15]);
        assert_eq!(loaded.not_yet_available_from, None, "nothing is outstanding: 14 is skipped");
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 6);
    }

    /// A parent equal to the limbo slot means that slot is a real block the RPC has not
    /// served yet; the window stops before it and nothing past it is stored.
    #[tokio::test]
    async fn load_blocks_stops_before_a_late_slot_the_successor_depends_on() {
        let (_rpc, providers) = providers_with_parents(
            &[(14, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE)],
            &[(15, 14)], // 15's parent IS 14: 14 exists and is late
        );

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(loaded.blocks.keys().copied().collect::<Vec<_>>(), vec![10, 11, 12, 13]);
        assert_eq!(loaded.not_yet_available_from, Some(14));
    }

    /// Two limbo slots in a row, both skipped per the successor: the window continues.
    #[tokio::test]
    async fn load_blocks_infers_a_run_of_skipped_slots() {
        let (_rpc, providers) = providers_with_parents(
            &[(13, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE), (14, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE)],
            &[(15, 12)],
        );

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(loaded.blocks.keys().copied().collect::<Vec<_>>(), vec![10, 11, 12, 15]);
        assert_eq!(loaded.not_yet_available_from, None);
    }
}
