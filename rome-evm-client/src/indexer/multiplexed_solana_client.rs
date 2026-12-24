use {
    crate::indexer::parsers::block_parser::{has_cpi_rome_call, log_cut_at},
    crate::indexer::solana_client::{FinalizedBlockFetch, LoadedBlocks},
    crate::{
        error::RomeEvmError::Custom,
        indexer::{
            solana_client::{GetConfirmedSignaturesForAddress2ConfigClone, SolanaClient},
            ProgramResult,
        },
    },
    rome_solana::{
        redact::{redact_url, redact_urls_in},
        solana_rpc_client::SolanaRpcClient,
    },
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
        option_serializer::OptionSerializer, EncodedConfirmedTransactionWithStatusMeta,
        EncodedTransactionWithStatusMeta, TransactionDetails, UiConfirmedBlock,
        UiTransactionEncoding,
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
                RpcError::RpcResponseError { code, message, .. } => {
                    // Node messages can embed the endpoint URL (and its key):
                    // redact once, before the log lines, the panic and the
                    // PlexResult strings. The code-based branching is unchanged.
                    let message = redact_urls_in(&message);
                    match code {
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
                    }
                }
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

            tracing::debug!(
                "Failed to run operation {:?}: {}",
                op_name,
                redact_urls_in(&format!("{err:?}"))
            );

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
                    "Retries exhausted to execute request {:?}: {}",
                    op_name,
                    redact_urls_in(&format!("{err:?}"))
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

/// `get_block_with_config` for the strict recheck (`finalize_after_recheck`), see
/// `SolanaClient::get_finalized_block_strict`. A slot counts as skipped only when every provider
/// answers -32007 or -32009 (a provider that is down, behind or past its ledger makes the answer
/// "retry"); anything that is not an RPC response, and every other code, is retried and then
/// returned as an error. Never an `Ok(None)`.
async fn get_finalized_block_strict(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    slot: Slot,
    config: RpcBlockConfig,
    num_retries: usize,
    retry_delay: Duration,
) -> ProgramResult<FinalizedBlockFetch> {
    if providers.is_empty() {
        return Err(Custom(format!(
            "No providers to execute request \"get_finalized_block_strict\" for slot {slot}"
        )));
    }

    let mut retries_remaining = num_retries;
    loop {
        let mut all_skipped = true;
        let mut last_err = String::new();
        for provider in providers {
            match provider.get_block_with_config(slot, config).await {
                Ok(block) => return Ok(FinalizedBlockFetch::Block(block)),
                Err(err) => match err.kind() {
                    ClientErrorKind::RpcError(RpcError::RpcResponseError { code, .. })
                        if *code == JSON_RPC_SERVER_ERROR_SLOT_SKIPPED
                            || *code == JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED => {}
                    kind => {
                        all_skipped = false;
                        last_err = redact_urls_in(&format!("{kind:?}"));
                    }
                },
            }
        }
        if all_skipped {
            return Ok(FinalizedBlockFetch::Skipped);
        }

        tracing::debug!("Failed to run operation get_finalized_block_strict: {last_err:?}");
        if retries_remaining == 0 {
            return Err(Custom(format!(
                "Retries exhausted to execute request get_finalized_block_strict for slot {slot}: {last_err}"
            )));
        }
        retries_remaining -= 1;
        tokio::time::sleep(retry_delay).await;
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

/// Does the runtime's `Log truncated` marker appear in the log of this fetched transaction?
fn tx_log_is_cut(tx: &EncodedConfirmedTransactionWithStatusMeta) -> bool {
    tx.transaction.meta.as_ref().is_some_and(|meta| {
        matches!(&meta.log_messages, OptionSerializer::Some(logs) if log_cut_at(logs).is_some())
    })
}

/// `refetch_truncated_logs`: a transaction that is going to be stored with a cut log is
/// fetched once more from the primary providers (`refetch_primary`, tried in order, one
/// attempt each; `None` = the setting is off, nothing is fetched). A node's log limit is its
/// own, so a primary provider may hold the whole log; the new copy replaces the old one only
/// when its log is not cut. A failed or still cut refetch keeps the transaction as loaded: the
/// block parser's `reject_truncated_logs` then refuses to index it.
async fn refetch_if_log_cut(
    tx: EncodedConfirmedTransactionWithStatusMeta,
    signature: Signature,
    commitment: CommitmentLevel,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
) -> EncodedConfirmedTransactionWithStatusMeta {
    let Some(primary) = refetch_primary.filter(|primary| !primary.is_empty()) else {
        return tx;
    };
    if !tx_log_is_cut(&tx) {
        return tx;
    }
    let config = indexer_tx_config(commitment);
    match plex(primary, |client| async move {
        client.get_transaction_with_config(&signature, config).await
    })
    .await
    {
        Ok(fresh) if !tx_log_is_cut(&fresh) => {
            tracing::info!(%signature, "the log of a transaction was cut (`Log truncated`); a primary provider has it whole, stored that copy");
            fresh
        }
        Ok(_) => {
            tracing::warn!(%signature, "the log of a transaction was cut (`Log truncated`) and the primary providers' copy is cut too");
            tx
        }
        Err(err) => {
            tracing::warn!(
                %signature,
                "the log of a transaction was cut (`Log truncated`); fetching it again from the primary providers failed: {}",
                redact_urls_in(&format!("{err:?}"))
            );
            tx
        }
    }
}

#[tracing::instrument(skip(providers, refetch_primary))]
async fn load_transaction(
    providers: &Vec<Arc<dyn SolanaRpcClient>>,
    program_id: &Pubkey,
    signature: Signature,
    commitment: CommitmentLevel,
    tx_retries: usize,
    retry_delay: Duration,
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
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
            let instructions = vt.message.instructions();
            for instruction in instructions {
                if accounts[instruction.program_id_index as usize] == *program_id {
                    return Ok(Some(refetch_if_log_cut(tx, signature, commitment, refetch_primary).await));
                }
            }
            // `index_cpi_rome_calls`: a tx whose only way to the Rome program is a CPI
            // (no top-level Rome instruction) is also kept, so the parser sees it.
            // `getSignaturesForAddress(Rome)` already returned it and this fetch is
            // already made, so keeping it adds no RPC call; with the setting off it is
            // dropped as before, which keeps the stored blocks byte-identical.
            if keep_cpi_rome_calls
                && tx.transaction.meta.as_ref().is_some_and(|meta| {
                    meta.err.is_none() && has_cpi_rome_call(instructions, accounts, meta, program_id)
                })
            {
                return Ok(Some(refetch_if_log_cut(tx, signature, commitment, refetch_primary).await));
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
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
) -> ProgramResult<Option<Vec<EncodedTransactionWithStatusMeta>>> {
    let futures = signatures.into_iter().map(|signature| {
        load_transaction(
            providers,
            program_id,
            signature,
            commitment,
            tx_retries,
            retry_delay,
            keep_cpi_rome_calls,
            refetch_primary,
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
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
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
            keep_cpi_rome_calls,
            refetch_primary,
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

        tracing::debug!(
            "Failed to run operation {:?}: {}",
            op_name,
            redact_urls_in(&format!("{err:?}"))
        );

        if retries_remaining > 0 {
            retries_remaining -= 1;
            tokio::time::sleep(retry_delay).await;
        } else {
            break Err(Custom(format!(
                "Retries exhausted to execute request {:?}: {}",
                op_name,
                redact_urls_in(&format!("{err:?}"))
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
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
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
                keep_cpi_rome_calls,
                refetch_primary,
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
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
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
            keep_cpi_rome_calls,
            refetch_primary,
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
                tracing::info!(
                    "Failed to load block on slot {:?}: {}",
                    slot,
                    redact_urls_in(&format!("{err:?}"))
                );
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
    keep_cpi_rome_calls: bool,
    refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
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
                    keep_cpi_rome_calls,
                    refetch_primary,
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
mod plex_redact_tests {
    use super::*;
    use solana_client::rpc_request::RpcResponseErrorData;

    fn rpc_err(code: i64, message: &str) -> ClientResult<()> {
        Err(ClientError::from(ClientErrorKind::RpcError(
            RpcError::RpcResponseError {
                code,
                message: message.to_string(),
                data: RpcResponseErrorData::Empty,
            },
        )))
    }

    /// A node message that embeds the endpoint URL keeps its error-code class
    /// but loses the token.
    #[test]
    fn rpc_response_message_is_redacted_and_class_unchanged() {
        let msg = "upstream https://x.quiknode.pro/FAKE-KEY1/ unhealthy";
        match process_plex_result(rpc_err(JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY, msg)) {
            PlexResult::ForceRetry(m) => assert!(!m.contains("FAKE-KEY1"), "got: {m}"),
            _ => panic!("class changed"),
        }
        match process_plex_result(rpc_err(JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE, msg)) {
            PlexResult::NotYetAvailable(m) => assert!(!m.contains("FAKE-KEY1"), "got: {m}"),
            _ => panic!("class changed"),
        }
        match process_plex_result(rpc_err(-32099, msg)) {
            PlexResult::MaybeRetry(m) => assert!(!m.contains("FAKE-KEY1"), "got: {m}"),
            _ => panic!("class changed"),
        }
        assert!(matches!(
            process_plex_result(rpc_err(JSON_RPC_SERVER_ERROR_SLOT_SKIPPED, msg)),
            PlexResult::Ok(None)
        ));
    }

    #[test]
    fn history_not_available_panic_text_is_redacted() {
        let r = std::panic::catch_unwind(|| {
            process_plex_result(rpc_err(
                JSON_RPC_SERVER_ERROR_TRANSACTION_HISTORY_NOT_AVAILABLE,
                "see https://x.quiknode.pro/FAKE-KEY1/",
            ))
        });
        let payload = r.err().expect("must panic");
        let text = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(!text.is_empty() && !text.contains("FAKE-KEY1"), "got: {text}");
    }
}

pub struct MultiplexedSolanaClient {
    pub providers: Vec<SolanaProvider>,
    pub emergency_providers: Vec<SolanaProvider>,
    /// `index_cpi_rome_calls` (off by default): also keep the transactions whose only
    /// Rome instruction is a CPI, when loading a block's transactions. See `load_transaction`.
    pub keep_cpi_rome_calls: bool,
    /// `refetch_truncated_logs` (off by default): fetch a stored-to-be transaction with a cut
    /// log again, once, from `providers` (not the emergency ones). See `refetch_if_log_cut`.
    pub refetch_truncated_logs: bool,
}

impl MultiplexedSolanaClient {
    /// The clients `refetch_if_log_cut` asks for a slot: the primary providers that hold it,
    /// when the setting is on.
    fn refetch_primary(&self, slot_number: Slot) -> Option<Vec<Arc<dyn SolanaRpcClient>>> {
        self.refetch_truncated_logs.then(|| {
            self.providers
                .iter()
                .filter(|provider| provider.contains_slot(slot_number))
                .map(|provider| provider.client.clone())
                .collect()
        })
    }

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

    async fn get_finalized_block_strict(
        &self,
        slot_number: Slot,
        config: RpcBlockConfig,
        num_retries: usize,
        retry_delay: Duration,
    ) -> ProgramResult<FinalizedBlockFetch> {
        let providers = self.get_providers(slot_number).await?;
        get_finalized_block_strict(&providers, slot_number, config, num_retries, retry_delay).await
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
        let refetch_primary = self.refetch_primary(slot_number);

        load_block(
            &providers,
            commitment,
            program_id,
            slot_number,
            block_retries,
            tx_retries,
            retry_int,
            self.keep_cpi_rome_calls,
            refetch_primary.as_ref(),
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
        let refetch_primary = self.refetch_primary(*slots.first().unwrap());
        load_blocks_with(
            &providers,
            slots,
            commitment,
            program_id,
            block_retries,
            tx_retries,
            retry_int,
            self.keep_cpi_rome_calls,
            refetch_primary.as_ref(),
        )
        .await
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
            keep_cpi_rome_calls: false,
            refetch_truncated_logs: false,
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

    /// A scripted answer that is an error but not an RPC response (`RpcError::ForUser`).
    const NOT_AN_RPC_RESPONSE: i64 = i64::MIN;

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
                Some(&NOT_AN_RPC_RESPONSE) => Err(ClientError {
                    request: None,
                    kind: Box::new(ClientErrorKind::RpcError(RpcError::ForUser("not a response".to_string()))),
                }),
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

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5), false, None)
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

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5), false, None)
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

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5), false, None)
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

        let loaded = load_blocks_with(&providers, (10..16).collect(), CommitmentLevel::Confirmed, &Pubkey::new_unique(), 100, 100, Duration::from_secs(5), false, None)
            .await
            .unwrap();

        assert_eq!(loaded.blocks.keys().copied().collect::<Vec<_>>(), vec![10, 11, 12, 15]);
        assert_eq!(loaded.not_yet_available_from, None);
    }

    // ---- get_finalized_block_strict (finalize_after_recheck) -------------------------------

    fn strict(providers: &Vec<Arc<dyn SolanaRpcClient>>, slot: Slot) -> impl Future<Output = ProgramResult<FinalizedBlockFetch>> + '_ {
        get_finalized_block_strict(providers, slot, indexer_block_config(None, CommitmentLevel::Finalized), 2, Duration::from_millis(0))
    }

    /// Every provider says skipped (-32007 / -32009): the slot is `Skipped`, with no retry.
    #[tokio::test]
    async fn strict_fetch_reports_a_slot_every_provider_skipped() {
        for code in [JSON_RPC_SERVER_ERROR_SLOT_SKIPPED, JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED] {
            let (rpc, providers) = providers(&[(7, code)]);
            assert!(matches!(strict(&providers, 7).await, Ok(FinalizedBlockFetch::Skipped)));
            assert_eq!(rpc.calls.load(Ordering::SeqCst), 1);
        }
    }

    /// An error that is not an RPC response is an error the caller retries, after retries are
    /// used up an `Err`: never skipped, never unchanged. The generic path maps the same error to
    /// `Ok(None)` (which the off path treats as unchanged).
    #[tokio::test]
    async fn strict_fetch_keeps_a_non_response_error_retriable() {
        let (rpc, providers) = providers(&[(7, NOT_AN_RPC_RESPONSE)]);
        assert!(matches!(
            process_plex_result::<()>(Err(ClientError {
                request: None,
                kind: Box::new(ClientErrorKind::RpcError(RpcError::ForUser("x".to_string()))),
            })),
            PlexResult::Ok(None)
        ));

        assert!(strict(&providers, 7).await.is_err());
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 3, "the first attempt and two retries");
    }

    /// Other codes (node unhealthy, block not available, ...) are errors too, not skips.
    #[tokio::test]
    async fn strict_fetch_treats_other_rpc_codes_as_failures() {
        for code in [JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY, JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE, -32602] {
            let (_rpc, providers) = providers(&[(7, code)]);
            assert!(strict(&providers, 7).await.is_err(), "code {code}");
        }
    }

    /// One provider says skipped, another is down: not skipped (the down one may have the
    /// block). One says skipped, another has the block: the block.
    #[tokio::test]
    async fn strict_fetch_needs_every_provider_to_agree_on_a_skip() {
        let (_a, mut mixed) = providers(&[(7, JSON_RPC_SERVER_ERROR_SLOT_SKIPPED)]);
        let (_b, down) = providers(&[(7, JSON_RPC_SERVER_ERROR_NODE_UNHEALTHY)]);
        mixed.extend(down);
        assert!(strict(&mixed, 7).await.is_err());

        let (_a, mut skipped_then_block) = providers(&[(7, JSON_RPC_SERVER_ERROR_SLOT_SKIPPED)]);
        let (_b, has_block) = providers(&[]);
        skipped_then_block.extend(has_block);
        match strict(&skipped_then_block, 7).await {
            Ok(FinalizedBlockFetch::Block(b)) => assert_eq!(b.blockhash, "hash-7"),
            other => panic!("expected the block, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod cpi_keep_tests {
    //! `index_cpi_rome_calls` at the loader: the transactions a block keeps. A tx whose only
    //! route to the Rome program is a CPI is fetched by `getTransaction` like every other tx
    //! of `getSignaturesForAddress(Rome)`; whether it is kept is what these tests pin.
    use {
        super::*,
        solana_client::{rpc_config::RpcSendTransactionConfig, rpc_response::RpcResult},
        solana_sdk::{
            account::Account,
            hash::Hash,
            message::compiled_instruction::CompiledInstruction,
            transaction::VersionedTransaction,
        },
        solana_transaction_status::{
            option_serializer::OptionSerializer, EncodedTransaction, TransactionBinaryEncoding,
            TransactionStatus, UiCompiledInstruction, UiInnerInstructions, UiInstruction,
            UiTransactionStatusMeta,
        },
        std::{collections::HashMap, sync::Mutex},
    };

    /// Answers getTransaction from a fixed map; every other method is unreachable. `calls`
    /// counts the getTransaction calls per signature.
    #[derive(Default)]
    struct TxRpc {
        txs: Mutex<HashMap<Signature, EncodedConfirmedTransactionWithStatusMeta>>,
        calls: Mutex<HashMap<Signature, usize>>,
    }

    #[async_trait::async_trait]
    impl SolanaRpcClient for TxRpc {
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
        async fn get_block_with_config(&self, _slot: Slot, _config: RpcBlockConfig) -> ClientResult<UiConfirmedBlock> { unreachable!() }
        async fn get_signatures_for_address_with_config(
            &self, _address: &Pubkey, _config: GetConfirmedSignaturesForAddress2Config,
        ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> { unreachable!() }
        async fn get_transaction_with_config(
            &self, signature: &Signature, _config: RpcTransactionConfig,
        ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
            *self.calls.lock().unwrap().entry(*signature).or_default() += 1;
            Ok(self.txs.lock().unwrap().get(signature).cloned().expect("scripted signature"))
        }
        fn url(&self) -> String { "scripted".to_string() }
        async fn get_slot_with_commitment(&self, _commitment_config: CommitmentConfig) -> ClientResult<Slot> { unreachable!() }
        async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> { unreachable!() }
        async fn get_account_with_commitment(&self, _pubkey: &Pubkey, _commitment_config: CommitmentConfig) -> RpcResult<Option<Account>> { unreachable!() }
        async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> { unreachable!() }
        async fn get_signature_statuses(&self, _sigs: &[Signature]) -> ClientResult<Vec<Option<TransactionStatus>>> { unreachable!() }
        async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> { unreachable!() }
    }

    // Account indices of the txs below: payer, a caller program, the Rome program, another program.
    const CALLER: u8 = 1;
    const ROME: u8 = 2;
    const OTHER: u8 = 3;

    fn compiled(program_id_index: u8) -> CompiledInstruction {
        CompiledInstruction { program_id_index, accounts: vec![], data: vec![0] }
    }

    fn inner_call(program_id_index: u8) -> UiInstruction {
        UiInstruction::Compiled(UiCompiledInstruction {
            program_id_index,
            accounts: vec![],
            data: bs58::encode([0u8]).into_string(),
            stack_height: Some(2),
        })
    }

    /// The error a failed tx carries, in the form the RPC meta has it.
    fn failure<T: serde::de::DeserializeOwned>() -> T {
        serde_json::from_str("\"AccountNotFound\"").expect("a transaction error")
    }

    /// A legacy tx with `instructions`, and `inner` instructions under top-level instruction 0.
    fn tx(
        sig: u8,
        program: &Pubkey,
        instructions: Vec<CompiledInstruction>,
        inner: Vec<UiInstruction>,
        failed: bool,
    ) -> (Signature, EncodedConfirmedTransactionWithStatusMeta) {
        tx_with(sig, vec![Pubkey::new_unique(), Pubkey::new_unique(), *program, Pubkey::new_unique()], None, instructions, inner, failed)
    }

    /// `tx` with the static account keys given and, if `loaded_readonly` is `Some`, a v0 tx
    /// that loads those addresses from a lookup table: they take the indices after the static
    /// keys.
    fn tx_with(
        sig: u8,
        account_keys: Vec<Pubkey>,
        loaded_readonly: Option<Vec<Pubkey>>,
        instructions: Vec<CompiledInstruction>,
        inner: Vec<UiInstruction>,
        failed: bool,
    ) -> (Signature, EncodedConfirmedTransactionWithStatusMeta) {
        let signature = Signature::from([sig; 64]);
        let header = solana_sdk::message::MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 3,
        };
        let message = match &loaded_readonly {
            None => solana_sdk::message::VersionedMessage::Legacy(solana_sdk::message::Message {
                header,
                account_keys,
                recent_blockhash: Hash::default(),
                instructions,
            }),
            Some(readonly) => solana_sdk::message::VersionedMessage::V0(solana_sdk::message::v0::Message {
                header,
                account_keys,
                recent_blockhash: Hash::default(),
                instructions,
                address_table_lookups: vec![solana_sdk::message::v0::MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: vec![],
                    readonly_indexes: (0..readonly.len() as u8).collect(),
                }],
            }),
        };
        let vt = VersionedTransaction {
            signatures: vec![signature],
            message,
        };
        let meta = UiTransactionStatusMeta {
            status: if failed { Err(failure()) } else { Ok(()) },
            err: failed.then(failure),
            fee: 0,
            pre_balances: vec![],
            post_balances: vec![],
            inner_instructions: OptionSerializer::Some(vec![UiInnerInstructions {
                index: 0,
                instructions: inner,
            }]),
            log_messages: OptionSerializer::None,
            pre_token_balances: OptionSerializer::None,
            post_token_balances: OptionSerializer::None,
            rewards: OptionSerializer::None,
            loaded_addresses: match loaded_readonly {
                Some(readonly) => OptionSerializer::Some(solana_transaction_status::UiLoadedAddresses {
                    writable: vec![],
                    readonly: readonly.iter().map(|key| key.to_string()).collect(),
                }),
                None => OptionSerializer::None,
            },
            return_data: OptionSerializer::None,
            compute_units_consumed: OptionSerializer::None,
            cost_units: OptionSerializer::None,
        };
        (
            signature,
            EncodedConfirmedTransactionWithStatusMeta {
                slot: 1,
                transaction: EncodedTransactionWithStatusMeta {
                    transaction: EncodedTransaction::Binary(
                        bs58::encode(bincode::serialize(&vt).unwrap()).into_string(),
                        TransactionBinaryEncoding::Base58,
                    ),
                    meta: Some(meta),
                    version: None,
                },
                block_time: None,
                transaction_index: None,
            },
        )
    }

    /// The signatures `load_transactions` kept, in order.
    async fn kept(keep_cpi_rome_calls: bool) -> (Vec<Signature>, Signature, Signature) {
        let program = Pubkey::new_unique();
        // The Rome program is called only by CPI.
        let cpi_only = tx(1, &program, vec![compiled(CALLER)], vec![inner_call(ROME)], false);
        // A top-level Rome instruction.
        let top_level = tx(2, &program, vec![compiled(ROME)], vec![], false);
        // A CPI into some other program.
        let unrelated = tx(3, &program, vec![compiled(CALLER)], vec![inner_call(OTHER)], false);
        // A CPI-only call in a tx that failed: nothing to index.
        let failed = tx(4, &program, vec![compiled(CALLER)], vec![inner_call(ROME)], true);

        let order: Vec<Signature> = [&cpi_only, &top_level, &unrelated, &failed]
            .iter()
            .map(|(signature, _)| *signature)
            .collect();
        let rpc: Arc<dyn SolanaRpcClient> = Arc::new(TxRpc {
            txs: Mutex::new([cpi_only.clone(), top_level.clone(), unrelated, failed].into_iter().collect()),
            ..Default::default()
        });
        let loaded = load_transactions(
            &vec![rpc],
            CommitmentLevel::Confirmed,
            &program,
            order,
            0,
            Duration::ZERO,
            keep_cpi_rome_calls,
            None,
        )
        .await
        .expect("loads");
        let signatures = loaded
            .unwrap_or_default()
            .iter()
            .map(|tx| tx.transaction.decode().expect("decodes").signatures[0])
            .collect();
        (signatures, cpi_only.0, top_level.0)
    }

    /// With the setting on, a tx that reaches Rome only by CPI is kept next to the top-level
    /// one, in signature order; an unrelated CPI and a failed tx are not.
    #[tokio::test]
    async fn a_cpi_only_tx_is_kept_with_the_setting_on() {
        let (signatures, cpi_only, top_level) = kept(true).await;
        assert_eq!(signatures, vec![cpi_only, top_level]);
    }

    /// With the setting off, it is dropped as before: only the top-level one is stored.
    #[tokio::test]
    async fn a_cpi_only_tx_is_dropped_with_the_setting_off() {
        let (signatures, _, top_level) = kept(false).await;
        assert_eq!(signatures, vec![top_level]);
    }

    /// A tx whose Rome program is in a lookup table (the loaded branch of the program test):
    /// kept with the setting on when a CPI targets the loaded Rome key, dropped with it off,
    /// and dropped when the loaded key is another program.
    #[tokio::test]
    async fn a_cpi_into_a_rome_program_from_a_lookup_table_is_kept_with_the_setting_on() {
        let program = Pubkey::new_unique();
        // Static keys: payer, caller, an unrelated key, other. The Rome program (and an
        // unrelated one) are loaded: indices 4 and 5.
        let static_keys = || vec![Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique()];
        let via_table = tx_with(
            1,
            static_keys(),
            Some(vec![program, Pubkey::new_unique()]),
            vec![compiled(CALLER)],
            vec![inner_call(4)],
            false,
        );
        let other_loaded = tx_with(
            2,
            static_keys(),
            Some(vec![program, Pubkey::new_unique()]),
            vec![compiled(CALLER)],
            vec![inner_call(5)],
            false,
        );
        let run = |keep: bool| {
            let order = vec![via_table.0, other_loaded.0];
            let rpc: Arc<dyn SolanaRpcClient> = Arc::new(TxRpc {
                txs: Mutex::new([via_table.clone(), other_loaded.clone()].into_iter().collect()),
                ..Default::default()
            });
            async move {
                load_transactions(
                    &vec![rpc],
                    CommitmentLevel::Confirmed,
                    &program,
                    order,
                    0,
                    Duration::ZERO,
                    keep,
                    None,
                )
                .await
                .expect("loads")
                .unwrap_or_default()
                .iter()
                .map(|tx| tx.transaction.decode().expect("decodes").signatures[0])
                .collect::<Vec<_>>()
            }
        };
        assert_eq!(run(true).await, vec![via_table.0]);
        assert!(run(false).await.is_empty());
    }

    /// `tx` with a log that has `lines` (and no inner instruction), a top-level Rome call.
    fn with_log(
        sig: u8,
        program: &Pubkey,
        lines: &[&str],
    ) -> (Signature, EncodedConfirmedTransactionWithStatusMeta) {
        let (signature, mut tx) = tx(sig, program, vec![compiled(ROME)], vec![], false);
        tx.transaction.meta.as_mut().unwrap().log_messages =
            OptionSerializer::Some(lines.iter().map(|line| line.to_string()).collect());
        (signature, tx)
    }

    fn logs_of(tx: &EncodedTransactionWithStatusMeta) -> Vec<String> {
        match &tx.meta.as_ref().unwrap().log_messages {
            OptionSerializer::Some(logs) => logs.clone(),
            _ => vec![],
        }
    }

    /// One RPC that answers `txs`, wrapped as a provider list, and the same RPC to read the
    /// call counts from.
    fn rpc_of(txs: Vec<(Signature, EncodedConfirmedTransactionWithStatusMeta)>) -> (Arc<TxRpc>, Vec<Arc<dyn SolanaRpcClient>>) {
        let rpc = Arc::new(TxRpc { txs: Mutex::new(txs.into_iter().collect()), ..Default::default() });
        let as_client: Arc<dyn SolanaRpcClient> = rpc.clone();
        (rpc, vec![as_client])
    }

    async fn load_one(
        providers: &Vec<Arc<dyn SolanaRpcClient>>,
        program: &Pubkey,
        signature: Signature,
        refetch_primary: Option<&Vec<Arc<dyn SolanaRpcClient>>>,
    ) -> Vec<EncodedTransactionWithStatusMeta> {
        load_transactions(providers, CommitmentLevel::Confirmed, program, vec![signature], 0, Duration::ZERO, false, refetch_primary)
            .await
            .expect("loads")
            .unwrap_or_default()
    }

    /// `refetch_truncated_logs` off (no primary list): a cut transaction is stored as loaded
    /// and no second call is made.
    #[tokio::test]
    async fn a_cut_log_is_not_fetched_again_with_the_setting_off() {
        let program = Pubkey::new_unique();
        let cut = with_log(1, &program, &["Program x invoke [1]", "Log truncated", "Program x success"]);
        let (rpc, providers) = rpc_of(vec![cut.clone()]);
        let loaded = load_one(&providers, &program, cut.0, None).await;
        assert_eq!(logs_of(&loaded[0]).len(), 3);
        assert_eq!(rpc.calls.lock().unwrap()[&cut.0], 1);
    }

    /// With it on, a cut log is fetched once more from the primary providers; an uncut log
    /// is not, and neither is a cut one when no primary provider is left to ask.
    #[tokio::test]
    async fn a_cut_log_is_fetched_again_once_from_the_primary_providers_with_the_setting_on() {
        let program = Pubkey::new_unique();
        let cut = with_log(1, &program, &["Program x invoke [1]", "Log truncated", "Program x success"]);
        let whole = with_log(1, &program, &["Program x invoke [1]", "Program data: AAAA", "Program x success"]);
        let (primary_rpc, primary) = rpc_of(vec![whole.clone()]);
        // The provider the block came from answers with the cut log.
        let (first_rpc, first) = rpc_of(vec![cut.clone()]);

        let loaded = load_one(&first, &program, cut.0, Some(&primary)).await;
        assert_eq!(logs_of(&loaded[0]), logs_of(&whole.1.transaction), "the whole copy is stored");
        assert_eq!(first_rpc.calls.lock().unwrap()[&cut.0], 1);
        assert_eq!(primary_rpc.calls.lock().unwrap()[&cut.0], 1, "asked once");

        // A log that is not cut: no second call.
        let (first_rpc, first) = rpc_of(vec![whole.clone()]);
        let (primary_rpc, primary) = rpc_of(vec![whole.clone()]);
        let loaded = load_one(&first, &program, whole.0, Some(&primary)).await;
        assert_eq!(logs_of(&loaded[0]), logs_of(&whole.1.transaction));
        assert_eq!(first_rpc.calls.lock().unwrap()[&whole.0], 1);
        assert!(primary_rpc.calls.lock().unwrap().is_empty());

        // No primary provider holds the slot: stored as loaded.
        let (first_rpc, first) = rpc_of(vec![cut.clone()]);
        let none: Vec<Arc<dyn SolanaRpcClient>> = vec![];
        let loaded = load_one(&first, &program, cut.0, Some(&none)).await;
        assert_eq!(logs_of(&loaded[0]).len(), 3);
        assert_eq!(first_rpc.calls.lock().unwrap()[&cut.0], 1);
    }

    /// A primary provider whose copy is cut too leaves the transaction as loaded (the block
    /// parser then refuses it); one that fails does the same, and the load does not fail.
    #[tokio::test]
    async fn a_refetch_that_is_still_cut_or_fails_keeps_the_loaded_transaction() {
        let program = Pubkey::new_unique();
        let cut = with_log(1, &program, &["Program x invoke [1]", "Log truncated", "Program x success"]);
        let (primary_rpc, primary) = rpc_of(vec![cut.clone()]);
        let (_, first) = rpc_of(vec![cut.clone()]);
        let loaded = load_one(&first, &program, cut.0, Some(&primary)).await;
        assert_eq!(logs_of(&loaded[0]).len(), 3);
        assert_eq!(primary_rpc.calls.lock().unwrap()[&cut.0], 1);

        struct Failing;
        #[async_trait::async_trait]
        impl SolanaRpcClient for Failing {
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
            async fn get_block_with_config(&self, _slot: Slot, _config: RpcBlockConfig) -> ClientResult<UiConfirmedBlock> { unreachable!() }
            async fn get_signatures_for_address_with_config(
                &self, _address: &Pubkey, _config: GetConfirmedSignaturesForAddress2Config,
            ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> { unreachable!() }
            async fn get_transaction_with_config(
                &self, _signature: &Signature, _config: RpcTransactionConfig,
            ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
                Err(ClientError::from(ClientErrorKind::Custom("node down".to_string())))
            }
            fn url(&self) -> String { "failing".to_string() }
            async fn get_slot_with_commitment(&self, _commitment_config: CommitmentConfig) -> ClientResult<Slot> { unreachable!() }
            async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> { unreachable!() }
            async fn get_account_with_commitment(&self, _pubkey: &Pubkey, _commitment_config: CommitmentConfig) -> RpcResult<Option<Account>> { unreachable!() }
            async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> { unreachable!() }
            async fn get_signature_statuses(&self, _sigs: &[Signature]) -> ClientResult<Vec<Option<TransactionStatus>>> { unreachable!() }
            async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> { unreachable!() }
        }
        let failing: Vec<Arc<dyn SolanaRpcClient>> = vec![Arc::new(Failing)];
        let (_, first) = rpc_of(vec![cut.clone()]);
        let loaded = load_one(&first, &program, cut.0, Some(&failing)).await;
        assert_eq!(logs_of(&loaded[0]).len(), 3);
    }
}
