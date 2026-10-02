use {
    crate::{
        account_storage_async_adapter::{AccountStorageAsyncAdapter, Cmd},
        error::ProgramResult,
        indexer::{
            parsers::{DefaultTxParser, TxParser},
            BlockParser, BlockProducer, EthereumBlockStorage, SolanaBlockStorage,
        },
    },
    async_trait::async_trait,
    crate::AccountStorage,
    crossbeam_channel as cb,
    futures_util::future::join_all,
    rome_evm::error::RomeProgramError::Custom,
    rome_solana::solana_rpc_client::SolanaRpcClient,
    solana_client::{
        client_error::{ClientError, ClientErrorKind, Result as ClientResult},
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
        rpc_request::{RpcError, RpcRequest, RpcResponseErrorData},
        rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResult},
    },
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    solana_program_test::{
        BanksClient, BanksClientError, BanksTransactionResultWithMetadata, ProgramTest,
        ProgramTestContext,
    },
    solana_sdk::{
        account::Account, clock::Slot, hash::Hash, pubkey::Pubkey, signature::Signature,
        transaction::VersionedTransaction,
    },
    solana_transaction_status::{
        Encodable, EncodableWithMeta, EncodedConfirmedTransactionWithStatusMeta,
        EncodedTransactionWithStatusMeta, TransactionStatus, TransactionStatusMeta,
        UiConfirmedBlock, UiTransactionEncoding, UiTransactionStatusMeta,
    },
    std::{
        collections::BTreeMap,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    },
    tarpc::context::Context,
    tokio::sync::{mpsc, oneshot, Mutex},
};

fn into_client_error(request: Option<RpcRequest>, error: BanksClientError) -> ClientError {
    let kind = match error {
        BanksClientError::ClientError(e) => ClientErrorKind::Custom(e.into()),
        BanksClientError::Io(e) => ClientErrorKind::Io(e),
        BanksClientError::RpcError(e) => ClientErrorKind::RpcError(RpcError::RpcResponseError {
            code: 0,
            message: e.to_string(),
            data: RpcResponseErrorData::Empty,
        }),
        BanksClientError::TransactionError(e) => ClientErrorKind::TransactionError(e),
        BanksClientError::SimulationError { err, .. } => ClientErrorKind::TransactionError(err),
    };

    ClientError {
        request,
        kind: Box::new(kind),
    }
}

struct TxSendRequest {
    tx: VersionedTransaction,
    res_tx: oneshot::Sender<ClientResult<Signature>>,
}

pub struct SolanaEmulator {
    ctx: Arc<Mutex<ProgramTestContext>>,
    pub banks_client: BanksClient,
    acc_tx: cb::Sender<Cmd>,
    tx_tx: mpsc::Sender<TxSendRequest>,
    ledger: Arc<Mutex<Ledger>>,
}

async fn account_storage_loop(
    banks_client: BanksClient,
    rx: cb::Receiver<Cmd>,
) -> ProgramResult<()> {
    tracing::info!("Start account storage loop");

    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::GetAccount { key, rsp } => {
                rsp.send(banks_client.get_account(key).await.map_err(|e| {
                    Custom(format!(
                        "Bank client error while fetching account {:?}: {:?}",
                        key, e
                    ))
                }))
                .map_err(|e| Custom(format!("Failed to send result of get_account {:?}", e)))?;
            }
            Cmd::GetMultipleAccounts { keys, rsp } => {
                let fut = keys
                    .iter()
                    .map(|k| banks_client.get_account(k.clone()))
                    .collect::<Vec<_>>();

                let mut results = vec![];
                for r in join_all(fut).await {
                    match r {
                        Ok(acc) => results.push(acc),
                        Err(_e) => {
                            rsp.send(Err(Custom(
                                "Failed to await on get_multiple_accounts".to_string(),
                            )))
                            .map_err(|e| {
                                Custom(format!(
                                    "Failed to send result of get_multiple_accounts: {:?}",
                                    e
                                ))
                            })?;
                        }
                    }
                }

                rsp.send(Ok(results)).map_err(|e| {
                    Custom(format!(
                        "Failed to send result of get_multiple_accounts: {:?}",
                        e
                    ))
                })?;
            }
        }
    }

    tracing::info!("Exiting account storage loop");
    Ok(())
}

async fn transaction_sender_loop(
    ledger: Arc<Mutex<Ledger>>,
    banks_client: BanksClient,
    mut rx: mpsc::Receiver<TxSendRequest>,
) -> ProgramResult<()> {
    tracing::info!("Starting transaction sender loop");
    while let Some(TxSendRequest { tx, res_tx }) = rx.recv().await {
        let res = match banks_client
            .process_transaction_with_metadata(tx.clone())
            .await
        {
            Ok(result) => {
                if let Err(e) = &result.result {
                    Err(ClientError {
                        request: Some(RpcRequest::SendTransaction),
                        kind: Box::new(ClientErrorKind::TransactionError(e.clone())),
                    })
                } else {
                    ledger.lock().await.append_tx(&tx, result);
                    Ok(tx.signatures[0].clone())
                }
            }
            Err(e) => Err(into_client_error(Some(RpcRequest::SendTransaction), e)),
        };

        res_tx.send(res).map_err(|e| {
            Custom(format!(
                "Failed to send result of transaction execution: {:?}",
                e
            ))
        })?;
    }

    tracing::info!("Exiting transaction sender loop");
    Ok(())
}

impl SolanaEmulator {
    pub async fn new(
        pg: ProgramTest,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
        ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
        block_parser: BlockParser,
        block_producer: Arc<dyn BlockProducer>,
    ) -> ProgramResult<Self> {
        let ctx = pg.start_with_context().await;
        let ledger = Arc::new(Mutex::new(
            Ledger::new(
                ctx.banks_client.clone(),
                solana_block_storage,
                ethereum_block_storage,
                block_parser,
                block_producer,
            )
            .await?,
        ));

        let (acc_tx, acc_rx) = cb::unbounded::<Cmd>();
        let bc = ctx.banks_client.clone();
        tokio::spawn(async move { account_storage_loop(bc, acc_rx).await });

        let (tx_tx, tx_rx) = mpsc::channel::<TxSendRequest>(1024);
        let bc = ctx.banks_client.clone();
        let l = ledger.clone();
        tokio::spawn(async move { transaction_sender_loop(l, bc, tx_rx).await });

        Ok(Self {
            banks_client: ctx.banks_client.clone(),
            ledger,
            ctx: Arc::new(Mutex::new(ctx)),
            acc_tx,
            tx_tx,
        })
    }

    pub async fn finalize_and_warp(
        &self,
        finalize_slot: Slot,
        warp_slot: Slot,
    ) -> ProgramResult<()> {
        self.ledger
            .lock()
            .await
            .finalize_current_block(finalize_slot)
            .await?;
        Ok(self
            .ctx
            .lock()
            .await
            .warp_to_slot(warp_slot)
            .map_err(|e| Custom(format!("Failed to warp to Slot {:?}: {:?}", warp_slot, e)))?)
    }

    pub async fn finalize_block_at_slot(&self, slot: Slot) -> ProgramResult<()> {
        self.ledger.lock().await.finalize_current_block(slot).await
    }

    async fn send_tx(&self, tx: VersionedTransaction) -> ClientResult<Signature> {
        let (rsp_tx, rsp_rx) = oneshot::channel::<ClientResult<Signature>>();
        self.tx_tx
            .send(TxSendRequest { tx, res_tx: rsp_tx })
            .await
            .map_err(|e| ClientError {
                request: Some(RpcRequest::SendTransaction),
                kind: Box::new(ClientErrorKind::Custom(format!("Tx send failed: {e}"))),
            })?;

        rsp_rx.await.map_err(|e| ClientError {
            request: Some(RpcRequest::SendTransaction),
            kind: Box::new(ClientErrorKind::Custom(format!(
                "Tx result receive failed: {e}"
            ))),
        })?
    }
}

#[async_trait]
impl SolanaRpcClient for SolanaEmulator {
    fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
        Arc::new(AccountStorageAsyncAdapter::new(self.acc_tx.clone()))
    }

    async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
        self.banks_client
            .get_latest_blockhash()
            .await
            .map_err(|e| into_client_error(Some(RpcRequest::GetLatestBlockhash), e))
    }

    async fn get_slot(&self) -> ClientResult<Slot> {
        self.banks_client
            .get_slot_with_context(Context::current(), CommitmentLevel::Confirmed)
            .await
            .map_err(|e| into_client_error(Some(RpcRequest::GetSlot), e))
    }

    async fn send_and_confirm_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> ClientResult<Signature> {
        self.send_tx(tx.clone()).await
    }

    async fn send_and_confirm_transaction_with_spinner_and_config(
        &self,
        tx: &VersionedTransaction,
        _commitment: CommitmentConfig,
        _config: RpcSendTransactionConfig,
    ) -> ClientResult<Signature> {
        self.send_tx(tx.clone()).await
    }

    fn commitment(&self) -> CommitmentConfig {
        CommitmentConfig::default()
    }

    async fn get_first_available_block(&self) -> ClientResult<Slot> {
        unimplemented!("SolanaEmulator::get_first_available_block")
    }

    async fn get_block_with_config(
        &self,
        _slot: Slot,
        _config: RpcBlockConfig,
    ) -> ClientResult<UiConfirmedBlock> {
        unimplemented!("SolanaEmulator::get_block_with_config")
    }

    async fn get_signatures_for_address_with_config(
        &self,
        _address: &Pubkey,
        _config: GetConfirmedSignaturesForAddress2Config,
    ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
        unimplemented!("SolanaEmulator::get_signatures_for_address_with_config")
    }

    async fn get_transaction_with_config(
        &self,
        _signature: &Signature,
        _config: RpcTransactionConfig,
    ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
        unimplemented!("SolanaEmulator::get_transaction_with_config")
    }

    fn url(&self) -> String {
        unimplemented!("SolanaEmulator::url")
    }

    async fn get_slot_with_commitment(
        &self,
        _commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot> {
        self.get_slot().await
    }

    async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> {
        unimplemented!("SolanaEmulator::get_minimum_balance_for_rent_exemption")
    }

    async fn get_account_with_commitment(
        &self,
        _pubkey: &Pubkey,
        _commitment_config: CommitmentConfig,
    ) -> RpcResult<Option<Account>> {
        unimplemented!("SolanaEmulator::get_account_with_commitment")
    }

    async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
        unimplemented!("SolanaEmulator::get_account_data")
    }

    async fn get_signature_statuses(
        &self,
        _sigs: &[Signature],
    ) -> ClientResult<Vec<Option<TransactionStatus>>> {
        unimplemented!("SolanaEmulator::get_signature_statuses")
    }

    async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> {
        unimplemented!("SolanaEmulator::send_transaction")
    }
}

struct BlockConstructor {
    previous_blockhash: String,
    parent_slot: Slot,
    transactions: Vec<EncodedTransactionWithStatusMeta>,
}

impl Default for BlockConstructor {
    fn default() -> Self {
        Self {
            previous_blockhash: Hash::default().to_string(),
            parent_slot: 0,
            transactions: vec![],
        }
    }
}

impl BlockConstructor {
    pub fn new_with_parent(parent_block: &UiConfirmedBlock, parent_slot: Slot) -> Self {
        Self {
            previous_blockhash: parent_block.blockhash.clone(),
            parent_slot,
            transactions: vec![],
        }
    }

    fn create_encoded_confirmed_tx(
        &self,
        tx: &VersionedTransaction,
        result: BanksTransactionResultWithMetadata,
    ) -> EncodedTransactionWithStatusMeta {
        let (encoded_tx, meta) = if let Some(m) = &result.metadata {
            let metadata = TransactionStatusMeta {
                status: result.result.clone(),
                fee: 0,
                pre_balances: vec![],
                post_balances: vec![],
                inner_instructions: None,
                log_messages: Some(m.log_messages.clone()),
                pre_token_balances: None,
                post_token_balances: None,
                rewards: None,
                loaded_addresses: Default::default(),
                return_data: m.return_data.clone(),
                compute_units_consumed: Some(m.compute_units_consumed),
                cost_units: None,
            };

            (
                tx.encode_with_meta(UiTransactionEncoding::Base58, &metadata),
                Some(metadata),
            )
        } else {
            (tx.encode(UiTransactionEncoding::Base58), None)
        };

        EncodedTransactionWithStatusMeta {
            transaction: encoded_tx,
            meta: meta.map(UiTransactionStatusMeta::from),
            version: Some(tx.version()),
        }
    }

    pub fn append_tx(
        &mut self,
        tx: &VersionedTransaction,
        result: BanksTransactionResultWithMetadata,
    ) {
        self.transactions
            .push(self.create_encoded_confirmed_tx(tx, result))
    }

    pub fn finalize(&self, blockhash: String, block_time: i64) -> UiConfirmedBlock {
        UiConfirmedBlock {
            previous_blockhash: self.previous_blockhash.clone(),
            blockhash,
            parent_slot: self.parent_slot,
            transactions: Some(self.transactions.clone()),
            signatures: None,
            rewards: None,
            num_reward_partitions: None,
            block_time: Some(block_time),
            block_height: None,
        }
    }
}

pub struct Ledger {
    banks_client: BanksClient,
    solana_block_storage: Arc<dyn SolanaBlockStorage>,
    ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
    current_block_constructor: BlockConstructor,
    tx_parser: DefaultTxParser,
    block_parser: BlockParser,
    block_producer: Arc<dyn BlockProducer>,
}

impl Ledger {
    const MAX_PARSE_BEHIND: usize = 32;
    const MAX_SLOT_HISTORY: usize = 1000;

    pub async fn new(
        banks_client: BanksClient,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
        ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
        block_parser: BlockParser,
        block_producer: Arc<dyn BlockProducer>,
    ) -> ProgramResult<Self> {
        let genesis_slot: Slot = 0;
        let genesis_block = BlockConstructor::default().finalize(
            Hash::new_unique().to_string(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );
        let first_block = BlockConstructor::new_with_parent(&genesis_block, genesis_slot);
        solana_block_storage
            .store_blocks(
                BTreeMap::from([(genesis_slot, Arc::new(genesis_block))]),
                genesis_slot,
            )
            .await?;

        Ok(Self {
            banks_client,
            solana_block_storage,
            ethereum_block_storage,
            current_block_constructor: first_block,
            tx_parser: DefaultTxParser::new(),
            block_parser,
            block_producer,
        })
    }

    pub async fn finalize_current_block(&mut self, current_slot: Slot) -> ProgramResult<()> {
        let blockhash = self
            .banks_client
            .get_latest_blockhash()
            .await
            .map_err(|e| {
                Custom(format!(
                    "Failed to query latest blockhash from BanksClient: {:?}",
                    e
                ))
            })?
            .to_string();

        let block_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let new_block = self
            .current_block_constructor
            .finalize(blockhash, block_time);

        self.current_block_constructor =
            BlockConstructor::new_with_parent(&new_block, current_slot);

        self.store_and_parse_block(current_slot, new_block).await?;

        Ok(())
    }

    async fn store_and_parse_block(
        &mut self,
        current_slot: Slot,
        new_block: UiConfirmedBlock,
    ) -> ProgramResult<()> {
        self.solana_block_storage
            .store_blocks(
                BTreeMap::from([(current_slot, Arc::new(new_block))]),
                current_slot,
            )
            .await?;

        if let Some(parse_result) = self
            .block_parser
            .parse(current_slot, Self::MAX_PARSE_BEHIND, &mut self.tx_parser)
            .await?
        {
            self.ethereum_block_storage
                .register_parse_results(BTreeMap::from([(current_slot, parse_result)]))
                .await?;

            let Some(mut producer_params) =
                self.ethereum_block_storage.get_pending_blocks().await?
            else {
                return Ok(());
            };

            let production_result = self
                .block_producer
                .produce_blocks(&producer_params, None)
                .await?;

            if let Some((last_slot_number, last_block_idx, last_block_params)) =
                production_result.produced_blocks.last_key_value()
            {
                self.ethereum_block_storage
                    .blocks_produced(&producer_params, production_result.produced_blocks)
                    .await?;

                producer_params.parent_hash = Some(last_block_params.hash);
                producer_params
                    .pending_blocks
                    .retain_after(last_slot_number, last_block_idx);
            }

            let keep_slots = std::cmp::max(Self::MAX_PARSE_BEHIND, Self::MAX_SLOT_HISTORY) as Slot;
            if current_slot > keep_slots {
                let from_slot = current_slot - keep_slots;
                self.tx_parser.retain_from_slot(from_slot);
            }
        }

        Ok(())
    }

    pub fn append_tx(
        &mut self,
        tx: &VersionedTransaction,
        result: BanksTransactionResultWithMetadata,
    ) {
        self.current_block_constructor.append_tx(tx, result)
    }
}
