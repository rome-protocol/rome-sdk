use {
    crate::indexer::{
        block_producers::SingleStateBlockProducer,
        inmemory,
        multiplexed_solana_client::SolanaProvider,
        parsers::block_parser::{BlockParseMode, SettleDepositSynthesisConfig},
        pg_storage, BlockParser, BlockProducer, EthereumBlockStorage, MultiplexedSolanaClient,
        ProgramResult, RollupIndexer, SolanaBlockLoader, SolanaBlockStorage,
    },
    serde::{Deserialize, Deserializer},
    solana_commitment_config::CommitmentLevel,
    solana_sdk::{clock::Slot, pubkey::Pubkey},
    std::{sync::Arc, time::Duration},
    tokio::sync::RwLock,
};

pub fn deserialize_pubkey_from_string<'de, D>(deserializer: D) -> Result<Pubkey, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    s.parse::<Pubkey>().map_err(serde::de::Error::custom)
}

fn deserialize_optional_pubkey_from_string<'de, D>(
    deserializer: D,
) -> Result<Option<Pubkey>, D::Error>
where
    D: Deserializer<'de>,
{
    // Разрешаем как null, так и строку.
    let maybe_str = Option::<String>::deserialize(deserializer)?;

    match maybe_str {
        // null → None
        None => Ok(None),

        // "" или строка из одних пробелов → None
        Some(ref s) if s.trim().is_empty() => Ok(None),

        // непустая строка → пытаемся распарсить Pubkey
        Some(s) => s
            .parse::<Pubkey>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct BlockParserConfig {
    #[serde(
        default,
        deserialize_with = "deserialize_optional_pubkey_from_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub program_id: Option<Pubkey>,
    pub chain_id: u64,
    pub parse_mode: BlockParseMode,
    pub enable_deposit_slot: Option<Slot>,
    /// Forward-only activation (+ gas-mint decimals) for synthesizing 0x7E
    /// deposit txs from settle_inbound_bridge instructions. Unset = feature
    /// off, behavior byte-identical to before (serde default keeps old
    /// configs valid). Never applied below `enable_slot` — no backfill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_deposit_synthesis: Option<SettleDepositSynthesisConfig>,
}

impl BlockParserConfig {
    pub fn init(
        &self,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
        program_id: Option<Pubkey>,
    ) -> Arc<RwLock<BlockParser>> {
        tracing::info!("Initializing block parser...");
        Arc::new(RwLock::new(BlockParser {
            solana_block_storage,
            program_id: program_id.unwrap_or(self.program_id.expect(
                "program_id is required either in block_loader or in block_parser config section",
            )),
            chain_id: self.chain_id,
            parse_mode: self.parse_mode,
            enable_deposit_slot: self.enable_deposit_slot,
            settle_deposit_synthesis: self.settle_deposit_synthesis,
        }))
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockProducerConfig {
    SingleState,
}

impl BlockProducerConfig {
    pub fn init(
        &self,
        ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
    ) -> ProgramResult<Arc<dyn BlockProducer>> {
        tracing::info!("Initializing block producer...");
        Ok(match self {
            BlockProducerConfig::SingleState => {
                Arc::new(SingleStateBlockProducer::new(ethereum_block_storage))
            }
        })
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct MultiplexedSolanaClientConfig {
    pub providers: Vec<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_providers: Option<Vec<String>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
}

impl MultiplexedSolanaClientConfig {
    pub fn init(&self) -> Arc<MultiplexedSolanaClient> {
        tracing::info!("Initializing multiplexed solana client...");
        Arc::new(MultiplexedSolanaClient {
            providers: self
                .providers
                .iter()
                .map(|url| {
                    SolanaProvider::new(url.clone(), self.timeout_sec.map(Duration::from_secs))
                })
                .collect::<Vec<_>>(),

            emergency_providers: self
                .emergency_providers
                .as_ref()
                .map(|urls| {
                    urls.iter()
                        .map(|url| {
                            SolanaProvider::new(
                                url.clone(),
                                self.timeout_sec.map(Duration::from_secs),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        })
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub struct SolanaBlockLoaderConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pub program_id: Pubkey,

    pub batch_size: Option<usize>,
    pub block_retries: Option<usize>,
    pub tx_retries: Option<usize>,
    pub retry_int_sec: Option<u64>,
    pub commitment: CommitmentLevel,
    pub client: MultiplexedSolanaClientConfig,
}

impl SolanaBlockLoaderConfig {
    const DEFAULT_BATCH_SIZE: usize = 128;
    const DEFAULT_BLOCK_RETRIES: usize = 100;
    const DEFAULT_TX_RETRIES: usize = 100;
    const DEFAULT_RETRY_INT_SEC: u64 = 1;

    pub fn init(
        &self,
        start_slot: Slot,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
    ) -> SolanaBlockLoader {
        tracing::info!("Initializing solana block loader...");
        SolanaBlockLoader {
            start_slot,
            program_id: self.program_id,
            batch_size: self.batch_size.unwrap_or(Self::DEFAULT_BATCH_SIZE) as Slot,
            block_retries: self.block_retries.unwrap_or(Self::DEFAULT_BLOCK_RETRIES),
            tx_retries: self.tx_retries.unwrap_or(Self::DEFAULT_TX_RETRIES),
            retry_int: Duration::from_secs(
                self.retry_int_sec.unwrap_or(Self::DEFAULT_RETRY_INT_SEC),
            ),
            solana_block_storage,
            commitment: self.commitment,
            client: self.client.init(),
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EthereumStorageConfig {
    PgStorage {
        connection: pg_storage::config::PgPoolConfig,
    },
    InMemory,
}

impl EthereumStorageConfig {
    pub fn init(&self) -> ProgramResult<Arc<dyn EthereumBlockStorage>> {
        tracing::info!("Initializing ethereum block storage...");
        Ok(match self {
            EthereumStorageConfig::PgStorage { connection } => Arc::new(
                pg_storage::EthereumBlockStorage::new(Arc::new(connection.init()?)),
            ),
            EthereumStorageConfig::InMemory => Arc::new(inmemory::EthereumBlockStorage),
        })
    }
}
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct StorageConfig {
    connection: pg_storage::config::PgPoolConfig,
}

impl StorageConfig {
    pub async fn init(
        self,
        first_slot: Slot,
    ) -> ProgramResult<(Arc<dyn SolanaBlockStorage>, Arc<dyn EthereumBlockStorage>)> {
        let pg_pool = self.connection.init()?;
        let ethereum_block_storage = Arc::new(pg_storage::EthereumBlockStorage::new(Arc::new(
            pg_pool.clone(),
        )));
        let solana_block_storage =
            Arc::new(pg_storage::SolanaBlockStorage::new(pg_pool, first_slot));
        Ok((solana_block_storage, ethereum_block_storage))
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub struct RollupIndexerConfig {
    pub max_slot_history: Option<Slot>,
    pub block_parser: BlockParserConfig,

    #[serde(default)]
    pub block_producer: Option<BlockProducerConfig>,
}

impl RollupIndexerConfig {
    pub fn block_production_api_enabled(&self) -> bool {
        self.block_producer.is_some()
    }

    pub fn init(
        &self,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
        ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
        program_id: Option<Pubkey>,
    ) -> RollupIndexer {
        let block_parser = self
            .block_parser
            .init(solana_block_storage.clone(), program_id);

        let block_producer = self.block_producer.as_ref().map(|c| {
            c.init(ethereum_block_storage.clone())
                .expect("Failed to create block producer")
        });

        RollupIndexer::new(
            block_parser,
            solana_block_storage.clone(),
            ethereum_block_storage.clone(),
            block_producer,
            self.max_slot_history,
        )
    }
}
