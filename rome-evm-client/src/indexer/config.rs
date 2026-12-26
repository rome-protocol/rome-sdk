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
    /// When one Solana tx carries several Rome instructions, give each EVM tx the
    /// events, exit reason and gas of its own instruction only (its own slice of the
    /// tx's log messages), not those of the whole Solana tx. Applies to slots indexed
    /// after the setting is on; stored data is not changed. Off by default (absent):
    /// every instruction gets the whole tx's logs, byte-identical to before.
    #[serde(default)]
    pub per_instruction_tx_result: bool,
    /// Also index Rome EVM program calls that another Solana program issues by CPI
    /// (`meta.inner_instructions`); without it only top-level Rome instructions are
    /// indexed. Each CPI'd
    /// call takes its own nested slice of the tx's logs, so this REQUIRES
    /// `per_instruction_tx_result` (a config that sets this without it does not load).
    /// Applies to slots indexed after the setting is on; stored data is not changed.
    /// Off by default (absent): the output is byte-identical to before.
    #[serde(default)]
    pub index_cpi_rome_calls: bool,
    /// Count a `Program data:` log line as Rome's only when the Rome program itself wrote
    /// it (the innermost open invocation at that line is Rome's). Recommended on. Independent
    /// of the other two settings. Applies
    /// to slots indexed after the setting is on; stored data is not changed. Off by default
    /// (absent): the output is byte-identical to before.
    #[serde(default)]
    pub rome_program_logs_only: bool,
    /// A Rome instruction whose log the runtime cut (`Log truncated` at or before the end of
    /// its lines) is incomplete: it gets no receipt, logs or legs, an error line and the
    /// `rome_log_truncated_total` counter. Recommended on. Independent of the other settings.
    /// Applies to slots indexed
    /// after the setting is on; stored data is not changed. Off by default (absent): the
    /// output is byte-identical to before.
    #[serde(default)]
    pub reject_truncated_logs: bool,
    /// From this Solana slot on, a Solana-wallet external-V1 tx (an unsigned EIP-1559 body
    /// authorised by an Ed25519 verifier, through `DoTx`, `DoTxIterative` or the holder routes)
    /// is stored under `keccak256("RomeSolanaV1TxId" || keccak256(0x02 || body) || wallet
    /// pubkey)`, which includes the wallet, instead of `keccak256(0x02 || body)`. Each leg is
    /// decided by its own slot; stored data is not changed, and a re-index
    /// of slots at or after it without the setting rewrites those ids. The old id stays
    /// findable through the `evm_tx_v1_alias` table (migration 2026-11-18-000000) and the
    /// storage setting `solana_v1_old_id_lookup`. Set the same slot on every indexer of a
    /// chain. Off by default (absent): the output is byte-identical to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana_v1_sender_bound_id_slot: Option<Slot>,
}

/// The reason a `BlockParserConfig` with the CPI setting but not the per-instruction one is refused.
const CPI_NEEDS_PER_INSTRUCTION: &str =
    "block_parser.index_cpi_rome_calls requires block_parser.per_instruction_tx_result: \
     without per-instruction log slicing a CPI'd Rome call would get the whole transaction's logs";

fn deserialize_validated_block_parser<'de, D>(deserializer: D) -> Result<BlockParserConfig, D::Error>
where
    D: Deserializer<'de>,
{
    let config = BlockParserConfig::deserialize(deserializer)?;
    config.validate().map_err(serde::de::Error::custom)?;
    Ok(config)
}

impl BlockParserConfig {
    /// Settings that depend on each other: `index_cpi_rome_calls` needs
    /// `per_instruction_tx_result`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.index_cpi_rome_calls && !self.per_instruction_tx_result {
            return Err(CPI_NEEDS_PER_INSTRUCTION);
        }
        Ok(())
    }

    pub fn init(
        &self,
        solana_block_storage: Arc<dyn SolanaBlockStorage>,
        program_id: Option<Pubkey>,
    ) -> Arc<RwLock<BlockParser>> {
        tracing::info!("Initializing block parser...");
        if let Err(reason) = self.validate() {
            panic!("invalid block_parser config: {reason}");
        }
        Arc::new(RwLock::new(BlockParser {
            solana_block_storage,
            program_id: program_id.unwrap_or(self.program_id.expect(
                "program_id is required either in block_loader or in block_parser config section",
            )),
            chain_id: self.chain_id,
            parse_mode: self.parse_mode,
            enable_deposit_slot: self.enable_deposit_slot,
            settle_deposit_synthesis: self.settle_deposit_synthesis,
            per_instruction_tx_result: self.per_instruction_tx_result,
            index_cpi_rome_calls: self.index_cpi_rome_calls,
            rome_program_logs_only: self.rome_program_logs_only,
            reject_truncated_logs: self.reject_truncated_logs,
            solana_v1_sender_bound_id_slot: self.solana_v1_sender_bound_id_slot,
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
        self.init_with(false, false)
    }

    /// `init` with `keep_cpi_rome_calls` (`SolanaBlockLoaderConfig::index_cpi_rome_calls`) and
    /// `refetch_truncated_logs` (`SolanaBlockLoaderConfig::refetch_truncated_logs`).
    pub fn init_with(
        &self,
        keep_cpi_rome_calls: bool,
        refetch_truncated_logs: bool,
    ) -> Arc<MultiplexedSolanaClient> {
        tracing::info!("Initializing multiplexed solana client...");
        Arc::new(MultiplexedSolanaClient {
            keep_cpi_rome_calls,
            refetch_truncated_logs,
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

    /// Recheck the stored blocks of a finalizing slot, then mark the slot Finalized (a failed
    /// recheck leaves it unmarked for the next pass). Off by default: the slot is marked first
    /// and rechecked after.
    #[serde(default)]
    pub finalize_after_recheck: bool,

    /// Load through the confirmed slot itself; by default the newest slot waits one more pass.
    /// Off by default. The rollup indexer's own `index_head_slot` covers the parser side.
    #[serde(default)]
    pub index_head_slot: bool,

    /// Run the finalized update at least every this many milliseconds, also in a pass that
    /// stored blocks or found the newest slot not yet available, not only in the caught-up
    /// pass. Meant to be set together with `index_head_slot`. Off by default (absent):
    /// finalization runs in the caught-up pass only.
    #[serde(default)]
    pub finalize_interval_ms: Option<u64>,

    /// Also keep the transactions whose only Rome instruction is a CPI (no top-level Rome
    /// instruction) when loading a block, so the block parser's `index_cpi_rome_calls` finds
    /// them: without this they are fetched and dropped, and never stored. No extra RPC call
    /// (`getSignaturesForAddress(Rome)` already returns them and `getTransaction` already
    /// fetches them); only those transactions are now stored. Must equal
    /// `block_parser.index_cpi_rome_calls`: `StandaloneIndexer` refuses to start when they
    /// differ. Off by default (absent): the stored blocks are byte-identical to before.
    #[serde(default)]
    pub index_cpi_rome_calls: bool,

    /// Fetch a transaction again, once, from the primary providers (not the emergency ones)
    /// when the one just loaded has a cut log (`Log truncated`) and is going to be stored, and
    /// store the new copy if its log is not cut. A node's log limit is its own, so another
    /// provider may hold the whole log. Unlike `index_cpi_rome_calls` it need not equal the
    /// block parser's setting: the parser's `reject_truncated_logs` is what keeps a cut
    /// log out of the index. Off by default (absent): no extra RPC call and the stored blocks
    /// are byte-identical to before.
    #[serde(default)]
    pub refetch_truncated_logs: bool,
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
            client: self
                .client
                .init_with(self.index_cpi_rome_calls, self.refetch_truncated_logs),
            finalize_after_recheck: self.finalize_after_recheck,
            index_head_slot: self.index_head_slot,
            replace_lock: None,
            finalize_interval: self.finalize_interval_ms.map(Duration::from_millis),
            last_finalize: std::sync::Mutex::new(None),
            index_cpi_rome_calls: self.index_cpi_rome_calls,
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EthereumStorageConfig {
    PgStorage {
        connection: pg_storage::config::PgPoolConfig,
        /// Run every Postgres read on the blocking pool instead of a tokio worker,
        /// so reads do not occupy the workers. Off by
        /// default: absent, reads run inline as before.
        #[serde(default)]
        pg_reads_off_workers: bool,
        /// Serve `eth_getLogs` from `get_logs_for_block_range_filtered_index_bounds`,
        /// which finds the slot bounds of the block window from its two ends instead
        /// of reading every block in it (one index-ordered lookup per end). Same rows,
        /// same order. Off by default: absent, the call is the old
        /// `get_logs_for_block_range_filtered` exactly. The migration that creates the
        /// new function must be applied before this is turned on. Exact only on chains
        /// whose block number equals the Solana slot (hercules `parse_mode:
        /// single_state_slot_aligned`); leave it off on `single_state` (producer-mode)
        /// chains, where a skipped-then-reused block number can put a row's slot outside
        /// the window-end slots.
        #[serde(default)]
        get_logs_index_bounds: bool,
        /// With `get_logs_index_bounds` on, check at startup that every `eth_block` row
        /// has block number == slot, and refuse to start if one does not (the index-bounds
        /// query silently drops logs on such a chain). Off by default; has no effect while
        /// `get_logs_index_bounds` is off. Costs one scan of `eth_block` at start.
        #[serde(default)]
        get_logs_index_bounds_guard: bool,
        /// Most Postgres reads that may be in flight at once. A read past the limit fails
        /// at once with "too many database reads in flight" instead of queueing; its
        /// permit is held until its blocking work ends. Absent or `0`: no limit, as before.
        #[serde(default)]
        pg_read_max_in_flight: Option<usize>,
        /// With `pg_read_max_in_flight` on: longest a read may wait for a worker and a
        /// connection, in milliseconds, before it is abandoned without running. Absent or
        /// `0`: bounded only by the pool's connection timeout.
        #[serde(default)]
        pg_read_max_wait_ms: Option<u64>,
        /// Most matching logs one `eth_getLogs` may return; more is an error ("returned
        /// more than N logs"), never a truncation. Absent or `0`: no limit, as before.
        #[serde(default)]
        get_logs_max_logs: Option<usize>,
        /// Most estimated response bytes of matching logs one `eth_getLogs` may return;
        /// more is an error ("returned more than N bytes of logs"). Absent or `0`: no
        /// limit, as before.
        #[serde(default)]
        get_logs_max_response_bytes: Option<usize>,
        /// A receipt's `logIndex` is the block-wide index of the log, the one `eth_getLogs`
        /// returns for it. Off by default (absent): the receipt `logIndex` keeps its
        /// earlier value. Reads only; stored data is not changed.
        #[serde(default)]
        receipt_log_index_fix: bool,
        /// A transaction, receipt or Solana-signature lookup that finds nothing by its id also
        /// tries the id as the old id (`keccak256(0x02 || body)`) of a Solana-wallet tx that
        /// Hercules stored under a sender-bound id (`solana_v1_sender_bound_id_slot`), and
        /// answers with that tx when the old id maps to exactly one tx that has a result. One
        /// SQL call, so no extra round trip. Off by default (absent): the SQL and the answers are
        /// what they were. Needs migration 2026-11-18-000000. Turn it on in the proxies before
        /// the indexers' slot.
        #[serde(default)]
        solana_v1_old_id_lookup: bool,
        /// Blocks and receipts are read with `logsBloom` computed from their logs, and a
        /// block with transactions with a `transactionsRoot` and `receiptsRoot` that are not
        /// the empty-list root (a marker, not a real trie). A block without transactions is
        /// unchanged. Off by default (absent): an empty bloom and the empty-list root, as
        /// before. Computed on read; stored data is not changed. One more query for a block
        /// that has transactions.
        #[serde(default)]
        fill_block_fields: bool,
    },
    InMemory,
}

impl EthereumStorageConfig {
    pub fn init(&self) -> ProgramResult<Arc<dyn EthereumBlockStorage>> {
        tracing::info!("Initializing ethereum block storage...");
        Ok(match self {
            EthereumStorageConfig::PgStorage {
                connection,
                pg_reads_off_workers,
                get_logs_index_bounds,
                get_logs_index_bounds_guard,
                pg_read_max_in_flight,
                pg_read_max_wait_ms,
                get_logs_max_logs,
                get_logs_max_response_bytes,
                receipt_log_index_fix,
                solana_v1_old_id_lookup,
                fill_block_fields,
            } => {
                let pool = Arc::new(connection.init()?);
                if *get_logs_index_bounds && *get_logs_index_bounds_guard {
                    pg_storage::EthereumBlockStorage::ensure_block_numbers_equal_slots(&pool)?;
                }
                // Absent or 0 is off for each of these.
                let nonzero = |v: &Option<usize>| v.filter(|n| *n > 0);
                Arc::new(
                    pg_storage::EthereumBlockStorage::new(pool)
                        .with_pg_reads_off_workers(*pg_reads_off_workers)
                        .with_get_logs_index_bounds(*get_logs_index_bounds)
                        .with_receipt_log_index_fix(*receipt_log_index_fix)
                        .with_solana_v1_old_id_lookup(*solana_v1_old_id_lookup)
                        .with_fill_block_fields(*fill_block_fields)
                        .with_read_admission(pg_storage::ReadAdmission::new(
                            pg_read_max_in_flight.unwrap_or(0),
                            pg_read_max_wait_ms.map(Duration::from_millis),
                        ))
                        .with_get_logs_limits(
                            nonzero(get_logs_max_logs),
                            nonzero(get_logs_max_response_bytes),
                        ),
                )
            }
            EthereumStorageConfig::InMemory => Arc::new(inmemory::EthereumBlockStorage),
        })
    }
}
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct StorageConfig {
    connection: pg_storage::config::PgPoolConfig,
    /// Same setting as `EthereumStorageConfig::PgStorage::pg_reads_off_workers`
    /// (off by default).
    #[serde(default)]
    pg_reads_off_workers: bool,
    /// Write an `evm_tx_sol_tx` row for every EVM tx of a Solana tx, so a pack of Rome calls
    /// or Rome calls made by CPI each have their own signature and legs. Needs the migrations
    /// `2026-11-12-000000` and `2026-11-12-000001` (they drop `UNIQUE (slot_number,
    /// sol_signature)`). Off by default (absent): only the first EVM tx of a Solana tx gets a
    /// row, as the constraint allowed. Applies to slots indexed after the setting is on; stored
    /// rows are not rewritten (re-index a slot range to add the missing rows).
    #[serde(default)]
    one_leg_per_evm_tx: bool,
    /// The cleanup of a slot range (`clean_from_slot`, run on a reorg event and in recovery
    /// mode) also deletes the `evm_log` and `evm_tx_sol_tx` rows of the removed slots.
    /// Needs the migration
    /// `2026-11-04-000002` (`invalidate_rome_from_slot`). Off by default (absent): the cleanup
    /// deletes only `eth_block_txs`, `eth_block` and `evm_tx_result`, as before.
    #[serde(default)]
    clean_from_slot_removes_logs_and_legs: bool,
}

impl StorageConfig {
    pub async fn init(
        self,
        first_slot: Slot,
    ) -> ProgramResult<(Arc<dyn SolanaBlockStorage>, Arc<dyn EthereumBlockStorage>)> {
        let pg_pool = self.connection.init()?;
        let ethereum_block_storage = Arc::new(
            pg_storage::EthereumBlockStorage::new(Arc::new(pg_pool.clone()))
                .with_pg_reads_off_workers(self.pg_reads_off_workers)
                .with_one_leg_per_evm_tx(self.one_leg_per_evm_tx)
                .with_clean_removes_logs_and_legs(self.clean_from_slot_removes_logs_and_legs),
        );
        let solana_block_storage =
            Arc::new(pg_storage::SolanaBlockStorage::new(pg_pool, first_slot));
        Ok((solana_block_storage, ethereum_block_storage))
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub struct RollupIndexerConfig {
    pub max_slot_history: Option<Slot>,
    #[serde(deserialize_with = "deserialize_validated_block_parser")]
    pub block_parser: BlockParserConfig,

    #[serde(default)]
    pub block_producer: Option<BlockProducerConfig>,

    /// Parse through the newest stored Solana slot; by default the parser stops one slot short
    /// and parses the newest slot once a newer one is stored. Off by default. The block
    /// loader's own `index_head_slot` covers the loader side.
    #[serde(default)]
    pub index_head_slot: bool,

    /// A reorg event never moves the parser's cursor forward: it goes to the event's slot or the
    /// slot the pass stopped at, whichever is lower. Off by default (absent): the cursor goes to
    /// the event's slot. Always in force
    /// with the replace guard of `finalize_after_recheck`.
    #[serde(default)]
    pub reorg_cursor_never_forward: bool,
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
        .with_index_head_slot(self.index_head_slot)
        .with_reorg_cursor_never_forward(self.reorg_cursor_never_forward)
    }
}

#[cfg(test)]
mod get_logs_index_bounds_config_tests {
    use super::*;

    fn flag(json_extra: &str) -> bool {
        let json = format!(
            r#"{{"type":"pg_storage","connection":{{"database_url":"postgres://u:p@h/db"}}{json_extra}}}"#
        );
        match serde_json::from_str::<EthereumStorageConfig>(&json).expect("parses") {
            EthereumStorageConfig::PgStorage {
                get_logs_index_bounds,
                ..
            } => get_logs_index_bounds,
            EthereumStorageConfig::InMemory => unreachable!("pg_storage was given"),
        }
    }

    /// Absent means off: an existing proxy config keeps today's behaviour.
    #[test]
    fn get_logs_index_bounds_is_off_unless_set() {
        assert!(!flag(""));
        assert!(!flag(r#","get_logs_index_bounds":false"#));
        assert!(flag(r#","get_logs_index_bounds":true"#));
    }
}

#[cfg(test)]
mod clean_from_slot_config_tests {
    use super::*;

    /// Absent means off: an existing hercules config keeps today's cleanup.
    #[test]
    fn clean_from_slot_removes_logs_and_legs_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(r#"{{"connection":{{"database_url":"postgres://u:p@h/db"}}{extra}}}"#);
            serde_json::from_str::<StorageConfig>(&json)
                .expect("parses")
                .clean_from_slot_removes_logs_and_legs
        };
        assert!(!parse(""));
        assert!(!parse(r#","clean_from_slot_removes_logs_and_legs":false"#));
        assert!(parse(r#","clean_from_slot_removes_logs_and_legs":true"#));
    }
}

#[cfg(test)]
mod storage_limit_config_tests {
    use super::*;

    type Parsed = (
        bool,
        Option<usize>,
        Option<u64>,
        Option<usize>,
        Option<usize>,
    );

    fn parse(json_extra: &str) -> Parsed {
        let json = format!(
            r#"{{"type":"pg_storage","connection":{{"database_url":"postgres://u:p@h/db"}}{json_extra}}}"#
        );
        match serde_json::from_str::<EthereumStorageConfig>(&json).expect("parses") {
            EthereumStorageConfig::PgStorage {
                get_logs_index_bounds_guard,
                pg_read_max_in_flight,
                pg_read_max_wait_ms,
                get_logs_max_logs,
                get_logs_max_response_bytes,
                ..
            } => (
                get_logs_index_bounds_guard,
                pg_read_max_in_flight,
                pg_read_max_wait_ms,
                get_logs_max_logs,
                get_logs_max_response_bytes,
            ),
            EthereumStorageConfig::InMemory => unreachable!("pg_storage was given"),
        }
    }

    /// An existing proxy config sets none of these: every one is off.
    #[test]
    fn every_limit_is_off_unless_set() {
        assert_eq!(parse(""), (false, None, None, None, None));
    }

    #[test]
    fn limits_parse_from_the_proxy_config() {
        assert_eq!(
            parse(
                r#","get_logs_index_bounds_guard":true,"pg_read_max_in_flight":12,"pg_read_max_wait_ms":3000,"get_logs_max_logs":20000,"get_logs_max_response_bytes":33554432"#
            ),
            (true, Some(12), Some(3000), Some(20_000), Some(33_554_432))
        );
    }
}

#[cfg(test)]
mod per_instruction_settings_tests {
    use super::*;

    /// Absent means off: an existing hercules config keeps today's behaviour.
    #[test]
    fn per_instruction_tx_result_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(r#"{{"chain_id":1,"parse_mode":"single_state"{extra}}}"#);
            serde_json::from_str::<BlockParserConfig>(&json)
                .expect("parses")
                .per_instruction_tx_result
        };
        assert!(!parse(""));
        assert!(!parse(r#","per_instruction_tx_result":false"#));
        assert!(parse(r#","per_instruction_tx_result":true"#));
    }

    /// Absent means off: an existing proxy config keeps today's receipt `logIndex`.
    #[test]
    fn receipt_log_index_fix_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(
                r#"{{"type":"pg_storage","connection":{{"database_url":"postgres://u:p@h/db"}}{extra}}}"#
            );
            match serde_json::from_str::<EthereumStorageConfig>(&json).expect("parses") {
                EthereumStorageConfig::PgStorage {
                    receipt_log_index_fix,
                    ..
                } => receipt_log_index_fix,
                EthereumStorageConfig::InMemory => unreachable!("pg_storage was given"),
            }
        };
        assert!(!parse(""));
        assert!(!parse(r#","receipt_log_index_fix":false"#));
        assert!(parse(r#","receipt_log_index_fix":true"#));
    }

    /// Absent means off: an existing proxy config keeps today's block and receipt fields.
    #[test]
    fn fill_block_fields_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(
                r#"{{"type":"pg_storage","connection":{{"database_url":"postgres://u:p@h/db"}}{extra}}}"#
            );
            match serde_json::from_str::<EthereumStorageConfig>(&json).expect("parses") {
                EthereumStorageConfig::PgStorage {
                    fill_block_fields, ..
                } => fill_block_fields,
                EthereumStorageConfig::InMemory => unreachable!("pg_storage was given"),
            }
        };
        assert!(!parse(""));
        assert!(!parse(r#","fill_block_fields":false"#));
        assert!(parse(r#","fill_block_fields":true"#));
    }

    /// Absent means off: an existing proxy config keeps today's lookups and SQL.
    #[test]
    fn solana_v1_old_id_lookup_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(
                r#"{{"type":"pg_storage","connection":{{"database_url":"postgres://u:p@h/db"}}{extra}}}"#
            );
            match serde_json::from_str::<EthereumStorageConfig>(&json).expect("parses") {
                EthereumStorageConfig::PgStorage {
                    solana_v1_old_id_lookup,
                    ..
                } => solana_v1_old_id_lookup,
                EthereumStorageConfig::InMemory => unreachable!("pg_storage was given"),
            }
        };
        assert!(!parse(""));
        assert!(!parse(r#","solana_v1_old_id_lookup":false"#));
        assert!(parse(r#","solana_v1_old_id_lookup":true"#));
    }
}

#[cfg(test)]
mod one_leg_per_evm_tx_config_tests {
    use super::*;

    /// Absent means off: an existing hercules config keeps writing what it wrote.
    #[test]
    fn one_leg_per_evm_tx_is_off_unless_set() {
        let parse = |extra: &str| -> bool {
            let json = format!(r#"{{"connection":{{"database_url":"postgres://u:p@h/db"}}{extra}}}"#);
            serde_json::from_str::<StorageConfig>(&json)
                .expect("parses")
                .one_leg_per_evm_tx
        };
        assert!(!parse(""));
        assert!(!parse(r#","one_leg_per_evm_tx":false"#));
        assert!(parse(r#","one_leg_per_evm_tx":true"#));
    }
}

#[cfg(test)]
mod index_cpi_rome_calls_config_tests {
    use super::*;

    fn parse(extra: &str) -> Result<BlockParserConfig, serde_json::Error> {
        let json = format!(r#"{{"chain_id":1,"parse_mode":"single_state"{extra}}}"#);
        serde_json::from_str::<BlockParserConfig>(&json)
    }

    /// The field the config files use for the block parser: parsed and validated the way
    /// `RollupIndexerConfig::block_parser` is.
    #[derive(Deserialize, Debug)]
    struct Wrapper {
        #[serde(deserialize_with = "deserialize_validated_block_parser")]
        block_parser: BlockParserConfig,
    }

    fn load(extra: &str) -> Result<Wrapper, serde_json::Error> {
        let json = format!(
            r#"{{"block_parser":{{"chain_id":1,"parse_mode":"single_state"{extra}}}}}"#
        );
        serde_json::from_str::<Wrapper>(&json)
    }

    /// Absent means off: an existing hercules config keeps today's behaviour.
    #[test]
    fn index_cpi_rome_calls_is_off_unless_set() {
        assert!(!parse("").unwrap().index_cpi_rome_calls);
        assert!(!parse(r#","index_cpi_rome_calls":false"#).unwrap().index_cpi_rome_calls);
        assert!(parse(r#","index_cpi_rome_calls":true"#).unwrap().index_cpi_rome_calls);
        assert!(load("").is_ok());
    }

    #[test]
    fn index_cpi_rome_calls_without_per_instruction_tx_result_does_not_load() {
        for extra in [
            r#","index_cpi_rome_calls":true"#,
            r#","index_cpi_rome_calls":true,"per_instruction_tx_result":false"#,
        ] {
            let err = load(extra).expect_err("must be refused").to_string();
            assert!(
                err.contains("requires block_parser.per_instruction_tx_result"),
                "{err}"
            );
        }
        let loaded =
            load(r#","index_cpi_rome_calls":true,"per_instruction_tx_result":true"#).unwrap();
        assert!(loaded.block_parser.index_cpi_rome_calls);
        assert!(loaded.block_parser.per_instruction_tx_result);
        // Per-instruction alone stays valid.
        assert!(load(r#","per_instruction_tx_result":true"#).is_ok());
    }
}

#[cfg(test)]
mod rome_program_logs_only_config_tests {
    use super::*;

    #[derive(Deserialize, Debug)]
    struct Wrapper {
        #[serde(deserialize_with = "deserialize_validated_block_parser")]
        block_parser: BlockParserConfig,
    }

    fn load(extra: &str) -> Result<Wrapper, serde_json::Error> {
        let json = format!(
            r#"{{"block_parser":{{"chain_id":1,"parse_mode":"single_state"{extra}}}}}"#
        );
        serde_json::from_str::<Wrapper>(&json)
    }

    /// Absent means off: an existing hercules config keeps today's behaviour. The setting
    /// needs neither of the other two.
    #[test]
    fn rome_program_logs_only_is_off_unless_set_and_stands_alone() {
        assert!(!load("").unwrap().block_parser.rome_program_logs_only);
        assert!(!load(r#","rome_program_logs_only":false"#).unwrap().block_parser.rome_program_logs_only);
        let on = load(r#","rome_program_logs_only":true"#).unwrap().block_parser;
        assert!(on.rome_program_logs_only);
        assert!(!on.per_instruction_tx_result && !on.index_cpi_rome_calls);
    }
}

#[cfg(test)]
mod reject_truncated_logs_config_tests {
    use super::*;

    #[derive(Deserialize, Debug)]
    struct Wrapper {
        #[serde(deserialize_with = "deserialize_validated_block_parser")]
        block_parser: BlockParserConfig,
    }

    fn load(extra: &str) -> Result<Wrapper, serde_json::Error> {
        let json = format!(
            r#"{{"block_parser":{{"chain_id":1,"parse_mode":"single_state"{extra}}}}}"#
        );
        serde_json::from_str::<Wrapper>(&json)
    }

    /// Absent means off: an existing hercules config keeps today's behaviour. The setting
    /// needs none of the others.
    #[test]
    fn reject_truncated_logs_is_off_unless_set_and_stands_alone() {
        assert!(!load("").unwrap().block_parser.reject_truncated_logs);
        assert!(!load(r#","reject_truncated_logs":false"#).unwrap().block_parser.reject_truncated_logs);
        let on = load(r#","reject_truncated_logs":true"#).unwrap().block_parser;
        assert!(on.reject_truncated_logs);
        assert!(!on.per_instruction_tx_result && !on.index_cpi_rome_calls && !on.rome_program_logs_only);
    }

    /// The loader's refetch is off unless set, and independent of the parser's setting.
    #[test]
    fn refetch_truncated_logs_is_off_unless_set() {
        let loader = |extra: &str| {
            let json = format!(
                r#"{{"program_id":"11111111111111111111111111111111","commitment":"confirmed","client":{{"providers":[]}}{extra}}}"#
            );
            serde_json::from_str::<SolanaBlockLoaderConfig>(&json).unwrap()
        };
        assert!(!loader("").refetch_truncated_logs);
        assert!(!loader(r#","refetch_truncated_logs":false"#).refetch_truncated_logs);
        assert!(loader(r#","refetch_truncated_logs":true"#).refetch_truncated_logs);
    }
}

#[cfg(test)]
mod solana_v1_sender_bound_id_config_tests {
    use super::*;

    #[derive(Deserialize, Debug)]
    struct Wrapper {
        #[serde(deserialize_with = "deserialize_validated_block_parser")]
        block_parser: BlockParserConfig,
    }

    fn load(extra: &str) -> Result<Wrapper, serde_json::Error> {
        let json = format!(
            r#"{{"block_parser":{{"chain_id":1,"parse_mode":"single_state"{extra}}}}}"#
        );
        serde_json::from_str::<Wrapper>(&json)
    }

    /// Absent means off, and the slot stands alone: it needs none of the other settings.
    #[test]
    fn solana_v1_sender_bound_id_slot_is_off_unless_set() {
        assert_eq!(load("").unwrap().block_parser.solana_v1_sender_bound_id_slot, None);
        let on = load(r#","solana_v1_sender_bound_id_slot":521000000"#).unwrap().block_parser;
        assert_eq!(on.solana_v1_sender_bound_id_slot, Some(521_000_000));
        assert!(!on.per_instruction_tx_result && !on.index_cpi_rome_calls);
        assert!(!on.rome_program_logs_only && !on.reject_truncated_logs);
    }
}
