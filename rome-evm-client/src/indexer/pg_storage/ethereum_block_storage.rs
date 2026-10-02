use {
    crate::{
        error::{
            ProgramResult,
            RomeEvmError::{self, Custom},
        },
        indexer::{
            ethereum_block_storage::{EthBlockId, FinalizedBlock, ProducerParams, ReproduceParams},
            parsers::block_parser::EthBlock,
            pending_blocks::{PendingBlocks, PendingL1Block, PendingL2Block},
            pg_storage::{
                transaction_storage::{resolve_tx_identity, TransactionStorage},
                types::{ReceiptParams, SlotStatus},
                PgPool,
            },
            produced_blocks::{BlockParams, ProducedBlocks},
            BlockParseResult, BlockType, TxResult,
        },
    },
    async_trait::async_trait,
    diesel::{
        self, define_sql_function,
        deserialize::{self, FromSql},
        pg::{Pg, PgValue},
        prelude::*,
        serialize::{self, Output, ToSql},
        sql_types::{self, Array, BigInt, Binary, Integer, Jsonb, Nullable, Text, VarChar},
        Connection, Queryable, RunQueryDsl, Selectable,
    },
    ethers::{
        abi::AbiEncode,
        prelude::{Block, Log, Transaction, TransactionReceipt, TxHash, H256, U256, U64},
        types::Address,
    },
    rlp::{Decodable, Rlp},
    solana_sdk::{bs58, clock::Slot},
    std::{
        collections::{btree_map, BTreeMap},
        fmt::Debug,
        io::Write,
        str::FromStr,
        sync::Arc,
    },
};

impl FromSql<Jsonb, Pg> for TxResult {
    fn from_sql(bytes: PgValue) -> deserialize::Result<Self> {
        serde_json::from_slice(bytes.as_bytes()).map_err(Into::into)
    }
}

impl ToSql<Jsonb, Pg> for TxResult {
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Pg>) -> serialize::Result {
        let json = serde_json::to_string(self)?;
        out.write_all(json.as_bytes())?;
        Ok(serialize::IsNull::No)
    }
}

#[derive(Queryable, Selectable, Debug)]
#[diesel(table_name = schema::pending_transactions_with_slot_statuses2)]
#[diesel(check_for_backend(diesel::pg::Pg))]
pub struct PendingTx {
    slot_number: i64,
    slot_status: SlotStatus,
    slot_blockhash: String,
    slot_timestamp: Option<i64>,
    slot_block_idx: i32,
    gas_recipient: Option<String>,
    eth_blockhash: Option<String>,
    tx_idx: i32,
    rlp: Vec<u8>,
    tx_result: serde_json::Value,
    tx_hash: String,
}

#[derive(QueryableByName, Debug)]
struct ReproducedBlockRow {
    #[diesel(sql_type = BigInt)]
    slot_number: i64,

    #[diesel(sql_type = Nullable<BigInt>)]
    slot_timestamp: Option<i64>,

    #[diesel(sql_type = Integer)]
    slot_block_idx: i32,

    #[diesel(sql_type = Nullable<Text>)]
    gas_recipient: Option<String>,

    #[diesel(sql_type = Text)]
    blockhash: String,

    #[diesel(sql_type = Nullable<Text>)]
    parent_hash: Option<String>,

    #[diesel(sql_type = BigInt)]
    block_number: i64,

    #[diesel(sql_type = Integer)]
    tx_idx: i32,

    #[diesel(sql_type = Binary)]
    rlp: Vec<u8>,

    #[diesel(sql_type = Jsonb)]
    tx_result: serde_json::Value,
}

impl PendingL1Block {
    fn new_from_pending_tx(tx: &PendingTx) -> Self {
        Self {
            blockhash: H256::from_slice(
                &bs58::decode(&tx.slot_blockhash)
                    .into_vec()
                    .unwrap_or_else(|_| {
                        panic!(
                            "Failed to decode L1 blockhash for slot {:?}",
                            tx.slot_number
                        )
                    }),
            ),
            timestamp: tx.slot_timestamp.map(U256::from).unwrap_or_else(|| {
                panic!("Slot timestamp is not set for slot {:?}", tx.slot_number)
            }),
            l2_blocks: BTreeMap::new(),
        }
    }

    fn new_from_reproduced_block_row(row: &ReproducedBlockRow) -> Self {
        Self {
            blockhash: H256::from_str(&row.blockhash).unwrap_or_else(|_| {
                panic!(
                    "Failed to decode L1 blockhash for slot {:?}",
                    row.slot_number
                )
            }),
            timestamp: row.slot_timestamp.map(U256::from).unwrap_or_else(|| {
                panic!("Slot timestamp is not set for slot {:?}", row.slot_number)
            }),
            l2_blocks: BTreeMap::new(),
        }
    }
}

impl PendingL2Block {
    fn new_with_gas_recipient(gas_recipient: &Option<String>) -> Self {
        Self {
            transactions: BTreeMap::new(),
            gas_recipient: gas_recipient.as_ref().map(|gas_recipient| {
                ethers::abi::Address::from_str(gas_recipient).unwrap_or_else(|_| {
                    panic!(
                        "Failed to decode gas_recipient for L2 block. gas_recipient = {:?}",
                        gas_recipient
                    )
                })
            }),
        }
    }

    fn new_from_pending_tx(pending_tx: &PendingTx) -> Self {
        Self::new_with_gas_recipient(&pending_tx.gas_recipient)
    }

    fn new_from_reproduced_block_row(row: &ReproducedBlockRow) -> Self {
        Self::new_with_gas_recipient(&row.gas_recipient)
    }
}

impl PendingBlocks {
    fn append_pending_tx(&mut self, tx: &PendingTx) -> ProgramResult<()> {
        match self
            .0
            .entry(tx.slot_number as Slot)
            .or_insert_with(|| PendingL1Block::new_from_pending_tx(tx))
            .l2_blocks
            .entry(tx.slot_block_idx as usize)
            .or_insert_with(|| PendingL2Block::new_from_pending_tx(tx))
            .transactions
            .entry(tx.tx_idx as usize)
        {
            btree_map::Entry::Vacant(entry) => {
                let mut decoded = Transaction::decode(&Rlp::new(&tx.rlp))?;
                // DoTxUnsigned txs mint a canonical hash keccak(sol_sig‖idx) not derivable from
                // the rlp; ethers recomputes keccak(rlp) on decode. eth_block_txs.tx_hash (surfaced
                // as PendingTx.tx_hash) is the canonical value — prefer it so blocks_produced keys
                // receipt_params on the canonical hash for every tx. No-op for ecdsa (the two are
                // equal). Mirrors resolve_tx_identity on the read path.
                decoded.hash = H256::from_str(&tx.tx_hash).unwrap_or(decoded.hash);
                entry.insert((decoded, serde_json::from_value(tx.tx_result.clone())?));
            }
            btree_map::Entry::Occupied(_) => {
                panic!("PendingBlock tx already occupied {:?}", tx)
            }
        }

        Ok(())
    }

    fn append_reproduced_block_row(&mut self, row: &ReproducedBlockRow) -> ProgramResult<()> {
        match self
            .0
            .entry(row.slot_number as Slot)
            .or_insert_with(|| PendingL1Block::new_from_reproduced_block_row(row))
            .l2_blocks
            .entry(row.slot_block_idx as usize)
            .or_insert_with(|| PendingL2Block::new_from_reproduced_block_row(row))
            .transactions
            .entry(row.tx_idx as usize)
        {
            btree_map::Entry::Vacant(entry) => {
                entry.insert((
                    Transaction::decode(&Rlp::new(&row.rlp))?,
                    serde_json::from_value(row.tx_result.clone())?,
                ));
            }
            btree_map::Entry::Occupied(_) => {
                panic!(
                    "DB data corrupted: Reproduce block already occupied {:?}",
                    row
                )
            }
        }

        Ok(())
    }
}

impl BlockParams {
    pub(crate) fn to_pg_literal(&self) -> String {
        let parent_hash = match self.parent_hash {
            Some(ph) => ph.encode_hex(),
            None => "NULL".to_string(),
        };

        format!(
            "({},{},{},{})",
            self.hash.encode_hex(),
            parent_hash,
            self.number,
            self.timestamp
        )
    }

    fn new_from_reproduced_block_row(row: &ReproducedBlockRow) -> Self {
        BlockParams {
            hash: H256::from_str(&row.blockhash).unwrap_or_else(|_| {
                panic!(
                    "DB data corrupted: Failed to decode blockhash from {:?}",
                    row
                )
            }),
            parent_hash: row.parent_hash.as_ref().map(|parent_hash| {
                H256::from_str(parent_hash).unwrap_or_else(|_| {
                    panic!(
                        "DB data corrupted: Failed to decode parent hash from {:?}",
                        row
                    )
                })
            }),
            number: U64::from(row.block_number),
            timestamp: row.slot_timestamp.map(U256::from).unwrap_or_else(|| {
                panic!(
                    "DB data corrupted: slot timestamp is not set for slot {:?}",
                    row
                )
            }),
        }
    }
}

impl ProducedBlocks {
    fn append_from_reproduced_block_row(&mut self, row: ReproducedBlockRow) {
        self.0
            .entry(row.slot_number as Slot)
            .or_default()
            .entry(row.slot_block_idx as usize)
            .or_insert_with(|| BlockParams::new_from_reproduced_block_row(&row));
    }
}

#[derive(QueryableByName, Debug)]
pub(crate) struct BlockHeaderRow {
    #[diesel(sql_type = Text)]
    block_gas_used: String,

    #[diesel(sql_type = Nullable<VarChar>)]
    gas_recipient: Option<String>,

    #[diesel(sql_type = Nullable<BigInt>)]
    slot_timestamp: Option<i64>,

    #[diesel(sql_type = VarChar)]
    blockhash: String,

    #[diesel(sql_type = Nullable<VarChar>)]
    parent_hash: Option<String>,

    #[diesel(sql_type = BigInt)]
    number: i64,
}

#[derive(QueryableByName, Debug)]
pub(crate) struct BlockTransactionHashRow {
    #[diesel(sql_type = VarChar)]
    pub(crate) tx_hash: String,
}

#[derive(QueryableByName, Debug)]
pub(crate) struct BlockTransactionRow {
    #[diesel(sql_type = VarChar)]
    pub(crate) tx_hash: String,

    #[diesel(sql_type = Binary)]
    pub(crate) rlp: Vec<u8>,

    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(crate) receipt_params: Option<serde_json::Value>,

    #[diesel(sql_type = Nullable<VarChar>)]
    pub(crate) from_address: Option<String>,
}

impl EthBlock {
    pub(crate) fn from_block_header_row(row: &BlockHeaderRow) -> ProgramResult<Self> {
        Ok(Self {
            block_gas_used: U256::from_dec_str(&row.block_gas_used).unwrap_or_else(|_| {
                panic!(
                    "DB data corrupted: Failed to parse block_gas_used from {:?}",
                    row
                )
            }),
            transactions: vec![],
            gas_recipient: row.gas_recipient.as_ref().map(|v| {
                Address::from_str(v).unwrap_or_else(|_| {
                    panic!(
                        "DB data corrupted: Failed to parse gas_recipient from {:?}",
                        row
                    )
                })
            }),
            slot_timestamp: row.slot_timestamp,
            block_params: Some(BlockParams {
                hash: H256::from_str(&row.blockhash).unwrap_or_else(|_| {
                    panic!(
                        "DB data corrupted: Failed to parse blockhash from {:?}",
                        row
                    )
                }),
                parent_hash: row.parent_hash.as_ref().map(|v| {
                    H256::from_str(v).unwrap_or_else(|_| {
                        panic!(
                            "DB data corrupted: Failed to parse parent_hash from {:?}",
                            row
                        )
                    })
                }),
                number: U64::from(row.number),
                timestamp: row.slot_timestamp.map(U256::from).unwrap_or_else(|| {
                    panic!(
                        "DB data corrupted: slot timestamp is not set for block {:?}",
                        row.number,
                    )
                }),
            }),
        })
    }
}

mod schema {
    use diesel;

    diesel::table! {
        pending_transactions_with_slot_statuses2 (slot_number, slot_block_idx, tx_idx) {
            slot_number -> BigInt,
            slot_status -> crate::indexer::pg_storage::types::SlotStatusMapping,
            slot_blockhash -> Text,
            slot_timestamp -> Nullable<BigInt>,
            slot_block_idx -> Integer,
            gas_recipient -> Nullable<VarChar>,
            eth_blockhash -> Nullable<VarChar>,
            tx_idx -> Integer,
            rlp -> Bytea,
            tx_result -> Jsonb,
            tx_hash -> VarChar,
        }
    }
}

define_sql_function! {
    fn latest_eth_block() -> Nullable<BigInt>;
}

define_sql_function! {
    fn get_block_number(hash: sql_types::VarChar) -> Nullable<BigInt>;
}

define_sql_function! {
    fn get_max_slot_produced() -> Nullable<BigInt>;
}

define_sql_function! {
    fn get_slot_for_eth_block(block_number: BigInt) -> Nullable<BigInt>;
}

pub struct EthereumBlockStorage {
    pool: Arc<PgPool>,
    transaction_storage: TransactionStorage,
}

impl EthBlock {
    #[tracing::instrument(name = "pg_storage::store_rollup_header_into_db", skip(self, conn), fields(slot = slot_number))]
    pub fn store_rollup_header_into_db(
        &self,
        slot_number: Slot,
        block_idx: usize,
        conn: &mut PgConnection,
    ) -> ProgramResult<()> {
        diesel::sql_query(
            "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, gas_recipient, slot_timestamp) \
                            VALUES ($1, $2, $3::NUMERIC, $4, $5) ON CONFLICT DO NOTHING;"
        )
            .bind::<BigInt, _>(slot_number as i64)
            .bind::<Integer, _>(block_idx as i32)
            .bind::<Text, _>(self.block_gas_used.to_string())
            .bind::<Nullable<VarChar>, _>(self.gas_recipient.map(|v| format!("0x{:x}", v)))
            .bind::<Nullable<BigInt>, _>(self.slot_timestamp)
            .execute(conn)?;

        Ok(())
    }

    #[tracing::instrument(name = "pg_storage::store_single_state_header_into_db", skip(self, conn, parse_result), fields(slot = slot_number))]
    pub fn store_single_state_header_into_db(
        &self,
        slot_number: Slot,
        block_idx: usize,
        conn: &mut PgConnection,
        parse_result: &BlockParseResult,
    ) -> ProgramResult<()> {
        diesel::sql_query(
            "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, gas_recipient, slot_timestamp, params) \
                            VALUES ($1, $2, $3::NUMERIC, $4, $5, $6::blockparams) ON CONFLICT DO NOTHING;"
        )
            .bind::<BigInt, _>(slot_number as i64)
            .bind::<Integer, _>(block_idx as i32)
            .bind::<Text, _>(self.block_gas_used.to_string())
            .bind::<Nullable<VarChar>, _>(self.gas_recipient.map(|v| format!("0x{:x}", v)))
            .bind::<Nullable<BigInt>, _>(self.slot_timestamp)
            .bind::<Text, _>(parse_result.block_params().to_pg_literal())
            .execute(conn)?;

        Ok(())
    }

    #[tracing::instrument(name = "pg_storage::store_single_state_receipt_params_into_db", skip(self, conn, parse_result), fields(slot = slot_number))]
    pub fn store_single_state_receipt_params_into_db(
        &self,
        slot_number: Slot,
        conn: &mut PgConnection,
        parse_result: &BlockParseResult,
    ) -> ProgramResult<()> {
        let by_hash: std::collections::HashMap<TxHash, (U256, usize)> = parse_result
            .transactions
            .iter()
            .map(|ft| (ft.tx.hash, (ft.tx_result.gas_report.gas_value, ft.tx_result.logs.len())))
            .collect();
        let ordered: Vec<(TxHash, U256, usize)> = self
            .transactions
            .iter()
            .filter_map(|h| by_hash.get(h).map(|(g, l)| (*h, *g, *l)))
            .collect();
        let (hashes, params) = receipt_params_rows(block_receipt_params(
            parse_result.solana_blockhash,
            U64::from(parse_result.slot_number),
            &ordered,
        ))?;
        if hashes.is_empty() {
            return Ok(());
        }
        // One statement for the whole block. Previously one UPDATE per tx: at 450 TPS
        // a 1024-slot catch-up batch issued ~180k serial round-trips here, which caps
        // indexing at ~1/latency (~190 statements/s) no matter how the DB is sized.
        // `receipt_params` is bound as text[] and cast, not jsonb[] — diesel's proven
        // array binds in this crate are Text/BigInt/Integer only.
        diesel::sql_query(
            "UPDATE evm_tx_result SET receipt_params = u.rp::jsonb \
             FROM unnest($1::text[], $2::text[]) AS u(hash, rp) \
             WHERE evm_tx_result.slot_number = $3 AND evm_tx_result.tx_hash = u.hash;",
        )
        .bind::<Array<Text>, _>(hashes)
        .bind::<Array<Text>, _>(params)
        .bind::<BigInt, _>(slot_number as i64)
        .execute(conn)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg_storage::store_txs_into_db", skip(self, conn), fields(slot = slot_number))]
    pub fn store_txs_into_db(
        &self,
        slot_number: Slot,
        block_idx: usize,
        conn: &mut PgConnection,
    ) -> ProgramResult<()> {
        let (hashes, tx_idxs) = block_tx_rows(&self.transactions);
        if hashes.is_empty() {
            return Ok(());
        }
        // One statement per block instead of one per tx — see the note in
        // store_single_state_receipt_params_into_db for why this is the hot path.
        diesel::sql_query(
            "INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) \
             SELECT $1, $2, u.hash, u.tx_idx FROM unnest($3::text[], $4::int[]) AS u(hash, tx_idx) \
             ON CONFLICT DO NOTHING;",
        )
        .bind::<BigInt, _>(slot_number as i64)
        .bind::<Integer, _>(block_idx as i32)
        .bind::<Array<Text>, _>(hashes)
        .bind::<Array<Integer>, _>(tx_idxs)
        .execute(conn)?;

        Ok(())
    }
}

/// Per-tx ReceiptParams for a block, accumulating block_gas_used + first_log_index
/// across txs in order. Mirrors SingleStateBlockProducer::blocks_produced. Pure.
pub(crate) fn block_receipt_params(
    blockhash: H256,
    block_number: U64,
    txs: &[(TxHash, U256, usize)], // (tx_hash, gas_value, logs_len) in block order
) -> Vec<(TxHash, ReceiptParams)> {
    let mut block_gas_used = U256::zero();
    let mut log_index = U256::zero();
    let mut out = Vec::with_capacity(txs.len());
    for (tx_index, (hash, gas_value, logs_len)) in txs.iter().enumerate() {
        out.push((
            *hash,
            ReceiptParams {
                blockhash,
                block_number,
                tx_index,
                block_gas_used,
                first_log_index: log_index,
            },
        ));
        block_gas_used += *gas_value;
        log_index += U256::from(*logs_len);
    }
    out
}

/// Parallel arrays for the bulk `eth_block_txs` insert: (tx_hash hex, tx_idx).
///
/// `tx_idx` is the position in the block's tx list, so it is taken BEFORE any
/// dedup — renumbering after dedup would silently change tx ordinals. On a
/// repeated hash the FIRST occurrence wins, which is what the per-row loop did:
/// it inserted the first and the later one hit `ON CONFLICT DO NOTHING`.
pub(crate) fn block_tx_rows(transactions: &[TxHash]) -> (Vec<String>, Vec<i32>) {
    let mut seen = std::collections::HashSet::with_capacity(transactions.len());
    let mut hashes = Vec::with_capacity(transactions.len());
    let mut tx_idxs = Vec::with_capacity(transactions.len());
    for (tx_idx, tx) in transactions.iter().enumerate() {
        if seen.insert(*tx) {
            hashes.push(tx.encode_hex());
            tx_idxs.push(tx_idx as i32);
        }
    }
    (hashes, tx_idxs)
}

/// Parallel arrays for the bulk `receipt_params` update: (tx_hash hex, json).
///
/// On a repeated hash the LAST value wins — the opposite of `block_tx_rows` —
/// because that UPDATE has no conflict clause, so in the per-row loop each
/// statement overwrote the previous one. `UPDATE … FROM unnest(…)` would
/// otherwise apply one matching row non-deterministically.
pub(crate) fn receipt_params_rows(
    pairs: Vec<(TxHash, ReceiptParams)>,
) -> ProgramResult<(Vec<String>, Vec<String>)> {
    let mut order: Vec<TxHash> = Vec::with_capacity(pairs.len());
    let mut latest: std::collections::HashMap<TxHash, ReceiptParams> =
        std::collections::HashMap::with_capacity(pairs.len());
    for (hash, rp) in pairs {
        if latest.insert(hash, rp).is_none() {
            order.push(hash);
        }
    }
    let mut hashes = Vec::with_capacity(order.len());
    let mut params = Vec::with_capacity(order.len());
    for hash in order {
        let rp = latest
            .remove(&hash)
            .ok_or_else(|| Custom("receipt_params_rows: missing dedup entry".to_string()))?;
        hashes.push(hash.encode_hex());
        params.push(serde_json::to_string(&rp)?);
    }
    Ok((hashes, params))
}

impl EthereumBlockStorage {
    pub fn new(pool: Arc<PgPool>) -> Self {
        Self {
            transaction_storage: TransactionStorage::new(pool.clone()),
            pool,
        }
    }
}

#[cfg(test)]
mod bulk_block_write_tests {
    use super::*;

    fn h(n: u64) -> TxHash {
        H256::from_low_u64_be(n)
    }

    fn rp(tx_index: usize) -> ReceiptParams {
        ReceiptParams {
            blockhash: h(9999),
            block_number: U64::from(7u64),
            tx_index,
            block_gas_used: U256::from(tx_index),
            first_log_index: U256::zero(),
        }
    }

    #[test]
    fn block_tx_rows_preserves_order_and_index() {
        let (hashes, idxs) = block_tx_rows(&[h(1), h(2), h(3)]);
        assert_eq!(hashes, vec![h(1).encode_hex(), h(2).encode_hex(), h(3).encode_hex()]);
        assert_eq!(idxs, vec![0, 1, 2]);
    }

    /// A repeated hash keeps the FIRST occurrence and its ORIGINAL ordinal — the
    /// surviving rows for h(1) and h(3) must stay at 0 and 2, not be renumbered
    /// to 0 and 1 after the duplicate is dropped.
    #[test]
    fn block_tx_rows_dedups_first_wins_without_renumbering() {
        let (hashes, idxs) = block_tx_rows(&[h(1), h(1), h(3)]);
        assert_eq!(hashes, vec![h(1).encode_hex(), h(3).encode_hex()]);
        assert_eq!(idxs, vec![0, 2]);
    }

    #[test]
    fn block_tx_rows_empty() {
        let (hashes, idxs) = block_tx_rows(&[]);
        assert!(hashes.is_empty() && idxs.is_empty());
    }

    #[test]
    fn receipt_params_rows_keeps_all_distinct() {
        let (hashes, params) =
            receipt_params_rows(vec![(h(1), rp(0)), (h(2), rp(1))]).expect("rows");
        assert_eq!(hashes, vec![h(1).encode_hex(), h(2).encode_hex()]);
        assert_eq!(params.len(), 2);
        assert!(params[1].contains("\"tx_index\":1"));
    }

    /// Opposite direction to block_tx_rows: the LAST value for a repeated hash is
    /// the one that must survive, matching the sequential overwriting UPDATEs.
    #[test]
    fn receipt_params_rows_dedups_last_wins() {
        let (hashes, params) =
            receipt_params_rows(vec![(h(1), rp(0)), (h(1), rp(5))]).expect("rows");
        assert_eq!(hashes, vec![h(1).encode_hex()]);
        assert_eq!(params.len(), 1);
        assert!(params[0].contains("\"tx_index\":5"), "last write must win: {}", params[0]);
    }

    /// The two arrays are bound to `unnest($1, $2)`, which zips positionally and
    /// pads the shorter side with NULLs — so equal length is a correctness
    /// requirement, not a nicety.
    #[test]
    fn bulk_arrays_are_equal_length() {
        let (h1, i1) = block_tx_rows(&[h(1), h(2), h(2), h(4)]);
        assert_eq!(h1.len(), i1.len());
        let (h2, p2) =
            receipt_params_rows(vec![(h(1), rp(0)), (h(2), rp(1)), (h(2), rp(2))]).expect("rows");
        assert_eq!(h2.len(), p2.len());
    }
}

#[async_trait]
impl crate::indexer::EthereumBlockStorage for EthereumBlockStorage {
    #[tracing::instrument(name = "pg_storage::get_pending_blocks", skip(self))]
    async fn get_pending_blocks(&self) -> ProgramResult<Option<ProducerParams>> {
        use self::schema::pending_transactions_with_slot_statuses2::dsl::*;
        let mut finalized_blocks = BTreeMap::new();
        let mut produced_blocks = BTreeMap::new();
        let mut pending_blocks = PendingBlocks::default();

        for tx in pending_transactions_with_slot_statuses2
            .select(PendingTx::as_select())
            .load::<PendingTx>(&mut self.pool.get()?)?
        {
            let block_id: EthBlockId = (tx.slot_number as Slot, tx.slot_block_idx as usize);
            if tx.slot_status == SlotStatus::Finalized {
                finalized_blocks
                    .entry(block_id)
                    .or_insert_with(|| tx.eth_blockhash
                        .clone()
                        .map(|v| H256::from_str(&v)
                            .unwrap_or_else(
                                |_| panic!(
                                    "DB data corrupted: Failed to decode finalized blockhash {:?} for block {:?}",
                                    v, block_id
                                )
                            )
                        )
                    );
            }

            if let Some(blockhash_val) = tx.eth_blockhash {
                produced_blocks
                    .entry(block_id)
                    .or_insert_with(|| H256::from_str(&blockhash_val).unwrap_or_else(|_| {
                        panic!(
                            "DB data corrupted: Failed to decode produced blockhash {:?} for block {:?}",
                            blockhash_val, block_id,
                        )
                    }));
            } else {
                pending_blocks.append_pending_tx(&tx)?;
            }
        }

        if pending_blocks.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ProducerParams {
                pending_blocks,
                parent_hash: produced_blocks.last_entry().map(|e| *e.get()),
                finalized_block: finalized_blocks.last_entry().map(|e| {
                    if let Some(blockhash_val) = e.get() {
                        FinalizedBlock::Produced(*blockhash_val)
                    } else {
                        FinalizedBlock::Pending(*e.key())
                    }
                }),
            }))
        }
    }

    #[tracing::instrument(name = "pg_storage::reproduce_blocks", skip(self), fields(from_slot = ?from_slot, to_slot = ?to_slot))]
    async fn reproduce_blocks(
        &self,
        from_slot: Slot,
        to_slot: Slot,
        last_known_block: U64,
    ) -> ProgramResult<Option<ReproduceParams>> {
        let rows: Vec<ReproducedBlockRow> =
            diesel::sql_query("SELECT * FROM reproduce_blocks2($1, $2)")
                .bind::<BigInt, _>(from_slot as i64)
                .bind::<BigInt, _>(to_slot as i64)
                .load(&mut self.pool.get()?)?;

        let mut pending_blocks = PendingBlocks::default();
        let mut expected_results = ProducedBlocks::default();

        for row in rows {
            if U64::from(row.block_number) <= last_known_block {
                continue;
            }

            pending_blocks.append_reproduced_block_row(&row)?;
            expected_results.append_from_reproduced_block_row(row);
        }

        Ok(if pending_blocks.is_empty() {
            None
        } else {
            Some(ReproduceParams {
                producer_params: ProducerParams {
                    parent_hash: expected_results.first().and_then(|v| v.parent_hash),
                    pending_blocks,
                    finalized_block: None,
                },
                expected_results,
            })
        })
    }

    async fn register_parse_results(
        &self,
        parse_results: BTreeMap<Slot, BlockParseResult>,
    ) -> ProgramResult<()> {
        if !parse_results.is_empty() {
            // Tx rows fan out across slots; eth_block below stays sequential.
            //
            // NOT gated on `slot_aligned`, deliberately. The gate exists for
            // parallelising `eth_block` itself, because a non-slot-aligned chain
            // chains `parent_hash` block to block. These three tables — `evm_tx`,
            // `evm_tx_result`, `evm_tx_sol_tx` — carry no such dependency and, per
            // the schema's foreign keys, none of them reference `eth_block`. So the
            // restart cursor (`MAX(slot_number) FROM eth_block WHERE params IS NOT
            // NULL`) cannot move until the sequential block below commits, in every
            // parse mode.
            self.transaction_storage
                .register_parse_results_parallel(&parse_results)
                .await?;

            self.pool.get()?.transaction(|conn| -> ProgramResult<()> {
                for (slot_number, parse_result) in parse_results {
                    for (block_idx, eth_block) in parse_result.eth_blocks.iter().enumerate() {
                        if parse_result.slot_aligned {
                            // Slot-aligned: write params now with number = slot, hash =
                            // Solana blockhash. No NULL-params rows are left, so
                            // get_pending_blocks returns none and the
                            // SingleStateBlockProducer/produce path stays dormant.
                            eth_block.store_single_state_header_into_db(
                                slot_number,
                                block_idx,
                                conn,
                                &parse_result,
                            )?;
                            eth_block.store_single_state_receipt_params_into_db(
                                slot_number,
                                conn,
                                &parse_result,
                            )?;
                        } else {
                            eth_block.store_rollup_header_into_db(slot_number, block_idx, conn)?;
                        }
                        eth_block.store_txs_into_db(slot_number, block_idx, conn)?;
                    }
                }

                Ok(())
            })?;
        }

        Ok(())
    }

    async fn latest_block(&self) -> ProgramResult<Option<U64>> {
        Ok(diesel::select(latest_eth_block())
            .get_result::<Option<i64>>(&mut self.pool.get()?)?
            .map(|v| v.into()))
    }

    async fn get_block_number(&self, hash: &H256) -> ProgramResult<Option<U64>> {
        Ok(diesel::select(get_block_number(hash.encode_hex()))
            .get_result::<Option<i64>>(&mut self.pool.get()?)?
            .map(|v| v.into()))
    }

    async fn get_block_by_number(
        &self,
        number: U64,
        full_transactions: bool,
    ) -> ProgramResult<Option<BlockType>> {
        let block_header: Vec<BlockHeaderRow> =
            diesel::sql_query("SELECT * FROM get_block_header2($1)")
                .bind::<BigInt, _>(number.as_u64() as i64)
                .load(&mut self.pool.get()?)?;

        if block_header.is_empty() {
            return Ok(None);
        }

        if block_header.len() > 1 {
            return Err(Custom(format!(
                "More than one block with number {:?}",
                number
            )));
        }

        let block_header = EthBlock::from_block_header_row(block_header.first().unwrap())?;

        Ok(Some(if full_transactions {
            let rows: Vec<BlockTransactionRow> =
                diesel::sql_query("SELECT * FROM get_block_transactions($1)")
                    .bind::<BigInt, _>(number.as_u64() as i64)
                    .load(&mut self.pool.get()?)?;

            let mut txs = Vec::with_capacity(rows.len());
            for row in rows {
                let mut tx = Transaction::decode(&Rlp::new(&row.rlp)).map_err(|_| {
                    Custom(format!(
                        "Failed to decode transaction {} from rlp",
                        row.tx_hash
                    ))
                })?;

                // RLP rebuilds the envelope/body only; hydrate the canonical
                // read identity (`hash` + stored `from_address`) from Postgres.
                let canonical_hash = H256::from_str(&row.tx_hash).unwrap_or(tx.hash);
                resolve_tx_identity(&mut tx, row.from_address.as_deref(), canonical_hash);

                if let Some(receipt_params) = row.receipt_params {
                    let receipt_params: ReceiptParams = serde_json::from_value(receipt_params)?;
                    tx.block_hash = Some(receipt_params.blockhash);
                    tx.block_number = Some(receipt_params.block_number);
                    tx.transaction_index = Some(U64::from(receipt_params.tx_index));
                };

                txs.push(tx);
            }

            BlockType::BlockWithTransactions(Block::<Transaction> {
                transactions: txs,
                ..block_header.get_block_base()
            })
        } else {
            let txs: Vec<BlockTransactionHashRow> =
                diesel::sql_query("SELECT * FROM get_block_transaction_hashes($1)")
                    .bind::<BigInt, _>(number.as_u64() as i64)
                    .load(&mut self.pool.get()?)?;

            let txs = txs
                .iter()
                .map(|tx| {
                    H256::from_str(&tx.tx_hash).unwrap_or_else(|_| {
                        panic!(
                            "DB data corrupted: Failed to parse tx hash from {:?} on block {number}",
                            tx.tx_hash
                        )
                    })
                })
                .collect::<Vec<_>>();

            BlockType::BlockWithHashes(Block::<TxHash> {
                transactions: txs,
                ..block_header.get_block_base()
            })
        }))
    }

    async fn blocks_produced(
        &self,
        producer_params: &ProducerParams,
        produced_blocks: ProducedBlocks,
    ) -> ProgramResult<()> {
        self.pool
            .get()?
            .transaction::<(), RomeEvmError, _>(|conn| {
                for (slot_number, block_idx, block_params) in produced_blocks.iter() {
                    if producer_params
                        .pending_blocks
                        .contains(slot_number, block_idx)
                    {
                        diesel::sql_query("CALL block_produced($1, $2, $3)")
                            .bind::<BigInt, _>(*slot_number as i64)
                            .bind::<Integer, _>(*block_idx as i32)
                            .bind::<Text, _>(block_params.to_pg_literal())
                            .execute(conn)?;

                        tracing::info!(
                            "new block registered {:?}:{:?}",
                            (slot_number, block_idx),
                            block_params
                        );
                    }
                }

                Ok(())
            })?;

        self.transaction_storage
            .blocks_produced(&producer_params.pending_blocks, produced_blocks)
            .await?;

        Ok(())
    }

    async fn get_max_slot_produced(&self) -> ProgramResult<Option<Slot>> {
        Ok(diesel::select(get_max_slot_produced())
            .get_result::<Option<i64>>(&mut self.pool.get()?)?
            .map(|v| v as Slot))
    }

    async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
        Ok(())
    }

    async fn get_transaction_receipt(
        &self,
        tx_hash: &H256,
    ) -> ProgramResult<Option<TransactionReceipt>> {
        self.transaction_storage
            .get_transaction_receipt(tx_hash)
            .await
    }

    async fn get_transaction(&self, tx_hash: &H256) -> ProgramResult<Option<Transaction>> {
        self.transaction_storage.get_transaction(tx_hash).await
    }

    async fn get_sol_sigs_for_evm_tx(&self, tx_hash: &H256) -> ProgramResult<Vec<String>> {
        self.transaction_storage
            .get_sol_sigs_for_evm_tx(tx_hash)
            .await
    }

    async fn get_slot_for_eth_block(&self, block_number: U64) -> ProgramResult<Option<Slot>> {
        Ok(
            diesel::select(get_slot_for_eth_block(block_number.as_u64() as i64))
                .get_result::<Option<i64>>(&mut self.pool.get()?)?
                .map(|res| res as Slot),
        )
    }

    async fn clean_from_slot(&self, from_slot: Slot) -> ProgramResult<()> {
        diesel::sql_query("CALL clean_from_slot($1)")
            .bind::<BigInt, _>(from_slot as i64)
            .execute(&mut self.pool.get()?)?;

        Ok(())
    }

    async fn get_logs(
        &self,
        from_block: U64,
        to_block: U64,
        addresses: &[Address],
        topics: &[Option<Vec<H256>>],
    ) -> ProgramResult<Vec<Log>> {
        self.transaction_storage
            .get_logs(from_block, to_block, addresses, topics)
            .await
    }

    async fn get_block_tx_count_by_number(&self, number: U64) -> ProgramResult<Option<U64>> {
        self.transaction_storage
            .get_block_tx_count_by_number(number)
            .await
    }

    async fn get_block_tx_count_by_hash(&self, hash: &H256) -> ProgramResult<Option<U64>> {
        self.transaction_storage
            .get_block_tx_count_by_hash(hash)
            .await
    }

    async fn get_tx_by_block_number_and_index(
        &self,
        number: U64,
        index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        self.transaction_storage
            .get_tx_by_block_number_and_index(number, index)
            .await
    }

    async fn get_tx_by_block_hash_and_index(
        &self,
        hash: &H256,
        index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        self.transaction_storage
            .get_tx_by_block_hash_and_index(hash, index)
            .await
    }

    async fn get_block_receipts(
        &self,
        number: U64,
    ) -> ProgramResult<Option<Vec<TransactionReceipt>>> {
        self.transaction_storage.get_block_receipts(number).await
    }

    async fn get_tx_count_at_block(&self, address: &Address, block: U64) -> ProgramResult<U64> {
        self.transaction_storage
            .get_tx_count_at_block(address, block)
            .await
    }
}

#[cfg(test)]
mod receipt_params_tests {
    use super::*;
    #[test]
    fn block_receipt_params_accumulates_gas_and_log_index() {
        let bh = H256::repeat_byte(0xAB);
        let bn = U64::from(469_534_135u64);
        let h = |b: u8| TxHash::repeat_byte(b);
        let txs = vec![(h(1), U256::from(10u64), 1usize), (h(2), U256::from(20u64), 2usize), (h(3), U256::from(30u64), 0usize)];
        let rp = block_receipt_params(bh, bn, &txs);
        assert_eq!(rp.len(), 3);
        assert_eq!(rp[0].0, h(1));
        assert_eq!(rp[0].1.tx_index, 0);
        assert_eq!(rp[0].1.block_gas_used, U256::zero());
        assert_eq!(rp[0].1.first_log_index, U256::zero());
        assert_eq!(rp[0].1.blockhash, bh);
        assert_eq!(rp[0].1.block_number, bn);
        assert_eq!(rp[1].1.tx_index, 1);
        assert_eq!(rp[1].1.block_gas_used, U256::from(10u64));
        assert_eq!(rp[1].1.first_log_index, U256::from(1u64));
        assert_eq!(rp[2].1.tx_index, 2);
        assert_eq!(rp[2].1.block_gas_used, U256::from(30u64));
        assert_eq!(rp[2].1.first_log_index, U256::from(3u64));
    }
}
