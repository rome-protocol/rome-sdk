use {
    crate::{
        error::{ProgramResult, RomeEvmError::BlocksGap},
        indexer::{
            self,
            pg_storage::{with_conn, PgPool},
        },
    },
    async_trait::async_trait,
    diesel::{
        self, define_sql_function,
        result::{DatabaseErrorKind, Error::DatabaseError},
        sql_types, Connection, QueryableByName, RunQueryDsl,
    },
    solana_sdk::clock::Slot,
    solana_transaction_status::UiConfirmedBlock,
    std::{collections::BTreeMap, sync::Arc},
};

pub struct SolanaBlockStorage {
    pool: PgPool,
    first_slot: Slot,
}

impl SolanaBlockStorage {
    pub fn new(pool: PgPool, first_slot: Slot) -> Self {
        Self { pool, first_slot }
    }

    /// Writes the replacement blocks, deletes the Rome data from the lowest changed slot up and
    /// removes the stored blocks of `removed`, all in one transaction. See migrations
    /// 2026-11-04-000002 and 2026-11-04-000003.
    fn replace_and_remove(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        removed: &[Slot],
    ) -> ProgramResult<()> {
        let Some(lowest) = blocks.keys().chain(removed.iter()).copied().min() else {
            return Ok(());
        };
        let first_slot = self.first_slot;
        let removed: Vec<i64> = removed.iter().map(|slot| *slot as i64).collect();
        let mut conn = self.pool.get()?;
        conn.transaction(|conn| {
            for (slot_number, block) in blocks {
                diesel::sql_query("CALL replace_finalized_block($1, $2, $3, $4, $5);")
                    .bind::<sql_types::BigInt, _>(slot_number as i64)
                    .bind::<sql_types::Nullable<sql_types::BigInt>, _>(
                        (block.parent_slot >= first_slot).then_some(block.parent_slot as i64),
                    )
                    .bind::<sql_types::Bytea, _>(serde_json::to_vec(&block)?)
                    .bind::<sql_types::Text, _>(block.blockhash.clone())
                    .bind::<sql_types::Nullable<sql_types::BigInt>, _>(block.block_time)
                    .execute(conn)?;
            }
            diesel::sql_query("CALL invalidate_rome_from_slot($1);")
                .bind::<sql_types::BigInt, _>(lowest as i64)
                .execute(conn)?;
            if !removed.is_empty() {
                diesel::sql_query("CALL remove_skipped_slots($1);")
                    .bind::<sql_types::Array<sql_types::BigInt>, _>(removed)
                    .execute(conn)?;
            }
            Ok(())
        })
    }
}

define_sql_function! {
    fn get_block(slot_number: sql_types::BigInt) -> Nullable<Bytea>;
}

define_sql_function! {
    fn get_last_slot() -> Nullable<BigInt>;
}

#[derive(QueryableByName, Debug)]
struct FinalizedSlotRow {
    #[diesel(sql_type = sql_types::BigInt)]
    slot_number: i64,

    #[diesel(sql_type = sql_types::Bytea)]
    block_data: Vec<u8>,
}

#[async_trait]
impl indexer::SolanaBlockStorage for SolanaBlockStorage {
    #[tracing::instrument(name = "pg_storage::store_blocks", skip(self, blocks, finalized_slot))]
    async fn store_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        finalized_slot: Slot,
    ) -> ProgramResult<()> {
        let last_slot = self.get_last_slot().await?.unwrap_or_default();

        self.pool.get()?.transaction(|conn| {
            for (slot_number, block) in blocks {
                if last_slot > 0 && slot_number <= last_slot {
                    tracing::info!(
                        "Slot {} already exists in the database. Skipping...",
                        slot_number
                    );
                    continue;
                }

                assert!(block.block_time.is_some());

                let slot_status = if slot_number <= finalized_slot {
                    "Finalized"
                } else {
                    "Confirmed"
                };

                let res = diesel::sql_query(
                    "CALL set_block_with_status2($1, $2, $3, $4::slotstatus, $5, $6);",
                )
                .bind::<sql_types::BigInt, _>(slot_number as i64)
                .bind::<sql_types::Nullable<sql_types::BigInt>, _>(
                    (block.parent_slot >= self.first_slot).then_some(block.parent_slot as i64),
                )
                .bind::<sql_types::Bytea, _>(serde_json::to_vec(&block)?)
                .bind::<sql_types::Text, _>(slot_status)
                .bind::<sql_types::Text, _>(block.blockhash.clone())
                .bind::<sql_types::BigInt, _>(block.block_time.unwrap())
                .execute(conn);

                // parent slot referencing to non-existent slot_number - gap in the history
                if let Err(DatabaseError(DatabaseErrorKind::ForeignKeyViolation, _)) = &res {
                    return Err(BlocksGap(slot_number, block.parent_slot));
                };

                res?;
            }

            Ok(())
        })
    }

    #[tracing::instrument(name = "pg_storage::update_finalized_blocks", skip(self))]
    async fn update_finalized_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
    ) -> ProgramResult<()> {
        self.pool.get()?.transaction(|conn| {
            for (slot_number, block) in blocks {
                diesel::sql_query("CALL update_finalized_block2($1, $2, $3, $4, $5);")
                    .bind::<sql_types::BigInt, _>(slot_number as i64)
                    .bind::<sql_types::BigInt, _>(block.parent_slot as i64)
                    .bind::<sql_types::Bytea, _>(serde_json::to_vec(&block)?)
                    .bind::<sql_types::Text, _>(block.blockhash.clone())
                    .bind::<sql_types::Text, _>(block.previous_blockhash.clone())
                    .execute(conn)?;
            }

            Ok(())
        })
    }

    /// Replace path of `finalize_after_recheck`. One transaction: write every changed
    /// block (its slot becomes Finalized), then delete the Rome data built from the old blocks
    /// from the lowest replaced slot up. Readers see all of it or none, so the replacement is
    /// never Finalized next to stale Rome data. See migration 2026-11-04-000002.
    #[tracing::instrument(name = "pg_storage::replace_finalized_blocks", skip(self, blocks))]
    async fn replace_finalized_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
    ) -> ProgramResult<()> {
        self.replace_and_remove(blocks, &[])
    }

    /// `replace_finalized_blocks` and, in the same transaction, the removal of the blocks of
    /// slots the finalized chain skipped. The order matters: the replacements first (a replaced
    /// child gets its new parent_slot), then the Rome data from the lowest changed slot up, then
    /// the removed slots (`remove_skipped_slots`, migration 2026-11-04-000003).
    #[tracing::instrument(
        name = "pg_storage::replace_finalized_blocks_removing",
        skip(self, blocks)
    )]
    async fn replace_finalized_blocks_removing(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        removed: &[Slot],
    ) -> ProgramResult<()> {
        self.replace_and_remove(blocks, removed)
    }

    #[tracing::instrument(name = "pg_storage::get_block", skip(self), fields(slot = ?slot_number))]
    async fn get_block(&self, slot_number: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
        Ok(
            if let Some(value) = diesel::select(get_block(slot_number as i64))
                .get_result::<Option<Vec<u8>>>(&mut self.pool.get()?)?
            {
                tracing::debug!("SolanaBlockStorage::get_block({:?})", slot_number);
                Some(Arc::new(serde_json::from_slice::<UiConfirmedBlock>(
                    &value,
                )?))
            } else {
                None
            },
        )
    }

    async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
        Ok(())
    }

    #[tracing::instrument(name = "pg_storage::get_last_slot", skip(self))]
    async fn get_last_slot(&self) -> ProgramResult<Option<Slot>> {
        Ok(diesel::select(get_last_slot())
            .get_result::<Option<i64>>(&mut self.pool.get()?)?
            .map(|v| v as Slot))
    }

    #[tracing::instrument(name = "pg_storage::set_finalized_slot", skip(self), fields(slot = ?slot))]
    async fn set_finalized_slot(
        &self,
        slot: Slot,
    ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
        tracing::debug!("SolanaBlockStorage::set_finalized_slot({:?})", slot);
        let rows: Vec<FinalizedSlotRow> =
            diesel::sql_query("SELECT * FROM set_finalized_slot($1);")
                .bind::<sql_types::BigInt, _>(slot as i64)
                .load(&mut self.pool.get()?)?;

        let mut result = BTreeMap::new();
        for row in rows {
            tracing::debug!("Parsing block for slot {:?}", row.slot_number);
            result.insert(
                row.slot_number as Slot,
                serde_json::from_slice::<UiConfirmedBlock>(&row.block_data)?,
            );
        }

        Ok(result)
    }

    #[tracing::instrument(name = "pg_storage::get_unfinalized_blocks", skip(self), fields(slot = ?slot))]
    async fn get_unfinalized_blocks(
        &self,
        slot: Slot,
    ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
        let rows: Vec<FinalizedSlotRow> = with_conn(&self.pool, move |conn| {
            Ok(
                diesel::sql_query("SELECT * FROM get_unfinalized_fork_blocks($1);")
                    .bind::<sql_types::BigInt, _>(slot as i64)
                    .load(conn)?,
            )
        })
        .await?;

        let mut result = BTreeMap::new();
        for row in rows {
            result.insert(
                row.slot_number as Slot,
                serde_json::from_slice::<UiConfirmedBlock>(&row.block_data)?,
            );
        }

        Ok(result)
    }

    #[tracing::instrument(name = "pg_storage::mark_finalized", skip(self))]
    async fn mark_finalized(&self, slots: &[Slot]) -> ProgramResult<()> {
        let slots: Vec<i64> = slots.iter().map(|slot| *slot as i64).collect();
        with_conn(&self.pool, move |conn| {
            diesel::sql_query(
                "UPDATE sol_slot SET status = 'Finalized'::slotstatus WHERE slot_number = ANY($1);",
            )
            .bind::<sql_types::Array<sql_types::BigInt>, _>(slots)
            .execute(conn)?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::indexer::{
            parsers::block_parser::BlockParseMode,
            pg_storage::{config::PgPoolConfig, EthereumBlockStorage},
            BlockParser, EthereumBlockStorage as _, RollupIndexer, SolanaBlockStorage as _,
        },
        diesel::{connection::SimpleConnection, PgConnection},
        ethers::types::H256,
        std::sync::atomic::{AtomicU64, Ordering},
    };

    static DB_SEQ: AtomicU64 = AtomicU64::new(0);

    /// A throwaway database with every migration applied, dropped on `Drop`. Skipped (None)
    /// when HERCULES_TEST_DATABASE_URL is unset, like the other storage tests.
    struct TestDb {
        pool: PgPool,
        base: String,
        db: String,
    }

    impl TestDb {
        fn create() -> Option<Self> {
            let base = std::env::var("HERCULES_TEST_DATABASE_URL").ok()?;
            let db = format!(
                "sbs_{}_{}",
                std::process::id(),
                DB_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let mut admin = PgConnection::establish(&base).expect("connect admin");
            admin
                .batch_execute(&format!("CREATE DATABASE {db}"))
                .expect("create database");

            let (head, query) = match base.split_once('?') {
                Some((head, query)) => (head, Some(query)),
                None => (base.as_str(), None),
            };
            let prefix = head.rsplit_once('/').map(|(prefix, _)| prefix).unwrap();
            let url = match query {
                Some(query) => format!("{prefix}/{db}?{query}"),
                None => format!("{prefix}/{db}"),
            };
            let pool = PgPoolConfig::from_url(&url).init().expect("init pool");

            let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("src/indexer/pg_storage/migrations");
            let mut dirs: Vec<_> = std::fs::read_dir(&dir)
                .expect("migrations dir readable")
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            let mut conn = pool.get().expect("get conn");
            for dir in dirs {
                let sql = std::fs::read_to_string(dir.join("up.sql")).expect("read up.sql");
                conn.batch_execute(&sql)
                    .unwrap_or_else(|e| panic!("apply migration {}: {e}", dir.display()));
            }
            drop(conn);

            Some(Self { pool, base, db })
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            if let Ok(mut admin) = PgConnection::establish(&self.base) {
                let _ = admin
                    .batch_execute(&format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.db));
            }
        }
    }

    #[derive(QueryableByName)]
    struct StatusRow {
        #[diesel(sql_type = sql_types::BigInt)]
        slot_number: i64,
        #[diesel(sql_type = sql_types::Text)]
        status: String,
    }

    fn statuses(pool: &PgPool) -> Vec<(i64, String)> {
        diesel::sql_query(
            "SELECT slot_number, status::text AS status FROM sol_slot ORDER BY slot_number;",
        )
        .load::<StatusRow>(&mut pool.get().unwrap())
        .unwrap()
        .into_iter()
        .map(|r| (r.slot_number, r.status))
        .collect()
    }

    fn block(slot: Slot) -> Arc<UiConfirmedBlock> {
        Arc::new(UiConfirmedBlock {
            previous_blockhash: format!("prev-{slot}"),
            blockhash: format!("hash-{slot}"),
            parent_slot: slot - 1,
            transactions: None,
            signatures: None,
            rewards: None,
            num_reward_partitions: None,
            block_time: Some(0),
            block_height: None,
        })
    }

    fn expect(slots: &[(i64, &str)]) -> Vec<(i64, String)> {
        slots.iter().map(|(s, st)| (*s, st.to_string())).collect()
    }

    /// `get_unfinalized_blocks` returns the fork's not-yet-Finalized blocks and writes nothing;
    /// `mark_finalized` marks exactly the slots it is given, even when a slot among them was
    /// already marked meanwhile (as `update_finalized_block2` does for a replaced block);
    /// `set_finalized_slot` still works.
    #[tokio::test]
    async fn read_then_mark_finalizes_the_slots_read_and_the_read_writes_nothing() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        // first_slot 1: slot 1 has no parent row, slots 2..=5 chain onto it.
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, block(s))).collect(), 1)
            .await
            .unwrap();
        let initial = expect(&[
            (1, "Finalized"),
            (2, "Confirmed"),
            (3, "Confirmed"),
            (4, "Confirmed"),
            (5, "Confirmed"),
        ]);
        assert_eq!(statuses(&db.pool), initial);

        let unfinalized = storage.get_unfinalized_blocks(4).await.unwrap();
        assert_eq!(
            unfinalized.keys().copied().collect::<Vec<_>>(),
            vec![2, 3, 4]
        );
        assert_eq!(unfinalized[&4].blockhash, "hash-4");
        assert_eq!(
            statuses(&db.pool),
            initial,
            "the read must not mark anything"
        );

        // The recheck replaced slot 3's block, which marks slot 3 Finalized on its own.
        diesel::sql_query("UPDATE sol_slot SET status = 'Finalized' WHERE slot_number = 3;")
            .execute(&mut db.pool.get().unwrap())
            .unwrap();
        storage.mark_finalized(&[2, 3, 4]).await.unwrap();
        assert_eq!(
            statuses(&db.pool),
            expect(&[
                (1, "Finalized"),
                (2, "Finalized"),
                (3, "Finalized"),
                (4, "Finalized"),
                (5, "Confirmed"),
            ])
        );
        assert!(storage.get_unfinalized_blocks(4).await.unwrap().is_empty());

        let marked = storage.set_finalized_slot(5).await.unwrap();
        assert_eq!(marked.keys().copied().collect::<Vec<_>>(), vec![5]);
        assert_eq!(statuses(&db.pool)[4], (5, "Finalized".to_string()));
    }

    /// The read walks down through Finalized rows too, so an unfinalized slot under a stored
    /// Finalized descendant is still returned (a failed recheck stays reachable). It reads at
    /// most 1000 Finalized rows in a row: an unfinalized slot under a run of 1000 or more is not
    /// reached.
    #[tokio::test]
    async fn unfinalized_read_walks_through_finalized_rows_up_to_a_bound() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=6).map(|s| (s, block(s))).collect(), 1)
            .await
            .unwrap();
        // Slots 4 and 5 are Finalized above the unfinalized 2 and 3 (slot 6 is above them).
        diesel::sql_query("UPDATE sol_slot SET status = 'Finalized' WHERE slot_number IN (4, 5);")
            .execute(&mut db.pool.get().unwrap())
            .unwrap();
        for (from, expected) in [(3, vec![2, 3]), (5, vec![2, 3]), (6, vec![2, 3, 6])] {
            let found = storage.get_unfinalized_blocks(from).await.unwrap();
            assert_eq!(
                found.keys().copied().collect::<Vec<_>>(),
                expected,
                "from slot {from}"
            );
        }
        assert_eq!(
            statuses(&db.pool),
            expect(&[
                (1, "Finalized"),
                (2, "Confirmed"),
                (3, "Confirmed"),
                (4, "Finalized"),
                (5, "Finalized"),
                (6, "Confirmed"),
            ]),
            "the read writes nothing"
        );

        // Bound: slot 2 is unfinalized under a run of Finalized rows. The run of 999 rows
        // (3..=1001) is passed, a run of 1000 (3..=1002) is not.
        let db = TestDb::create().unwrap();
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=1002).map(|s| (s, block(s))).collect(), 1)
            .await
            .unwrap();
        diesel::sql_query("UPDATE sol_slot SET status = 'Finalized' WHERE slot_number > 2;")
            .execute(&mut db.pool.get().unwrap())
            .unwrap();
        let reached = storage.get_unfinalized_blocks(1001).await.unwrap();
        assert_eq!(reached.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(storage
            .get_unfinalized_blocks(1002)
            .await
            .unwrap()
            .is_empty());
    }

    // ---- replace path of `finalize_after_recheck` ----

    #[derive(QueryableByName)]
    struct Count {
        #[diesel(sql_type = sql_types::BigInt)]
        n: i64,
    }

    /// Rows of `table` at `slot`.
    fn rows(pool: &PgPool, table: &str, slot: i64) -> i64 {
        diesel::sql_query(format!(
            "SELECT COUNT(*)::bigint AS n FROM {table} WHERE slot_number = {slot};"
        ))
        .get_result::<Count>(&mut pool.get().unwrap())
        .unwrap()
        .n
    }

    /// Rome data of one slot, one row in each table a replacement must clear.
    fn seed_rome(pool: &PgPool, slot: i64) {
        pool.get()
            .unwrap()
            .batch_execute(&format!(
                "INSERT INTO evm_tx (tx_hash, rlp) VALUES ('tx{slot}', '\\x00') ON CONFLICT DO NOTHING;
                 INSERT INTO evm_tx_result (slot_number, tx_hash, tx_result) VALUES ({slot}, 'tx{slot}', '{{}}');
                 INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used) VALUES ({slot}, 0, 0);
                 INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) VALUES ({slot}, 0, 'tx{slot}', 0);
                 INSERT INTO evm_log (slot_number, tx_hash, log_ordinal, address) VALUES ({slot}, 'tx{slot}', 0, '0xaa');
                 INSERT INTO evm_tx_sol_tx (evm_tx_hash, sol_signature, slot_number) VALUES ('tx{slot}', 'sig{slot}', {slot});"
            ))
            .expect("seed rome data");
    }

    const ROME_TABLES: [&str; 5] = [
        "eth_block",
        "eth_block_txs",
        "evm_tx_result",
        "evm_log",
        "evm_tx_sol_tx",
    ];

    fn rome_rows(pool: &PgPool, slot: i64) -> Vec<i64> {
        ROME_TABLES.iter().map(|t| rows(pool, t, slot)).collect()
    }

    /// A block whose blockhash is a real base58 hash of `[byte; 32]`, as the parser needs.
    fn hashed_block(slot: Slot, byte: u8) -> Arc<UiConfirmedBlock> {
        let mut b = (*block(slot)).clone();
        b.blockhash = solana_sdk::bs58::encode([byte; 32]).into_string();
        b.previous_blockhash = solana_sdk::bs58::encode([0xee; 32]).into_string();
        Arc::new(b)
    }

    /// The `finalized` tag's read: eth_block rows whose slot is Finalized.
    fn finalized_eth_blocks(pool: &PgPool, slot: i64) -> i64 {
        diesel::sql_query(format!(
            "SELECT COUNT(*)::bigint AS n FROM eth_block e JOIN sol_slot s ON s.slot_number = e.slot_number \
             WHERE s.status = 'Finalized'::slotstatus AND e.slot_number = {slot};"
        ))
        .get_result::<Count>(&mut pool.get().unwrap())
        .unwrap()
        .n
    }

    /// The replacement is stored and Finalized, the Rome data of the replaced slot and of the
    /// slots above it is gone in the same commit (no reorg event, no cleanup task ran), and the
    /// slots below keep theirs.
    #[tokio::test]
    async fn replace_finalized_blocks_replaces_the_block_and_clears_its_rome_data_at_once() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        for slot in 2..=4 {
            seed_rome(&db.pool, slot);
        }
        // Slot 3 is Confirmed (the walk marks it after the recheck) and has Rome data.
        assert_eq!(statuses(&db.pool)[2], (3, "Confirmed".to_string()));

        storage
            .replace_finalized_blocks(BTreeMap::from([(3, hashed_block(3, 0x33))]))
            .await
            .unwrap();

        assert_eq!(statuses(&db.pool)[2], (3, "Finalized".to_string()));
        assert_eq!(
            storage.get_block(3).await.unwrap().unwrap().blockhash,
            hashed_block(3, 0x33).blockhash
        );
        let stored_hash = diesel::sql_query(
            "SELECT COUNT(*)::bigint AS n FROM sol_slot WHERE slot_number = 3 AND blockhash = $1;",
        )
        .bind::<sql_types::Text, _>(hashed_block(3, 0x33).blockhash.clone())
        .get_result::<Count>(&mut db.pool.get().unwrap())
        .unwrap();
        assert_eq!(stored_hash.n, 1, "sol_slot.blockhash is the new hash");
        assert_eq!(rome_rows(&db.pool, 2), vec![1; 5], "slot 2 is below: kept");
        assert_eq!(rome_rows(&db.pool, 3), vec![0; 5], "replaced slot: cleared");
        assert_eq!(rome_rows(&db.pool, 4), vec![0; 5], "above it: cleared");
        assert_eq!(
            finalized_eth_blocks(&db.pool, 3),
            0,
            "the replacement is Finalized and no stale Rome block is visible"
        );
    }

    /// All or nothing: when a later block of the batch cannot be written, the earlier
    /// replacement and the invalidation are rolled back too.
    #[tokio::test]
    async fn replace_finalized_blocks_is_one_transaction() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        seed_rome(&db.pool, 3);
        let before = statuses(&db.pool);

        // Slot 4's replacement names a parent slot that is not stored: foreign key violation.
        let mut bad = (*hashed_block(4, 0x44)).clone();
        bad.parent_slot = 99;
        let res = storage
            .replace_finalized_blocks(BTreeMap::from([
                (3, hashed_block(3, 0x33)),
                (4, Arc::new(bad)),
            ]))
            .await;

        assert!(res.is_err());
        assert_eq!(statuses(&db.pool), before, "slot 3 is not Finalized");
        assert_eq!(
            storage.get_block(3).await.unwrap().unwrap().blockhash,
            hashed_block(3, 3).blockhash,
            "slot 3 keeps its old block"
        );
        assert_eq!(rome_rows(&db.pool, 3), vec![1; 5], "Rome data kept");
    }
    /// A skipped slot: its stored block is deleted (sol_slot, and sol_block with it), the
    /// replaced child is re-parented in the same transaction, and the Rome data from the lowest
    /// changed slot up goes with it. Slots below keep their data.
    #[tokio::test]
    async fn replace_finalized_blocks_removing_deletes_the_block_of_a_skipped_slot() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        for slot in 3..=5 {
            seed_rome(&db.pool, slot);
        }
        // On the finalized chain slot 4 was skipped: slot 5 follows slot 3.
        let mut five = (*hashed_block(5, 0x55)).clone();
        five.parent_slot = 3;

        storage
            .replace_finalized_blocks_removing(BTreeMap::from([(5, Arc::new(five))]), &[4])
            .await
            .unwrap();

        assert_eq!(rows(&db.pool, "sol_slot", 4), 0, "slot 4 is gone");
        assert_eq!(rows(&db.pool, "sol_block", 4), 0, "its block went with it");
        assert!(storage.get_block(4).await.unwrap().is_none());
        assert_eq!(storage.get_last_slot().await.unwrap(), Some(5));
        assert_eq!(statuses(&db.pool)[3], (5, "Finalized".to_string()));
        let reparented = diesel::sql_query(
            "SELECT COUNT(*)::bigint AS n FROM sol_slot WHERE slot_number = 5 AND parent_slot = 3;",
        )
        .get_result::<Count>(&mut db.pool.get().unwrap())
        .unwrap();
        assert_eq!(reparented.n, 1, "slot 5 now follows slot 3");
        assert_eq!(
            rome_rows(&db.pool, 3),
            vec![1; 5],
            "below the lowest changed slot: kept"
        );
        assert_eq!(rome_rows(&db.pool, 4), vec![0; 5], "removed slot: cleared");
        assert_eq!(rome_rows(&db.pool, 5), vec![0; 5], "above it: cleared");
    }

    /// Removing a slot that a stored block still names as its parent fails and changes nothing:
    /// the block, the slot and the Rome data are all still there.
    #[tokio::test]
    async fn replace_finalized_blocks_removing_a_parent_still_in_use_is_rolled_back() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        seed_rome(&db.pool, 4);
        let before = statuses(&db.pool);

        let res = storage
            .replace_finalized_blocks_removing(BTreeMap::new(), &[4])
            .await;

        assert!(res.is_err(), "slot 5 still has slot 4 as its parent");
        assert_eq!(statuses(&db.pool), before);
        assert_eq!(rows(&db.pool, "sol_block", 4), 1);
        assert_eq!(rome_rows(&db.pool, 4), vec![1; 5], "Rome data kept");
    }

    /// Nothing to replace and nothing to remove writes nothing and succeeds.
    #[tokio::test]
    async fn replace_finalized_blocks_removing_nothing_is_a_no_op() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=3).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        seed_rome(&db.pool, 2);

        storage
            .replace_finalized_blocks_removing(BTreeMap::new(), &[])
            .await
            .unwrap();

        assert_eq!(rome_rows(&db.pool, 2), vec![1; 5]);
    }

    /// A rollup indexer over these Postgres storages, with the replace guard on.
    fn guarded_indexer(pool: &PgPool, lock: Arc<tokio::sync::RwLock<()>>) -> RollupIndexer {
        let solana: Arc<dyn crate::indexer::SolanaBlockStorage> =
            Arc::new(SolanaBlockStorage::new(pool.clone(), 1));
        let eth: Arc<dyn crate::indexer::EthereumBlockStorage> =
            Arc::new(EthereumBlockStorage::new(Arc::new(pool.clone())));
        let block_parser = Arc::new(tokio::sync::RwLock::new(BlockParser {
            solana_block_storage: solana.clone(),
            program_id: solana_sdk::pubkey::Pubkey::new_unique(),
            chain_id: 1,
            parse_mode: BlockParseMode::SingleStateSlotAligned,
            enable_deposit_slot: None,
            settle_deposit_synthesis: None,
            per_instruction_tx_result: false,
            index_cpi_rome_calls: false,
            rome_program_logs_only: false,
            reject_truncated_logs: false,
            solana_v1_sender_bound_id_slot: None,
        }));
        RollupIndexer::new(block_parser, solana, eth, None, None).with_replace_guard(lock)
    }

    /// An in-flight parse of the old block cannot publish after the replacement. The loader
    /// holds the write lock mid-replacement while the indexer has parsed the OLD blocks of slots
    /// 2..=4; the replacement of slot 3 and its reorg event are committed, the lock is released:
    /// nothing is published (so no stale Rome block sits on the Finalized slot 3), and after the
    /// event is handled (cleanup, parse again) the Rome blocks are rebuilt from the new block.
    #[tokio::test]
    async fn in_flight_parse_of_the_old_block_cannot_publish_after_the_replacement() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let storage = SolanaBlockStorage::new(db.pool.clone(), 1);
        storage
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let indexer = guarded_indexer(&db.pool, lock.clone());
        let (reorg_tx, mut reorg_rx) = tokio::sync::mpsc::unbounded_channel();

        let replacing = lock.write().await;
        {
            let pass = indexer.restore_or_produce_until_in_sync(
                2,
                std::time::Duration::ZERO,
                1024,
                tokio_util::sync::CancellationToken::new(),
                &reorg_rx,
            );
            tokio::pin!(pass);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(500), &mut pass)
                    .await
                    .is_err(),
                "the publish waits for the replacement"
            );
            storage
                .replace_finalized_blocks(BTreeMap::from([(3, hashed_block(3, 0x33))]))
                .await
                .unwrap();
            reorg_tx.send(3).unwrap();
            drop(replacing);
            assert_eq!(pass.await.unwrap(), 2, "back to the batch start");
        }
        for slot in 2..=4 {
            assert_eq!(rows(&db.pool, "eth_block", slot), 0, "slot {slot}");
        }
        assert_eq!(finalized_eth_blocks(&db.pool, 3), 0);

        // The loop takes the event, cleans, and parses again: rebuilt from the new block.
        assert_eq!(reorg_rx.try_recv().unwrap(), 3);
        EthereumBlockStorage::new(Arc::new(db.pool.clone()))
            .clean_from_slot(3)
            .await
            .unwrap();
        let next = indexer
            .restore_or_produce_until_in_sync(
                2,
                std::time::Duration::ZERO,
                1024,
                tokio_util::sync::CancellationToken::new(),
                &reorg_rx,
            )
            .await
            .unwrap();
        assert_eq!(next, 5);
        for slot in 2..=4 {
            assert_eq!(rows(&db.pool, "eth_block", slot), 1, "slot {slot}");
        }
        let new_hash = format!("{:#x}", H256::repeat_byte(0x33));
        let rebuilt = diesel::sql_query(format!(
            "SELECT COUNT(*)::bigint AS n FROM eth_block \
             WHERE slot_number = 3 AND (params).blockhash = '{new_hash}';"
        ))
        .get_result::<Count>(&mut db.pool.get().unwrap())
        .unwrap();
        assert_eq!(rebuilt.n, 1, "slot 3 is rebuilt from the new block");
        assert_eq!(finalized_eth_blocks(&db.pool, 3), 1);
    }

    // ---- `clean_from_slot_removes_logs_and_legs` ----

    /// Slots 1..=5 stored, slots 2..=4 seeded with Rome data in every table.
    async fn seeded(db: &TestDb) {
        SolanaBlockStorage::new(db.pool.clone(), 1)
            .store_blocks((1..=5).map(|s| (s, hashed_block(s, s as u8))).collect(), 1)
            .await
            .unwrap();
        for slot in 2..=4 {
            seed_rome(&db.pool, slot);
        }
    }

    /// Off (default): `clean_from_slot` deletes eth_block_txs, eth_block and evm_tx_result from
    /// the slot up and keeps the evm_log and evm_tx_sol_tx rows, exactly as before.
    #[tokio::test]
    async fn clean_from_slot_keeps_logs_and_legs_by_default() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        seeded(&db).await;
        EthereumBlockStorage::new(Arc::new(db.pool.clone()))
            .clean_from_slot(3)
            .await
            .unwrap();
        // ROME_TABLES: eth_block, eth_block_txs, evm_tx_result, evm_log, evm_tx_sol_tx.
        assert_eq!(
            rome_rows(&db.pool, 2),
            vec![1, 1, 1, 1, 1],
            "below the slot: untouched"
        );
        for slot in 3..=4 {
            assert_eq!(
                rome_rows(&db.pool, slot),
                vec![0, 0, 0, 1, 1],
                "slot {slot}"
            );
        }
    }

    /// On: the same call also deletes the evm_log and evm_tx_sol_tx rows from the slot up, and
    /// leaves the slots below it alone.
    #[tokio::test]
    async fn clean_from_slot_removes_logs_and_legs_when_set() {
        let Some(db) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        seeded(&db).await;
        EthereumBlockStorage::new(Arc::new(db.pool.clone()))
            .with_clean_removes_logs_and_legs(true)
            .clean_from_slot(3)
            .await
            .unwrap();
        assert_eq!(
            rome_rows(&db.pool, 2),
            vec![1, 1, 1, 1, 1],
            "below the slot: untouched"
        );
        for slot in 3..=4 {
            assert_eq!(
                rome_rows(&db.pool, slot),
                vec![0, 0, 0, 0, 0],
                "slot {slot}"
            );
        }
    }
}
