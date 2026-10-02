use {
    crate::{
        error::{ProgramResult, RomeEvmError::BlocksGap},
        indexer::{self, pg_storage::PgPool},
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
}
