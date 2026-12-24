use {
    crate::error::{ProgramResult, RomeEvmError::Custom},
    async_trait::async_trait,
    solana_sdk::clock::Slot,
    solana_transaction_status::UiConfirmedBlock,
    std::{collections::BTreeMap, sync::Arc},
};

#[async_trait]
pub trait SolanaBlockStorage: Send + Sync {
    /// Persists multiple blocks (a batch of Solana blocks) into storage.
    async fn store_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        finalized_slot: Slot,
    ) -> ProgramResult<()>;

    /// Updates blocks marked as finalized in storage
    async fn update_finalized_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
    ) -> ProgramResult<()>;

    /// The replace path of the indexer setting `finalize_after_recheck`: stores the changed
    /// blocks, marks their slots Finalized and deletes the Rome blocks, receipts and logs built
    /// from the old blocks (from the lowest replaced slot up), all in one transaction. The
    /// default calls `update_finalized_blocks`, as a storage without a Rome side has nothing to
    /// invalidate.
    async fn replace_finalized_blocks(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
    ) -> ProgramResult<()> {
        self.update_finalized_blocks(blocks).await
    }

    /// `replace_finalized_blocks` that also removes stored blocks: `removed` are slots the
    /// finalized chain skipped, so the block stored for each has no replacement. In the same
    /// transaction the stored blocks of `removed` are deleted and the Rome data from the lowest
    /// changed slot (replaced or removed) up is deleted. The default only serves an empty
    /// `removed` (a storage that cannot remove a block refuses to).
    async fn replace_finalized_blocks_removing(
        &self,
        blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        removed: &[Slot],
    ) -> ProgramResult<()> {
        if removed.is_empty() {
            return self.replace_finalized_blocks(blocks).await;
        }
        Err(Custom(
            "this SolanaBlockStorage cannot remove the blocks of skipped slots".to_string(),
        ))
    }

    /// Retrieves a specific block by its slot number.
    async fn get_block(&self, slot_number: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>>;

    /// Removes older blocks from storage, retaining only those from the specified slot onwards.
    /// This can save storage space by pruning historical blocks that are no longer relevant.
    async fn retain_from_slot(&self, from_slot: Slot) -> ProgramResult<()>;

    /// Fetches the slot number of the latest or most recently stored block.
    async fn get_last_slot(&self) -> ProgramResult<Option<Slot>>;

    /// Marks a specific slot as finalized.
    async fn set_finalized_slot(
        &self,
        slot: Slot,
    ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>>;

    /// Returns the blocks `set_finalized_slot(slot)` would mark and return (the not yet
    /// Finalized slots of the fork ending at `slot`), without marking anything.
    async fn get_unfinalized_blocks(
        &self,
        slot: Slot,
    ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>>;

    /// Marks these slots Finalized: the slots `get_unfinalized_blocks` returned, after their
    /// blocks have been rechecked (indexer setting `finalize_after_recheck`).
    async fn mark_finalized(&self, slots: &[Slot]) -> ProgramResult<()>;
}
