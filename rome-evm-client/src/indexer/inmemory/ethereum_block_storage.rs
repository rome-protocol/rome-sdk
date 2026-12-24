use {
    crate::indexer::{
        BlockParseResult, BlockType, ProducedBlocks, ProducerParams, ProgramResult, ReproduceParams,
    },
    async_trait::async_trait,
    ethers::types::{Address, Log, Transaction, TransactionReceipt, H256, U64},
    solana_sdk::clock::Slot,
    std::collections::BTreeMap,
};

pub struct EthereumBlockStorage;

#[async_trait]
impl crate::indexer::EthereumBlockStorage for EthereumBlockStorage {
    async fn get_pending_blocks(&self) -> ProgramResult<Option<ProducerParams>> {
        Ok(None)
    }

    async fn reproduce_blocks(
        &self,
        _from_slot: Slot,
        _to_slot: Slot,
        _last_known_block: U64,
    ) -> ProgramResult<Option<ReproduceParams>> {
        Ok(None)
    }

    async fn register_parse_results(
        &self,
        _parse_results: BTreeMap<Slot, BlockParseResult>,
    ) -> ProgramResult<()> {
        Ok(())
    }

    async fn latest_block(&self) -> ProgramResult<Option<U64>> {
        Ok(None)
    }

    async fn finalized_block(&self) -> ProgramResult<Option<U64>> {
        Ok(None)
    }

    async fn get_block_number(&self, _hash: &H256) -> ProgramResult<Option<U64>> {
        Ok(None)
    }

    async fn get_block_by_number(
        &self,
        _number: U64,
        _full_transactions: bool,
    ) -> ProgramResult<Option<BlockType>> {
        Ok(None)
    }

    async fn blocks_produced(
        &self,
        _producer_params: &ProducerParams,
        _produced_blocks: ProducedBlocks,
    ) -> ProgramResult<()> {
        Ok(())
    }

    async fn get_max_slot_produced(&self) -> ProgramResult<Option<u64>> {
        Ok(None)
    }

    async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
        Ok(())
    }

    async fn get_transaction_receipt(
        &self,
        _tx_hash: &H256,
    ) -> ProgramResult<Option<TransactionReceipt>> {
        Ok(None)
    }

    async fn get_transaction(&self, _tx_hash: &H256) -> ProgramResult<Option<Transaction>> {
        Ok(None)
    }

    async fn get_sol_sigs_for_evm_tx(&self, _tx_hash: &H256) -> ProgramResult<Vec<String>> {
        // Inmemory storage doesn't index Solana sigs; callers fall back to
        // retries or the pg-backed client.
        Ok(Vec::new())
    }

    async fn get_slot_for_eth_block(&self, _block_number: U64) -> ProgramResult<Option<Slot>> {
        Ok(None)
    }

    async fn clean_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
        Ok(())
    }

    async fn get_logs(
        &self,
        _from_block: U64,
        _to_block: U64,
        _addresses: &[Address],
        _topics: &[Option<Vec<H256>>],
    ) -> ProgramResult<Vec<Log>> {
        Ok(vec![])
    }

    async fn get_block_tx_count_by_number(&self, _number: U64) -> ProgramResult<Option<U64>> {
        Ok(None)
    }

    async fn get_block_tx_count_by_hash(&self, _hash: &H256) -> ProgramResult<Option<U64>> {
        Ok(None)
    }

    async fn get_tx_by_block_number_and_index(
        &self,
        _number: U64,
        _index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        Ok(None)
    }

    async fn get_tx_by_block_hash_and_index(
        &self,
        _hash: &H256,
        _index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        Ok(None)
    }

    async fn get_block_receipts(&self, _number: U64) -> ProgramResult<Option<Vec<TransactionReceipt>>> {
        Ok(None)
    }

    async fn get_tx_count_at_block(&self, _address: &Address, _block: U64) -> ProgramResult<U64> {
        Ok(U64::zero())
    }
}
