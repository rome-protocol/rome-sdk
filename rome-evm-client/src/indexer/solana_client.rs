use {
    crate::error::{ProgramResult, RomeEvmError::Custom},
    async_trait::async_trait,
    solana_client::{client_error::Result as ClientResult, rpc_config::RpcBlockConfig},
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    solana_sdk::{clock::Slot, pubkey::Pubkey, signature::Signature},
    solana_transaction_status::UiConfirmedBlock,
    std::{collections::BTreeMap, sync::Arc, time::Duration},
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

#[derive(Clone, Debug, Default)]
pub struct GetConfirmedSignaturesForAddress2ConfigClone {
    pub before: Option<Signature>,
    pub until: Option<Signature>,
    pub limit: Option<usize>,
    pub commitment: Option<CommitmentConfig>,
}

/// Result of a batch fetch. `blocks` holds every slot that loaded, in order, and stops
/// before the first slot the RPC has not made available yet (`not_yet_available_from`);
/// slots the cluster skipped are simply absent. Nothing past a not-yet-available slot is
/// ever returned, so a caller can store `blocks` without creating a gap.
#[derive(Debug, Default)]
pub struct LoadedBlocks {
    pub blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
    pub not_yet_available_from: Option<Slot>,
}

/// What the strict finalized recheck (`finalize_after_recheck`) got for one slot.
#[derive(Debug)]
pub enum FinalizedBlockFetch {
    /// The block the cluster finalized at that slot.
    Block(UiConfirmedBlock),
    /// Every provider answered that the slot was skipped (-32007 or -32009; the same codes are
    /// also used for a slot lost to a ledger jump, so the caller must not treat this as proof on
    /// its own). A block stored for such a slot is taken as not on the finalized chain.
    Skipped,
}

#[async_trait]
pub trait SolanaClient: Send + Sync {
    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
        num_retries: usize,
        retry_delay: Duration,
    ) -> ProgramResult<Option<UiConfirmedBlock>>;

    /// The read of the strict recheck (`finalize_after_recheck`). Unlike
    /// `get_block_with_config`, a slot that was skipped is reported as `Skipped` only when every
    /// provider says so, and every other failure (a transport error, a node that is behind or
    /// unhealthy, an error that is not an RPC response) is an `Err` the caller retries, never
    /// "unchanged". The default maps a missing block to an error, as it cannot tell a skipped
    /// slot from a failed read.
    async fn get_finalized_block_strict(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
        num_retries: usize,
        retry_delay: Duration,
    ) -> ProgramResult<FinalizedBlockFetch> {
        match self
            .get_block_with_config(slot, config, num_retries, retry_delay)
            .await?
        {
            Some(block) => Ok(FinalizedBlockFetch::Block(block)),
            None => Err(Custom(format!(
                "the finalized block of slot {slot} is not available"
            ))),
        }
    }

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot>;

    async fn load_block(
        &self,
        slot_number: Slot,
        commitment: CommitmentLevel,
        program_id: &Pubkey,
        block_retries: usize,
        tx_retries: usize,
        retry_int: Duration,
    ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>>;

    async fn load_blocks(
        &self,
        slots: Vec<Slot>,
        commitment: CommitmentLevel,
        program_id: &Pubkey,
        block_retries: usize,
        tx_retries: usize,
        retry_int: Duration,
    ) -> ProgramResult<LoadedBlocks>;

    fn start(&self, cancellation_token: CancellationToken) -> JoinHandle<ProgramResult<()>>;
}
