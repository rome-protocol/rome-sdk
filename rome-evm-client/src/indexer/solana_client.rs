use {
    crate::error::ProgramResult,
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

#[async_trait]
pub trait SolanaClient: Send + Sync {
    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
        num_retries: usize,
        retry_delay: Duration,
    ) -> ProgramResult<Option<UiConfirmedBlock>>;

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
