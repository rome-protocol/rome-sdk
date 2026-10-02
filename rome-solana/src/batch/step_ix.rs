use {
    super::AtomicIxBatch,
    ethers::types::{Address, TxHash, U256},
    solana_sdk::{pubkey::Pubkey, signer::keypair::Keypair},
    std::sync::Arc,
};

/// Pure-v1 binary: the only Solana tx format this SDK composes.
/// (`VersionedMessage::V1`, SIMD-0385 — see `batch/v1.rs`.) Kept as a
/// 1-variant enum rather than deleted outright — full deletion would rewrite
/// the shape of every tx-family file (`IxExecStepBatch`'s tagged variants +
/// `AdvanceTx::advance_with_version`), which touches Valentin's tx-family
/// surface beyond a mechanical tag removal. Parked as optional follow-up
/// B4.1. The shrink from 2 variants to 1 is itself the B4 compile lever:
/// it makes the removed Legacy variant unconstructable, so the compiler surfaces
/// every stale site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxVersion {
    V1,
}
// An execution step in a ix batch
pub enum IxExecStepBatch<'a> {
    // Single step
    Single(AtomicIxBatch<'a>, TxVersion),
    // Single step with signers
    SingleWithSigners(AtomicIxBatch<'a>, Vec<Arc<Keypair>>, TxVersion),
    // Parallel steps
    Parallel(Vec<AtomicIxBatch<'a>>, TxVersion),
    // Parallel steps with check tx state
    ParallelUnchecked(Vec<AtomicIxBatch<'a>>, TxVersion),
    // confirmation of iterative tx
    ConfirmationIterativeTx(bool),
    // wait for the next slot following the specified slot
    WaitNextSlot(u64),
    // End of the execution steps
    End,
}

#[derive(Clone, Debug)]
pub struct Context {
    pub program_id: Pubkey,
    pub chain_id: u64,
    pub payer: Pubkey,
    pub fee_recipient: Option<Address>,
    pub holder: u64,
    pub gas_price: Option<U256>,
    pub hash: TxHash,
    pub prefix: String,
}

impl Context {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        payer: Pubkey,
        fee_recipient: Option<Address>,
        holder: u64,
        gas_price: Option<U256>,
        hash: TxHash,
        prefix: String,
    ) -> Self {
        Self {
            program_id,
            chain_id,
            payer,
            fee_recipient,
            holder,
            gas_price,
            hash,
            prefix,
        }
    }
}

pub trait AdvanceTx<'a>: Send + Sync {
    type Error: std::fmt::Debug;
    fn advance(&mut self) -> Result<IxExecStepBatch<'a>, Self::Error>;
    /// Default: delegates to `advance()`. With `TxVersion` a 1-variant enum
    /// there is nothing to retag — every family that used to hand-retag its
    /// step onto a caller-selected version now gets that for free.
    fn advance_with_version(
        &mut self,
        _version: TxVersion,
    ) -> Result<IxExecStepBatch<'a>, Self::Error> {
        self.advance()
    }
    fn payer(&self) -> Arc<Keypair>;
    fn prefix(&self) -> String;
    /// Returns `true` iff this tx came from `Rome::compose_cross_rollup_tx`
    /// (`CrossRollupTx`) or `Rome::compose_cross_chain_tx` (`CrossChainTx`) —
    /// txs that pack into a single atomic Solana transaction and are eligible
    /// for the Jito bundle path. Default `false` so all other implementors
    /// (atomic / iterative / holder / treasure / dealloc)
    /// keep using the existing `SolanaTower` path. See
    /// `rome_sdk::Rome::send_and_confirm` for the dispatcher.
    fn is_cross_rollup_or_cross_chain(&self) -> bool {
        false
    }
}
