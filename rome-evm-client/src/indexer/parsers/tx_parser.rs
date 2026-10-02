use {
    crate::{
        error::ProgramResult,
        indexer::{origination::Origination, TxResult},
    },
    ethers::prelude::{Transaction, H256 as TxHash},
    solana_sdk::{clock::Slot, pubkey::Pubkey, signature::Signature as SolSignature},
    std::collections::{BTreeMap, HashMap},
};

/// A single Solana "leg" of an EVM transaction, carrying its intra-block
/// ordinal so the per-leg execution sequence of an iterative tx is
/// reconstructable even when several legs land in the SAME Solana block.
/// `tx_idx` = the leg's Solana-tx position within its block; `instr_idx` = the
/// rome-evm instruction's position within that Solana tx. Execution order =
/// (slot, tx_idx, instr_idx).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolLeg {
    pub slot: Slot,
    pub tx_idx: u32,
    pub instr_idx: u32,
    pub signature: SolSignature,
}

#[derive(Clone)]
pub enum ParsedTxStep {
    SmallTx {
        sol_tx: SolSignature,
        tx: Transaction,
        tx_result: Option<TxResult>,
        /// Index of the originating rome-evm instruction WITHIN its Solana tx.
        /// Used as the secondary ordering/uniqueness key in `finalize_slot`:
        /// two EVM txs synthesized from one Solana tx (e.g. two `DoTxUnsigned`)
        /// share a `tx_idx` but differ here, so both survive block production
        /// ordered by `(tx_idx, instr_idx)` = instruction/execution order.
        instr_idx: usize,
        /// Which gate the EVM tx entered through — `Ecdsa` for signed
        /// (MetaMask) txs, `SolanaUnsigned` for `DoTxUnsigned` txs a Solana
        /// user originates. Flows to storage so it can be surfaced in Rome Via.
        origination: Origination,
        /// The Solana key the synthetic `from` was derived from: the fee-payer
        /// for a `DoTxUnsigned` tx, the Ed25519-verified wallet for an
        /// external-V1 tx. `None` for signed txs.
        solana_signer: Option<Pubkey>,
    },

    BigTx {
        sol_tx: SolSignature,
        tx_result: Option<TxResult>,
        /// See `SmallTx::instr_idx`. For holder/iterative txs this is the index
        /// of the execute instruction within its Solana tx.
        instr_idx: usize,
        /// See `SmallTx::origination`. Holder/iterative signed paths set
        /// `Ecdsa`; carried symmetrically so the record flows to storage
        /// uniformly regardless of small/big shape.
        origination: Origination,
        /// See `SmallTx::solana_signer`. `None` on the signed holder paths.
        solana_signer: Option<Pubkey>,
    },

    TransmitTx {
        sol_tx: SolSignature,
        offset: usize,
        data: Vec<u8>,
        /// See `SmallTx::instr_idx`. A transmit step never carries a result, so
        /// its `instr_idx` is only a placeholder for the `results_by_slot`
        /// value shape (finalize skips result-less entries).
        instr_idx: usize,
    },
}

impl ParsedTxStep {
    pub fn result(&self) -> Option<TxResult> {
        match self {
            ParsedTxStep::SmallTx { tx_result, .. } => tx_result.clone(),
            ParsedTxStep::BigTx { tx_result, .. } => tx_result.clone(),
            ParsedTxStep::TransmitTx { .. } => None,
        }
    }

    /// Index of the originating rome-evm instruction within its Solana tx —
    /// the secondary ordering key (after `tx_idx`) used by `finalize_slot` so
    /// multiple EVM txs from one Solana tx don't collide on `tx_idx` alone.
    pub fn instr_idx(&self) -> usize {
        match self {
            ParsedTxStep::SmallTx { instr_idx, .. } => *instr_idx,
            ParsedTxStep::BigTx { instr_idx, .. } => *instr_idx,
            ParsedTxStep::TransmitTx { instr_idx, .. } => *instr_idx,
        }
    }
}

pub type TxSteps = BTreeMap<usize, ParsedTxStep>;

pub type ParsedTxs = HashMap<TxHash, TxSteps>;

/// A finalized EVM transaction ready for block production / storage.
///
/// Carries the origination gate (`Origination`) and the controlling Solana
/// fee-payer (`solana_signer`) ALONGSIDE the decoded tx so the storage layer
/// can persist them and resolve `from` without re-running ecrecover on a
/// `DoTxUnsigned` (which has no signature to recover). For signed (ECDSA) txs
/// these are `Origination::Ecdsa` / `None`, and storage recovers `from` exactly
/// as before. Threaded end-to-end: `ParsedTxStep` -> parser store -> here ->
/// `BlockParseResult::transactions` -> `register_parse_results`.
///
/// A named struct (mirroring the sibling `ParsedTxStep`) rather than a bare
/// 5-tuple: the arity is past comfortable, and named fields keep the read/write
/// sites self-documenting.
#[derive(Clone, Debug, PartialEq)]
pub struct FinalizedTx {
    pub tx: Transaction,
    pub tx_result: TxResult,
    /// The Solana txs (slot + signature) that executed this EVM tx — multiple
    /// for an iterative/holder tx.
    pub sol_txs: Vec<(Slot, SolSignature)>,
    /// Ordinal-bearing Solana legs (slot, tx_idx, instr_idx, sig), ordered by
    /// (slot, tx_idx, instr_idx) = execution order. Superset of `sol_txs` (which
    /// stays a bare slot/signature list for the get_transaction path); `legs`
    /// carries the intra-block ordinal so an iterative tx's leg sequence is
    /// reconstructable from storage.
    pub legs: Vec<SolLeg>,
    /// Entry gate: `Ecdsa` (signed) or `SolanaUnsigned` (DoTxUnsigned).
    pub origination: Origination,
    /// Controlling Solana fee-payer for a `DoTxUnsigned`; `None` for signed.
    pub solana_signer: Option<Pubkey>,
}

pub trait TxParser {
    fn register_slot_transactions(
        &mut self,
        slot_number: Slot,
        slot_txs: ParsedTxs,
    ) -> ProgramResult<()>;

    fn is_slot_complete(&self, slot_number: Slot) -> bool;

    fn finalize_slot(&self, slot_number: Slot) -> ProgramResult<Vec<FinalizedTx>>;

    fn retain_from_slot(&mut self, from_slot: Slot);
}
