use {
    crate::{
        error::ProgramResult,
        indexer::{origination::Origination, TxResult},
    },
    ethers::prelude::{Transaction, H256, H256 as TxHash},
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
        /// `keccak256(0x02 || body)` of an external-V1 tx whose `tx.hash` is the sender-bound id
        /// (`solana_v1_sender_bound_id_slot`); `None` everywhere else, including every
        /// external-V1 tx while the setting is off or below its slot.
        signing_hash: Option<H256>,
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
        /// See `SmallTx::solana_signer`. `None` on the signed holder paths. With
        /// `solana_v1_sender_bound_id_slot` reached it is the wallet the Ed25519 verifier before
        /// this instruction authorised for the holder's hash (with `origination`
        /// `SolanaUnsigned`): a candidate only, kept with this result, applied when the holder's
        /// body turns out to be an unsigned EIP-1559 body.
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

    /// The wallet a holder route's Ed25519 verifier authorised for this step's result (a
    /// `BigTx` carrying `SolanaUnsigned`, which only the parser's
    /// `solana_v1_sender_bound_id_slot` produces); `None` for every other step.
    pub fn holder_wallet(&self) -> Option<Pubkey> {
        match self {
            ParsedTxStep::BigTx {
                origination: Origination::SolanaUnsigned,
                solana_signer,
                ..
            } => *solana_signer,
            _ => None,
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

/// `instr_idx` of a Rome call issued by CPI (`index_cpi_rome_calls`) is
/// `CPI_INSTR_IDX_BASE + top_idx * CPI_INNER_STRIDE + inner_idx`: a value no top-level
/// instruction position reaches, which still says where the call ran. `top_idx` is the
/// top-level instruction the CPI runs under, `inner_idx` its position in that
/// instruction's inner-instruction list.
pub const CPI_INSTR_IDX_BASE: usize = 1 << 20;
pub const CPI_INNER_STRIDE: usize = 1 << 10;

/// The `instr_idx` of a CPI'd Rome call; `None` when a position is out of range
/// (`top_idx` is a u8 in Solana, `inner_idx` must stay under `CPI_INNER_STRIDE`).
pub fn cpi_instr_idx(top_idx: usize, inner_idx: usize) -> Option<usize> {
    (top_idx < 256 && inner_idx < CPI_INNER_STRIDE)
        .then(|| CPI_INSTR_IDX_BASE + top_idx * CPI_INNER_STRIDE + inner_idx)
}

/// Execution-order key of an `instr_idx` within one Solana tx: a top-level instruction `i`
/// sorts at `i`, and a CPI'd call under top-level `p` right after `p` and before `p + 1`,
/// by its inner position. For `instr_idx` below `CPI_INSTR_IDX_BASE` (every top-level
/// instruction) the order is that of `instr_idx` itself.
pub fn instr_order_key(instr_idx: usize) -> usize {
    match instr_idx.checked_sub(CPI_INSTR_IDX_BASE) {
        None => instr_idx * (CPI_INNER_STRIDE + 1),
        Some(v) => (v / CPI_INNER_STRIDE) * (CPI_INNER_STRIDE + 1) + 1 + (v % CPI_INNER_STRIDE),
    }
}

/// Put `legs` in execution order: by slot, then Solana tx position, then `instr_order_key` of
/// the instruction (a CPI'd call right after the top-level instruction it runs under). The raw
/// `instr_idx` is not that order for a CPI'd call, so a database `ORDER BY instr_idx` is not
/// either; sort loaded legs with this.
pub fn sort_legs_in_execution_order(legs: &mut [SolLeg]) {
    legs.sort_by_key(|l| (l.slot, l.tx_idx, instr_order_key(l.instr_idx as usize)));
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
    /// Set only when `tx.hash` is a sender-bound id: `keccak256(0x02 || body)`, the id the
    /// program and the wallet use and the old id of this tx. Stored as an alias row.
    pub signing_hash: Option<H256>,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(slot: Slot, tx_idx: u32, instr_idx: usize) -> SolLeg {
        SolLeg {
            slot,
            tx_idx,
            instr_idx: instr_idx as u32,
            signature: SolSignature::from([1u8; 64]),
        }
    }

    /// A CPI'd leg under top-level instruction `p` runs before top-level `p + 1`, though its
    /// raw `instr_idx` is the larger one: loaded legs sort by execution order, across txs and
    /// slots too.
    #[test]
    fn legs_sort_in_execution_order_with_cpi_calls_after_their_top_level_instruction() {
        let cpi = |top: usize, inner: usize| cpi_instr_idx(top, inner).unwrap();
        let mut legs = vec![
            leg(2, 0, 0),
            leg(1, 1, 0),
            leg(1, 0, 1),
            leg(1, 0, cpi(0, 1)),
            leg(1, 0, 0),
            leg(1, 0, cpi(0, 0)),
            leg(1, 0, cpi(1, 0)),
        ];
        sort_legs_in_execution_order(&mut legs);
        let order: Vec<(Slot, u32, u32)> = legs.iter().map(|l| (l.slot, l.tx_idx, l.instr_idx)).collect();
        assert_eq!(
            order,
            vec![
                (1, 0, 0),
                (1, 0, cpi(0, 0) as u32),
                (1, 0, cpi(0, 1) as u32),
                (1, 0, 1),
                (1, 0, cpi(1, 0) as u32),
                (1, 1, 0),
                (2, 0, 0),
            ]
        );
        // The raw order is not this one: that is what the sort is for.
        assert!(cpi(0, 0) as u32 > 1);
    }
}
