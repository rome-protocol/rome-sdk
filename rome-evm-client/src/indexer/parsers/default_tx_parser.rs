use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        indexer::{
            origination::Origination,
            parsers::{
                block_parser::TxResult,
                tx_parser::{instr_order_key, FinalizedTx, ParsedTxStep, ParsedTxs, SolLeg, TxParser},
                unsigned_tx::{derive_synthetic_sender, solana_v1_tx_id},
            },
        },
    },
    rome_evm::{
        tx::{
            tx::{Tx, TxType,}, eip1559_unsigned::Eip1559unsigned,
        },
    },
    ethers::{
        prelude::{TxHash, U256,},
        types::{Transaction, H256, U64},
    },
    rlp::{Decodable, Rlp},
    solana_sdk::{clock::Slot, pubkey::Pubkey, signature::Signature as SolSignature},
    std::collections::{BTreeMap, HashMap},
};

fn cast_u256(value: rome_evm::U256) -> U256 {
    let mut buf = [0; 32];
    value.to_big_endian(&mut buf);
    U256::from_big_endian(&buf)
}

fn cast_u256_opt(value: rome_evm::U256) -> Option<U256> {
    Some(cast_u256(value))
}

pub fn decode_transaction_from_rlp(rlp: &Rlp) -> ProgramResult<Transaction> {
    let data = rlp.as_raw();
    let tx_type = Tx::tx_type(data)?;

    if let TxType::Eip1559unsigned(rlp_) = tx_type {
        let unsigned = Eip1559unsigned::from_rlp(&rlp_)?;
        let mut tx = Transaction::default();

        tx.chain_id = cast_u256_opt(unsigned.chain_id);
        tx.nonce = unsigned.nonce.into();
        tx.max_priority_fee_per_gas = cast_u256_opt(unsigned.max_priority_fee_per_gas);
        tx.max_fee_per_gas = cast_u256_opt(unsigned.max_fee_per_gas);
        tx.gas = cast_u256(unsigned.gas_limit);
        tx.to = unsigned.to.map(|x|  ethers::types::Address::from_slice(x.as_bytes()));
        tx.value = cast_u256(unsigned.value);
        tx.input = unsigned.data.map(|x| x.into()).unwrap_or_default();
        tx.access_list = None;

        Ok(tx)
    } else {
        let mut tx = Transaction::decode(rlp)?;
        if tx.transaction_type != Some(U64::from(0x7E)) {
            tx.from = tx.recover_from()?;
        }
        Ok(tx)
    }
}

// Helper enum accumulating data from Solana iterative and write holder
// instructions to build resulting Eth-like transaction.
//
// `origination` + `solana_signer` are intrinsic to the tx (its entry gate and
// the Solana key its `from` derives from) and are captured when the EvmTx is first
// created, then carried through `build` so they reach storage. For signed
// (ECDSA) txs they are `Ecdsa` / `None`. They are set once at creation and
// never reconciled — a given tx hash has one origination.
#[derive(Clone, Debug)]
pub enum EvmTx {
    SmallEvmTx {
        transaction: Transaction,
        sol_txs: Vec<(Slot, SolSignature)>,
        /// Ordinal-bearing legs — superset of `sol_txs`, retained so the
        /// execution sequence is reconstructable (sol_txs kept for the existing
        /// build()/storage shape).
        legs: Vec<SolLeg>,
        origination: Origination,
        solana_signer: Option<Pubkey>,
        /// See `FinalizedTx::signing_hash`.
        signing_hash: Option<H256>,
    },
    BigEvmTx {
        holder_data: Vec<u8>,
        pieces: BTreeMap<usize, usize>,
        sol_txs: Vec<(Slot, SolSignature)>,
        legs: Vec<SolLeg>,
        origination: Origination,
        solana_signer: Option<Pubkey>,
    },
}

/// What `EvmTx::build` makes of an entry.
pub struct BuiltEvmTx {
    pub transaction: Transaction,
    pub sol_txs: Vec<(Slot, SolSignature)>,
    pub origination: Origination,
    pub solana_signer: Option<Pubkey>,
    pub signing_hash: Option<H256>,
}

impl EvmTx {
    pub fn new_small_tx(
        transaction: Transaction,
        origination: Origination,
        solana_signer: Option<Pubkey>,
        signing_hash: Option<H256>,
    ) -> Self {
        Self::SmallEvmTx {
            transaction,
            sol_txs: Default::default(),
            legs: Vec::new(),
            origination,
            solana_signer,
            signing_hash,
        }
    }

    pub fn new_big_tx(origination: Origination, solana_signer: Option<Pubkey>) -> Self {
        Self::BigEvmTx {
            holder_data: Vec::new(),
            pieces: BTreeMap::new(),
            sol_txs: Vec::new(),
            legs: Vec::new(),
            origination,
            solana_signer,
        }
    }

    pub fn update_tx_holder(&mut self, offset: usize, data: &[u8]) -> ProgramResult<()> {
        if let Self::BigEvmTx {
            ref mut holder_data,
            ref mut pieces,
            ..
        } = self
        {
            if pieces.get(&offset).is_some() {
                // Duplicate data chunk - skipping. Possible on forks
                return Ok(());
            }

            if holder_data.len() < offset + data.len() {
                holder_data.resize(offset + data.len(), 0);
            };

            holder_data.as_mut_slice()[offset..][..data.len()].copy_from_slice(data);
            pieces.insert(offset, data.len());
            Ok(())
        } else {
            Err(Custom("Unable to set holder data because transaction is not supposed to have holder account".to_string()))
        }
    }

    fn is_data_complete(&self) -> bool {
        match self {
            EvmTx::SmallEvmTx { .. } => true,
            EvmTx::BigEvmTx { pieces, .. } => {
                // check that all found pieces are forming uninterrupted buffer
                let mut position: usize = 0;
                for (offset, length) in pieces.iter() {
                    if *offset != position {
                        return false;
                    }

                    position += length;
                }

                position != 0
            }
        }
    }

    /// The EVM tx this entry stands for. `wallet` is the Solana wallet an Ed25519 verifier
    /// authorised for the holder's `key` (the args hash, which is also `keccak256(0x02 ||
    /// body)`) on the result being finalized: when the assembled holder body is an unsigned
    /// EIP-1559 body, the tx is the wallet's (`SolanaUnsigned`, synthetic `from`, sender-bound
    /// id, `key` kept as `signing_hash`). A signed body ignores it, and `None` is today's tx
    /// exactly (an unsigned body then keeps hash 0 and from 0).
    pub fn build(&self, key: &TxHash, wallet: Option<Pubkey>) -> ProgramResult<BuiltEvmTx> {
        match self {
            EvmTx::SmallEvmTx {
                transaction,
                sol_txs,
                origination,
                solana_signer,
                signing_hash,
                ..
            } => Ok(BuiltEvmTx {
                transaction: transaction.clone(),
                sol_txs: sol_txs.clone(),
                origination: *origination,
                solana_signer: *solana_signer,
                signing_hash: *signing_hash,
            }),
            EvmTx::BigEvmTx {
                holder_data,
                sol_txs,
                origination,
                solana_signer,
                ..
            } => {
                let mut transaction = decode_transaction_from_rlp(&Rlp::new(holder_data.as_slice()))?;
                let (mut origination, mut solana_signer, mut signing_hash) =
                    (*origination, *solana_signer, None);
                if let Some(wallet) = wallet {
                    if matches!(Tx::tx_type(holder_data.as_slice())?, TxType::Eip1559unsigned(_)) {
                        transaction.hash = solana_v1_tx_id(key, &wallet);
                        transaction.from = derive_synthetic_sender(&wallet);
                        origination = Origination::SolanaUnsigned;
                        solana_signer = Some(wallet);
                        signing_hash = Some(*key);
                    }
                }
                Ok(BuiltEvmTx {
                    transaction,
                    sol_txs: sol_txs.clone(),
                    origination,
                    solana_signer,
                    signing_hash,
                })
            }
        }
    }

    pub fn add_sol_tx(&mut self, slot: Slot, tx_idx: usize, instr_idx: usize, sol_tx: SolSignature) {
        let leg = SolLeg {
            slot,
            tx_idx: tx_idx as u32,
            instr_idx: instr_idx as u32,
            signature: sol_tx,
        };
        match self {
            EvmTx::SmallEvmTx { sol_txs, legs, .. } | EvmTx::BigEvmTx { sol_txs, legs, .. } => {
                sol_txs.push((slot, sol_tx));
                legs.push(leg);
            }
        }
    }

    fn legs(&self) -> &[SolLeg] {
        match self {
            EvmTx::SmallEvmTx { legs, .. } | EvmTx::BigEvmTx { legs, .. } => legs,
        }
    }
}

/// Per-`tx_idx` result entry: `(instr_idx, result)`. `instr_idx` is the
/// originating instruction's position within its Solana tx — carried as the
/// secondary ordering key so `finalize_slot` can keep two EVM txs synthesized
/// from one Solana tx (same `tx_idx`, different `instr_idx`) distinct. The third part is the
/// wallet a holder route's Ed25519 verifier authorised for THIS result (`BigTx::solana_signer`
/// with `solana_v1_sender_bound_id_slot` reached; `None` otherwise). It rides with each result
/// and never on the shared `EvmTx`: two wallets sending the same large body in one slot share
/// the entry (chunks carry no verifier), and each result must keep its own wallet.
type SlotTxResult = (usize, Option<TxResult>, Option<Pubkey>);

pub struct DefaultTxParser {
    // Transaction Hash -> EvmTx
    transactions_by_hash: HashMap<TxHash, EvmTx>,

    // Ordered index: Solana slot -> TxHash -> tx_idx -> (instr_idx, TxResult).
    // The inner map is still keyed by `tx_idx` ALONE (so the iterative/holder
    // aggregation that fans one EVM hash across many `tx_idx` is untouched);
    // `instr_idx` rides in the VALUE and is only consumed by `finalize_slot` as
    // the secondary ordering key, so two EVM txs from one Solana tx (same
    // `tx_idx`, different `instr_idx`) both survive into the produced block.
    results_by_slot: BTreeMap<Slot, HashMap<TxHash, BTreeMap<usize, SlotTxResult>>>,
}

impl Default for DefaultTxParser {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultTxParser {
    pub fn new() -> Self {
        Self {
            transactions_by_hash: HashMap::new(),
            results_by_slot: BTreeMap::new(),
        }
    }

    /// All Solana legs of `hash`, ordered by (slot, tx_idx, instr_idx) =
    /// execution order — across AND within Solana blocks. Empty if the hash is
    /// unknown. Lets a caller reconstruct an iterative EVM tx's full execution
    /// sequence independent of registration/insertion order.
    pub fn legs_ordered(&self, hash: &TxHash) -> Vec<SolLeg> {
        let mut legs = self
            .transactions_by_hash
            .get(hash)
            .map(|tx| tx.legs().to_vec())
            .unwrap_or_default();
        legs.sort_by_key(|l| (l.slot, l.tx_idx, instr_order_key(l.instr_idx as usize)));
        legs
    }
}

impl TxParser for DefaultTxParser {
    fn register_slot_transactions(
        &mut self,
        slot_number: Slot,
        slot_txs: ParsedTxs,
    ) -> ProgramResult<()> {
        // 1-st remove non-existing transactions and update changed results
        if let Some(existing_slot_txs) = self.results_by_slot.get_mut(&slot_number) {
            existing_slot_txs.retain(|ex_tx_hash, ex_tx_results| {
                if let Some(new_tx_steps) = slot_txs.get(ex_tx_hash) {
                    // Remove tx results which are absent in new data and update those which were changed.
                    // The value is `(instr_idx, Option<TxResult>)`; only the result
                    // part is reconciled — `instr_idx` is stable for a given
                    // (hash, tx_idx) so it's preserved across the update.
                    ex_tx_results.retain(|ex_tx_idx, ex_tx_result| {
                        if let Some(new_tx_step) = new_tx_steps.get(ex_tx_idx) {
                            let new_tx_result = new_tx_step.result();
                            // The wallet of this result follows the re-parse, like the result.
                            ex_tx_result.2 = new_tx_step.holder_wallet();
                            if !new_tx_result.eq(&ex_tx_result.1) {
                                tracing::warn!(
                                    "Transaction {:?} result on slot {slot_number} \
                                    is going to be replaced by new one: {:?} -> {:?}",
                                    ex_tx_hash,
                                    ex_tx_result.1,
                                    new_tx_result,
                                );

                                ex_tx_result.1 = new_tx_result;
                            }

                            true // retain tx result
                        } else {
                            tracing::warn!(
                                "Transaction {:?} result removed from slot {:?} on tx idx {:?}",
                                ex_tx_hash,
                                slot_number,
                                ex_tx_idx
                            );

                            false // remove tx result
                        }
                    });

                    true // retain tx results
                } else {
                    tracing::info!(
                        "Transaction result {:?} removed from slot {:?}",
                        ex_tx_hash,
                        slot_number
                    );
                    false // remove all tx results from this slot
                }
            })
        }

        for (tx_hash, tx_steps) in slot_txs {
            for (tx_idx, tx_step) in tx_steps {
                let tx_result = tx_step.result();
                // Read instr_idx before the match consumes `tx_step` (the SmallTx
                // arm moves `tx` out). Rides in the results_by_slot value as the
                // finalize secondary ordering key.
                let instr_idx = tx_step.instr_idx();
                let holder_wallet = tx_step.holder_wallet();

                match tx_step {
                    ParsedTxStep::SmallTx {
                        tx,
                        sol_tx,
                        origination,
                        solana_signer,
                        signing_hash,
                        ..
                    } => {
                        self.transactions_by_hash
                            .entry(tx_hash)
                            .or_insert_with(|| {
                                EvmTx::new_small_tx(tx, origination, solana_signer, signing_hash)
                            })
                            .add_sol_tx(slot_number, tx_idx, instr_idx, sol_tx);
                    }

                    ParsedTxStep::BigTx {
                        sol_tx,
                        origination,
                        solana_signer,
                        ..
                    } => {
                        // A holder route's wallet is a per-result candidate (see
                        // `SlotTxResult`), not a property of the shared entry.
                        let (origination, solana_signer) = if holder_wallet.is_some() {
                            (Origination::Ecdsa, None)
                        } else {
                            (origination, solana_signer)
                        };
                        self.transactions_by_hash
                            .entry(tx_hash)
                            .or_insert_with(|| EvmTx::new_big_tx(origination, solana_signer))
                            .add_sol_tx(slot_number, tx_idx, instr_idx, sol_tx);
                    }

                    ParsedTxStep::TransmitTx {
                        offset,
                        data,
                        sol_tx,
                        ..
                    } => {
                        // A transmit chunk may create the BigEvmTx before the
                        // execute (BigTx) step arrives. Holder/iterative paths are
                        // always signed (Ecdsa) — DoTxUnsigned is never a holder tx
                        // — so defaulting here is correct; the execute step's
                        // `or_insert_with` won't overwrite an existing entry.
                        let evm_tx = self
                            .transactions_by_hash
                            .entry(tx_hash)
                            .or_insert_with(|| EvmTx::new_big_tx(Origination::Ecdsa, None));

                        evm_tx.update_tx_holder(offset, &data)?;
                        evm_tx.add_sol_tx(slot_number, tx_idx, instr_idx, sol_tx);
                    }
                };

                // Add new tx results which were not found previously
                self.results_by_slot
                    .entry(slot_number)
                    .or_default()
                    .entry(tx_hash)
                    .or_default()
                    .entry(tx_idx)
                    .or_insert((instr_idx, tx_result, holder_wallet));
            }
        }

        Ok(())
    }

    fn is_slot_complete(&self, slot_number: Slot) -> bool {
        if let Some(slot_results) = self.results_by_slot.get(&slot_number) {
            for (tx_hash, tx_results) in slot_results {
                let mut slot_complete = true;
                // value is `(instr_idx, Option<TxResult>)`; completeness keys on the result.
                for (_instr_idx, tx_result, _wallet) in tx_results.values() {
                    if tx_result.is_some() {
                        if let Some(tx) = self.transactions_by_hash.get(tx_hash) {
                            slot_complete &= tx.is_data_complete();
                        } else {
                            panic!("Transaction {:?} is referenced from slot {:?} but not found in TxParser", tx_hash, slot_number);
                        }
                    }
                }

                if !slot_complete {
                    return false;
                }
            }
        }

        true
    }

    fn finalize_slot(&self, slot_number: Slot) -> ProgramResult<Vec<FinalizedTx>> {
        // Output keyed by `(tx_idx, instr_idx)` rather than `tx_idx` alone: two
        // EVM txs synthesized from ONE Solana tx (e.g. two `DoTxUnsigned`) share a
        // `tx_idx` but differ in `instr_idx`, so both must survive — and they sort
        // into instruction/execution order. Single-EVM-tx-per-Solana-tx paths
        // (signed do_tx / batch / iterative / holder) don't collide on `tx_idx`,
        // so the secondary key leaves their ordering exactly as before.
        let mut results: BTreeMap<(usize, usize), FinalizedTx> = BTreeMap::new();
        if let Some(slot_txs) = self.results_by_slot.get(&slot_number) {
            for (tx_hash, tx_results) in slot_txs {
                for (tx_idx, (instr_idx, tx_result, wallet)) in tx_results {
                    if let Some(tx_result) = tx_result {
                        if let Some(tx) = self.transactions_by_hash.get(tx_hash) {
                            if tx.is_data_complete() {
                                let legs = tx.legs().to_vec();
                                let built = tx.build(tx_hash, *wallet)?;
                                results.insert(
                                    (*tx_idx, instr_order_key(*instr_idx)),
                                    FinalizedTx {
                                        tx: built.transaction,
                                        tx_result: tx_result.clone(),
                                        sol_txs: built.sol_txs,
                                        legs,
                                        origination: built.origination,
                                        solana_signer: built.solana_signer,
                                        signing_hash: built.signing_hash,
                                    },
                                );
                                break; // stop iterating over results of current tx_hash
                            } else {
                                return Err(Custom(format!(
                                    "Tx {:?} data is not complete ",
                                    tx_hash
                                )));
                            }
                        } else {
                            return Err(Custom(format!("Tx {:?} not found by hash", tx_hash)));
                        }
                    }
                }
            }
        }

        Ok(results.into_values().collect())
    }

    fn retain_from_slot(&mut self, from_slot: Slot) {
        for (_, txs) in self.results_by_slot.range(..from_slot) {
            for tx_hash in txs.keys() {
                self.transactions_by_hash.remove(tx_hash);
            }
        }

        self.results_by_slot.retain(|slot, _| *slot >= from_slot);
    }
}

#[cfg(test)]
mod test {
    use {
        crate::indexer::{
            origination::Origination,
            parsers::{
                block_parser::GasReport,
                default_tx_parser::DefaultTxParser,
                log_parser::ExitReason,
                tx_parser::{FinalizedTx, ParsedTxStep, ParsedTxs, SolLeg, TxParser},
                unsigned_tx::unsigned_tx_hash,
            },
            test::{create_big_tx, create_simple_tx, create_wallet},
            TxResult,
        },
        ethers::types::{Address, U256, U64},
        solana_sdk::{clock::Slot, signature::Signature as SolSignature},
        tokio,
    };

    const CHAIN_ID: u64 = 100;

    /// An iterative EVM tx's Solana legs must be reconstructable in execution
    /// order — across Solana blocks AND within one block — via `legs_ordered`,
    /// sorted by (slot, tx_idx, instr_idx) regardless of registration order.
    #[test]
    fn legs_ordered_reconstructs_iterative_execution_sequence() {
        use ethers::types::H256 as TxHash;

        let hash = TxHash::repeat_byte(0xAB);
        let big = |sol_tx: SolSignature| ParsedTxStep::BigTx {
            sol_tx,
            tx_result: None,
            instr_idx: 0,
            origination: Origination::Ecdsa,
            solana_signer: None,
        };
        let sig = |n: u8| SolSignature::from([n; 64]);
        let mut parser = DefaultTxParser::new();

        // Register slot 1001 (tx_idx 1) FIRST — later in execution order, earlier in insertion.
        let mut s1001 = ParsedTxs::new();
        s1001.entry(hash).or_default().entry(1).or_insert(big(sig(1)));
        parser.register_slot_transactions(1001, s1001).unwrap();

        // Then slot 1000 with two legs (tx_idx 7 and 3) — earlier slot, registered later.
        let mut s1000 = ParsedTxs::new();
        s1000.entry(hash).or_default().entry(7).or_insert(big(sig(7)));
        s1000.entry(hash).or_default().entry(3).or_insert(big(sig(3)));
        parser.register_slot_transactions(1000, s1000).unwrap();

        let legs: Vec<SolLeg> = parser.legs_ordered(&hash);
        let order: Vec<(u64, u32)> = legs.iter().map(|l| (l.slot, l.tx_idx)).collect();
        assert_eq!(
            order,
            vec![(1000, 3), (1000, 7), (1001, 1)],
            "legs must sort by (slot, tx_idx) = execution order, not insertion order",
        );
        assert_eq!(legs[0].signature, sig(3), "signature travels with its leg");
        assert_eq!(legs[2].signature, sig(1));
    }

    /// Regression for the finalize_slot collision: TWO DoTxUnsigned in ONE Solana
    /// tx share a `tx_idx` (it's per-Solana-tx) but have distinct EVM hashes and
    /// distinct `instr_idx`. Before the (tx_idx, instr_idx) ordering fix, the
    /// second overwrote the first in finalize's flatten and one tx was dropped.
    /// Both must now survive, ordered by instr_idx (idx-2 before idx-3).
    #[tokio::test]
    async fn test_finalize_keeps_both_co_bundled_unsigned_txs_in_instr_order() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let slot_number: Slot = 13;

        // The golden two-DoTxUnsigned-under-one-sig case: distinct EVM hashes
        // minted from one Solana signature at instruction indices 2 and 3.
        let sol_sig: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse()
                .unwrap();
        let hash2 = unsigned_tx_hash(&sol_sig, 2);
        let hash3 = unsigned_tx_hash(&sol_sig, 3);
        assert_ne!(hash2, hash3, "the two co-bundled txs must have distinct hashes");

        // Two EVM txs, BOTH at tx_idx 0 (same Solana tx), instr_idx 2 and 3.
        let (mut tx2, result2) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;
        tx2.hash = hash2;
        let (mut tx3, result3) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;
        tx3.hash = hash3;

        let mut slot_txs = ParsedTxs::new();
        slot_txs
            .entry(hash2)
            .or_default()
            .entry(0) // same tx_idx as the idx-3 tx
            .or_insert(ParsedTxStep::SmallTx {
                sol_tx: sol_sig,
                tx: tx2.clone(),
                tx_result: Some(result2.clone()),
                instr_idx: 2,
                origination: Origination::SolanaUnsigned,
                solana_signer: None,
                signing_hash: None,
            });
        slot_txs
            .entry(hash3)
            .or_default()
            .entry(0) // collides on tx_idx with the idx-2 tx
            .or_insert(ParsedTxStep::SmallTx {
                sol_tx: sol_sig,
                tx: tx3.clone(),
                tx_result: Some(result3.clone()),
                instr_idx: 3,
                origination: Origination::SolanaUnsigned,
                solana_signer: None,
                signing_hash: None,
            });

        tx_parser
            .register_slot_transactions(slot_number, slot_txs)
            .unwrap();

        assert!(tx_parser.is_slot_complete(slot_number));
        let finalized = tx_parser.finalize_slot(slot_number).unwrap();

        // BOTH survive (the bug dropped one), ordered by instr_idx: idx-2 first.
        assert_eq!(
            finalized.len(),
            2,
            "both co-bundled DoTxUnsigned must survive block production"
        );
        assert_eq!(finalized[0].tx.hash, hash2, "idx-2 tx ordered first");
        assert_eq!(finalized[1].tx.hash, hash3, "idx-3 tx ordered second");
    }

    #[tokio::test]
    async fn test_register_atomic() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let slot_number: Slot = 13;

        let (tx, tx_result) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;

        let mut slot_txs = ParsedTxs::new();
        slot_txs
            .entry(tx.hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::SmallTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx: tx.clone(),
                tx_result: Some(tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
                signing_hash: None,
            });

        tx_parser
            .register_slot_transactions(slot_number, slot_txs)
            .unwrap();

        assert!(tx_parser.is_slot_complete(slot_number));
        let chain_txs = tx_parser.finalize_slot(slot_number).unwrap();
        assert_eq!(chain_txs.len(), 1);
        assert!(chain_txs[0].eq(&FinalizedTx {
            tx,
            tx_result,
            sol_txs: [(slot_number, SolSignature::default())].into(),
            legs: chain_txs[0].legs.clone(),
            origination: Origination::Ecdsa,
            solana_signer: None,
            signing_hash: None,
        }));
    }

    #[tokio::test]
    async fn test_register_iterative() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let slot_number: Slot = 13;
        let (tx, tx_result) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;

        let mut slot_txs = ParsedTxs::new();
        // 10 execute iterations
        for i in 0..10 {
            // Only 4-th iteration has a result
            let tx_result = if i == 4 {
                Some(tx_result.clone())
            } else {
                None
            };

            slot_txs
                .entry(tx.hash)
                .or_default()
                .entry(i)
                .or_insert(ParsedTxStep::SmallTx {
                    instr_idx: 0,
                    sol_tx: SolSignature::default(),
                    tx: tx.clone(),
                    tx_result,
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                    signing_hash: None,
                });
        }

        tx_parser
            .register_slot_transactions(slot_number, slot_txs)
            .unwrap();

        // Finalization should present in execute slot
        assert!(tx_parser.is_slot_complete(slot_number));
        let chain_txs = tx_parser.finalize_slot(slot_number).unwrap();
        assert_eq!(chain_txs.len(), 1);
        assert!(chain_txs[0].eq(&FinalizedTx {
            tx,
            tx_result,
            sol_txs: [(slot_number, SolSignature::default()); 10].into(),
            legs: chain_txs[0].legs.clone(),
            origination: Origination::Ecdsa,
            solana_signer: None,
            signing_hash: None,
        }));
    }

    #[tokio::test]
    async fn test_replace_transaction_result() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let slot_number: Slot = 13;

        let (tx, tx_result) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;

        let mut slot_txs = ParsedTxs::new();
        slot_txs
            .entry(tx.hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::SmallTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx: tx.clone(),
                tx_result: Some(tx_result),
                origination: Origination::Ecdsa,
                solana_signer: None,
                signing_hash: None,
            });
        tx_parser
            .register_slot_transactions(slot_number, slot_txs.clone())
            .unwrap();

        let mut slot_txs = ParsedTxs::new();
        let tx_result = TxResult {
            exit_reason: ExitReason {
                code: 0,
                reason: "Failure".to_string(),
                return_value: vec![],
            },
            logs: vec![],
            gas_report: GasReport {
                gas_value: U256::from(22000),
                gas_price: U256::one(),
                gas_recipient: None,
            },
            footprint: None,
            slot_number: 0u64,
            timestamp: 0i64,
        };

        slot_txs
            .entry(tx.hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::SmallTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx: tx.clone(),
                tx_result: Some(tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
                signing_hash: None,
            });

        tx_parser
            .register_slot_transactions(slot_number, slot_txs.clone())
            .unwrap();
        let finalized_txs = tx_parser.finalize_slot(slot_number).unwrap();
        assert!(finalized_txs[0].tx_result.eq(&tx_result));
    }

    #[tokio::test]
    async fn test_register_atomic_holder() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let transmit_slot_number: Slot = 13;
        let execute_slot_number: Slot = 14;

        let (tx, tx_result) =
            create_big_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;
        println!("{:?}, {:?}", tx, tx_result);
        let tx_hash = tx.hash();
        let mut rlp = tx.rlp().to_vec();
        const CHUNK_SIZE: usize = 32;
        let mut offset: usize = 0;

        let mut transmit_slot_txs = ParsedTxs::new();

        // Fill transaction data
        while !rlp.is_empty() {
            let rest = rlp.split_off(std::cmp::min(CHUNK_SIZE, rlp.len()));
            transmit_slot_txs
                .entry(tx_hash)
                .or_default()
                .entry(offset)
                .or_insert(ParsedTxStep::TransmitTx {
                    instr_idx: 0,
                    sol_tx: SolSignature::default(),
                    offset,
                    data: rlp.clone(),
                });

            offset += rlp.len();
            rlp = rest;
        }

        // register transmit transactions
        tx_parser
            .register_slot_transactions(transmit_slot_number, transmit_slot_txs)
            .unwrap();

        let mut execute_slot_txs = ParsedTxs::new();
        execute_slot_txs
            .entry(tx_hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::BigTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx_result: Some(tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
            });

        // Register execute from holder
        tx_parser
            .register_slot_transactions(execute_slot_number, execute_slot_txs)
            .unwrap();

        // Finalization should absent in transmit slot
        assert!(tx_parser.is_slot_complete(transmit_slot_number));
        let result = tx_parser.finalize_slot(transmit_slot_number).unwrap();
        assert!(result.is_empty());

        // Finalization should present in execute slot
        assert!(tx_parser.is_slot_complete(execute_slot_number));
        let chain_txs = tx_parser.finalize_slot(execute_slot_number).unwrap();

        assert_eq!(chain_txs.len(), 1);
        println!("{:?}", chain_txs);
        assert!(chain_txs[0].eq(&FinalizedTx {
            tx,
            tx_result,
            sol_txs: [(transmit_slot_number, SolSignature::default()); 7]
                .into_iter()
                .chain([(execute_slot_number, SolSignature::default())].into_iter())
                .collect(),
            legs: chain_txs[0].legs.clone(),
            origination: Origination::Ecdsa,
            solana_signer: None,
            signing_hash: None,
        }));
    }

    #[tokio::test]
    async fn test_failed_to_finalize_not_completed_tx() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let transmit_slot_number: Slot = 13;
        let execute_slot_number: Slot = 14;

        let (tx, tx_result) =
            create_big_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;
        let tx_hash = tx.hash();
        let mut rlp = tx.rlp().to_vec();
        const CHUNK_SIZE: usize = 32;
        let mut offset: usize = 0;

        let mut transmit_slot_txs = ParsedTxs::new();
        while !rlp.is_empty() {
            let rest = rlp.split_off(std::cmp::min(CHUNK_SIZE, rlp.len()));
            if offset > 0 {
                // Skip first piece of data
                transmit_slot_txs
                    .entry(tx_hash)
                    .or_default()
                    .entry(offset)
                    .or_insert(ParsedTxStep::TransmitTx {
                        instr_idx: 0,
                        sol_tx: SolSignature::default(),
                        offset,
                        data: rlp.clone(),
                    });
            }

            offset += rlp.len();
            rlp = rest;
        }

        tx_parser
            .register_slot_transactions(transmit_slot_number, transmit_slot_txs)
            .unwrap();
        let mut execute_slot_txs = ParsedTxs::new();
        execute_slot_txs
            .entry(tx_hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::BigTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx_result: Some(tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
            });
        tx_parser
            .register_slot_transactions(execute_slot_number, execute_slot_txs)
            .unwrap();

        // Finalization should absent in transmit slot
        assert!(tx_parser.is_slot_complete(transmit_slot_number));
        let result = tx_parser.finalize_slot(transmit_slot_number).unwrap();
        assert!(result.is_empty());

        // Slot should be incomplete but try to finalize anyway
        assert!(!tx_parser.is_slot_complete(execute_slot_number));
        assert!(tx_parser.finalize_slot(execute_slot_number).is_err());
    }

    #[tokio::test]
    async fn test_register_iterative_holder() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let transmit_slot_number: Slot = 13;
        let execute_slot_number: Slot = 14;

        let (tx, tx_result) =
            create_big_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;
        let tx_hash = tx.hash();
        let mut rlp = tx.rlp().to_vec();
        const CHUNK_SIZE: usize = 32;
        let mut offset: usize = 0;

        let mut transmit_slot_txs = ParsedTxs::new();
        // Fill transaction data
        while !rlp.is_empty() {
            let rest = rlp.split_off(std::cmp::min(CHUNK_SIZE, rlp.len()));
            transmit_slot_txs
                .entry(tx_hash)
                .or_default()
                .entry(offset)
                .or_insert(ParsedTxStep::TransmitTx {
                    instr_idx: 0,
                    sol_tx: SolSignature::default(),
                    offset,
                    data: rlp.clone(),
                });

            offset += rlp.len();
            rlp = rest;
        }

        tx_parser
            .register_slot_transactions(transmit_slot_number, transmit_slot_txs)
            .unwrap();

        let mut execute_slot_txs = ParsedTxs::new();
        // 10 execute iterations
        for tx_idx in 0..10 {
            // Only 4-th iteration has a result
            let tx_result = if tx_idx == 4 {
                Some(tx_result.clone())
            } else {
                None
            };

            execute_slot_txs
                .entry(tx_hash)
                .or_default()
                .entry(tx_idx)
                .or_insert(ParsedTxStep::BigTx {
                    instr_idx: 0,
                    sol_tx: SolSignature::default(),
                    tx_result,
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                });
        }

        tx_parser
            .register_slot_transactions(execute_slot_number, execute_slot_txs)
            .unwrap();

        // Finalization should absent in transmit slot
        assert!(tx_parser.is_slot_complete(transmit_slot_number));
        let result = tx_parser.finalize_slot(transmit_slot_number).unwrap();
        assert!(result.is_empty());

        // Finalization should present in execute slot
        assert!(tx_parser.is_slot_complete(execute_slot_number));
        let chain_txs = tx_parser.finalize_slot(execute_slot_number).unwrap();
        assert_eq!(chain_txs.len(), 1);

        assert!(chain_txs[0].eq(&FinalizedTx {
            tx,
            tx_result,
            sol_txs: [(transmit_slot_number, SolSignature::default()); 7]
                .into_iter()
                .chain([(execute_slot_number, SolSignature::default()); 10].into_iter())
                .collect(),
            legs: chain_txs[0].legs.clone(),
            origination: Origination::Ecdsa,
            solana_signer: None,
            signing_hash: None,
        }));
    }

    #[tokio::test]
    async fn test_replace_result_and_tx_idx() {
        let wallet = create_wallet();
        let gas_recipient = Address::random();
        let mut tx_parser = DefaultTxParser::new();
        let slot_number: Slot = 13;
        let (tx, tx_result) =
            create_simple_tx(Some(U64::from(CHAIN_ID)), &wallet, Some(gas_recipient)).await;

        let mut slot_txs = ParsedTxs::new();
        slot_txs
            .entry(tx.hash)
            .or_default()
            .entry(0)
            .or_insert(ParsedTxStep::SmallTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx: tx.clone(),
                tx_result: Some(tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
                signing_hash: None,
            });

        tx_parser
            .register_slot_transactions(slot_number, slot_txs)
            .unwrap();

        let mut slot_txs = ParsedTxs::new();
        let new_tx_result = TxResult {
            exit_reason: ExitReason {
                code: 0,
                reason: "Failure".to_string(),
                return_value: vec![],
            },
            logs: vec![],
            gas_report: GasReport {
                gas_value: U256::from(22000),
                gas_price: U256::one(),
                gas_recipient: None,
            },
            footprint: None,
            slot_number: 0u64,
            timestamp: 0i64,
        };

        slot_txs
            .entry(tx.hash)
            .or_default()
            .entry(1)
            .or_insert(ParsedTxStep::SmallTx {
                instr_idx: 0,
                sol_tx: SolSignature::default(),
                tx: tx.clone(),
                tx_result: Some(new_tx_result.clone()),
                origination: Origination::Ecdsa,
                solana_signer: None,
                signing_hash: None,
            });

        tx_parser
            .register_slot_transactions(slot_number, slot_txs.clone())
            .unwrap();
        let finalized_txs = tx_parser.finalize_slot(slot_number).unwrap();
        assert!(finalized_txs[0].tx_result.eq(&new_tx_result));
    }
}
