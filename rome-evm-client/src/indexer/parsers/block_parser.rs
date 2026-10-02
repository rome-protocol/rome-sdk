use {
    crate::{
        error::{ProgramResult, RomeEvmError::*},
        indexer::{
            origination::Origination,
            parsers::{
                default_tx_parser::decode_transaction_from_rlp,
                l1_attributes::{
                    create_l1_attributes_tx, create_settle_deposit_tx, update_if_user_deposited_tx,
                },
                log_parser::{self, LogParser},
                tx_parser::{FinalizedTx, ParsedTxStep, ParsedTxs, TxParser},
                unsigned_tx::{
                    decode_unsigned_eip1559, derive_synthetic_sender, ed25519_message_authorizes,
                    unsigned_tx_hash,
                },
            },
            produced_blocks::BlockParams,
            solana_block_storage::SolanaBlockStorage,
            BlockType,
        },
        instruction::Instruction::*,
    },
    ethers::types::{Address, BigEndianHash, Block, Log, Transaction, TxHash, H256, U256},
    jsonrpsee_core::Serialize,
    rlp::Rlp,
    rome_evm::{
        api::{
            deposit, do_tx_holder, do_tx_holder_iterative, do_tx_iterative,
            settle_inbound_bridge_v2, split_fee, transmit_tx,
        },
        tx::tx::{Tx, TxType},
    },
    serde::Deserialize,
    solana_sdk::{
        bs58, clock::UnixTimestamp, ed25519_program,
        message::compiled_instruction::CompiledInstruction, pubkey::Pubkey,
        signature::Signature as SolSignature, slot_history::Slot,
    },
    solana_transaction_status::{
        option_serializer::OptionSerializer, EncodedTransactionWithStatusMeta, UiConfirmedBlock,
        UiTransactionStatusMeta,
    },
    std::{ops::AddAssign, sync::Arc},
};

#[derive(Debug)]
struct InstructionData<'a> {
    sol_tx: &'a SolSignature,
    instr: &'a CompiledInstruction,
    instr_idx: usize,
    meta: &'a UiTransactionStatusMeta,
    /// Solana transaction fee-payer (`message.static_account_keys()[0]`). For
    /// `DoTxUnsigned`, the synthetic EVM `from` is derived from this signer.
    signer: &'a Pubkey,
    /// Raw data of the Ed25519 verifier instruction immediately preceding this
    /// one, when there is one. Present on every external-V1 leg (atomic or
    /// iterative); the verified public key, not the Solana fee-payer, is the
    /// EVM sender there — on a relay the proxy pays.
    preceding_ed25519_data: Option<&'a [u8]>,
}

const ED25519_OFFSETS_START: usize = 2;
const ED25519_OFFSETS_SIZE: usize = 14;
const ED25519_INLINE_INDEX: u16 = u16::MAX;

/// Extract the public key that the preceding Ed25519 instruction verified for
/// `hash`. The transaction has already succeeded through the program, so this
/// mirrors its authorizer selection for index identity; signature verification
/// itself was performed by the Solana precompile.
fn ed25519_authorizer(data: &[u8], hash: &H256) -> ProgramResult<Pubkey> {
    let count = *data
        .first()
        .ok_or_else(|| Custom("empty Ed25519 verifier instruction".into()))?
        as usize;
    let header_len = ED25519_OFFSETS_START
        .checked_add(
            count
                .checked_mul(ED25519_OFFSETS_SIZE)
                .ok_or_else(|| Custom("Ed25519 verifier offsets overflow".into()))?,
        )
        .ok_or_else(|| Custom("Ed25519 verifier header overflow".into()))?;
    if data.len() < header_len {
        return Err(Custom("truncated Ed25519 verifier instruction".into()));
    }

    for offset_start in (ED25519_OFFSETS_START..header_len).step_by(ED25519_OFFSETS_SIZE) {
        let offsets = &data[offset_start..offset_start + ED25519_OFFSETS_SIZE];
        let signature_ix = u16::from_le_bytes(offsets[2..4].try_into().unwrap());
        let public_key_offset = u16::from_le_bytes(offsets[4..6].try_into().unwrap()) as usize;
        let public_key_ix = u16::from_le_bytes(offsets[6..8].try_into().unwrap());
        let message_offset = u16::from_le_bytes(offsets[8..10].try_into().unwrap()) as usize;
        let message_size = u16::from_le_bytes(offsets[10..12].try_into().unwrap()) as usize;
        let message_ix = u16::from_le_bytes(offsets[12..14].try_into().unwrap());

        if signature_ix != ED25519_INLINE_INDEX
            || public_key_ix != ED25519_INLINE_INDEX
            || message_ix != ED25519_INLINE_INDEX
        {
            continue;
        }

        let Some(message) = data.get(message_offset..message_offset.saturating_add(message_size))
        else {
            continue;
        };
        if !ed25519_message_authorizes(message, hash) {
            continue;
        }
        let Some(public_key) = data.get(public_key_offset..public_key_offset.saturating_add(32))
        else {
            continue;
        };
        return Pubkey::try_from(public_key)
            .map_err(|_| Custom("invalid Ed25519 verifier public key".into()));
    }

    Err(Custom(
        "Ed25519 verifier does not authorize DoTx RLP hash".into(),
    ))
}

fn parse_block_transactions<F>(
    slot_number: Slot,
    transactions: &[EncodedTransactionWithStatusMeta],
    program_id: &Pubkey,
    mut instr_parser: F,
) -> ProgramResult<()>
where
    F: FnMut(usize, InstructionData) -> ProgramResult<()>,
{
    for (tx_idx, transaction, meta) in
        transactions
            .iter()
            .enumerate()
            .map(|(tx_idx, transaction)| {
                (
                    tx_idx,
                    transaction.transaction.decode(),
                    transaction.meta.as_ref(),
                )
            })
    {
        match (transaction, meta) {
            (Some(transaction), Some(meta)) => {
                if meta.err.is_some() {
                    continue;
                }

                let accounts = transaction.message.static_account_keys();
                for (instr_idx, instr) in transaction
                    .message
                    .instructions()
                    .iter()
                    .enumerate()
                    .filter(|(_, instruction)| {
                        accounts[instruction.program_id_index as usize] == *program_id
                    })
                {
                    instr_parser(
                        tx_idx,
                        InstructionData {
                            sol_tx: &transaction.signatures[0],
                            instr,
                            instr_idx,
                            meta,
                            // Fee-payer = first static account key, the authorizing
                            // signer. NOT the instruction's own account[0].
                            signer: &accounts[0],
                            preceding_ed25519_data: (instr_idx > 0
                                && accounts[transaction.message.instructions()[instr_idx - 1]
                                    .program_id_index
                                    as usize]
                                    == ed25519_program::id())
                            .then(|| {
                                transaction.message.instructions()[instr_idx - 1]
                                    .data
                                    .as_slice()
                            }),
                        },
                    )?
                }
            }
            (None, _) => {
                // Stage-1 tripwire (Solana v1-tx migration): decode() returning None
                // on current pins almost certainly means a tx version newer than the
                // pinned solana-sdk deserializes (v1). The block keeps indexing —
                // this warn is the alarm that Stage 2 (pin bump) is overdue here.
                tracing::warn!(
                    slot = slot_number,
                    tx_idx,
                    "skipping undecodable Solana transaction (unsupported tx version on current pins?)"
                );
            }
            // decoded but no meta — pre-existing silent skip, unchanged
            (Some(_), None) => {}
        }
    }

    Ok(())
}

/// Forward-only activation for synthesizing 0x7E deposit txs from
/// `settle_inbound_bridge` / `_v2` instructions. Slots below `enable_slot` never
/// synthesize — history is never rederived, there is no backfill path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleDepositSynthesisConfig {
    pub enable_slot: Slot,
    /// Decimals of the chain's gas mint (immutable once the mint exists).
    /// Synthesized value = bridged_amount × 10^(18 − gas_mint_decimals) wei —
    /// the exact credit the program applies on-chain.
    pub gas_mint_decimals: u8,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasReport {
    /// Total lamports charged (base + priority). Unchanged semantics from before
    /// the priority split — still the full settled fee.
    pub gas_value: U256,
    pub gas_price: U256,
    pub gas_recipient: Option<Address>,
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxResult {
    pub exit_reason: log_parser::ExitReason,
    pub logs: Vec<Log>,
    pub gas_report: GasReport,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footprint: Option<U256>,
    pub slot_number: u64,
    pub timestamp: i64,
}

#[derive(Clone, Debug)]
pub struct EthBlock {
    // Values obtained from parsing stage
    pub block_gas_used: U256,
    pub transactions: Vec<TxHash>,
    pub gas_recipient: Option<Address>,
    pub slot_timestamp: Option<UnixTimestamp>,

    // Values obtained from producing stage
    pub block_params: Option<BlockParams>,
}

const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

impl EthBlock {
    pub fn new(
        timestamp: Option<UnixTimestamp>,
        transactions: Vec<TxHash>,
        block_gas_used: U256,
        gas_recipient: Option<Address>,
    ) -> Self {
        Self {
            block_gas_used,
            transactions,
            gas_recipient,
            slot_timestamp: timestamp,
            block_params: None,
        }
    }

    pub fn get_block_base<B>(&self) -> Block<B> {
        let tx_root = if self.transactions.is_empty() {
            H256::from(EMPTY_ROOT)
        } else {
            H256::from_uint(&U256::one())
        };

        let block_params = self.block_params.as_ref();
        BlockType::base::<B>(
            block_params.map(|p| p.hash),
            block_params
                .as_ref()
                .and_then(|p| p.parent_hash)
                .unwrap_or_default(),
            tx_root,
            block_params.as_ref().map(|p| p.number),
            self.block_gas_used,
            block_params
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or_default(),
        )
    }
}

#[derive(Copy, Clone, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum BlockParseMode {
    SingleState,
    SingleStateSlotAligned,
}

#[derive(Clone, Debug)]
pub struct BlockParseResult {
    pub slot_number: Slot,
    pub solana_blockhash: H256,
    pub parent_solana_blockhash: H256,
    pub timestamp: Option<UnixTimestamp>,
    /// Each `FinalizedTx` carries (besides the tx + result + Solana sigs) the
    /// entry gate (`origination`) and controlling Solana fee-payer
    /// (`solana_signer`), threaded through to `register_parse_results` so a
    /// `DoTxUnsigned` is persisted + served without ecrecover.
    pub transactions: Vec<FinalizedTx>,
    pub eth_blocks: Vec<EthBlock>,
    /// True when parsed in `SingleStateSlotAligned` mode — `register_parse_results`
    /// then writes `number = slot` via `store_single_state_header_into_db`
    /// (params filled at register time; the block-producer path stays dormant).
    pub slot_aligned: bool,
}

impl BlockParseResult {
    pub fn new<T: TxParser>(
        slot_number: Slot,
        solana_block: Arc<UiConfirmedBlock>,
        tx_parser: &mut T,
        parse_mode: BlockParseMode,
        enable_deposits_slot: Option<Slot>,
    ) -> ProgramResult<Self> {
        let solana_blockhash = H256::from_slice(
            &bs58::decode(&solana_block.blockhash)
                .into_vec()
                .map_err(|_| {
                    Custom(format!(
                        "Solana block {:?} invalid blockhash: {}",
                        slot_number, solana_block.blockhash
                    ))
                })?,
        );

        let parent_solana_blockhash = H256::from_slice(
            &bs58::decode(&solana_block.previous_blockhash)
                .into_vec()
                .map_err(|_| {
                    Custom(format!(
                        "Solana block {:?} invalid parent blockhash: {}",
                        slot_number, solana_block.previous_blockhash
                    ))
                })?,
        );

        let solana_blocktime = solana_block
            .block_time
            .map(U256::from)
            .ok_or(Custom(format!(
                "Solana blocktime is not set for {slot_number}"
            )))?;
        let mut transactions = Self::parse_transactions(
            slot_number,
            &solana_blockhash,
            &solana_blocktime,
            enable_deposits_slot,
            tx_parser,
        )?;

        let eth_blocks = Self::create_eth_blocks(
            &solana_blockhash,
            solana_block.block_time,
            &mut transactions,
            parse_mode,
        );

        Ok(Self {
            slot_number,
            solana_blockhash,
            parent_solana_blockhash,
            timestamp: solana_block.block_time,
            transactions,
            eth_blocks,
            slot_aligned: matches!(parse_mode, BlockParseMode::SingleStateSlotAligned),
        })
    }

    /// Header params for slot-aligned single_state storage: `number` is the
    /// literal Solana slot; `hash` / `parent_hash` are the slot's blockhashes,
    /// ALREADY decoded to `H256` in `new` — pass them through verbatim (a second
    /// bs58 decode mis-reads the raw 32 hash bytes as base58 text and panics).
    pub(crate) fn block_params(&self) -> BlockParams {
        BlockParams {
            hash: self.solana_blockhash,
            parent_hash: Some(self.parent_solana_blockhash),
            number: ethers::types::U64::from(self.slot_number),
            timestamp: self.timestamp.map(U256::from).unwrap_or_default(),
        }
    }

    fn parse_transactions<T: TxParser>(
        slot_number: Slot,
        solana_blockhash: &H256,
        solana_blocktime: &U256,
        enable_deposits_slot: Option<Slot>,
        tx_parser: &mut T,
    ) -> ProgramResult<Vec<FinalizedTx>> {
        let parsed_txs = tx_parser.finalize_slot(slot_number)?;
        if !parsed_txs.is_empty() {
            // DEBUG, not INFO: this formats the full Debug of every FinalizedTx in
            // the slot. Measured on a loaded chain at ~253 KB per slot — 259 MB per
            // 6 minutes, single largest line 1.06 MB — all of it rendered on the
            // parse path whether or not anyone reads it. The count is what is
            // actually useful at INFO; the bodies are a debugging tool.
            tracing::debug!("Parsed transactions: {:?}", parsed_txs);
            tracing::info!(slot = slot_number, count = parsed_txs.len(), "parsed slot");
        }

        Ok(if let Some(enable_deposits_slot) = enable_deposits_slot {
            if slot_number >= enable_deposits_slot {
                Some(create_l1_attributes_tx(
                    slot_number,
                    solana_blockhash,
                    solana_blocktime,
                ))
                .into_iter()
                .chain(parsed_txs)
                .collect()
            } else {
                parsed_txs
            }
        } else {
            parsed_txs
        })
    }

    pub fn create_eth_blocks(
        solana_blockhash: &H256,
        timestamp: Option<UnixTimestamp>,
        transactions: &mut [FinalizedTx],
        parse_mode: BlockParseMode,
    ) -> Vec<EthBlock> {
        let mut block_gas_used = U256::zero();
        let mut eth_blocks = Vec::new();
        let mut block_txs = Vec::new();
        let gas_recipient = None;
        let mut block_log_index = U256::zero();

        for FinalizedTx { tx, tx_result, .. } in transactions.iter_mut() {
            update_if_user_deposited_tx(tx, solana_blockhash, block_log_index);
            block_log_index.add_assign(U256::from(tx_result.logs.len()));
            match parse_mode {
                BlockParseMode::SingleState | BlockParseMode::SingleStateSlotAligned => {
                    block_txs.push(tx.hash);
                    block_gas_used += tx_result.gas_report.gas_value;
                }
            }
        }

        // Slot-aligned mode emits exactly one block per Solana slot — including an
        // empty block for a slot with no Rome txs (constant cadence, number == slot).
        let force_empty = matches!(parse_mode, BlockParseMode::SingleStateSlotAligned);
        if !block_txs.is_empty() || force_empty {
            eth_blocks.push(EthBlock::new(
                timestamp,
                block_txs,
                block_gas_used,
                gas_recipient,
            ));
        }

        eth_blocks
    }
}

pub struct SolanaBlockParser<'a, T: TxParser> {
    chain_id: u64,
    parsed_txs: ParsedTxs,
    tx_parser: &'a mut T,
    slot_number: Slot,
    settle_deposit_synthesis: Option<SettleDepositSynthesisConfig>,
}

fn parse_transaction_meta(meta: &UiTransactionStatusMeta) -> ProgramResult<Option<TxResult>> {
    Ok(match &meta.log_messages {
        OptionSerializer::Some(logs) => {
            let mut parser = LogParser::new();
            parser.parse(logs)?;

            if let Some(exit_reason) = parser.exit_reason {
                let gas_value = parser.gas_value.unwrap_or(U256::zero());
                Some(TxResult {
                    exit_reason,
                    logs: parser.events,
                    gas_report: GasReport {
                        gas_value,
                        gas_price: parser.gas_price.unwrap_or(U256::zero()),
                        gas_recipient: parser.gas_recipient,
                    },
                    footprint: parser.footprint,
                    slot_number: parser.slot_number.ok_or(LogParserError(
                        "Transaction does not contain SLOT log message".to_string(),
                    ))?,
                    timestamp: parser.timestamp.ok_or(LogParserError(
                        "Transaction does not contain TIMESTAMP log message".to_string(),
                    ))?,
                })
            } else {
                None
            }
        }
        _ => None,
    })
}

impl<'a, T: TxParser> SolanaBlockParser<'a, T> {
    pub fn new(
        chain_id: u64,
        tx_parser: &'a mut T,
        slot_number: Slot,
        settle_deposit_synthesis: Option<SettleDepositSynthesisConfig>,
    ) -> Self {
        Self {
            chain_id,
            parsed_txs: ParsedTxs::new(),
            tx_parser,
            slot_number,
            settle_deposit_synthesis,
        }
    }

    fn process_do_tx(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
        preceding_ed25519_data: Option<&[u8]>,
    ) -> ProgramResult<()> {
        let (_, _, rlp) = split_fee(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        let is_wallet_authorized = matches!(Tx::tx_type(rlp)?, TxType::Eip1559unsigned(_));
        let mut tx = decode_transaction_from_rlp(&Rlp::new(rlp))?;

        let (origination, solana_signer) = if is_wallet_authorized {
            let hash = H256::from(solana_sdk::keccak::hash(rlp).to_bytes());
            let verifier_data = preceding_ed25519_data
                .ok_or_else(|| Custom("unsigned DoTx missing preceding Ed25519 verifier".into()))?;
            let signer = ed25519_authorizer(verifier_data, &hash)?;
            tx.hash = hash;
            tx.from = derive_synthetic_sender(&signer);
            (Origination::SolanaUnsigned, Some(signer))
        } else {
            (Origination::Ecdsa, None)
        };

        let chain_id = tx
            .chain_id
            .ok_or(NoChainId)
            .inspect_err(|e| tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string()))?
            .as_u64();

        if chain_id == self.chain_id {
            self.add_small_tx(
                tx_idx,
                instr_idx,
                sol_tx,
                tx,
                meta,
                origination,
                solana_signer,
            )?;
        }

        Ok(())
    }

    /// Parse a `DoTxUnsigned` instruction (slot 17) — an EVM tx a Solana user
    /// originates through the rome-evm program, authorized by their Solana
    /// signature rather than an ECDSA secp256k1 signature.
    ///
    /// The instruction carries a *bare* 9-field unsigned EIP-1559 RLP payload
    /// (no v/r/s, no `0x02` type-byte prefix). Unlike the signed paths we do
    /// NOT ecrecover a sender — there is no signature to recover. Instead:
    /// - `from` is the synthetic address derived from the Solana fee-payer
    ///   (`keccak256(pubkey)[12..]`), mirroring the program's `derive_sender`;
    /// - `hash` is the canonical off-chain id `keccak256(sol_sig ‖ instr_idx)`
    ///   (the on-chain hash is slot-derived / colliding / never logged), with
    ///   `instr_idx` disambiguating two `DoTxUnsigned` under one Solana sig.
    ///
    /// The record is tagged `origination = SolanaUnsigned` and carries the
    /// controlling `solana_signer` so both flow to storage (and on to Rome Via).
    ///
    /// Gated on `chain_id` exactly like the signed handlers: one rome-evm program
    /// can host multiple chains, so a `DoTxUnsigned` for a co-hosted sibling chain
    /// lands in the same Solana blocks. Program instance ≠ chain — we record only
    /// txs whose decoded `chain_id` matches this parser's chain; a sibling-chain tx
    /// is skipped (not an error, so no warn).
    fn process_do_tx_unsigned(
        &mut self,
        tx_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
        signer: &Pubkey,
        instr_idx: usize,
    ) -> ProgramResult<()> {
        // `instr_data` is the instruction data AFTER the 1-byte tag.
        let mut tx = decode_unsigned_eip1559(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        // Mirror the signed `process_do_tx` gate: skip txs belonging to a sibling
        // chain co-hosted on the same rome-evm program. `decode_unsigned_eip1559`
        // always populates `chain_id` (RLP field 0), so `ok_or(NoChainId)` only
        // guards against a future decoder change.
        let chain_id = tx
            .chain_id
            .ok_or(NoChainId)
            .inspect_err(|e| tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string()))?
            .as_u64();

        if chain_id != self.chain_id {
            return Ok(());
        }

        // Synthetic sender from the Solana fee-payer — NEVER ecrecover.
        tx.from = derive_synthetic_sender(signer);
        // Canonical EVM hash — keccak(sol_sig ‖ instr_idx).
        // safe: Solana's 1232-byte tx cap bounds the instruction count well under
        // 256, so the u8 truncation never loses an index; u8 matches the
        // `unsigned_tx_hash` contract (its second arg is u8).
        tx.hash = unsigned_tx_hash(&sol_tx, instr_idx as u8);

        self.add_small_tx(
            tx_idx,
            instr_idx,
            sol_tx,
            tx,
            meta,
            Origination::SolanaUnsigned,
            Some(*signer),
        )
    }

    fn process_deposit_tx(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
    ) -> ProgramResult<()> {
        let (chain_id, rlp) = deposit::args(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        if chain_id == self.chain_id {
            let rlp = Rlp::new(rlp);
            let tx = decode_transaction_from_rlp(&rlp)?;
            self.parsed_txs
                .entry(tx.hash)
                .or_default()
                .entry(tx_idx)
                .or_insert(ParsedTxStep::SmallTx {
                    sol_tx,
                    tx,
                    tx_result: parse_transaction_meta(meta)?,
                    instr_idx,
                    // L1-attributes / deposit txs enter through the EVM (ECDSA) gate.
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                });
        }

        Ok(())
    }

    /// Synthesize a 0x7E deposit tx from a settle_inbound_bridge(_v2)
    /// instruction. The trustless settle credits the user's balance PDA
    /// natively — no EVM tx, no sol_log_data — so without synthesis the gas
    /// credit is invisible to every EVM consumer (eth RPC, explorer, history
    /// accounting). All fields derive from instruction DATA, so independent
    /// indexers produce byte-identical txs. `TxResult` is synthesized (empty,
    /// success): there are no logs for `parse_transaction_meta` to read.
    fn process_settle_inbound_bridge(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
    ) -> ProgramResult<()> {
        let Some(cfg) = self.settle_deposit_synthesis else {
            return Ok(());
        };
        // Forward-only: below the activation slot behavior is byte-identical
        // to before this feature existed. Never backfilled.
        if self.slot_number < cfg.enable_slot {
            return Ok(());
        }
        let (chain_id, user, bridged_amount, source_chain, source_tx_hash) =
            settle_inbound_bridge_v2::args(instr_data)
                .map(|(c, u, a, sc, st, _, _, _, _, _)| (c, u, a, sc, st))
                .inspect_err(|e| tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string()))?;

        if chain_id != self.chain_id {
            return Ok(()); // sibling chain co-hosted on the same program
        }

        let tx = create_settle_deposit_tx(
            Address::from(user.0),
            bridged_amount,
            cfg.gas_mint_decimals,
            source_chain,
            &H256::from(source_tx_hash.0),
        );
        self.parsed_txs
            .entry(tx.hash)
            .or_default()
            .entry(tx_idx)
            .or_insert(ParsedTxStep::SmallTx {
                sol_tx,
                tx,
                tx_result: Some(TxResult {
                    slot_number: self.slot_number,
                    ..Default::default()
                }),
                instr_idx,
                // Deposit-typed (0x7E) like the user-deposit path.
                origination: Origination::Ecdsa,
                solana_signer: None,
            });

        Ok(())
    }

    fn process_do_tx_iterative(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
        preceding_ed25519_data: Option<&[u8]>,
    ) -> ProgramResult<()> {
        let (_, _, _, _, _, rlp) = do_tx_iterative::args(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        // An external-V1 leg (relay or wallet-signed plan) is preceded by the
        // Ed25519 verifier. The program runs the session under keccak256(rlp)
        // of the typed EIP-1559 envelope — the same bytes the wallet signed and
        // the hash the proxy returned — so every leg keys under it, and the
        // sender is the verified wallet, not the leg's fee-payer (the proxy
        // pays for a relay).
        if let Some(verifier_data) = preceding_ed25519_data {
            let hash = H256::from(solana_sdk::keccak::hash(rlp).to_bytes());
            let wallet = ed25519_authorizer(verifier_data, &hash)?;
            let body = rlp
                .strip_prefix(&[0x02])
                .ok_or(Custom("unsigned iterative RLP missing EIP-1559 type".into()))?;
            let mut tx = decode_unsigned_eip1559(body)?;
            let chain_id = tx.chain_id.ok_or(NoChainId)?.as_u64();
            if chain_id == self.chain_id {
                tx.from = derive_synthetic_sender(&wallet);
                tx.hash = hash;
                self.add_small_tx(
                    tx_idx,
                    instr_idx,
                    sol_tx,
                    tx,
                    meta,
                    Origination::SolanaUnsigned,
                    Some(wallet),
                )?;
            }
            return Ok(());
        }

        let tx = decode_transaction_from_rlp(&Rlp::new(rlp))?;
        let chain_id = tx
            .chain_id
            .ok_or(NoChainId)
            .inspect_err(|e| {
                tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
            })?
            .as_u64();

        if chain_id == self.chain_id {
            self.add_small_tx(
                tx_idx,
                instr_idx,
                sol_tx,
                tx,
                meta,
                Origination::Ecdsa,
                None,
            )?;
        }

        Ok(())
    }

    fn process_do_tx_holder(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
    ) -> ProgramResult<()> {
        let (_, hash, chain_id, _, _) = do_tx_holder::args(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        if chain_id == self.chain_id {
            self.add_big_tx(
                tx_idx,
                instr_idx,
                sol_tx,
                TxHash::from_slice(hash.as_bytes()),
                meta,
                Origination::Ecdsa,
                None,
            )?;
        }

        Ok(())
    }

    fn process_do_tx_holder_iterative(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
    ) -> ProgramResult<()> {
        let (_, _, _, hash, chain_id, _, _) = do_tx_holder_iterative::args(instr_data)
            .inspect_err(|e| {
                tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
            })?;

        if chain_id == self.chain_id {
            self.add_big_tx(
                tx_idx,
                instr_idx,
                sol_tx,
                TxHash::from_slice(hash.as_bytes()),
                meta,
                Origination::Ecdsa,
                None,
            )?;
        }

        Ok(())
    }

    fn process_transmit_tx(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        instr_data: &[u8],
    ) -> ProgramResult<()> {
        let (_, offset, hash, chain_id, chunk) =
            transmit_tx::args(instr_data).inspect_err(|e| {
                tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
            })?;

        if chain_id == self.chain_id {
            self.parsed_txs
                .entry(TxHash::from_slice(hash.as_bytes()))
                .or_default()
                .entry(tx_idx)
                .or_insert(ParsedTxStep::TransmitTx {
                    sol_tx,
                    offset,
                    data: chunk.to_vec(),
                    instr_idx,
                });
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // instr_idx threads instruction order through to finalize
    fn add_small_tx(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        tx: Transaction,
        meta: &UiTransactionStatusMeta,
        origination: Origination,
        solana_signer: Option<Pubkey>,
    ) -> ProgramResult<()> {
        self.parsed_txs
            .entry(tx.hash)
            .or_default()
            .entry(tx_idx)
            .or_insert(ParsedTxStep::SmallTx {
                sol_tx,
                tx,
                tx_result: parse_transaction_meta(meta)?,
                instr_idx,
                origination,
                solana_signer,
            });

        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // instr_idx threads instruction order through to finalize
    fn add_big_tx(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        tx_hash: TxHash,
        meta: &UiTransactionStatusMeta,
        origination: Origination,
        solana_signer: Option<Pubkey>,
    ) -> ProgramResult<()> {
        self.parsed_txs
            .entry(tx_hash)
            .or_default()
            .entry(tx_idx)
            .or_insert(ParsedTxStep::BigTx {
                sol_tx,
                tx_result: parse_transaction_meta(meta)?,
                instr_idx,
                origination,
                solana_signer,
            });

        Ok(())
    }

    pub fn parse_block_transactions(
        mut self,
        slot_number: Slot,
        transactions: &[EncodedTransactionWithStatusMeta],
        program_id: &Pubkey,
    ) -> ProgramResult<()> {
        parse_block_transactions(slot_number, transactions, program_id, |tx_idx, entry| {
            if entry.instr.data.is_empty() {
                tracing::warn!("EVM Instruction data is empty")
            }

            let log_messages_empty = entry
                .meta
                .log_messages
                .as_ref()
                .map(|v| v.is_empty())
                .unwrap_or(true);
            if log_messages_empty {
                return Err(EmptyLogMessages(entry.sol_tx.clone()));
            }

            let instr_data = &entry.instr.data[1..];
            // `instr_idx` (instruction position within the Solana tx) is threaded
            // to every handler as the secondary ordering key so multiple EVM txs
            // from one Solana tx don't collide on `tx_idx` alone in finalize.
            let instr_idx = entry.instr_idx;
            if let Err(err) = match entry.instr.data[0] {
                n if n == DoTx as u8 => self.process_do_tx(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                    entry.preceding_ed25519_data,
                ),
                n if n == TransmitTx as u8 => {
                    self.process_transmit_tx(tx_idx, instr_idx, *entry.sol_tx, instr_data)
                }
                n if n == DoTxHolder as u8 => self.process_do_tx_holder(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                ),
                n if n == DoTxIterative as u8 => self.process_do_tx_iterative(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                    entry.preceding_ed25519_data,
                ),
                n if n == DoTxHolderIterative as u8 => self.process_do_tx_holder_iterative(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                ),
                n if n == Deposit as u8 => self.process_deposit_tx(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                ),
                n if n == DoTxUnsigned as u8 => self.process_do_tx_unsigned(
                    tx_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                    entry.signer,
                    entry.instr_idx,
                ),
                n if n == SettleInboundBridgeV2 as u8 => {
                    self.process_settle_inbound_bridge(tx_idx, instr_idx, *entry.sol_tx, instr_data)
                }
                n if n == ActivateAta as u8 => Ok(()), // SPL funding, not an EVM tx — indexed by the enrich Solana scanner, not here
                _ => Ok(()),
            } {
                tracing::warn!(
                    "Transaction {slot_number}:{tx_idx} parsing failed: {:?}",
                    err
                )
            }

            return Ok(());
        })?;

        if let Err(err) = self
            .tx_parser
            .register_slot_transactions(self.slot_number, self.parsed_txs)
        {
            tracing::warn!("Failed to register Solana transactions: {:?}", err);
        }

        Ok(())
    }
}

pub struct BlockParser {
    pub solana_block_storage: Arc<dyn SolanaBlockStorage>,
    pub program_id: Pubkey,
    pub chain_id: u64,
    pub parse_mode: BlockParseMode,
    pub enable_deposit_slot: Option<Slot>,
    pub settle_deposit_synthesis: Option<SettleDepositSynthesisConfig>,
}

impl BlockParser {
    pub async fn get_block_with_retries(
        &self,
        slot_number: Slot,
    ) -> ProgramResult<Arc<UiConfirmedBlock>> {
        let mut num_retries = 10;

        loop {
            let block = self.solana_block_storage.get_block(slot_number).await;

            if let Ok(Some(block)) = block {
                return Ok(block);
            }

            num_retries -= 1;

            if num_retries > 0 {
                tracing::warn!("Failed to load block for slot {slot_number}, retrying...");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            } else {
                break Err(Custom(format!(
                    "Unable to load block for slot {slot_number}"
                )));
            }
        }
    }

    pub async fn parse<T: TxParser>(
        &mut self,
        final_slot: Slot,
        mut max_blocks: usize,
        tx_parser: &mut T,
    ) -> ProgramResult<Option<BlockParseResult>> {
        max_blocks = std::cmp::min(max_blocks, final_slot as usize);
        if let Some(final_block) = self.solana_block_storage.get_block(final_slot).await? {
            let mut current_slot = final_slot;
            let mut current_block = final_block.clone();
            let mut blocks_parsed: usize = 0;

            loop {
                let parser = SolanaBlockParser::new(
                    self.chain_id,
                    tx_parser,
                    current_slot,
                    self.settle_deposit_synthesis,
                );
                if let Some(transactions) = &current_block.transactions {
                    parser.parse_block_transactions(
                        current_slot,
                        &transactions,
                        &self.program_id,
                    )?;
                }

                blocks_parsed += 1;

                if tx_parser.is_slot_complete(final_slot) {
                    return Ok(Some(BlockParseResult::new(
                        final_slot,
                        final_block,
                        tx_parser,
                        self.parse_mode,
                        self.enable_deposit_slot,
                    )?));
                } else if blocks_parsed >= max_blocks {
                    return Err(Custom(format!(
                        "{:?} blocks parsed. Slot {:?} is not complete",
                        max_blocks, final_slot
                    )));
                }

                current_slot = current_block.parent_slot;
                current_block = self.get_block_with_retries(current_slot).await?;
            }
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod test {
    use {
        super::*,
        crate::indexer::{
            origination::Origination,
            parsers::{
                block_parser::TxResult,
                tx_parser::{FinalizedTx, ParsedTxStep},
                unsigned_tx::{derive_synthetic_sender, unsigned_tx_hash},
            },
            test::create_simple_tx,
        },
        ethers::{
            core::k256::ecdsa::SigningKey,
            signers::Wallet,
            types::{Address, Transaction, U64},
        },
        rand::thread_rng,
        solana_transaction_status::{
            option_serializer::OptionSerializer, EncodedTransaction, TransactionBinaryEncoding,
        },
    };
    // `Pubkey` and `Signature as SolSignature` already come from `super::*`.

    struct MockTxParser {
        pub transactions: Vec<(Transaction, TxResult)>,
    }

    impl TxParser for MockTxParser {
        fn register_slot_transactions(
            &mut self,
            _slot_number: Slot,
            _slot_txs: ParsedTxs,
        ) -> ProgramResult<()> {
            todo!()
        }

        fn is_slot_complete(&self, _slot_number: Slot) -> bool {
            todo!()
        }

        fn finalize_slot(&self, _slot_number: Slot) -> ProgramResult<Vec<FinalizedTx>> {
            Ok(self
                .transactions
                .iter()
                .map(|(tx, tx_result)| FinalizedTx {
                    tx: tx.clone(),
                    tx_result: tx_result.clone(),
                    sol_txs: Vec::from([(0 as Slot, SolSignature::default())]),
                    legs: vec![],
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                })
                .collect())
        }

        fn retain_from_slot(&mut self, _from_slot: Slot) {
            todo!()
        }
    }

    pub fn create_wallet() -> Wallet<SigningKey> {
        Wallet::new(&mut thread_rng())
    }

    const CHAIN_ID1: Option<U64> = Some(U64::one());
    const SLOT_NUMBER: Slot = 123;

    fn create_block_parse_result_mode(
        transactions: Vec<(Transaction, TxResult)>,
        enable_deposits_slot: Option<Slot>,
        parse_mode: BlockParseMode,
    ) -> ProgramResult<BlockParseResult> {
        let mut tx_parser = MockTxParser { transactions };

        BlockParseResult::new(
            SLOT_NUMBER,
            Arc::new(UiConfirmedBlock {
                previous_blockhash: "F9j8t4tCumYJn8fcyw5nFg28YebU1caRXnoogSbtrX7F".to_string(),
                blockhash: "CvjH76pDbx5jJRThU6n2VrhMqwtjNCdXDSjTfpxnb4dR".to_string(),
                parent_slot: 0,
                transactions: None,
                signatures: None,
                rewards: None,
                num_reward_partitions: None,
                block_time: Some(0),
                block_height: None,
            }),
            &mut tx_parser,
            parse_mode,
            enable_deposits_slot,
        )
    }

    #[tokio::test]
    async fn test_slot_aligned_packs_all_txs_into_one_block() {
        let wallet = create_wallet();
        // Different gas recipients split into 3 blocks under EngineApi; slot-aligned
        // (like SingleState) ignores recipient grouping -> ONE block with all 3 txs.
        let parse_result = create_block_parse_result_mode(
            vec![
                create_simple_tx(CHAIN_ID1, &wallet, Some(Address::random())).await,
                create_simple_tx(CHAIN_ID1, &wallet, Some(Address::random())).await,
                create_simple_tx(CHAIN_ID1, &wallet, None).await,
            ],
            None,
            BlockParseMode::SingleStateSlotAligned,
        )
        .unwrap();
        assert_eq!(parse_result.eth_blocks.len(), 1);
        assert_eq!(parse_result.eth_blocks[0].transactions.len(), 3);
    }

    #[tokio::test]
    async fn test_slot_aligned_emits_empty_block_for_empty_slot() {
        // No txs, no deposits — slot-aligned MUST still emit one empty block
        // (constant cadence). SingleState/EngineApi emit zero here.
        let parse_result =
            create_block_parse_result_mode(vec![], None, BlockParseMode::SingleStateSlotAligned)
                .unwrap();
        assert_eq!(parse_result.eth_blocks.len(), 1);
        assert_eq!(parse_result.eth_blocks[0].transactions.len(), 0);
    }

    #[tokio::test]
    async fn test_single_state_still_skips_empty_slot() {
        // Regression: plain SingleState must NOT emit a block for an empty slot.
        let parse_result =
            create_block_parse_result_mode(vec![], None, BlockParseMode::SingleState).unwrap();
        assert_eq!(parse_result.eth_blocks.len(), 0);
    }

    #[tokio::test]
    async fn test_block_parse_result_carries_slot_aligned_flag() {
        // The flag rides on the result so register_parse_results can route to the
        // slot-numbered storage writer without re-reading config.
        let aligned =
            create_block_parse_result_mode(vec![], None, BlockParseMode::SingleStateSlotAligned)
                .unwrap();
        assert!(aligned.slot_aligned);
        let plain =
            create_block_parse_result_mode(vec![], None, BlockParseMode::SingleState).unwrap();
        assert!(!plain.slot_aligned);
    }

    #[test]
    fn test_slot_aligned_block_params_use_decoded_hash_verbatim() {
        // Regression for the hercules "Failed to decode solana blockhash:
        // InvalidCharacter { character: 'I', index: 1 }" crash on the LT box:
        // solana_blockhash / parent are ALREADY decoded H256 (in `new`), so
        // block_params() must use them verbatim. A second bs58 decode mis-reads
        // the 32 raw hash bytes as base58 text and panics — 0x49 ('I') is the
        // exact byte that triggered it live.
        let pr = BlockParseResult {
            slot_number: 469_454_319,
            solana_blockhash: H256::repeat_byte(0x49),
            parent_solana_blockhash: H256::repeat_byte(0xAB),
            timestamp: Some(1_781_469_580),
            transactions: vec![],
            eth_blocks: vec![],
            slot_aligned: true,
        };
        let params = pr.block_params();
        assert_eq!(params.hash, H256::repeat_byte(0x49));
        assert_eq!(params.parent_hash, Some(H256::repeat_byte(0xAB)));
        assert_eq!(params.number, U64::from(469_454_319u64));
        assert_eq!(params.timestamp, U256::from(1_781_469_580u64));
    }

    // ---- DoTxUnsigned (Solana-native EVM tx) handler tests ----

    /// Minimal `UiTransactionStatusMeta` with no log messages — `parse_transaction_meta`
    /// returns `Ok(None)` (the `_ => None` arm), so the produced step carries
    /// `tx_result: None`. We assert on the tx fields, not the result.
    fn empty_meta() -> UiTransactionStatusMeta {
        UiTransactionStatusMeta {
            err: None,
            status: Ok(()),
            fee: 0,
            pre_balances: vec![],
            post_balances: vec![],
            inner_instructions: OptionSerializer::None,
            log_messages: OptionSerializer::None,
            pre_token_balances: OptionSerializer::None,
            post_token_balances: OptionSerializer::None,
            rewards: OptionSerializer::None,
            loaded_addresses: OptionSerializer::None,
            return_data: OptionSerializer::None,
            compute_units_consumed: OptionSerializer::None,
            cost_units: OptionSerializer::None,
        }
    }

    /// Build the bare 9-item unsigned EIP-1559 RLP body (NO 0x02 type-byte prefix,
    /// NO v/r/s) that a `DoTxUnsigned` instruction carries — same wire shape the
    /// `unsigned_tx` decoder is pinned to.
    #[allow(clippy::too_many_arguments)] // mirrors the 9-field EIP-1559 wire layout
    fn build_unsigned_rlp(
        chain: u64,
        nonce: u64,
        prio: u64,
        max: u64,
        gas: u64,
        to: [u8; 20],
        value: u64,
        data: &[u8],
    ) -> Vec<u8> {
        let mut s = rlp::RlpStream::new_list(9);
        s.append(&chain);
        s.append(&nonce);
        s.append(&prio);
        s.append(&max);
        s.append(&gas);
        s.append(&to.as_ref());
        s.append(&value);
        s.append(&data);
        s.begin_list(0); // empty access list
        s.out().to_vec()
    }

    #[tokio::test]
    async fn test_process_do_tx_unsigned_injects_synthetic_from_and_canonical_hash() {
        // Known controlling Solana fee-payer and the Solana signature that carried
        // the instruction.
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_tx: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse()
                .unwrap();
        let instr_idx: usize = 0;
        let tx_idx: usize = 0;

        // 9-item unsigned RLP: chain=1001, nonce=7, prio=0, max=0, gas=1_500_000,
        // to=0x..ab, value=0, data=0x.
        let to_addr = [0xab_u8; 20];
        let payload = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, to_addr, 0, &[]);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);

        parser
            .process_do_tx_unsigned(tx_idx, sol_tx, &payload, &empty_meta(), &signer, instr_idx)
            .unwrap();

        let expected_hash = unsigned_tx_hash(&sol_tx, instr_idx as u8);
        let steps = parser
            .parsed_txs
            .get(&expected_hash)
            .expect("a parsed tx keyed on the canonical unsigned hash");
        let step = steps.get(&tx_idx).expect("step at tx_idx");

        match step {
            ParsedTxStep::SmallTx {
                tx,
                origination,
                solana_signer,
                ..
            } => {
                // Synthetic sender derived from the Solana fee-payer — never ecrecovered.
                assert_eq!(tx.from, derive_synthetic_sender(&signer));
                // Canonical EVM hash = keccak(sol_sig ‖ instr_idx).
                assert_eq!(tx.hash, expected_hash);
                // Origination tagged SolanaUnsigned, controlling signer recorded.
                assert_eq!(*origination, Origination::SolanaUnsigned);
                assert_eq!(*solana_signer, Some(signer));
                // Decoded EIP-1559 fields survive.
                assert_eq!(tx.nonce.as_u64(), 7);
                assert_eq!(tx.gas.as_u64(), 1_500_000);
                assert_eq!(tx.to, Some(Address::from(to_addr)));
                assert_eq!(tx.chain_id, Some(U256::from(1001)));
                assert_eq!(tx.transaction_type, Some(U64::from(2)));
            }
            _ => panic!("expected a SmallTx step"),
        }
    }

    /// `DoTxIterative` ix data as `rome_evm::api::do_tx_iterative::args` decodes it:
    /// unique | session | holder | limit | fee mode | pri_fee | typed rlp.
    fn iterative_leg_data(rlp: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(1_u64.to_le_bytes()); // unique
        data.extend(2_u64.to_le_bytes()); // session
        data.extend(0_u64.to_le_bytes()); // holder
        data.extend(3_u64.to_le_bytes()); // limit
        data.extend([0]); // fee mode
        data.extend(0_u64.to_le_bytes()); // zero gas price
        data.extend_from_slice(rlp);
        data
    }

    /// The Ed25519 verifier instruction a wallet's `signMessage` over `signed`
    /// produces — the ix that precedes every external-V1 leg.
    fn ed25519_verifier_data(wallet: &ed25519_dalek::SigningKey, signed: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let sig = wallet.sign(signed).to_bytes();
        solana_ed25519_program::new_ed25519_instruction_with_signature(
            signed,
            &sig,
            &wallet.verifying_key().to_bytes(),
        )
        .data
    }

    /// An iterative external-V1 execution (relay or wallet-signed plan) is one
    /// EVM tx: every leg keys under keccak256(0x02 ‖ rlp) — the hash the program
    /// runs the session under, the wallet signed, and the proxy returned — and
    /// `from` is the Ed25519-verified wallet, not the leg's fee-payer.
    #[tokio::test]
    async fn iterative_external_v1_legs_key_under_the_typed_rlp_hash_and_the_verified_wallet() {
        let wallet = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let wallet_key = Pubkey::from(wallet.verifying_key().to_bytes());
        // Relay case: the proxy's payer signs the Solana tx, not the wallet.
        let fee_payer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let bare_rlp = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut rlp = vec![0x02];
        rlp.extend_from_slice(&bare_rlp);
        let hash = H256::from(solana_sdk::keccak::hash(&rlp).to_bytes());
        let verifier = ed25519_verifier_data(&wallet, hash.as_bytes());
        let data = iterative_leg_data(&rlp);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);
        // Two legs, two Solana signatures, one EVM tx.
        for (tx_idx, sol_tx) in [(0, SolSignature::from([1u8; 64])), (1, SolSignature::from([2u8; 64]))] {
            parser
                .process_do_tx_iterative(tx_idx, 1, sol_tx, &data, &empty_meta(), Some(&verifier))
                .unwrap();
        }

        assert_eq!(parser.parsed_txs.len(), 1, "both legs belong to one EVM tx");
        let steps = parser
            .parsed_txs
            .get(&hash)
            .expect("keyed under keccak256(0x02 ‖ rlp), the hash the proxy returned");
        for tx_idx in [0, 1] {
            match steps.get(&tx_idx).expect("one step per leg") {
                ParsedTxStep::SmallTx {
                    tx,
                    origination,
                    solana_signer,
                    ..
                } => {
                    assert_eq!(tx.hash, hash);
                    assert_eq!(tx.from, derive_synthetic_sender(&wallet_key));
                    assert_ne!(tx.from, derive_synthetic_sender(&fee_payer));
                    assert_eq!(*origination, Origination::SolanaUnsigned);
                    assert_eq!(*solana_signer, Some(wallet_key));
                    assert_eq!(tx.nonce.as_u64(), 7);
                    assert_eq!(tx.chain_id, Some(U256::from(1001)));
                }
                _ => panic!("expected a SmallTx step"),
            }
        }
    }

    /// Through the default tx parser, the legs of one external-V1 session
    /// finalize as ONE transaction carrying the last leg's result and every
    /// leg's Solana signature — as a signed iterative session does.
    #[tokio::test]
    async fn iterative_external_v1_session_finalizes_as_one_transaction() {
        use crate::indexer::{
            parsers::default_tx_parser::DefaultTxParser,
            test::create_result,
        };
        let wallet_key = Pubkey::new_unique();
        let bare_rlp = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut rlp = vec![0x02];
        rlp.extend_from_slice(&bare_rlp);
        let hash = H256::from(solana_sdk::keccak::hash(&rlp).to_bytes());
        let mut tx = decode_unsigned_eip1559(&bare_rlp).unwrap();
        tx.hash = hash;
        tx.from = derive_synthetic_sender(&wallet_key);
        let result = create_result(GasReport {
            gas_value: U256::one(),
            gas_price: U256::one(),
            gas_recipient: None,
        });

        let slot: Slot = 13;
        let legs = [
            SolSignature::from([1u8; 64]),
            SolSignature::from([2u8; 64]),
            SolSignature::from([3u8; 64]),
        ];
        let mut slot_txs = ParsedTxs::new();
        for (i, sol_tx) in legs.iter().enumerate() {
            slot_txs
                .entry(hash)
                .or_default()
                .entry(i)
                .or_insert(ParsedTxStep::SmallTx {
                    instr_idx: 1,
                    sol_tx: *sol_tx,
                    tx: tx.clone(),
                    // only the last leg carries an exit reason
                    tx_result: (i == legs.len() - 1).then(|| result.clone()),
                    origination: Origination::SolanaUnsigned,
                    solana_signer: Some(wallet_key),
                });
        }

        let mut tx_parser = DefaultTxParser::new();
        tx_parser.register_slot_transactions(slot, slot_txs).unwrap();
        assert!(tx_parser.is_slot_complete(slot));
        let finalized = tx_parser.finalize_slot(slot).unwrap();
        assert_eq!(finalized.len(), 1, "one EVM tx for the whole session");
        let f = &finalized[0];
        assert_eq!(f.tx.hash, hash);
        assert_eq!(f.tx.from, derive_synthetic_sender(&wallet_key));
        assert_eq!(f.tx_result, result);
        assert_eq!(f.origination, Origination::SolanaUnsigned);
        assert_eq!(f.solana_signer, Some(wallet_key));
        assert_eq!(f.sol_txs.len(), legs.len(), "every leg's Solana signature attached");
    }

    /// A verifier over some other hash does not authorise this body: the leg is
    /// refused, nothing is indexed (same rule as the atomic external-V1 path).
    #[tokio::test]
    async fn iterative_external_v1_leg_with_a_verifier_over_another_hash_is_refused() {
        let wallet = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let bare_rlp = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut rlp = vec![0x02];
        rlp.extend_from_slice(&bare_rlp);
        let verifier = ed25519_verifier_data(&wallet, &[0x11; 32]);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);
        let result = parser.process_do_tx_iterative(
            0,
            1,
            SolSignature::from([1u8; 64]),
            &iterative_leg_data(&rlp),
            &empty_meta(),
            Some(&verifier),
        );

        assert!(result.is_err(), "verifier over another hash must not authorise");
        assert!(parser.parsed_txs.is_empty());
    }

    /// Instruction DATA (after the 1-byte tag) of a LIVE devnet settle
    /// 2QKwCc4MmviyDPgezLGMeYPvRvUZUBx3n3F1AHY5TtatYKsr4WUwu1F7UPx7HpCZjJfsCrXKdkvQTz7M7cxpey2H
    /// (slot 475268213): chain 200010, user 0x3403…0562, amount 999870
    /// micro-USDC, source chain 421614 (Arb Sepolia), source tx 0xab9c…4f88.
    const LIVE_SETTLE_V2_DATA: &str = "4a0d0300000000003403e0de09bc76ca7d74762f264e4f6b649a0562be410f0000000000ee6e060000000000ab9c2f097193aefebaf8cd6ece219659b3f9f11cb456395e1d88d994d3604f88c0d5506a00000000ee6e0600000000005cd1a9bbbc33ed2e14b377cd2f4d3fac816f85dfbb65856e343b1ba70516c38d3fd6f25b208e150476798fc04caeca3b2067d59e788122f7446342726016009d1c";

    fn live_settle_v2_payload() -> Vec<u8> {
        (0..LIVE_SETTLE_V2_DATA.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&LIVE_SETTLE_V2_DATA[i..i + 2], 16).unwrap())
            .collect()
    }

    const SETTLE_CFG: SettleDepositSynthesisConfig = SettleDepositSynthesisConfig {
        enable_slot: SLOT_NUMBER,
        gas_mint_decimals: 6,
    };

    fn settle_sol_sig() -> SolSignature {
        "2QKwCc4MmviyDPgezLGMeYPvRvUZUBx3n3F1AHY5TtatYKsr4WUwu1F7UPx7HpCZjJfsCrXKdkvQTz7M7cxpey2H"
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn test_settle_v2_synthesizes_deposit_tx_from_live_fixture() {
        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser =
            SolanaBlockParser::new(200010, &mut tx_parser, SLOT_NUMBER, Some(SETTLE_CFG));
        parser
            .process_settle_inbound_bridge(0, 1, settle_sol_sig(), &live_settle_v2_payload())
            .unwrap();

        assert_eq!(parser.parsed_txs.len(), 1);
        let (hash, steps) = parser.parsed_txs.iter().next().unwrap();
        match steps.get(&0).unwrap() {
            ParsedTxStep::SmallTx {
                tx,
                tx_result,
                origination,
                ..
            } => {
                let user: Address = "0x3403e0de09bc76ca7d74762f264e4f6b649a0562"
                    .parse()
                    .unwrap();
                assert_eq!(tx.transaction_type, Some(U64::from(0x7E)));
                assert_eq!(tx.from, user);
                assert_eq!(tx.to, Some(user));
                // 999870 micro-USDC × 10^12 — the exact wei the program credited.
                assert_eq!(tx.value, U256::from(999_870u64) * U256::exp10(12));
                assert_eq!(tx.hash, *hash);
                // Deterministic source hash from (source_chain, source_tx).
                let src_tx: H256 =
                    "0xab9c2f097193aefebaf8cd6ece219659b3f9f11cb456395e1d88d994d3604f88"
                        .parse()
                        .unwrap();
                assert_eq!(
                    tx.source_hash,
                    crate::indexer::parsers::l1_attributes::create_settle_source_hash(
                        421614, &src_tx
                    )
                );
                // System tx: update_if_user_deposited_tx must NOT rewrite the hash.
                let mut clone = tx.clone();
                update_if_user_deposited_tx(&mut clone, &H256::random(), U256::from(3));
                assert_eq!(clone.hash, tx.hash);
                // Synthesized success result carrying the slot (no logs exist to parse).
                let r = tx_result.as_ref().expect("synthesized TxResult");
                assert_eq!(r.slot_number, SLOT_NUMBER);
                assert_eq!(r.exit_reason.code, 0);
                assert_eq!(*origination, Origination::Ecdsa);
            }
            _ => panic!("expected a SmallTx step"),
        }
    }

    #[tokio::test]
    async fn test_settle_synthesis_is_deterministic() {
        let build = || {
            let mut tx_parser = MockTxParser {
                transactions: vec![],
            };
            let mut parser =
                SolanaBlockParser::new(200010, &mut tx_parser, SLOT_NUMBER, Some(SETTLE_CFG));
            parser
                .process_settle_inbound_bridge(0, 1, settle_sol_sig(), &live_settle_v2_payload())
                .unwrap();
            *parser.parsed_txs.keys().next().unwrap()
        };
        assert_eq!(build(), build()); // independent indexers agree byte-for-byte
    }

    #[tokio::test]
    async fn test_settle_below_activation_slot_synthesizes_nothing() {
        // Forward-only, no backfill: below enable_slot the parse is byte-identical
        // to pre-feature behavior.
        let cfg = SettleDepositSynthesisConfig {
            enable_slot: SLOT_NUMBER + 1,
            gas_mint_decimals: 6,
        };
        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(200010, &mut tx_parser, SLOT_NUMBER, Some(cfg));
        parser
            .process_settle_inbound_bridge(0, 1, settle_sol_sig(), &live_settle_v2_payload())
            .unwrap();
        assert!(parser.parsed_txs.is_empty());
    }

    #[tokio::test]
    async fn test_settle_disabled_by_default_and_sibling_chain_skipped() {
        // Config unset (default) → off.
        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(200010, &mut tx_parser, SLOT_NUMBER, None);
        parser
            .process_settle_inbound_bridge(0, 1, settle_sol_sig(), &live_settle_v2_payload())
            .unwrap();
        assert!(parser.parsed_txs.is_empty());
        // Sibling chain co-hosted on the same program → skipped, not an error.
        let mut tx_parser2 = MockTxParser {
            transactions: vec![],
        };
        let mut parser2 =
            SolanaBlockParser::new(1001, &mut tx_parser2, SLOT_NUMBER, Some(SETTLE_CFG));
        parser2
            .process_settle_inbound_bridge(0, 1, settle_sol_sig(), &live_settle_v2_payload())
            .unwrap();
        assert!(parser2.parsed_txs.is_empty());
    }

    #[tokio::test]
    async fn test_process_do_tx_unsigned_instr_idx_disambiguates() {
        // Two DoTxUnsigned under ONE Solana signature must hash distinctly by index.
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_tx: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse()
                .unwrap();
        let payload = build_unsigned_rlp(1001, 1, 0, 0, 1_500_000, [0xcd_u8; 20], 0, &[]);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);

        // Same signature, instruction indices 2 and 3, both at tx_idx 0.
        parser
            .process_do_tx_unsigned(0, sol_tx, &payload, &empty_meta(), &signer, 2)
            .unwrap();
        parser
            .process_do_tx_unsigned(0, sol_tx, &payload, &empty_meta(), &signer, 3)
            .unwrap();

        assert!(parser
            .parsed_txs
            .contains_key(&unsigned_tx_hash(&sol_tx, 2)));
        assert!(parser
            .parsed_txs
            .contains_key(&unsigned_tx_hash(&sol_tx, 3)));
        assert_eq!(
            parser.parsed_txs.len(),
            2,
            "index tiebreaker keeps them distinct"
        );
    }

    #[tokio::test]
    async fn test_process_do_tx_unsigned_malformed_payload_errors_and_records_nothing() {
        // Handler-seam contract: a malformed payload surfaces an Err (which the
        // dispatch loop logs as warn-and-continue) and records NO parsed tx — it
        // must not panic, and must not leave a half-built entry behind.
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_tx = SolSignature::default();

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);

        // Random bytes are not a valid 9-item unsigned RLP body.
        let res =
            parser.process_do_tx_unsigned(0, sol_tx, &[0xde, 0xad], &empty_meta(), &signer, 0);

        assert!(
            res.is_err(),
            "malformed payload must return Err at the handler seam"
        );
        assert!(
            parser.parsed_txs.is_empty(),
            "no parsed tx recorded for a malformed payload"
        );
    }

    #[tokio::test]
    async fn test_process_do_tx_unsigned_skips_co_hosted_sibling_chain() {
        // One rome-evm program can host multiple chains; a DoTxUnsigned for a
        // sibling chain lands in the same Solana blocks. The handler must skip it
        // (no parsed tx) when the decoded RLP chain_id != this parser's chain_id,
        // mirroring the signed-path gate. Skip is NOT an error -> Ok(()).
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_tx = SolSignature::default();

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        // Parser is for chain 1001 ...
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);

        // ... but this unsigned tx declares chain 2002 (a co-hosted sibling).
        let sibling = build_unsigned_rlp(2002, 0, 0, 0, 1_500_000, [0xab_u8; 20], 0, &[]);
        let res = parser.process_do_tx_unsigned(0, sol_tx, &sibling, &empty_meta(), &signer, 0);
        assert!(res.is_ok(), "a sibling-chain tx is skipped, not an error");
        assert!(
            parser.parsed_txs.is_empty(),
            "sibling-chain DoTxUnsigned must NOT be indexed into this chain's parser"
        );

        // Sanity: the SAME tx on the matching chain (1001) IS recorded — guards the
        // gate isn't over-broad.
        let matching = build_unsigned_rlp(1001, 0, 0, 0, 1_500_000, [0xab_u8; 20], 0, &[]);
        parser
            .process_do_tx_unsigned(0, sol_tx, &matching, &empty_meta(), &signer, 0)
            .unwrap();
        assert_eq!(parser.parsed_txs.len(), 1, "matching-chain tx is recorded");
        assert!(parser
            .parsed_txs
            .contains_key(&unsigned_tx_hash(&sol_tx, 0)));
    }

    // ---- Stage 1 of the Solana v1-tx migration: read-halt tripwire ----

    /// Byte-faithful stand-in for a v1 transaction on current pins: a versioned-tx
    /// payload whose message prefix byte is 0x81 (MSB set, version = 1). The pinned
    /// solana-sdk's `VersionedMessage` knows only Legacy | V0, so bincode
    /// deserialization fails and `EncodedTransaction::decode()` returns `None` —
    /// exactly what a real v1 tx does. No validator, no external repo needed.
    fn undecodable_v1_tx(meta: UiTransactionStatusMeta) -> EncodedTransactionWithStatusMeta {
        let mut bytes = vec![1u8]; // shortvec: 1 signature
        bytes.extend_from_slice(&[0u8; 64]); // the signature
        bytes.push(0x81); // message prefix: version 1
        bytes.extend_from_slice(&[0u8; 8]); // truncated body
        EncodedTransactionWithStatusMeta {
            transaction: EncodedTransaction::Binary(
                bs58::encode(bytes).into_string(),
                TransactionBinaryEncoding::Base58,
            ),
            meta: Some(meta),
            version: None,
        }
    }

    /// A decodable legacy Solana tx carrying one instruction on `program_id`.
    fn encoded_rome_tx(
        program_id: &Pubkey,
        meta: UiTransactionStatusMeta,
    ) -> EncodedTransactionWithStatusMeta {
        let payer = Pubkey::new_unique();
        let message = solana_sdk::message::Message {
            header: solana_sdk::message::MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![payer, *program_id],
            recent_blockhash: solana_sdk::hash::Hash::default(),
            instructions: vec![CompiledInstruction {
                program_id_index: 1,
                accounts: vec![],
                data: vec![0xAA],
            }],
        };
        let vt = solana_sdk::transaction::VersionedTransaction {
            signatures: vec![SolSignature::default()],
            message: solana_sdk::message::VersionedMessage::Legacy(message),
        };
        EncodedTransactionWithStatusMeta {
            transaction: EncodedTransaction::Binary(
                bs58::encode(bincode::serialize(&vt).unwrap()).into_string(),
                TransactionBinaryEncoding::Base58,
            ),
            meta: Some(meta),
            version: None,
        }
    }

    // --- warn capture (tracing_subscriber fmt with an in-memory writer) ---

    #[derive(Clone, Default)]
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Stage-1 tripwire: a transaction `decode()` can't handle (a v1 tx on current
    /// pins) must be SKIPPED (block keeps parsing) and must WARN (a silently
    /// dropped tx is the failure mode this guards; the warn = "Stage 2 is now
    /// overdue on this cluster").
    #[test]
    fn test_block_parser_warns_on_undecodable_tx() {
        let program_id = Pubkey::new_unique();
        let txs = vec![
            undecodable_v1_tx(empty_meta()),
            encoded_rome_tx(&program_id, empty_meta()),
        ];

        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::level_filters::LevelFilter::WARN)
            .with_ansi(false)
            .finish();

        let parsed = std::cell::Cell::new(0usize);
        tracing::subscriber::with_default(subscriber, || {
            parse_block_transactions(4242, &txs, &program_id, |_tx_idx, _entry| {
                parsed.set(parsed.get() + 1);
                Ok(())
            })
            .expect("an undecodable tx must not error the block parse");
        });

        assert_eq!(
            parsed.get(),
            1,
            "the valid rome-evm tx must still parse (no halt)"
        );
        let logs = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("undecodable"),
            "warn tripwire must fire; got: {logs}"
        );
        assert!(
            logs.contains("4242"),
            "warn must carry the slot; got: {logs}"
        );
    }

    // DoTx-family ix data grew a mandatory 8-byte pri_fee field between
    // the fee_recipient header and the rlp. `process_do_tx` inherits the new
    // layout via the shared `split_fee` chokepoint (program/src/api/mod.rs) —
    // this is a rebuild-only change, pinned here against a real signed-RLP
    // legacy tx rather than a synthetic byte string.
    #[tokio::test]
    async fn process_do_tx_parses_new_layout_ix_data_with_pri_fee() {
        let wallet = create_wallet();
        let (tx, _) = create_simple_tx(CHAIN_ID1, &wallet, None).await;
        let rlp = tx.rlp().to_vec();

        // pay_fee(0) | pri_fee: u64 LE (777) | rlp — the new mandatory field.
        let mut instr_data = vec![0u8];
        instr_data.extend_from_slice(&777u64.to_le_bytes());
        instr_data.extend_from_slice(&rlp);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(
            CHAIN_ID1.unwrap().as_u64(),
            &mut tx_parser,
            SLOT_NUMBER,
            None,
        );

        parser
            .process_do_tx(
                0,
                0,
                SolSignature::default(),
                &instr_data,
                &empty_meta(),
                None,
            )
            .expect("new-layout DoTx ix-data (with pri_fee) must parse");

        assert_eq!(parser.parsed_txs.len(), 1, "the tx must be recorded");
        assert!(
            parser.parsed_txs.contains_key(&tx.hash),
            "recorded under the tx's own hash"
        );
    }

    #[tokio::test]
    async fn process_do_tx_unsigned_rlp_uses_canonical_rlp_hash() {
        // Wallet-authorized atomic execution uses the generic DoTx opcode with
        // a typed, nine-field EIP-1559 envelope.  The VM identifies that tx as
        // keccak256(the complete typed RLP); it must never be indexed under
        // Transaction::default().hash (zero).
        let bare_rlp = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&bare_rlp);
        let expected_hash = H256::from(solana_sdk::keccak::hash(&typed_rlp).to_bytes());

        let mut instr_data = vec![0u8]; // no fee recipient
        instr_data.extend_from_slice(&0u64.to_le_bytes());
        instr_data.extend_from_slice(&typed_rlp);

        let signer = Pubkey::new_unique();
        // One inline Ed25519 verifier record. The parser needs the verified
        // public key and the message it authorized; Solana already verified
        // the signature before this successful transaction reached indexing.
        let mut verifier = vec![1, 0];
        verifier.extend_from_slice(&16u16.to_le_bytes()); // signature offset
        verifier.extend_from_slice(&u16::MAX.to_le_bytes());
        verifier.extend_from_slice(&80u16.to_le_bytes()); // public-key offset
        verifier.extend_from_slice(&u16::MAX.to_le_bytes());
        verifier.extend_from_slice(&112u16.to_le_bytes()); // message offset
        verifier.extend_from_slice(&32u16.to_le_bytes());
        verifier.extend_from_slice(&u16::MAX.to_le_bytes());
        verifier.resize(80, 0); // signature bytes are irrelevant to indexing
        verifier.extend_from_slice(signer.as_ref());
        verifier.extend_from_slice(expected_hash.as_bytes());

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);
        parser
            .process_do_tx(
                0,
                1,
                SolSignature::default(),
                &instr_data,
                &empty_meta(),
                Some(&verifier),
            )
            .expect("typed unsigned DoTx must parse");

        let step = &parser.parsed_txs[&expected_hash][&0];
        match step {
            ParsedTxStep::SmallTx {
                tx,
                origination,
                solana_signer,
                ..
            } => {
                assert_eq!(tx.hash, expected_hash);
                assert_eq!(tx.from, derive_synthetic_sender(&signer));
                assert_eq!(*origination, Origination::SolanaUnsigned);
                assert_eq!(*solana_signer, Some(signer));
            }
            _ => panic!("expected small DoTx"),
        }
    }

    /// Atomic external-V1 path: a verifier over the readable envelope indexes
    /// the body under keccak256(0x02 ‖ rlp) with the verified wallet as sender.
    #[tokio::test]
    async fn process_do_tx_accepts_an_envelope_authorised_body() {
        let bare_rlp = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&bare_rlp);
        let hash = H256::from(solana_sdk::keccak::hash(&typed_rlp).to_bytes());
        let mut instr_data = vec![0u8]; // no fee recipient
        instr_data.extend_from_slice(&0u64.to_le_bytes());
        instr_data.extend_from_slice(&typed_rlp);
        let wallet = Pubkey::new_unique();
        let verifier = verifier_over(&envelope_for(&hash), &wallet);

        let mut tx_parser = MockTxParser {
            transactions: vec![],
        };
        let mut parser = SolanaBlockParser::new(1001, &mut tx_parser, SLOT_NUMBER, None);
        parser
            .process_do_tx(0, 1, SolSignature::default(), &instr_data, &empty_meta(), Some(&verifier))
            .expect("envelope-authorised DoTx must parse");

        match &parser.parsed_txs[&hash][&0] {
            ParsedTxStep::SmallTx {
                tx,
                origination,
                solana_signer,
                ..
            } => {
                assert_eq!(tx.hash, hash);
                assert_eq!(tx.from, derive_synthetic_sender(&wallet));
                assert_eq!(*origination, Origination::SolanaUnsigned);
                assert_eq!(*solana_signer, Some(wallet));
            }
            _ => panic!("expected small DoTx"),
        }
    }

    // --- Ed25519 authorisation message forms (mirrors the program's
    // `tx::ed25519::message_authorizes`) ---

    fn verifier_over(message: &[u8], key: &Pubkey) -> Vec<u8> {
        // the Ed25519 program verified the signature on chain; indexing only
        // reads the message and the key
        solana_ed25519_program::new_ed25519_instruction_with_signature(
            message,
            &[0u8; 64],
            key.as_array(),
        )
        .data
    }

    fn envelope_for(hash: &H256) -> Vec<u8> {
        [
            crate::indexer::parsers::unsigned_tx::ED25519_AUTH_MESSAGE_PREFIX,
            hex::encode(hash.as_bytes()).as_bytes(),
        ]
        .concat()
    }

    #[test]
    fn ed25519_auth_message_prefix_is_the_programs() {
        assert_eq!(
            crate::indexer::parsers::unsigned_tx::ED25519_AUTH_MESSAGE_PREFIX,
            b"Rome authorization\n0x"
        );
    }

    #[test]
    fn ed25519_authorizer_accepts_the_raw_hash_and_the_readable_envelope() {
        let key = Pubkey::new_unique();
        let hash = H256::from([0x8fu8; 32]);
        assert_eq!(ed25519_authorizer(&verifier_over(hash.as_bytes(), &key), &hash).unwrap(), key);
        assert_eq!(ed25519_authorizer(&verifier_over(&envelope_for(&hash), &key), &hash).unwrap(), key);
    }

    #[test]
    fn ed25519_authorizer_refuses_anything_but_the_two_exact_forms() {
        let key = Pubkey::new_unique();
        let hash = H256::from([0x8fu8; 32]);
        let prefix = crate::indexer::parsers::unsigned_tx::ED25519_AUTH_MESSAGE_PREFIX;
        let hex = hex::encode(hash.as_bytes());
        let refused: Vec<Vec<u8>> = vec![
            envelope_for(&H256::from([0x11u8; 32])),                  // another hash
            [envelope_for(&hash), vec![b'\n']].concat(),              // trailing byte
            [prefix, hex::encode_upper(hash.as_bytes()).as_bytes()].concat(), // uppercase
            envelope_for(&hash)[..prefix.len() + 63].to_vec(),        // short hex
            format!("Sign to continue: 0x{hex}").into_bytes(),         // contains the hash
            [b"Please ".as_slice(), &envelope_for(&hash)].concat(),   // text before the prefix
            prefix.to_vec(),                                          // prefix alone
            [prefix, hash.as_bytes()].concat(),                       // prefix + raw bytes
            [0x11u8; 32].to_vec(),                                    // raw other hash
            [b"Rome authorisation\n0x".as_slice(), hex.as_bytes()].concat(), // same length, other prefix
            [b"rome authorization\n0x".as_slice(), hex.as_bytes()].concat(),
            [b"Rome authorization\n0X".as_slice(), hex.as_bytes()].concat(),
        ];
        for message in refused {
            assert!(
                ed25519_authorizer(&verifier_over(&message, &key), &hash).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(&message)
            );
        }
    }
}
