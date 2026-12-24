use {
    crate::{
        error::{ProgramResult, RomeEvmError::*},
        indexer::{
            origination::Origination,
            parsers::{
                batch_trace::{parse_cpi_exit_ref, parse_cpi_invoke, parse_cpi_invoke_ref},
                default_tx_parser::decode_transaction_from_rlp,
                l1_attributes::{
                    create_l1_attributes_tx, create_settle_deposit_tx, update_if_user_deposited_tx,
                },
                log_parser::{self, LogParser},
                tx_parser::{cpi_instr_idx, FinalizedTx, ParsedTxStep, ParsedTxs, TxParser},
                unsigned_tx::{
                    cpi_unsigned_tx_hash, decode_unsigned_eip1559, derive_synthetic_sender,
                    ed25519_message_authorizes, solana_v1_tx_id, unsigned_tx_hash,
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
        state::pda::Pda,
        tx::tx::{Tx, TxType},
    },
    serde::Deserialize,
    solana_sdk::{
        bs58, clock::UnixTimestamp, ed25519_program,
        message::{compiled_instruction::CompiledInstruction, MessageHeader},
        pubkey::Pubkey,
        signature::Signature as SolSignature, slot_history::Slot,
    },
    solana_transaction_status::{
        option_serializer::OptionSerializer, EncodedTransactionWithStatusMeta, UiCompiledInstruction,
        UiConfirmedBlock, UiInstruction, UiTransactionStatusMeta,
    },
    std::{
        collections::{HashMap, HashSet},
        ops::{AddAssign, Range},
        sync::Arc,
    },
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
    /// This instruction's own slice of `meta.log_messages` (an index range into
    /// it). `Some` only with `per_instruction_tx_result` on, the Solana tx has
    /// more than one instruction on the Rome program, and the log walk lined up;
    /// `None` means the handlers parse the whole transaction's logs, as before.
    log_range: Option<Range<usize>>,
    /// `Some` when this Rome instruction was issued by CPI from another program
    /// (`index_cpi_rome_calls`), not a top-level instruction of the Solana tx.
    cpi: Option<CpiCall>,
}

/// A Rome call another Solana program issued by CPI: where it ran and what the
/// handlers need to tell who sent it.
#[derive(Debug, Clone)]
struct CpiCall {
    /// The Rome program.
    program_id: Pubkey,
    /// Position of the top-level instruction the CPI runs under.
    top_idx: usize,
    /// Position of the call in that instruction's inner-instruction list.
    inner_idx: usize,
    /// Every account of the inner instruction, each once, in order.
    accounts: Vec<Pubkey>,
    /// The accounts of the instruction the tx message makes writable and that could sign a
    /// CPI (`can_sign_cpi`: a signer of the tx, or off the ed25519 curve). The program takes
    /// its signer, the one account that is both a signer and writable, from these; the
    /// inner instruction does not record signer flags, so which one it is comes from
    /// `resolve_cpi_signer`.
    signer_candidates: Vec<Pubkey>,
}

/// What the CPI path of one transaction works from: the Rome calls found in
/// `meta.inner_instructions`, the full account-key list their indices point into, and the
/// log slice of each call. Lives for one transaction only.
struct CpiWalk<'m> {
    calls: Vec<(usize, usize, &'m UiCompiledInstruction)>,
    keys: Vec<Pubkey>,
    inner: HashMap<(usize, usize), Range<usize>>,
    /// `reject_truncated_logs` is on and the runtime cut this tx's log: a call with no range
    /// in `inner` is then also counted in `rome_log_truncated_total`.
    cut: bool,
}

#[cfg(test)]
thread_local! {
    /// Test probe: how many times `rome_log_truncated_total` was counted.
    static LOG_TRUNCATED_COUNTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Test probe: how many transactions entered the CPI path (the allocating one).
    static CPI_PATH_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Test probe: how many accounts were tested as possible CPI signers (`can_sign_cpi`).
    static SIGNER_CANDIDATE_TESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Program ids of the Solana precompiles that can sit in a transaction's
/// instruction list. The runtime runs them without a program invocation, so they
/// leave no `Program <id> invoke [1]` line in the logs.
const PRECOMPILE_PROGRAM_IDS: [&str; 3] = [
    "Ed25519SigVerify111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
    "Secp256r1SigVerify1111111111111111111111111",
];

/// Split a Solana transaction's log lines into one slice per top-level
/// instruction. `program_ids` holds the base58 program id of every top-level
/// instruction, in order. The result has one entry per instruction: `None` for a
/// precompile (it logs nothing), else the range of log lines from that
/// instruction's `Program <id> invoke [1]` line up to the line before the next
/// one.
///
/// Returns `None` when the walk does not line up and the caller must use the
/// whole log instead: the runtime truncated the log, an `invoke [1]` line names
/// another program than the instruction at that position, or the number of
/// `invoke [1]` lines is not the number of non-precompile instructions.
fn instruction_log_ranges(
    program_ids: &[String],
    logs: &[String],
) -> Option<Vec<Option<Range<usize>>>> {
    // The runtime adds this line at the first line it drops; lines of any instruction from
    // there on may be missing, so no range is trusted.
    if logs.iter().any(|line| line == "Log truncated") {
        return None;
    }

    // Line numbers of the top-level invocations, with the program each names.
    // A `Program log: ... invoke [1]` message parses with the id `log:`, so ids
    // that end in a colon are not invocations.
    let invokes: Vec<(usize, String)> = logs
        .iter()
        .enumerate()
        .filter_map(|(line_no, line)| {
            parse_cpi_invoke(line)
                .filter(|(id, depth)| *depth == 1 && !id.ends_with(':'))
                .map(|(id, _)| (line_no, id))
        })
        .collect();

    let mut next_invoke = 0usize;
    let mut ranges = Vec::with_capacity(program_ids.len());
    for program_id in program_ids {
        if PRECOMPILE_PROGRAM_IDS.contains(&program_id.as_str()) {
            ranges.push(None);
            continue;
        }
        let (start, id) = invokes.get(next_invoke)?;
        if id != program_id {
            return None;
        }
        let end = invokes
            .get(next_invoke + 1)
            .map(|(line_no, _)| *line_no)
            .unwrap_or(logs.len());
        ranges.push(Some(*start..end));
        next_invoke += 1;
    }

    // An invocation no instruction accounts for: the instructions and the log do
    // not describe the same transaction.
    if next_invoke != invokes.len() {
        return None;
    }

    Some(ranges)
}

/// The line the runtime adds, once, at the first line it drops for the size limit (10,000
/// bytes of log per transaction). Only the runtime writes it as a whole line (a program's own
/// message is prefixed `Program log: `). It is NOT always the last line: the runtime counts
/// only the bytes it kept, so a short line that still fits after the cut is kept, and a later
/// line that does not fit is dropped with no marker of its own. Everything from the marker
/// on is therefore incomplete.
const LOG_TRUNCATED: &str = "Log truncated";

/// Counter of Rome instructions (or CPI'd calls) not indexed because the runtime cut their log
/// (`reject_truncated_logs`).
const ROME_LOG_TRUNCATED_METRIC: &str = "rome_log_truncated_total";

/// Line index of the runtime's cut marker in `logs`, if the log was cut.
pub(crate) fn log_cut_at(logs: &[String]) -> Option<usize> {
    logs.iter().position(|line| line == LOG_TRUNCATED)
}

fn count_log_truncated() {
    #[cfg(test)]
    LOG_TRUNCATED_COUNTED.with(|n| n.set(n.get() + 1));
    crate::util::metric_count(ROME_LOG_TRUNCATED_METRIC);
}

/// Is `key` one of `PRECOMPILE_PROGRAM_IDS`? The ids are parsed once.
fn is_precompile(key: &Pubkey) -> bool {
    static KEYS: std::sync::OnceLock<[Pubkey; 3]> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        PRECOMPILE_PROGRAM_IDS.map(|id| id.parse().expect("a precompile program id"))
    })
    .contains(key)
}

/// Log ranges of a Solana tx's top-level instructions and of the Rome calls issued by
/// CPI under them.
#[derive(Debug, PartialEq, Eq)]
struct NestedLogRanges {
    /// One per top-level instruction, as `instruction_log_ranges` gives them: `None` for a
    /// precompile, else from its `invoke [1]` line up to the next top-level one. In a log
    /// the runtime cut, the instructions shown before the cut have their range just the same
    /// (the one open at the cut runs to the end of the log); one never shown stays `None`
    /// and keeps the whole log, as it does without the CPI setting.
    top: Vec<Option<Range<usize>>>,
    /// `(top_idx, inner_idx)` of an inner instruction -> its lines, from its `invoke [N]`
    /// line through its closing `success` / `failed` line. After a truncated log only the
    /// instructions whose closing line came before the cut are here.
    inner: HashMap<(usize, usize), Range<usize>>,
}

/// Split a Solana tx's logs into the lines of every instruction, top-level and inner.
/// `program_ids` holds the program id of each top-level instruction and `inner`, for each of
/// them, the (program id, stack height) of its inner instructions in the order Solana
/// records them (depth first, as the runtime invoked them).
///
/// One pass over the lines. The invocations the runtime logged (`Program <id> invoke [N]`,
/// closed by `Program <id> success|failed` at the same depth) must be exactly the
/// instructions, in order, with the same program ids and depths (a top-level instruction is
/// depth 1). Returns `None` on any mismatch: an unbalanced or mis-nested line, a missing
/// stack height, or an invocation the instructions do not account for. The caller then
/// indexes no CPI'd call for the tx.
///
/// A log the runtime cut (`Log truncated`; the lines after it are not trusted and are not
/// read: the runtime may have kept some short ones and dropped others) shows only a prefix of
/// the execution: the invocations it shows must be a prefix of the instructions. Every
/// top-level instruction shown has its range, as in a complete log (so no line of a CPI'd
/// call is also taken by a top-level instruction), and every inner instruction whose closing
/// line came before the cut keeps its exact range; the inner ones the cut reaches (open at
/// the cut, or never shown) are absent from `inner`. A call cut off like that ran on chain
/// and is not indexed; the caller reports it.
fn nested_log_ranges(
    program_ids: &[Pubkey],
    inner: &[Vec<(Pubkey, Option<u32>)>],
    logs: &[String],
) -> Option<NestedLogRanges> {
    // What the logs show: (line of the invoke, program id, depth, one past the closing line
    // once it is seen). Ids borrow from the lines while they are decoded; nothing is parsed
    // twice and nothing is allocated per line.
    let mut shown: Vec<(usize, Pubkey, u32, Option<usize>)> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut truncated = false;
    for (line_no, line) in logs.iter().enumerate() {
        // A `Program log: ...` line parses with the id `log:`: ids ending in a colon
        // are program messages, not invocations.
        if let Some((id, depth)) = parse_cpi_invoke_ref(line).filter(|(id, _)| !id.ends_with(':')) {
            if depth as usize != open.len() + 1 {
                return None;
            }
            open.push(shown.len());
            shown.push((line_no, id.parse::<Pubkey>().ok()?, depth, None));
        } else if let Some(id) = parse_cpi_exit_ref(line).filter(|id| !id.ends_with(':')) {
            let at = open.pop()?;
            if shown[at].1 != id.parse::<Pubkey>().ok()? {
                return None;
            }
            shown[at].3 = Some(line_no + 1);
        } else if line.as_str() == LOG_TRUNCATED {
            // Not necessarily the last line (the runtime keeps short lines that still fit),
            // but nothing after it is read: an invocation shown only after the cut is
            // treated as never shown, whatever else the runtime kept.
            truncated = true;
            break;
        }
    }
    // Invocations still open at the end of a complete log do not line up; at a cut they are
    // the ones the cut reached.
    if !truncated && !open.is_empty() {
        return None;
    }

    // What the instructions say, in the same order. Which instruction each one is:
    // (top_idx, inner_idx) with `None` for a top-level instruction.
    let mut expected: Vec<(Pubkey, u32, usize, Option<usize>)> = Vec::with_capacity(shown.len() + 1);
    for (top_idx, program_id) in program_ids.iter().enumerate() {
        if is_precompile(program_id) {
            continue;
        }
        expected.push((*program_id, 1, top_idx, None));
        for (inner_idx, (id, height)) in inner.get(top_idx)?.iter().enumerate() {
            expected.push((*id, (*height)?, top_idx, Some(inner_idx)));
        }
    }
    // A complete log shows every instruction; a cut one shows a prefix of them.
    if shown.len() > expected.len() || (!truncated && shown.len() != expected.len()) {
        return None;
    }
    if expected
        .iter()
        .zip(&shown)
        .any(|((id, depth, ..), (_, shown_id, shown_depth, _))| {
            id != shown_id || depth != shown_depth
        })
    {
        return None;
    }

    let mut top: Vec<Option<Range<usize>>> = vec![None; program_ids.len()];
    let mut inner_ranges = HashMap::new();
    let mut last_top: Option<usize> = None;
    for ((_, _, top_idx, inner_idx), (start, _, _, end)) in expected.iter().zip(&shown) {
        match inner_idx {
            None => {
                if let Some(range) = last_top.and_then(|prev| top[prev].as_mut()) {
                    range.end = *start;
                }
                top[*top_idx] = Some(*start..logs.len());
                last_top = Some(*top_idx);
            }
            Some(inner_idx) => {
                if let Some(end) = end {
                    inner_ranges.insert((*top_idx, *inner_idx), *start..*end);
                }
            }
        }
    }

    Some(NestedLogRanges {
        top,
        inner: inner_ranges,
    })
}

/// All account keys of a tx in the index space instructions use: the static keys, then
/// the writable and the read-only addresses a v0 tx loaded from lookup tables.
fn full_account_keys(static_keys: &[Pubkey], meta: &UiTransactionStatusMeta) -> Option<Vec<Pubkey>> {
    let mut keys = static_keys.to_vec();
    if let OptionSerializer::Some(loaded) = &meta.loaded_addresses {
        for key in loaded.writable.iter().chain(&loaded.readonly) {
            keys.push(key.parse().ok()?);
        }
    }
    Some(keys)
}

/// Does the message make the account at `index` of `full_account_keys` writable? Loaded
/// addresses are writable when they came in the writable list; reserved-key demotion is
/// not applied (it cannot be without the runtime's key set), so this may say yes for an
/// account the runtime made read-only.
fn is_account_writable(
    header: &MessageHeader,
    static_len: usize,
    meta: &UiTransactionStatusMeta,
    index: usize,
) -> bool {
    let signers = usize::from(header.num_required_signatures);
    if index < signers {
        index < signers.saturating_sub(usize::from(header.num_readonly_signed_accounts))
    } else if index < static_len {
        index < static_len.saturating_sub(usize::from(header.num_readonly_unsigned_accounts))
    } else {
        match &meta.loaded_addresses {
            OptionSerializer::Some(loaded) => index - static_len < loaded.writable.len(),
            _ => false,
        }
    }
}

/// At most this many candidates are tried per CPI'd call. Each costs a keccak and a PDA
/// derivation, and a transaction names at most a few dozen writable accounts of one call;
/// the bound keeps a crafted call from turning that into unbounded CPU. A call whose signer
/// is not among the first `MAX_SIGNER_CANDIDATES` is reported as not indexed.
const MAX_SIGNER_CANDIDATES: usize = 64;

/// The signer of a Rome `DoTxUnsigned` issued by CPI. The program runs the call as
/// `keccak256(signer)[12..32]` and takes as signer the one account of the instruction that
/// is both a signer and writable. An inner instruction does not record signer flags (a
/// PDA signs by `invoke_signed`, so it is no signer of the Solana tx either), but the
/// program must be handed the Rome balance account of the sender it derives, so the
/// signer is a candidate account whose derived sender's balance PDA (`chain_id`) is also
/// an account of the instruction. The candidates (`can_sign_cpi`) are the writable accounts
/// that could have signed: a signer of the Solana tx, or an account off the ed25519 curve
/// (a PDA, which signs by `invoke_signed`). A writable wallet key that did not sign the tx
/// can never sign a CPI, so it is no candidate. One match is the signer; none means the call is
/// not indexed.
///
/// The inner instruction records no signer flags, so several accounts can match. The indexer
/// does not guess between them: that is an error with the `cpi_rome_call_not_indexed` counter,
/// and the call is recorded with an explicit unknown sender (`CpiSigner::Ambiguous`: `from` is
/// the zero address, no Solana signer). Its logs, exit reason and gas are kept as for any
/// CPI'd call, so receipts and `eth_getLogs` show its events.
fn resolve_cpi_signer(cpi: &CpiCall, chain_id: u64) -> CpiSigner {
    if cpi.signer_candidates.is_empty() {
        return CpiSigner::None;
    }
    let present: HashSet<&Pubkey> = cpi.accounts.iter().collect();
    let pda = Pda::new_(&cpi.program_id, chain_id);
    let mut matches = cpi
        .signer_candidates
        .iter()
        .take(MAX_SIGNER_CANDIDATES)
        .filter(|key| {
            let sender = rome_evm::H160::from_slice(derive_synthetic_sender(key).as_bytes());
            present.contains(&pda.balance_key(&sender).0)
        });
    let Some(first) = matches.next() else {
        return CpiSigner::None;
    };
    if matches.next().is_some() {
        tracing::error!(
            top_idx = cpi.top_idx,
            inner_idx = cpi.inner_idx,
            "several accounts could be the signer of a CPI'd Rome call; recorded with an \
             unknown sender (0x0)"
        );
        crate::util::metric_count(CPI_UNINDEXED_METRIC);
        return CpiSigner::Ambiguous;
    }
    CpiSigner::One(*first)
}

/// What `resolve_cpi_signer` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpiSigner {
    /// No account can be the signer: the call is not indexed.
    None,
    /// Exactly one: the signer the program used.
    One(Pubkey),
    /// Several could be, and the indexer cannot tell which the program used: the call is
    /// recorded with the zero address as sender and no Solana signer.
    Ambiguous,
}

/// Can the account at `index` of the tx (its `key`) be the signer of a CPI? A signer of the
/// Solana tx can. Any other account signs only as a PDA of the calling program
/// (`invoke_signed`), and a PDA is off the ed25519 curve; a key on the curve that did not
/// sign the tx has no way to sign. Off the curve does not mean the calling program's PDA
/// (see `resolve_cpi_signer`). Runs for the writable accounts of a CPI'd `DoTxUnsigned` only.
fn can_sign_cpi(header: &MessageHeader, index: usize, key: &Pubkey) -> bool {
    #[cfg(test)]
    SIGNER_CANDIDATE_TESTS.with(|n| n.set(n.get() + 1));
    index < usize::from(header.num_required_signatures) || !key.is_on_curve()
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

/// Is the instruction program at `index` (an index into the static keys, then the loaded
/// writable and read-only addresses) the Rome program? No allocation for a static index.
fn is_program_at(
    static_keys: &[Pubkey],
    meta: &UiTransactionStatusMeta,
    index: usize,
    program_id: &Pubkey,
) -> bool {
    match static_keys.get(index) {
        Some(key) => key == program_id,
        None => match &meta.loaded_addresses {
            OptionSerializer::Some(loaded) => loaded
                .writable
                .iter()
                .chain(&loaded.readonly)
                .nth(index - static_keys.len())
                .is_some_and(|key| key.parse::<Pubkey>().ok().as_ref() == Some(program_id)),
            _ => false,
        },
    }
}

/// The cheap test every transaction pays when `index_cpi_rome_calls` is on: does any inner
/// instruction of a non-Rome top-level instruction target the Rome program? One pass over
/// the inner instructions' program indices, comparing keys in place: no log parsing and no
/// allocation. Only a transaction that says yes goes on to the (allocating) CPI path; a
/// transaction without inner instructions stops at the first line. The block loader asks the
/// same question (`load_transaction`, with the setting on) to keep a transaction whose only
/// route to Rome is a CPI; it adds no RPC call, the transaction was fetched anyway.
pub(crate) fn has_cpi_rome_call(
    instructions: &[CompiledInstruction],
    static_keys: &[Pubkey],
    meta: &UiTransactionStatusMeta,
    program_id: &Pubkey,
) -> bool {
    let OptionSerializer::Some(inner) = &meta.inner_instructions else {
        return false;
    };
    inner.iter().any(|group| {
        let Some(top) = instructions.get(usize::from(group.index)) else {
            return false;
        };
        if static_keys.get(usize::from(top.program_id_index)) == Some(program_id) {
            return false;
        }
        group.instructions.iter().any(|instruction| match instruction {
            UiInstruction::Compiled(call) => {
                is_program_at(static_keys, meta, usize::from(call.program_id_index), program_id)
            }
            _ => false,
        })
    })
}

/// The Rome calls issued by CPI in a tx: `(top_idx, inner_idx, instruction)` for each inner
/// instruction on the Rome program whose top-level instruction is another program's. A Rome
/// instruction's own CPIs are not Rome calls, and Solana does not let a program be
/// re-entered through another one.
fn find_cpi_rome_calls<'m>(
    instructions: &[CompiledInstruction],
    keys: &[Pubkey],
    meta: &'m UiTransactionStatusMeta,
    program_id: &Pubkey,
) -> Vec<(usize, usize, &'m UiCompiledInstruction)> {
    let OptionSerializer::Some(inner) = &meta.inner_instructions else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for group in inner {
        let top_idx = usize::from(group.index);
        let Some(top) = instructions.get(top_idx) else {
            continue;
        };
        if keys.get(usize::from(top.program_id_index)) == Some(program_id) {
            continue;
        }
        for (inner_idx, instruction) in group.instructions.iter().enumerate() {
            if let UiInstruction::Compiled(call) = instruction {
                if keys.get(usize::from(call.program_id_index)) == Some(program_id) {
                    found.push((top_idx, inner_idx, call));
                }
            }
        }
    }
    found
}

/// For each of `top_count` top-level instructions, the (program id, stack height) of its
/// inner instructions in recorded order. `None` when an inner instruction is not in the
/// compiled form or names a program the tx does not have.
fn inner_program_heights(
    keys: &[Pubkey],
    meta: &UiTransactionStatusMeta,
    top_count: usize,
) -> Option<Vec<Vec<(Pubkey, Option<u32>)>>> {
    let mut per_top = vec![Vec::new(); top_count];
    if let OptionSerializer::Some(inner) = &meta.inner_instructions {
        for group in inner {
            let slot = per_top.get_mut(usize::from(group.index))?;
            for instruction in &group.instructions {
                let UiInstruction::Compiled(call) = instruction else {
                    return None;
                };
                let id = keys.get(usize::from(call.program_id_index))?;
                slot.push((*id, call.stack_height));
            }
        }
    }
    Some(per_top)
}

/// The `Program data:` item the Rome program writes first on each of its marker lines, in
/// base64 as the runtime logs it (each item of `sol_log_data` is encoded on its own), with
/// the marker's name. Tests pin each token to the `rome_evm` constant.
const ROME_MARKER_TOKENS: [(&str, &str); 7] = [
    ("RVZFTlRfTE9H", "EVENT_LOG"),
    ("RVhJVF9SRUFTT04=", "EXIT_REASON"),
    ("R0FTX1ZBTFVF", "GAS_VALUE"),
    ("R0FTX1BSSUNF", "GAS_PRICE"),
    ("R0FTX1JFQ0lQSUVOVA==", "GAS_RECIPIENT"),
    ("U0xPVA==", "SLOT"),
    ("VElNRVNUQU1Q", "TIMESTAMP"),
];

/// The name of the first Rome marker among the items of a `Program data:` line.
fn rome_marker_of(line: &str) -> Option<&'static str> {
    let items = line.strip_prefix("Program data: ")?;
    items.split_whitespace().find_map(|item| {
        ROME_MARKER_TOKENS
            .iter()
            .find(|(token, _)| *token == item)
            .map(|(_, name)| *name)
    })
}

/// What `rome_written_data_lines` found in a slice of log lines.
#[derive(Debug, Default, PartialEq, Eq)]
struct RomeLogFindings {
    /// The slice is not a runtime log (an exit line that does not close the open
    /// invocation, or a data line with nothing open): it was parsed as with
    /// `rome_program_logs_only` off.
    unattributed: bool,
    /// `Program data:` lines a program other than Rome wrote with a Rome marker, ignored:
    /// (writing program id, marker).
    foreign_markers: Vec<(String, &'static str)>,
}

/// The `Program data:` lines of `logs` written by the Rome program: those whose innermost
/// open invocation, from the runtime's `invoke` / `success` / `failed` lines, is
/// `rome_program` (the slice starts at an invoke line, so the stack is exact from line 0).
/// A line of another program is dropped, and noted in the findings when it holds a Rome
/// marker. `None` when the lines do not nest as a runtime log does (the caller then reads
/// them all, as without the setting). Invocations still open at the end are fine: that is a
/// cut log. A `Log truncated` line is not special here and need not be the last line: the
/// lines the runtime kept after it are read like any other, so with a cut log the caller
/// must not trust the result (`reject_truncated_logs` refuses such a slice before this runs). The runtime lines are the only ones that move the stack: a program's own
/// output is `Program log:` / `data:` / `return:` / `consumption:`, ids ending in a colon.
fn rome_written_data_lines<'a>(
    rome_program: &str,
    logs: &'a [String],
) -> Option<(Vec<&'a String>, RomeLogFindings)> {
    let mut open: Vec<&str> = Vec::new();
    let mut kept = Vec::new();
    let mut findings = RomeLogFindings::default();
    for line in logs {
        if let Some((id, _)) = parse_cpi_invoke_ref(line).filter(|(id, _)| !id.ends_with(':')) {
            open.push(id);
        } else if let Some(id) = parse_cpi_exit_ref(line).filter(|id| !id.ends_with(':')) {
            if open.pop() != Some(id) {
                return None;
            }
        } else if line.starts_with("Program data: ") {
            let writer = *open.last()?;
            if writer == rome_program {
                kept.push(line);
            } else if let Some(marker) = rome_marker_of(line) {
                findings.foreign_markers.push((writer.to_string(), marker));
            }
        }
    }
    Some((kept, findings))
}

/// Counter of Rome log lines that could not be attributed to their program.
const ROME_LOG_UNATTRIBUTED_METRIC: &str = "rome_log_unattributed";
/// Counter of Rome log marker lines another program wrote and the parser ignored.
const ROME_LOG_FOREIGN_MARKER_METRIC: &str = "rome_log_foreign_marker_ignored";

impl RomeLogFindings {
    /// Report what was found, as `report_unindexed_cpi_calls` does: an error with the
    /// counter, for a person to look at.
    fn report(&self, slot: Slot, tx_idx: usize, sol_tx: &SolSignature, instr_idx: usize) {
        if self.unattributed {
            tracing::error!(
                slot,
                tx_idx,
                sol_tx = %sol_tx,
                instr_idx,
                "Rome log lines could not be attributed to their program; parsed as with rome_program_logs_only off"
            );
            crate::util::metric_count(ROME_LOG_UNATTRIBUTED_METRIC);
        }
        for (writer, marker) in &self.foreign_markers {
            tracing::error!(
                slot,
                tx_idx,
                sol_tx = %sol_tx,
                instr_idx,
                writer = writer.as_str(),
                marker = *marker,
                "a program other than Rome wrote a Rome log marker; line ignored"
            );
            crate::util::metric_count(ROME_LOG_FOREIGN_MARKER_METRIC);
        }
    }
}

/// A Rome instruction ran on chain and its log lost lines to the runtime's log limit, so it is
/// not indexed (`reject_truncated_logs`): an error with a counter, for a person to look at, as
/// `report_unindexed_cpi_calls` does. A node that logs more (`--log-messages-bytes-limit`) or
/// another provider may hold the whole log; the loader's `refetch_truncated_logs` asks the
/// primary ones once.
fn report_truncated_log(
    slot: Slot,
    tx_idx: usize,
    sol_tx: &SolSignature,
    instr_idx: usize,
    cut_line: usize,
    log_lines: usize,
) {
    tracing::error!(
        slot,
        tx_idx,
        sol_tx = %sol_tx,
        instr_idx,
        cut_line,
        log_lines,
        "the runtime cut the log of a Rome instruction (`Log truncated`); it ran on chain and is not indexed"
    );
    count_log_truncated();
}

/// Counter of Rome calls issued by CPI that ran on chain and were not indexed.
const CPI_UNINDEXED_METRIC: &str = "cpi_rome_call_not_indexed";

/// `count` Rome calls issued by CPI ran on chain (they are in `meta.inner_instructions` of a
/// successful transaction) and cannot be indexed. That is an on-chain state change with no
/// indexed record, so it is an error with a counter, not a
/// warning: operators alarm on it.
fn report_unindexed_cpi_calls(slot: Slot, tx_idx: usize, sol_tx: &SolSignature, count: usize, reason: &str) {
    tracing::error!(
        slot,
        tx_idx,
        sol_tx = %sol_tx,
        count,
        reason,
        "Rome call(s) issued by CPI ran on chain but are not indexed"
    );
    for _ in 0..count {
        crate::util::metric_count(CPI_UNINDEXED_METRIC);
    }
}

/// The chain a Rome instruction (`data` with its tag byte) is for, read the way the handler of
/// its kind reads it. `None` for a kind the parser does not index or data that does not
/// decode. Used only on the error paths, to count a call that was not indexed for the chain
/// whose indexer this is: a program can host several chains, and each chain's indexer sees
/// every chain's calls.
fn rome_call_chain(data: &[u8]) -> Option<u64> {
    let (tag, args) = data.split_first()?;
    match *tag {
        n if n == DoTx as u8 => {
            let (_, _, rlp) = split_fee(args).ok()?;
            decode_transaction_from_rlp(&Rlp::new(rlp)).ok()?.chain_id.map(|id| id.as_u64())
        }
        n if n == DoTxUnsigned as u8 => {
            decode_unsigned_eip1559(args).ok()?.chain_id.map(|id| id.as_u64())
        }
        n if n == DoTxIterative as u8 => {
            let (_, _, _, _, _, rlp) = do_tx_iterative::args(args).ok()?;
            let tx = if matches!(Tx::tx_type(rlp).ok()?, TxType::Eip1559unsigned(_)) {
                decode_unsigned_eip1559(rlp.strip_prefix(&[0x02])?).ok()?
            } else {
                decode_transaction_from_rlp(&Rlp::new(rlp)).ok()?
            };
            tx.chain_id.map(|id| id.as_u64())
        }
        n if n == DoTxHolder as u8 => {
            let (_, _, chain_id, _, _) = do_tx_holder::args(args).ok()?;
            Some(chain_id)
        }
        n if n == DoTxHolderIterative as u8 => {
            let (_, _, _, _, chain_id, _, _) = do_tx_holder_iterative::args(args).ok()?;
            Some(chain_id)
        }
        n if n == TransmitTx as u8 => {
            let (_, _, _, chain_id, _) = transmit_tx::args(args).ok()?;
            Some(chain_id)
        }
        n if n == Deposit as u8 => {
            let (chain_id, _) = deposit::args(args).ok()?;
            Some(chain_id)
        }
        // Indexed by `process_settle_inbound_bridge`, so a CPI'd one that cannot be indexed
        // is an alarm for its chain like the kinds above.
        n if n == SettleInboundBridgeV2 as u8 => {
            let (chain_id, ..) = settle_inbound_bridge_v2::args(args).ok()?;
            Some(chain_id)
        }
        _ => None,
    }
}

/// Report the CPI'd Rome `calls` of this tx that are for `chain_id` (the parser's chain) and
/// cannot be indexed. A call for a sibling chain, or of a kind the parser does not index,
/// is not an alarm for this indexer. Calls whose data is not even base58 are reported:
/// their chain is unknown.
fn report_unindexed_cpi_calls_of_chain<'a>(
    slot: Slot,
    tx_idx: usize,
    sol_tx: &SolSignature,
    chain_id: u64,
    calls: impl IntoIterator<Item = &'a UiCompiledInstruction>,
    reason: &str,
) -> usize {
    let ours = calls
        .into_iter()
        .filter(|call| match bs58::decode(&call.data).into_vec() {
            Ok(data) => rome_call_chain(&data) == Some(chain_id),
            Err(_) => true,
        })
        .count();
    if ours > 0 {
        report_unindexed_cpi_calls(slot, tx_idx, sol_tx, ours, reason);
    }
    ours
}

#[allow(clippy::too_many_arguments)]
fn parse_block_transactions<F>(
    slot_number: Slot,
    transactions: &[EncodedTransactionWithStatusMeta],
    program_id: &Pubkey,
    chain_id: u64,
    per_instruction_tx_result: bool,
    index_cpi_rome_calls: bool,
    reject_truncated_logs: bool,
    mut instr_parser: F,
) -> ProgramResult<()>
where
    F: FnMut(usize, InstructionData) -> ProgramResult<()>,
{
    // CPI'd calls take their logs from the per-instruction walk: the setting does nothing
    // without it (the config refuses that combination).
    let cpi_on = per_instruction_tx_result && index_cpi_rome_calls;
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

                // Per-instruction logs (`per_instruction_tx_result`, off by
                // default): with two or more Rome instructions in one Solana tx,
                // each takes its own slice of the log. A tx with one Rome
                // instruction has nothing to split and keeps the whole log.
                let instructions = transaction.message.instructions();

                // Rome calls issued by CPI (`index_cpi_rome_calls`, which implies
                // `per_instruction_tx_result`): a transaction with no inner instruction on
                // the Rome program stops at `has_cpi_rome_call` and takes the very path it
                // takes with the setting off. Otherwise find the calls in
                // `meta.inner_instructions` and walk the logs of every instruction, nested
                // ones included, in one pass. If the walk does not line up, no CPI'd call
                // of this tx is indexed and the top-level instructions are handled exactly
                // as without the setting.
                let mut cpi_walk: Option<CpiWalk> = None;
                let mut top_ranges: Option<Vec<Option<Range<usize>>>> = None;
                if cpi_on && has_cpi_rome_call(instructions, accounts, meta, program_id) {
                    #[cfg(test)]
                    CPI_PATH_ENTRIES.with(|n| n.set(n.get() + 1));
                    match full_account_keys(accounts, meta) {
                        Some(keys) => {
                            let calls = find_cpi_rome_calls(instructions, &keys, meta, program_id);
                            let walked = match &meta.log_messages {
                                OptionSerializer::Some(logs) => {
                                    let program_ids: Vec<Pubkey> = instructions
                                        .iter()
                                        .map(|instruction| accounts[instruction.program_id_index as usize])
                                        .collect();
                                    inner_program_heights(&keys, meta, instructions.len())
                                        .and_then(|inner| nested_log_ranges(&program_ids, &inner, logs))
                                }
                                _ => None,
                            };
                            match walked {
                                Some(walked) => {
                                    // A top-level Rome instruction the cut log never shows
                                    // keeps the whole log (as without the setting), and the
                                    // whole log holds the lines of every CPI'd call: indexing
                                    // those too would attribute a line twice (an event
                                    // twice). Report them instead.
                                    let unshown_rome = walked
                                        .top
                                        .iter()
                                        .zip(instructions)
                                        .any(|(range, instruction)| {
                                            range.is_none()
                                                && accounts[instruction.program_id_index as usize]
                                                    == *program_id
                                        });
                                    top_ranges = Some(walked.top);
                                    if unshown_rome {
                                        report_unindexed_cpi_calls_of_chain(
                                            slot_number,
                                            tx_idx,
                                            &transaction.signatures[0],
                                            chain_id,
                                            calls.iter().map(|(_, _, call)| *call),
                                            "a top-level Rome instruction lies past the cut of the log and parses the whole log, which holds the CPI'd calls' lines; indexing none of them",
                                        );
                                    } else {
                                        let cut = reject_truncated_logs
                                            && matches!(
                                                &meta.log_messages,
                                                OptionSerializer::Some(logs) if log_cut_at(logs).is_some()
                                            );
                                        cpi_walk = Some(CpiWalk {
                                            calls,
                                            keys,
                                            inner: walked.inner,
                                            cut,
                                        });
                                    }
                                }
                                None => {
                                    report_unindexed_cpi_calls_of_chain(
                                        slot_number,
                                        tx_idx,
                                        &transaction.signatures[0],
                                        chain_id,
                                        calls.iter().map(|(_, _, call)| *call),
                                        "log walk of the CPI'd Rome calls did not line up; indexing none of them",
                                    );
                                }
                            }
                        }
                        None => report_unindexed_cpi_calls(
                            slot_number,
                            tx_idx,
                            &transaction.signatures[0],
                            1,
                            "an address of the tx's lookup tables is not a public key; cannot find its CPI'd Rome calls",
                        ),
                    }
                }

                let log_ranges = if top_ranges.is_some() {
                    top_ranges
                } else if per_instruction_tx_result
                    && instructions
                        .iter()
                        .filter(|instruction| {
                            accounts[instruction.program_id_index as usize] == *program_id
                        })
                        .count()
                        > 1
                {
                    match &meta.log_messages {
                        OptionSerializer::Some(logs) => {
                            let program_ids: Vec<String> = instructions
                                .iter()
                                .map(|instruction| {
                                    accounts[instruction.program_id_index as usize].to_string()
                                })
                                .collect();
                            let ranges = instruction_log_ranges(&program_ids, logs);
                            if ranges.is_none() {
                                tracing::warn!(
                                    slot = slot_number,
                                    tx_idx,
                                    sol_tx = %transaction.signatures[0],
                                    "per-instruction log walk did not line up; using the whole transaction's logs"
                                );
                            }
                            ranges
                        }
                        _ => None,
                    }
                } else {
                    None
                };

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
                            log_range: log_ranges
                                .as_ref()
                                .and_then(|ranges| ranges.get(instr_idx).cloned().flatten()),
                            cpi: None,
                        },
                    )?
                }

                // The CPI'd Rome calls, after the top-level ones, each with its own
                // nested slice of the logs. A call whose slice is unknown is not indexed.
                if let Some(walk) = &cpi_walk {
                    let header = transaction.message.header();
                    let first_is_ed25519 = instructions.first().filter(|instruction| {
                        accounts[instruction.program_id_index as usize] == ed25519_program::id()
                    });
                    for (top_idx, inner_idx, call) in &walk.calls {
                        let (top_idx, inner_idx) = (*top_idx, *inner_idx);
                        let sol_tx = &transaction.signatures[0];
                        // Reported only when the call is for this indexer's chain.
                        let report = |reason: &str| -> usize {
                            report_unindexed_cpi_calls_of_chain(
                                slot_number,
                                tx_idx,
                                sol_tx,
                                chain_id,
                                std::iter::once(*call),
                                reason,
                            )
                        };
                        // Only a call the runtime's log limit cut off has no range here: its
                        // lines are missing, so it cannot be indexed.
                        let Some(log_range) = walk.inner.get(&(top_idx, inner_idx)) else {
                            let reported = report("the call's logs were cut off by the runtime's log limit (`Log truncated`)");
                            if walk.cut {
                                for _ in 0..reported {
                                    count_log_truncated();
                                }
                            }
                            continue;
                        };
                        let Some(instr_idx) = cpi_instr_idx(top_idx, inner_idx) else {
                            report("position of the call out of range");
                            continue;
                        };
                        let Ok(data) = bs58::decode(&call.data).into_vec() else {
                            report_unindexed_cpi_calls(slot_number, tx_idx, sol_tx, 1, "data of the call is not base58");
                            continue;
                        };
                        if data.is_empty() {
                            continue;
                        }
                        // Only a `DoTxUnsigned` needs its signer: the other kinds take
                        // theirs from the instruction itself, so no per-account work (the
                        // curve test, the account list) is done for them.
                        let is_unsigned = data[0] == DoTxUnsigned as u8;
                        let mut call_accounts: Vec<Pubkey> = Vec::new();
                        let mut signer_candidates: Vec<Pubkey> = Vec::new();
                        let mut complete = true;
                        for account_index in &call.accounts {
                            let account_index = usize::from(*account_index);
                            let Some(key) = walk.keys.get(account_index) else {
                                complete = false;
                                break;
                            };
                            if is_unsigned && !call_accounts.contains(key) {
                                call_accounts.push(*key);
                                if is_account_writable(header, accounts.len(), meta, account_index)
                                    && can_sign_cpi(header, account_index, key)
                                {
                                    signer_candidates.push(*key);
                                }
                            }
                        }
                        if !complete {
                            report("the call names an account the tx does not have");
                            continue;
                        }
                        let compiled = CompiledInstruction {
                            program_id_index: call.program_id_index,
                            accounts: call.accounts.clone(),
                            data,
                        };
                        instr_parser(
                            tx_idx,
                            InstructionData {
                                sol_tx: &transaction.signatures[0],
                                instr: &compiled,
                                instr_idx,
                                meta,
                                signer: &accounts[0],
                                // The program reads the verifier from the tx's first
                                // instruction, not from the one before the call.
                                preceding_ed25519_data: first_is_ed25519
                                    .map(|instruction| instruction.data.as_slice()),
                                log_range: Some(log_range.clone()),
                                cpi: Some(CpiCall {
                                    program_id: *program_id,
                                    top_idx,
                                    inner_idx,
                                    accounts: call_accounts,
                                    signer_candidates,
                                }),
                            },
                        )?
                    }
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
    /// `per_instruction_tx_result` (off by default): each Rome instruction takes
    /// its own slice of the Solana tx's logs instead of all of them.
    per_instruction_tx_result: bool,
    /// `index_cpi_rome_calls` (off by default): also index Rome calls issued by CPI.
    /// Effective only together with `per_instruction_tx_result`.
    index_cpi_rome_calls: bool,
    /// `rome_program_logs_only` (off by default): count only the data lines the Rome
    /// program itself wrote.
    rome_program_logs_only: bool,
    /// `reject_truncated_logs` (off by default): a Rome instruction whose log the runtime cut
    /// is not indexed.
    reject_truncated_logs: bool,
    /// `solana_v1_sender_bound_id_slot` (off by default, `None`): from this slot on, a
    /// Solana-wallet external-V1 tx is keyed by its sender-bound id.
    solana_v1_sender_bound_id_slot: Option<Slot>,
    /// The Rome program id (base58) while `rome_program_logs_only` is on, set once per
    /// block by `parse_block_transactions`.
    rome_program: Option<String>,
    /// The log slice of the instruction being handled; set around each handler
    /// call by `parse_block_transactions`, `None` outside it.
    log_range: Option<Range<usize>>,
}

/// `log_range` picks the instruction's own lines out of `meta.log_messages`;
/// `None` parses them all, as the parser always did.
///
/// `rome_program` is the Rome program id when `rome_program_logs_only` is on: only the
/// data lines that program wrote count (`rome_written_data_lines`). `None` reads every line,
/// as always. The findings are for the caller to report.
fn parse_transaction_meta(
    meta: &UiTransactionStatusMeta,
    log_range: Option<&Range<usize>>,
    rome_program: Option<&str>,
) -> ProgramResult<(Option<TxResult>, RomeLogFindings)> {
    let mut findings = RomeLogFindings::default();
    let result = match &meta.log_messages {
        OptionSerializer::Some(logs) => {
            let logs: &[String] = match log_range {
                Some(range) => logs.get(range.clone()).unwrap_or(logs),
                None => logs,
            };
            let mut parser = LogParser::new();
            match rome_program.map(|program| rome_written_data_lines(program, logs)) {
                None => parser.parse(logs)?,
                Some(Some((kept, found))) => {
                    findings = found;
                    parser.parse_lines(kept)?
                }
                Some(None) => {
                    findings.unattributed = true;
                    parser.parse(logs)?
                }
            }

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
    };
    Ok((result, findings))
}

/// The result of the instruction being handled, read from `meta`'s logs (`log_range`, its
/// slice) as `parse_transaction_meta` does, and what the walk found reported. The parser's
/// fields come one by one so the caller can hold a borrow of `parsed_txs`.
///
/// With `reject_truncated_logs`, a slice the runtime cut is refused (`Err`) before anything is
/// read from it: no result is built from a log that lost lines. The slice is cut when the
/// log's `Log truncated` marker lies before the end of the slice (the marker itself, or any
/// line after it: the runtime may have dropped lines there with no marker of their own).
fn parse_tx_result(
    slot: Slot,
    log_range: Option<&Range<usize>>,
    rome_program: Option<&str>,
    reject_truncated: bool,
    tx_idx: usize,
    instr_idx: usize,
    sol_tx: &SolSignature,
    meta: &UiTransactionStatusMeta,
) -> ProgramResult<Option<TxResult>> {
    if reject_truncated {
        if let OptionSerializer::Some(logs) = &meta.log_messages {
            let end = log_range.map_or(logs.len(), |range| range.end.min(logs.len()));
            if let Some(cut) = log_cut_at(logs).filter(|cut| end > *cut) {
                report_truncated_log(slot, tx_idx, sol_tx, instr_idx, cut, logs.len());
                return Err(Custom(format!(
                    "the log of the Rome instruction at {slot}:{tx_idx}:{instr_idx} was cut by the runtime's log limit"
                )));
            }
        }
    }
    let (tx_result, findings) = parse_transaction_meta(meta, log_range, rome_program)?;
    findings.report(slot, tx_idx, sol_tx, instr_idx);
    Ok(tx_result)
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
            per_instruction_tx_result: false,
            index_cpi_rome_calls: false,
            rome_program_logs_only: false,
            reject_truncated_logs: false,
            solana_v1_sender_bound_id_slot: None,
            rome_program: None,
            log_range: None,
        }
    }

    /// Key a Solana-wallet external-V1 tx by its sender-bound id from `slot` on
    /// (`solana_v1_sender_bound_id_slot`; `None` is off, which is `new` exactly). Each leg is
    /// decided by its own slot, with no look at what an earlier slot did, so re-parsing a slot
    /// always gives the same ids.
    pub fn with_solana_v1_sender_bound_id_slot(mut self, slot: Option<Slot>) -> Self {
        self.solana_v1_sender_bound_id_slot = slot;
        self
    }

    /// Is the sender-bound id in force for the slot being parsed?
    fn sender_bound_id_active(&self) -> bool {
        matches!(self.solana_v1_sender_bound_id_slot, Some(from) if self.slot_number >= from)
    }

    /// The id an external-V1 tx is stored under, and the signing hash to keep as its alias:
    /// the sender-bound id and `Some(signing_hash)` when it is in force, else the signing hash
    /// itself and `None` (today's id).
    fn external_v1_id(&self, signing_hash: H256, wallet: &Pubkey) -> (H256, Option<H256>) {
        if self.sender_bound_id_active() {
            (solana_v1_tx_id(&signing_hash, wallet), Some(signing_hash))
        } else {
            (signing_hash, None)
        }
    }

    /// The wallet a holder route's verifier authorised for `args_hash`, as a candidate carried
    /// with the result (see `ParsedTxStep::BigTx::solana_signer`): only with the sender-bound
    /// id in force and only when the verifier before this instruction authorises exactly this
    /// hash. Whether the holder's body is an unsigned body is settled when it is assembled.
    fn holder_wallet(
        &self,
        preceding_ed25519_data: Option<&[u8]>,
        args_hash: &TxHash,
    ) -> (Origination, Option<Pubkey>) {
        if self.sender_bound_id_active() {
            if let Some(wallet) = preceding_ed25519_data
                .and_then(|data| ed25519_authorizer(data, args_hash).ok())
            {
                return (Origination::SolanaUnsigned, Some(wallet));
            }
        }
        (Origination::Ecdsa, None)
    }

    /// Also index the Rome calls other programs issue by CPI (`index_cpi_rome_calls`;
    /// off by default, which is `new` exactly). It takes effect only with
    /// `with_per_instruction_tx_result(true)`: each CPI'd call needs its own logs.
    pub fn with_index_cpi_rome_calls(mut self, on: bool) -> Self {
        self.index_cpi_rome_calls = on;
        self
    }

    /// Give each Rome instruction its own slice of the Solana tx's logs
    /// (`per_instruction_tx_result`; off by default, which is `new` exactly).
    pub fn with_per_instruction_tx_result(mut self, on: bool) -> Self {
        self.per_instruction_tx_result = on;
        self
    }

    /// Count only the `Program data:` lines the Rome program wrote
    /// (`rome_program_logs_only`; off by default, which is `new` exactly).
    pub fn with_rome_program_logs_only(mut self, on: bool) -> Self {
        self.rome_program_logs_only = on;
        self
    }

    /// Do not index a Rome instruction whose log the runtime cut
    /// (`reject_truncated_logs`; off by default, which is `new` exactly).
    pub fn with_reject_truncated_logs(mut self, on: bool) -> Self {
        self.reject_truncated_logs = on;
        self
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

        let (origination, solana_signer, signing_hash) = if is_wallet_authorized {
            let hash = H256::from(solana_sdk::keccak::hash(rlp).to_bytes());
            let verifier_data = preceding_ed25519_data
                .ok_or_else(|| Custom("unsigned DoTx missing preceding Ed25519 verifier".into()))?;
            let signer = ed25519_authorizer(verifier_data, &hash)?;
            let (id, signing_hash) = self.external_v1_id(hash, &signer);
            tx.hash = id;
            tx.from = derive_synthetic_sender(&signer);
            (Origination::SolanaUnsigned, Some(signer), signing_hash)
        } else {
            (Origination::Ecdsa, None, None)
        };

        let chain_id = tx
            .chain_id
            .ok_or(NoChainId)
            .inspect_err(|e| tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string()))?
            .as_u64();

        if chain_id == self.chain_id {
            self.add_small_tx_bound(
                tx_idx,
                instr_idx,
                sol_tx,
                tx,
                meta,
                origination,
                solana_signer,
                signing_hash,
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

    /// A `DoTxUnsigned` another Solana program issued by CPI (`index_cpi_rome_calls`). It
    /// differs from the top-level one in two things. The sender is derived from the signer
    /// the program itself uses, found among the CPI's own accounts (`resolve_cpi_signer`),
    /// not from the tx's fee payer: that is the PDA, or whatever key the caller passed as
    /// signer. And the hash is `cpi_unsigned_tx_hash`, so a CPI'd call cannot take the id
    /// of a top-level one. The call is not indexed when no signer can be found, and is
    /// recorded with the zero address as sender when several accounts could be the signer.
    fn process_cpi_do_tx_unsigned(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        cpi: &CpiCall,
        sol_tx: SolSignature,
        instr_data: &[u8],
        meta: &UiTransactionStatusMeta,
    ) -> ProgramResult<()> {
        let mut tx = decode_unsigned_eip1559(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;
        let chain_id = tx
            .chain_id
            .ok_or(NoChainId)
            .inspect_err(|e| tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string()))?
            .as_u64();
        if chain_id != self.chain_id {
            return Ok(());
        }

        let signer = match resolve_cpi_signer(cpi, chain_id) {
            CpiSigner::One(signer) => {
                tx.from = derive_synthetic_sender(&signer);
                Some(signer)
            }
            // An ambiguous signer (already logged and counted by `resolve_cpi_signer`) is an
            // explicit unknown sender: the zero address, no Solana signer. The call keeps
            // its own logs, exit reason and gas.
            CpiSigner::Ambiguous => {
                tx.from = Address::zero();
                None
            }
            CpiSigner::None => {
                report_unindexed_cpi_calls(
                    self.slot_number,
                    tx_idx,
                    &sol_tx,
                    1,
                    "no signer found for a CPI'd DoTxUnsigned",
                );
                return Ok(());
            }
        };
        // safe: `cpi_instr_idx` already bounded both positions (u8 and under 1024).
        tx.hash = cpi_unsigned_tx_hash(&sol_tx, cpi.top_idx as u16, cpi.inner_idx as u16);

        self.add_small_tx(
            tx_idx,
            instr_idx,
            sol_tx,
            tx,
            meta,
            Origination::SolanaUnsigned,
            signer,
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
                    tx_result: parse_tx_result(
                        self.slot_number,
                        self.log_range.as_ref(),
                        self.rome_program.as_deref(),
                        self.reject_truncated_logs,
                        tx_idx,
                        instr_idx,
                        &sol_tx,
                        meta,
                    )?,
                    instr_idx,
                    // L1-attributes / deposit txs enter through the EVM (ECDSA) gate.
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                    signing_hash: None,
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
                signing_hash: None,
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
        by_tx_type: bool,
    ) -> ProgramResult<()> {
        let (_, _, _, _, _, rlp) = do_tx_iterative::args(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        // Which way the leg is authorized. The program decides by the type of the tx
        // (`Tx::from_instruction`: only the unsigned EIP-1559 type reads the Ed25519
        // verifier), exactly as `process_do_tx` does here. Without `by_tx_type` (the old
        // behaviour, kept while `index_cpi_rome_calls` is off) the presence of a verifier
        // instruction decides. A CPI'd leg is always decided by type, as the verifier is the
        // tx's first instruction, not part of the call.
        let wallet_authorized = if by_tx_type {
            matches!(Tx::tx_type(rlp)?, TxType::Eip1559unsigned(_))
        } else {
            preceding_ed25519_data.is_some()
        };

        // An external-V1 leg (relay or wallet-signed plan) is preceded by the
        // Ed25519 verifier. The program runs the session under keccak256(rlp)
        // of the typed EIP-1559 envelope — the same bytes the wallet signed and
        // the hash the proxy returned — so every leg keys under it, and the
        // sender is the verified wallet, not the leg's fee-payer (the proxy
        // pays for a relay).
        if wallet_authorized {
            let verifier_data = preceding_ed25519_data
                .ok_or_else(|| Custom("unsigned iterative DoTx missing Ed25519 verifier".into()))?;
            let hash = H256::from(solana_sdk::keccak::hash(rlp).to_bytes());
            let wallet = ed25519_authorizer(verifier_data, &hash)?;
            let body = rlp
                .strip_prefix(&[0x02])
                .ok_or(Custom("unsigned iterative RLP missing EIP-1559 type".into()))?;
            let mut tx = decode_unsigned_eip1559(body)?;
            let chain_id = tx.chain_id.ok_or(NoChainId)?.as_u64();
            if chain_id == self.chain_id {
                tx.from = derive_synthetic_sender(&wallet);
                let (id, signing_hash) = self.external_v1_id(hash, &wallet);
                tx.hash = id;
                self.add_small_tx_bound(
                    tx_idx,
                    instr_idx,
                    sol_tx,
                    tx,
                    meta,
                    Origination::SolanaUnsigned,
                    Some(wallet),
                    signing_hash,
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
        preceding_ed25519_data: Option<&[u8]>,
    ) -> ProgramResult<()> {
        let (_, hash, chain_id, _, _) = do_tx_holder::args(instr_data).inspect_err(|e| {
            tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
        })?;

        if chain_id == self.chain_id {
            let hash = TxHash::from_slice(hash.as_bytes());
            let (origination, wallet) = self.holder_wallet(preceding_ed25519_data, &hash);
            self.add_big_tx(tx_idx, instr_idx, sol_tx, hash, meta, origination, wallet)?;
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
        preceding_ed25519_data: Option<&[u8]>,
    ) -> ProgramResult<()> {
        let (_, _, _, hash, chain_id, _, _) = do_tx_holder_iterative::args(instr_data)
            .inspect_err(|e| {
                tracing::warn!("Tx {:?} {}: ", sol_tx, e.to_string());
            })?;

        if chain_id == self.chain_id {
            let hash = TxHash::from_slice(hash.as_bytes());
            let (origination, wallet) = self.holder_wallet(preceding_ed25519_data, &hash);
            self.add_big_tx(tx_idx, instr_idx, sol_tx, hash, meta, origination, wallet)?;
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
        self.add_small_tx_bound(
            tx_idx,
            instr_idx,
            sol_tx,
            tx,
            meta,
            origination,
            solana_signer,
            None,
        )
    }

    /// `add_small_tx` for a tx whose `tx.hash` is a sender-bound id: `signing_hash` is kept
    /// with it for the alias row.
    #[allow(clippy::too_many_arguments)]
    fn add_small_tx_bound(
        &mut self,
        tx_idx: usize,
        instr_idx: usize,
        sol_tx: SolSignature,
        tx: Transaction,
        meta: &UiTransactionStatusMeta,
        origination: Origination,
        solana_signer: Option<Pubkey>,
        signing_hash: Option<H256>,
    ) -> ProgramResult<()> {
        self.parsed_txs
            .entry(tx.hash)
            .or_default()
            .entry(tx_idx)
            .or_insert(ParsedTxStep::SmallTx {
                sol_tx,
                tx,
                tx_result: parse_tx_result(
                    self.slot_number,
                    self.log_range.as_ref(),
                    self.rome_program.as_deref(),
                    self.reject_truncated_logs,
                    tx_idx,
                    instr_idx,
                    &sol_tx,
                    meta,
                )?,
                instr_idx,
                origination,
                solana_signer,
                signing_hash,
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
                tx_result: parse_tx_result(
                    self.slot_number,
                    self.log_range.as_ref(),
                    self.rome_program.as_deref(),
                    self.reject_truncated_logs,
                    tx_idx,
                    instr_idx,
                    &sol_tx,
                    meta,
                )?,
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
        let per_instr = self.per_instruction_tx_result;
        let index_cpi = self.index_cpi_rome_calls;
        let reject_truncated = self.reject_truncated_logs;
        if self.rome_program_logs_only {
            self.rome_program = Some(program_id.to_string());
        }
        let chain_id = self.chain_id;
        parse_block_transactions(slot_number, transactions, program_id, chain_id, per_instr, index_cpi, reject_truncated, |tx_idx, entry| {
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
            self.log_range = entry.log_range.clone();
            let handled = match entry.instr.data[0] {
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
                    entry.preceding_ed25519_data,
                ),
                n if n == DoTxIterative as u8 => self.process_do_tx_iterative(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                    entry.preceding_ed25519_data,
                    // By the tx's type for a CPI'd leg and, with the CPI setting on, for
                    // every leg; the old verifier-presence rule otherwise.
                    entry.cpi.is_some() || (self.per_instruction_tx_result && self.index_cpi_rome_calls),
                ),
                n if n == DoTxHolderIterative as u8 => self.process_do_tx_holder_iterative(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                    entry.preceding_ed25519_data,
                ),
                n if n == Deposit as u8 => self.process_deposit_tx(
                    tx_idx,
                    instr_idx,
                    *entry.sol_tx,
                    instr_data,
                    entry.meta,
                ),
                n if n == DoTxUnsigned as u8 => match &entry.cpi {
                    Some(cpi) => self.process_cpi_do_tx_unsigned(
                        tx_idx,
                        instr_idx,
                        cpi,
                        *entry.sol_tx,
                        instr_data,
                        entry.meta,
                    ),
                    None => self.process_do_tx_unsigned(
                        tx_idx,
                        *entry.sol_tx,
                        instr_data,
                        entry.meta,
                        entry.signer,
                        entry.instr_idx,
                    ),
                },
                n if n == SettleInboundBridgeV2 as u8 => {
                    self.process_settle_inbound_bridge(tx_idx, instr_idx, *entry.sol_tx, instr_data)
                }
                n if n == ActivateAta as u8 => Ok(()), // SPL funding, not an EVM tx — indexed by the enrich Solana scanner, not here
                _ => Ok(()),
            };
            self.log_range = None;
            if let Err(err) = handled {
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
    /// Each Rome instruction of a Solana tx takes its own slice of the logs for
    /// its `tx_result` (events, exit reason, gas). Off by default: every
    /// instruction gets the whole tx's logs, as before.
    pub per_instruction_tx_result: bool,
    /// Also index Rome calls other programs issue by CPI. Off by default. Needs
    /// `per_instruction_tx_result` (the config refuses it without).
    pub index_cpi_rome_calls: bool,
    /// Count only the `Program data:` lines the Rome program itself wrote. Off by
    /// default: every line of the slice counts, as before.
    pub rome_program_logs_only: bool,
    /// Do not index a Rome instruction whose log the runtime cut (`Log truncated`). Off by
    /// default: its result is read from the lines the runtime kept, as before.
    pub reject_truncated_logs: bool,
    /// From this Solana slot on, a Solana-wallet external-V1 tx is keyed by its sender-bound
    /// id (`solana_v1_tx_id`). Off by default (`None`): the id is `keccak256(0x02 || body)`.
    pub solana_v1_sender_bound_id_slot: Option<Slot>,
}

impl BlockParser {
    /// `index_cpi_rome_calls` as configured (`BlockParserConfig`).
    pub fn index_cpi_rome_calls(&self) -> bool {
        self.index_cpi_rome_calls
    }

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
                )
                .with_per_instruction_tx_result(self.per_instruction_tx_result)
                .with_index_cpi_rome_calls(self.index_cpi_rome_calls)
                .with_rome_program_logs_only(self.rome_program_logs_only)
                .with_reject_truncated_logs(self.reject_truncated_logs)
                .with_solana_v1_sender_bound_id_slot(self.solana_v1_sender_bound_id_slot);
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
                    signing_hash: None,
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
                .process_do_tx_iterative(tx_idx, 1, sol_tx, &data, &empty_meta(), Some(&verifier), false)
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
                    signing_hash: None,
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
            false,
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
            parse_block_transactions(4242, &txs, &program_id, 1, false, false, false, |_tx_idx, _entry| {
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

    // ---- Per-instruction tx results (`per_instruction_tx_result`) ----

    /// A `TxParser` that keeps what the block parser registers for the slot.
    #[derive(Default)]
    struct CaptureTxParser {
        registered: Option<ParsedTxs>,
    }

    impl TxParser for CaptureTxParser {
        fn register_slot_transactions(
            &mut self,
            _slot_number: Slot,
            slot_txs: ParsedTxs,
        ) -> ProgramResult<()> {
            self.registered = Some(slot_txs);
            Ok(())
        }

        fn is_slot_complete(&self, _slot_number: Slot) -> bool {
            true
        }

        fn finalize_slot(&self, _slot_number: Slot) -> ProgramResult<Vec<FinalizedTx>> {
            Ok(vec![])
        }

        fn retain_from_slot(&mut self, _from_slot: Slot) {}
    }

    /// One `Program data:` log line: each item base64-encoded, as the program writes it.
    fn data_line(items: &[&[u8]]) -> String {
        use base64::{engine::general_purpose, Engine};
        let encoded: Vec<String> = items
            .iter()
            .map(|item| general_purpose::STANDARD.encode(item))
            .collect();
        format!("Program data: {}", encoded.join(" "))
    }

    /// The log lines of one successful Rome instruction on `program`: an
    /// `invoke [1]` line, one EVENT_LOG per entry of `events` (the byte fills the
    /// address and the topic, so each event is told apart), the exit reason, slot,
    /// timestamp, gas value and gas price, and the closing lines.
    fn rome_logs(
        program: &Pubkey,
        events: &[u8],
        exit_code: u8,
        reason: &str,
        gas: u64,
    ) -> Vec<String> {
        let mut logs = vec![
            format!("Program {program} invoke [1]"),
            "Program log: Instruction: Atomic unsigned transaction".to_string(),
        ];
        for fill in events {
            logs.push(data_line(&[
                b"EVENT_LOG",
                &[*fill; 20],
                &[1u8],
                &[*fill; 32],
                &[*fill; 8],
            ]));
        }
        logs.push(data_line(&[
            b"EXIT_REASON",
            &[exit_code],
            &reason.len().to_le_bytes(),
            reason.as_bytes(),
        ]));
        logs.push(data_line(&[b"SLOT", &SLOT_NUMBER.to_le_bytes()]));
        logs.push(data_line(&[b"TIMESTAMP", &1_000i64.to_le_bytes()]));
        let mut gas_value = [0u8; 32];
        gas_value[24..].copy_from_slice(&gas.to_be_bytes());
        logs.push(data_line(&[b"GAS_VALUE", &gas_value]));
        logs.push(data_line(&[b"GAS_PRICE", &[0u8; 32]]));
        logs.push(format!(
            "Program {program} consumed 1000 of 200000 compute units"
        ));
        logs.push(format!("Program {program} success"));
        logs
    }

    /// `DoTxUnsigned` instruction data (tag + bare unsigned EIP-1559 RLP) for chain 1001.
    fn do_tx_unsigned_data(nonce: u64) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::DoTxUnsigned as u8];
        data.extend_from_slice(&build_unsigned_rlp(
            1001,
            nonce,
            0,
            0,
            1_500_000,
            [0xab_u8; 20],
            0,
            &[],
        ));
        data
    }

    /// The result of every Rome instruction the parser registered for the slot,
    /// keyed by the instruction's position in its Solana tx.
    fn results_by_instruction(parsed: ParsedTxs) -> std::collections::BTreeMap<usize, TxResult> {
        let mut out = std::collections::BTreeMap::new();
        for steps in parsed.values() {
            for step in steps.values() {
                if let ParsedTxStep::SmallTx {
                    instr_idx,
                    tx_result: Some(result),
                    ..
                } = step
                {
                    out.insert(*instr_idx, result.clone());
                }
            }
        }
        out
    }

    /// Run one Solana tx through `SolanaBlockParser::parse_block_transactions`.
    /// `accounts[0]` is the fee payer; each instruction is (index of its program in
    /// `accounts`, data).
    fn parse_instruction_results(
        chain_id: u64,
        program_id: &Pubkey,
        accounts: Vec<Pubkey>,
        instructions: Vec<(u8, Vec<u8>)>,
        logs: Vec<String>,
        per_instruction: bool,
    ) -> std::collections::BTreeMap<usize, TxResult> {
        parse_instruction_results_with(
            chain_id,
            program_id,
            accounts,
            instructions,
            logs,
            per_instruction,
            false,
            false,
        )
    }

    /// `parse_instruction_results` with `index_cpi_rome_calls` and `rome_program_logs_only`
    /// as given.
    #[allow(clippy::too_many_arguments)]
    fn parse_instruction_results_with(
        chain_id: u64,
        program_id: &Pubkey,
        accounts: Vec<Pubkey>,
        instructions: Vec<(u8, Vec<u8>)>,
        logs: Vec<String>,
        per_instruction: bool,
        index_cpi: bool,
        logs_only: bool,
    ) -> std::collections::BTreeMap<usize, TxResult> {
        parse_instruction_results_full(
            chain_id,
            program_id,
            accounts,
            instructions,
            logs,
            per_instruction,
            index_cpi,
            logs_only,
            false,
        )
    }

    /// `parse_instruction_results_with` with `reject_truncated_logs` as given.
    #[allow(clippy::too_many_arguments)]
    fn parse_instruction_results_full(
        chain_id: u64,
        program_id: &Pubkey,
        accounts: Vec<Pubkey>,
        instructions: Vec<(u8, Vec<u8>)>,
        logs: Vec<String>,
        per_instruction: bool,
        index_cpi: bool,
        logs_only: bool,
        reject_truncated: bool,
    ) -> std::collections::BTreeMap<usize, TxResult> {
        let message = solana_sdk::message::Message {
            header: solana_sdk::message::MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: accounts,
            recent_blockhash: solana_sdk::hash::Hash::default(),
            instructions: instructions
                .into_iter()
                .map(|(program_id_index, data)| CompiledInstruction {
                    program_id_index,
                    accounts: vec![],
                    data,
                })
                .collect(),
        };
        let vt = solana_sdk::transaction::VersionedTransaction {
            signatures: vec![SolSignature::default()],
            message: solana_sdk::message::VersionedMessage::Legacy(message),
        };
        let tx = EncodedTransactionWithStatusMeta {
            transaction: EncodedTransaction::Binary(
                bs58::encode(bincode::serialize(&vt).unwrap()).into_string(),
                TransactionBinaryEncoding::Base58,
            ),
            meta: Some(UiTransactionStatusMeta {
                log_messages: OptionSerializer::Some(logs),
                ..empty_meta()
            }),
            version: None,
        };

        let mut tx_parser = CaptureTxParser::default();
        SolanaBlockParser::new(chain_id, &mut tx_parser, SLOT_NUMBER, None)
            .with_per_instruction_tx_result(per_instruction)
            .with_index_cpi_rome_calls(index_cpi)
            .with_rome_program_logs_only(logs_only)
            .with_reject_truncated_logs(reject_truncated)
            .parse_block_transactions(SLOT_NUMBER, &[tx], program_id)
            .expect("block parses");
        results_by_instruction(tx_parser.registered.expect("the slot was registered"))
    }

    /// Two `DoTxUnsigned` on the Rome program: accounts are [payer, Rome program].
    fn two_do_tx_unsigned(
        logs: Vec<String>,
        program_id: &Pubkey,
        per_instruction: bool,
    ) -> std::collections::BTreeMap<usize, TxResult> {
        parse_instruction_results(
            1001,
            program_id,
            vec![Pubkey::new_unique(), *program_id],
            vec![(1, do_tx_unsigned_data(1)), (1, do_tx_unsigned_data(2))],
            logs,
            per_instruction,
        )
    }

    /// The first instruction logs 2 events, the second none, with another exit
    /// reason and gas value: each EVM tx gets only its own instruction's result.
    #[test]
    fn per_instruction_each_tx_gets_its_own_events_gas_and_exit_reason() {
        let program = Pubkey::new_unique();
        let mut logs = rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111);
        logs.extend(rome_logs(&program, &[], 2, "Revert", 222));

        let results = two_do_tx_unsigned(logs, &program, true);

        assert_eq!(results.len(), 2);
        let (first, second) = (&results[&0], &results[&1]);
        assert_eq!(first.logs.len(), 2);
        assert_eq!(first.logs[0].address, Address::from([0x11; 20]));
        assert_eq!(first.logs[1].address, Address::from([0x22; 20]));
        assert_eq!(first.gas_report.gas_value, U256::from(111));
        assert_eq!(first.exit_reason.code, 0);
        assert_eq!(first.exit_reason.reason, "Succeed(Returned)");
        assert!(second.logs.is_empty(), "the second call emitted no events");
        assert_eq!(second.gas_report.gas_value, U256::from(222));
        assert_eq!(second.exit_reason.code, 2);
        assert_eq!(second.exit_reason.reason, "Revert");
    }

    /// Events in both instructions: each keeps its own and no other.
    #[test]
    fn per_instruction_events_in_both_stay_apart() {
        let program = Pubkey::new_unique();
        let mut logs = rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111);
        logs.extend(rome_logs(&program, &[0x33], 0, "Succeed(Returned)", 222));

        let results = two_do_tx_unsigned(logs, &program, true);

        let addresses = |instr: usize| -> Vec<Address> {
            results[&instr].logs.iter().map(|log| log.address).collect()
        };
        assert_eq!(
            addresses(0),
            vec![Address::from([0x11; 20]), Address::from([0x22; 20])]
        );
        assert_eq!(addresses(1), vec![Address::from([0x33; 20])]);
    }

    /// With the setting off the result is what it always was: every instruction gets
    /// every event of the Solana tx and the last instruction's exit reason and gas.
    #[test]
    fn per_instruction_off_keeps_the_whole_tx_result() {
        let program = Pubkey::new_unique();
        let mut logs = rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111);
        logs.extend(rome_logs(&program, &[], 2, "Revert", 222));

        let results = two_do_tx_unsigned(logs, &program, false);

        assert_eq!(results.len(), 2);
        for result in results.values() {
            assert_eq!(result.logs.len(), 2);
            assert_eq!(result.gas_report.gas_value, U256::from(222));
            assert_eq!(result.exit_reason.code, 2);
            assert_eq!(result.exit_reason.reason, "Revert");
        }
    }

    /// One Rome instruction beside non-Rome ones has nothing to split: on or off, the
    /// same result.
    #[test]
    fn per_instruction_single_rome_instruction_is_unchanged() {
        let program = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let mut logs = vec![format!("Program {other} invoke [1]")];
        logs.push(format!("Program {other} success"));
        logs.extend(rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111));
        let run = |per_instruction: bool| {
            parse_instruction_results(
                1001,
                &program,
                vec![Pubkey::new_unique(), program, other],
                vec![(2, vec![0u8]), (1, do_tx_unsigned_data(1))],
                logs.clone(),
                per_instruction,
            )
        };

        assert_eq!(run(true), run(false));
        assert_eq!(run(true)[&1].logs.len(), 1);
    }

    /// An Ed25519 verifier before a `DoTx` leaves no `invoke [1]` line, yet the two
    /// Rome instructions after it still line up with their own logs.
    #[test]
    fn per_instruction_skips_the_ed25519_precompile() {
        let program = Pubkey::new_unique();
        let bare = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut typed = vec![0x02];
        typed.extend_from_slice(&bare);
        let hash = H256::from(solana_sdk::keccak::hash(&typed).to_bytes());
        let verifier = verifier_over(&envelope_for(&hash), &Pubkey::new_unique());
        let mut do_tx = vec![crate::instruction::Instruction::DoTx as u8, 0u8];
        do_tx.extend_from_slice(&0u64.to_le_bytes());
        do_tx.extend_from_slice(&typed);

        let mut logs = rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111);
        logs.extend(rome_logs(&program, &[], 2, "Revert", 222));
        let run = |per_instruction: bool| {
            parse_instruction_results(
                1001,
                &program,
                vec![
                    Pubkey::new_unique(),
                    program,
                    solana_sdk::ed25519_program::id(),
                ],
                vec![
                    (2, verifier.clone()),
                    (1, do_tx.clone()),
                    (1, do_tx_unsigned_data(1)),
                ],
                logs.clone(),
                per_instruction,
            )
        };

        let results = run(true);
        assert_eq!(results.keys().copied().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(results[&1].logs.len(), 1);
        assert_eq!(results[&1].gas_report.gas_value, U256::from(111));
        assert_eq!(results[&1].exit_reason.code, 0);
        assert!(results[&2].logs.is_empty());
        assert_eq!(results[&2].gas_report.gas_value, U256::from(222));
        assert_eq!(results[&2].exit_reason.code, 2);

        // Off: the whole log, for both.
        let whole = run(false);
        assert_eq!(whole[&1].logs.len(), 1);
        assert_eq!(whole[&2].logs.len(), 1);
    }

    /// A log the runtime truncated does not line up with the instructions: the parse
    /// falls back to the whole log, and says so.
    #[test]
    fn per_instruction_falls_back_on_a_truncated_log() {
        let program = Pubkey::new_unique();
        // The log ends inside the first instruction; the second never appears.
        let mut logs = rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111);
        logs.truncate(logs.len() - 2);
        logs.push("Log truncated".to_string());

        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::level_filters::LevelFilter::WARN)
            .with_ansi(false)
            .finish();
        let (on, off) = tracing::subscriber::with_default(subscriber, || {
            (
                two_do_tx_unsigned(logs.clone(), &program, true),
                two_do_tx_unsigned(logs.clone(), &program, false),
            )
        });

        assert_eq!(on, off, "the fallback is today's whole-log result");
        assert_eq!(on[&0].logs.len(), 2);
        assert_eq!(on[&1].logs.len(), 2);
        let warned = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(
            warned.contains("did not line up"),
            "the fallback must warn; got: {warned}"
        );
    }

    #[test]
    fn instruction_log_ranges_walks_invokes_and_skips_precompiles() {
        let a = "AAAA".to_string();
        let b = "BBBB".to_string();
        let ed = "Ed25519SigVerify111111111111111111111111111".to_string();
        let logs: Vec<String> = [
            "Program AAAA invoke [1]",
            "Program log: x",
            "Program CCCC invoke [2]",
            "Program CCCC success",
            "Program AAAA success",
            "Program BBBB invoke [1]",
            "Program BBBB success",
        ]
        .iter()
        .map(|line| line.to_string())
        .collect();

        let ranges = instruction_log_ranges(&[ed, a.clone(), b.clone()], &logs).unwrap();
        assert_eq!(ranges, vec![None, Some(0..5), Some(5..7)]);

        // The id on the line must be the instruction's program.
        assert_eq!(instruction_log_ranges(&[b.clone(), a.clone()], &logs), None);
        // More `invoke [1]` lines than instructions.
        assert_eq!(instruction_log_ranges(&[a.clone()], &logs), None);
        // Fewer `invoke [1]` lines than instructions.
        assert_eq!(
            instruction_log_ranges(&[a.clone(), b.clone(), a.clone()], &logs),
            None
        );
        // A truncated log.
        let mut truncated = logs.clone();
        truncated.push("Log truncated".to_string());
        assert_eq!(instruction_log_ranges(&[a, b], &truncated), None);
    }

    /// Hadrian devnet tx 5A1kbYAJ... (slot 521060446): ActivateAta at instruction 4,
    /// DoTxUnsigned at 6 (4 EVENT_LOG) and 7 (none). Real instructions and logs.
    #[test]
    fn per_instruction_real_hadrian_tx_two_do_tx_unsigned() {
        #[derive(Deserialize)]
        struct RealIx {
            program_id: String,
            data_b58: String,
        }
        #[derive(Deserialize)]
        struct RealTx {
            fee_payer: String,
            instructions: Vec<RealIx>,
            log_messages: Vec<String>,
        }
        let real: RealTx = serde_json::from_str(include_str!(
            "testdata/solana_tx_5A1kbYAJ_slot_521060446.json"
        ))
        .expect("fixture parses");

        assert_eq!(real.instructions.len(), 9);
        assert_eq!(
            real.log_messages
                .iter()
                .filter(|line| line.ends_with(" invoke [1]"))
                .count(),
            9,
            "one top-level invoke line per instruction"
        );

        let mut accounts: Vec<Pubkey> = vec![real.fee_payer.parse().unwrap()];
        let mut instructions = Vec::new();
        for ix in &real.instructions {
            let program: Pubkey = ix.program_id.parse().unwrap();
            let position = accounts.iter().position(|key| *key == program);
            let index = match position {
                Some(index) => index,
                None => {
                    accounts.push(program);
                    accounts.len() - 1
                }
            };
            instructions.push((
                index as u8,
                bs58::decode(&ix.data_b58).into_vec().expect("base58 data"),
            ));
        }
        let rome: Pubkey = real.instructions[6].program_id.parse().unwrap();
        let run = |per_instruction: bool| {
            parse_instruction_results(
                200010,
                &rome,
                accounts.clone(),
                instructions.clone(),
                real.log_messages.clone(),
                per_instruction,
            )
        };

        let results = run(true);
        assert_eq!(results.keys().copied().collect::<Vec<_>>(), vec![6, 7]);
        assert_eq!(results[&6].logs.len(), 4);
        assert_eq!(results[&6].exit_reason.reason, "Succeed(Returned)");
        assert_eq!(results[&6].exit_reason.return_value.len(), 64);
        assert_eq!(results[&7].logs.len(), 0);
        assert_eq!(results[&7].exit_reason.reason, "Succeed(Returned)");
        assert!(results[&7].exit_reason.return_value.is_empty());

        // Off: instruction 7 shows the 4 logs and
        // the last exit reason, return data included.
        let whole = run(false);
        assert_eq!(whole[&6].logs.len(), 4);
        assert_eq!(whole[&7].logs.len(), 4);
        assert!(whole[&6].exit_reason.return_value.is_empty());
    }

    // ---- Rome calls issued by CPI (`index_cpi_rome_calls`) ----
    //
    // The CPI log shape here is built from the runtime's documented format: a nested
    // call logs `Program <id> invoke [N]` at its stack height N (a top-level instruction
    // is 1), its own `Program log:` / `Program data:` lines, and `Program <id> success`
    // at the same depth, all inside the caller's invoke/success pair. The Rome lines
    // themselves are the real ones (see the Hadrian fixture above). The logs built here are
    // synthetic; the real CPI transactions are tested further down.

    use crate::indexer::parsers::default_tx_parser::DefaultTxParser;
    use solana_transaction_status::UiInnerInstructions;

    const CPI_CHAIN: u64 = 1001;

    fn open(program: &Pubkey, depth: u32) -> String {
        format!("Program {program} invoke [{depth}]")
    }

    fn close(program: &Pubkey) -> String {
        format!("Program {program} success")
    }

    /// The logs of one successful Rome call at stack height `depth`.
    fn rome_logs_at(
        program: &Pubkey,
        depth: u32,
        events: &[u8],
        exit_code: u8,
        reason: &str,
        gas: u64,
    ) -> Vec<String> {
        let mut logs = rome_logs(program, events, exit_code, reason, gas);
        logs[0] = open(program, depth);
        logs
    }

    /// The Rome balance PDA of the sender a Solana key derives to on `chain`.
    fn balance_pda_of(program: &Pubkey, chain: u64, key: &Pubkey) -> Pubkey {
        let sender = rome_evm::H160::from_slice(derive_synthetic_sender(key).as_bytes());
        Pda::new_(program, chain).balance_key(&sender).0
    }

    /// A tx with a caller program: payer (signer), a funded PDA the caller signs for by
    /// `invoke_signed` (writable, no tx signature, a real PDA: off the ed25519 curve), the
    /// PDA's and the payer's Rome balance accounts, a wallet key that did not sign the tx
    /// (`unsigned_wallet`: writable, on the curve) with its Rome balance account, and the caller,
    /// token, Rome and Ed25519 programs.
    struct CpiFixture {
        program: Pubkey,
        payer: Pubkey,
        pda: Pubkey,
        pda_balance: Pubkey,
        payer_balance: Pubkey,
        unsigned_wallet: Pubkey,
        unsigned_wallet_balance: Pubkey,
        caller: Pubkey,
        token: Pubkey,
        other: Pubkey,
    }

    // Indices of the fixture's accounts.
    const PAYER: u8 = 0;
    const PDA: u8 = 1;
    const PDA_BALANCE: u8 = 2;
    const PAYER_BALANCE: u8 = 3;
    const UNSIGNED_WALLET: u8 = 4;
    const UNSIGNED_WALLET_BALANCE: u8 = 5;
    const CALLER: u8 = 6;
    const TOKEN: u8 = 7;
    const ROME: u8 = 8;
    const OTHER: u8 = 9;
    const ED25519: u8 = 10;

    impl CpiFixture {
        fn new() -> Self {
            let program = Pubkey::new_unique();
            let payer = Pubkey::new_unique();
            let caller = Pubkey::new_unique();
            // A real PDA of the caller (off the curve), as a program signs for by
            // `invoke_signed`; a random key would be on the curve half of the time.
            let pda = Pubkey::find_program_address(&[b"cpi-signer"], &caller).0;
            // A wallet key: a real ed25519 public key, so on the curve.
            let unsigned_wallet =
                Pubkey::from(ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes());
            assert!(!pda.is_on_curve() && unsigned_wallet.is_on_curve());
            Self {
                pda_balance: balance_pda_of(&program, CPI_CHAIN, &pda),
                payer_balance: balance_pda_of(&program, CPI_CHAIN, &payer),
                unsigned_wallet_balance: balance_pda_of(&program, CPI_CHAIN, &unsigned_wallet),
                program,
                payer,
                pda,
                unsigned_wallet,
                caller,
                token: Pubkey::new_unique(),
                other: Pubkey::new_unique(),
            }
        }

        fn accounts(&self) -> Vec<Pubkey> {
            vec![
                self.payer,
                self.pda,
                self.pda_balance,
                self.payer_balance,
                self.unsigned_wallet,
                self.unsigned_wallet_balance,
                self.caller,
                self.token,
                self.program,
                self.other,
                ed25519_program::id(),
            ]
        }
    }

    fn top_ix(program_id_index: u8, data: Vec<u8>) -> CompiledInstruction {
        CompiledInstruction {
            program_id_index,
            accounts: vec![],
            data,
        }
    }

    fn inner_ix(
        program_id_index: u8,
        accounts: Vec<u8>,
        data: Vec<u8>,
        stack_height: Option<u32>,
    ) -> UiInstruction {
        UiInstruction::Compiled(UiCompiledInstruction {
            program_id_index,
            accounts,
            data: bs58::encode(data).into_string(),
            stack_height,
        })
    }

    /// A CPI'd `DoTxUnsigned` of the fixture's PDA at `depth`.
    fn rome_call(nonce: u64, depth: u32) -> UiInstruction {
        inner_ix(
            ROME,
            vec![PDA, PDA_BALANCE],
            do_tx_unsigned_data(nonce),
            Some(depth),
        )
    }

    fn cpi_sig() -> SolSignature {
        SolSignature::from([7u8; 64])
    }

    /// The encoded Solana tx of the fixture: `instructions`, the inner-instruction groups
    /// `inner` (top-level index, instructions) and the log lines.
    fn build_cpi_tx(
        fx: &CpiFixture,
        signature: SolSignature,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
    ) -> EncodedTransactionWithStatusMeta {
        build_cpi_tx_with(signature, fx.accounts(), None, instructions, inner, logs)
    }

    /// `build_cpi_tx` with the static account keys given, and, when `loaded` is `Some`
    /// (writable, read-only), a v0 tx that loads those addresses from a lookup table: their
    /// indices follow the static keys, the writable ones first.
    fn build_cpi_tx_with(
        signature: SolSignature,
        keys: Vec<Pubkey>,
        loaded: Option<(Vec<Pubkey>, Vec<Pubkey>)>,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
    ) -> EncodedTransactionWithStatusMeta {
        let header = solana_sdk::message::MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            // caller, token, program, other, ed25519
            num_readonly_unsigned_accounts: 5,
        };
        let message = match &loaded {
            None => solana_sdk::message::VersionedMessage::Legacy(solana_sdk::message::Message {
                header,
                account_keys: keys,
                recent_blockhash: solana_sdk::hash::Hash::default(),
                instructions,
            }),
            Some((writable, readonly)) => solana_sdk::message::VersionedMessage::V0(
                solana_sdk::message::v0::Message {
                    header,
                    account_keys: keys,
                    recent_blockhash: solana_sdk::hash::Hash::default(),
                    instructions,
                    address_table_lookups: vec![
                        solana_sdk::message::v0::MessageAddressTableLookup {
                            account_key: Pubkey::new_unique(),
                            writable_indexes: (0..writable.len() as u8).collect(),
                            readonly_indexes: (0..readonly.len() as u8).collect(),
                        },
                    ],
                },
            ),
        };
        let vt = solana_sdk::transaction::VersionedTransaction {
            signatures: vec![signature],
            message,
        };
        EncodedTransactionWithStatusMeta {
            // Base64, as the indexer requests it (`indexer_tx_config`): Base58 decoding would
            // dominate the parse-time report and hide the parser's own cost.
            transaction: EncodedTransaction::Binary(
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    bincode::serialize(&vt).unwrap(),
                ),
                TransactionBinaryEncoding::Base64,
            ),
            meta: Some(UiTransactionStatusMeta {
                log_messages: OptionSerializer::Some(logs),
                inner_instructions: match inner {
                    Some(groups) => OptionSerializer::Some(
                        groups
                            .into_iter()
                            .map(|(index, instructions)| UiInnerInstructions {
                                index,
                                instructions,
                            })
                            .collect(),
                    ),
                    None => OptionSerializer::None,
                },
                loaded_addresses: match loaded {
                    Some((writable, readonly)) => {
                        OptionSerializer::Some(solana_transaction_status::UiLoadedAddresses {
                            writable: writable.iter().map(|key| key.to_string()).collect(),
                            readonly: readonly.iter().map(|key| key.to_string()).collect(),
                        })
                    }
                    None => OptionSerializer::None,
                },
                ..empty_meta()
            }),
            version: None,
        }
    }

    /// Parse a block of Solana txs with `SolanaBlockParser` into a fresh `DefaultTxParser`.
    fn parse_cpi_block(
        fx: &CpiFixture,
        txs: &[EncodedTransactionWithStatusMeta],
        per_instruction: bool,
        index_cpi: bool,
    ) -> DefaultTxParser {
        parse_cpi_block_with(fx, txs, per_instruction, index_cpi, false)
    }

    /// `parse_cpi_block` with `rome_program_logs_only` as given.
    fn parse_cpi_block_with(
        fx: &CpiFixture,
        txs: &[EncodedTransactionWithStatusMeta],
        per_instruction: bool,
        index_cpi: bool,
        logs_only: bool,
    ) -> DefaultTxParser {
        parse_cpi_block_full(fx, txs, per_instruction, index_cpi, logs_only, false)
    }

    /// `parse_cpi_block_with` with `reject_truncated_logs` as given.
    fn parse_cpi_block_full(
        fx: &CpiFixture,
        txs: &[EncodedTransactionWithStatusMeta],
        per_instruction: bool,
        index_cpi: bool,
        logs_only: bool,
        reject_truncated: bool,
    ) -> DefaultTxParser {
        let mut tx_parser = DefaultTxParser::new();
        SolanaBlockParser::new(CPI_CHAIN, &mut tx_parser, SLOT_NUMBER, None)
            .with_per_instruction_tx_result(per_instruction)
            .with_index_cpi_rome_calls(index_cpi)
            .with_rome_program_logs_only(logs_only)
            .with_reject_truncated_logs(reject_truncated)
            .parse_block_transactions(SLOT_NUMBER, txs, &fx.program)
            .expect("block parses");
        tx_parser
    }

    /// Parse one Solana tx with `SolanaBlockParser` into a `DefaultTxParser` and give back
    /// the slot's EVM txs in block order.
    fn run_cpi_tx(
        fx: &CpiFixture,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
        per_instruction: bool,
        index_cpi: bool,
    ) -> Vec<FinalizedTx> {
        run_cpi_tx_with(fx, instructions, inner, logs, per_instruction, index_cpi, false)
    }

    /// `run_cpi_tx` with `rome_program_logs_only` as given.
    fn run_cpi_tx_with(
        fx: &CpiFixture,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
        per_instruction: bool,
        index_cpi: bool,
        logs_only: bool,
    ) -> Vec<FinalizedTx> {
        let tx = build_cpi_tx(fx, cpi_sig(), instructions, inner, logs);
        parse_cpi_block_with(fx, &[tx], per_instruction, index_cpi, logs_only)
            .finalize_slot(SLOT_NUMBER)
            .expect("slot finalizes")
    }

    fn event_addresses(tx: &FinalizedTx) -> Vec<Address> {
        tx.tx_result.logs.iter().map(|log| log.address).collect()
    }

    fn warnings_of<R>(run: impl FnOnce() -> R) -> (R, String) {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::level_filters::LevelFilter::WARN)
            .with_ansi(false)
            .finish();
        let result = tracing::subscriber::with_default(subscriber, run);
        let warned = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        (result, warned)
    }

    /// One CPI'd `DoTxUnsigned`, under a caller that also makes another CPI first: the
    /// sender is the PDA's Rome address (not the fee payer), the logs are the call's own
    /// (not an event the caller itself logged), the hash is the CPI one.
    #[test]
    fn cpi_do_tx_unsigned_takes_the_pda_as_sender_and_its_own_logs() {
        let fx = CpiFixture::new();
        let mut logs = vec![
            open(&fx.caller, 1),
            "Program log: caller".to_string(),
            // An event line of the caller's own: not the Rome call's.
            data_line(&[b"EVENT_LOG", &[0xEE; 20], &[1u8], &[0xEE; 32], &[0xEE; 8]]),
            open(&fx.token, 2),
            close(&fx.token),
        ];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
        logs.push(close(&fx.caller));

        let txs = run_cpi_tx(
            &fx,
            vec![top_ix(CALLER, vec![0u8])],
            Some(vec![(
                0,
                vec![
                    inner_ix(TOKEN, vec![], vec![3u8], Some(2)),
                    rome_call(1, 2),
                ],
            )]),
            logs,
            true,
            true,
        );

        assert_eq!(txs.len(), 1);
        let tx = &txs[0];
        assert_eq!(tx.tx.from, derive_synthetic_sender(&fx.pda));
        assert_ne!(tx.tx.from, derive_synthetic_sender(&fx.payer));
        assert_eq!(tx.solana_signer, Some(fx.pda));
        assert_eq!(tx.origination, Origination::SolanaUnsigned);
        assert_eq!(tx.tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, 1));
        assert_ne!(tx.tx.hash, unsigned_tx_hash(&cpi_sig(), 0));
        assert_eq!(event_addresses(tx), vec![Address::from([0x11; 20])]);
        assert_eq!(tx.tx_result.gas_report.gas_value, U256::from(111));
        assert_eq!(tx.tx_result.exit_reason.reason, "Succeed(Returned)");
        assert_eq!(tx.sol_txs, vec![(SLOT_NUMBER, cpi_sig())]);
        assert_eq!(tx.legs[0].instr_idx as usize, cpi_instr_idx(0, 1).unwrap());
    }

    /// Several CPI'd calls in one Solana tx: each is indexed, in call order, with its own
    /// events, and each has its own hash.
    #[test]
    fn several_cpi_calls_in_one_tx_are_each_indexed_in_order() {
        let fx = CpiFixture::new();
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
        logs.extend(rome_logs_at(&fx.program, 2, &[0x22, 0x23], 2, "Revert", 222));
        logs.extend(rome_logs_at(&fx.program, 2, &[], 0, "Succeed(Returned)", 333));
        logs.push(close(&fx.caller));

        let txs = run_cpi_tx(
            &fx,
            vec![top_ix(CALLER, vec![0u8])],
            Some(vec![(
                0,
                vec![rome_call(1, 2), rome_call(2, 2), rome_call(3, 2)],
            )]),
            logs,
            true,
            true,
        );

        assert_eq!(txs.len(), 3);
        assert_eq!(event_addresses(&txs[0]), vec![Address::from([0x11; 20])]);
        assert_eq!(
            event_addresses(&txs[1]),
            vec![Address::from([0x22; 20]), Address::from([0x23; 20])]
        );
        assert!(event_addresses(&txs[2]).is_empty());
        assert_eq!(txs[0].tx_result.gas_report.gas_value, U256::from(111));
        assert_eq!(txs[1].tx_result.gas_report.gas_value, U256::from(222));
        assert_eq!(txs[1].tx_result.exit_reason.code, 2);
        assert_eq!(txs[2].tx_result.gas_report.gas_value, U256::from(333));
        for (position, tx) in txs.iter().enumerate() {
            assert_eq!(tx.tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, position as u16));
            assert_eq!(tx.tx.from, derive_synthetic_sender(&fx.pda));
            assert_eq!(tx.tx.nonce.as_u64(), position as u64 + 1);
        }
    }

    /// Top-level Rome calls around a CPI'd one: block order is execution order, every call
    /// keeps its own logs (the top-level ones too, though the tx has a CPI'd call), and the
    /// top-level ones keep the fee payer as sender and today's hash.
    #[test]
    fn top_level_and_cpi_calls_mix_in_execution_order() {
        let fx = CpiFixture::new();
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        logs.extend(rome_logs_at(&fx.program, 2, &[0xB1], 0, "Succeed(Returned)", 20));
        logs.push(close(&fx.caller));
        logs.extend(rome_logs(&fx.program, &[0xC1, 0xC2], 0, "Succeed(Returned)", 30));

        let txs = run_cpi_tx(
            &fx,
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
                top_ix(ROME, do_tx_unsigned_data(3)),
            ],
            Some(vec![(1, vec![rome_call(2, 2)])]),
            logs,
            true,
            true,
        );

        assert_eq!(txs.len(), 3);
        assert_eq!(
            txs.iter().map(|tx| tx.tx.nonce.as_u64()).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(event_addresses(&txs[0]), vec![Address::from([0xA1; 20])]);
        assert_eq!(event_addresses(&txs[1]), vec![Address::from([0xB1; 20])]);
        assert_eq!(
            event_addresses(&txs[2]),
            vec![Address::from([0xC1; 20]), Address::from([0xC2; 20])]
        );
        assert_eq!(tx_hashes(&txs), vec![
            unsigned_tx_hash(&cpi_sig(), 0),
            cpi_unsigned_tx_hash(&cpi_sig(), 1, 0),
            unsigned_tx_hash(&cpi_sig(), 2),
        ]);
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&fx.payer));
        assert_eq!(txs[1].tx.from, derive_synthetic_sender(&fx.pda));
        assert_eq!(txs[2].tx.from, derive_synthetic_sender(&fx.payer));
        // Logs of the whole block: top-level and CPI'd calls do not share an event.
        let block = BlockParseResult::create_eth_blocks(
            &H256::zero(),
            Some(0),
            &mut txs.clone(),
            BlockParseMode::SingleState,
        );
        assert_eq!(block[0].transactions, tx_hashes(&txs));
    }

    /// Every EVM tx of one Solana tx (top-level calls of a pack and CPI'd calls alike)
    /// carries a leg with that Solana tx's slot and signature, each at its own instruction
    /// ordinal. So `evm_tx_sol_tx` holds several rows per `(slot, signature)` when the
    /// `one_leg_per_evm_tx` storage setting is on.
    #[test]
    fn evm_txs_of_one_solana_tx_share_its_slot_and_signature_in_their_legs() {
        let fx = CpiFixture::new();
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        logs.extend(rome_logs_at(&fx.program, 2, &[0xB1], 0, "Succeed(Returned)", 20));
        logs.extend(rome_logs_at(&fx.program, 2, &[0xB2], 0, "Succeed(Returned)", 21));
        logs.push(close(&fx.caller));
        logs.extend(rome_logs(&fx.program, &[0xC1], 0, "Succeed(Returned)", 30));

        let txs = run_cpi_tx(
            &fx,
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
                top_ix(ROME, do_tx_unsigned_data(3)),
            ],
            Some(vec![(1, vec![rome_call(2, 2), rome_call(4, 2)])]),
            logs,
            true,
            true,
        );

        assert_eq!(txs.len(), 4);
        let mut instr_idxs = Vec::new();
        for tx in &txs {
            assert_eq!(tx.legs.len(), 1);
            assert_eq!((tx.legs[0].slot, tx.legs[0].signature), (SLOT_NUMBER, cpi_sig()));
            instr_idxs.push(tx.legs[0].instr_idx);
        }
        instr_idxs.sort_unstable();
        instr_idxs.dedup();
        assert_eq!(instr_idxs.len(), 4, "each EVM tx has its own instruction ordinal");
        assert_eq!(
            tx_hashes(&txs).iter().collect::<std::collections::HashSet<_>>().len(),
            4,
            "four distinct EVM txs"
        );
    }

    fn tx_hashes(txs: &[FinalizedTx]) -> Vec<H256> {
        txs.iter().map(|tx| tx.tx.hash).collect()
    }

    /// Nested deeper than two: the call at stack height 4 (caller -> B -> C -> Rome) and
    /// one at height 2 after it, each with its own lines.
    #[test]
    fn cpi_calls_nested_deeper_than_two_are_indexed() {
        let fx = CpiFixture::new();
        let mut logs = vec![
            open(&fx.caller, 1),
            open(&fx.token, 2),
            open(&fx.other, 3),
        ];
        logs.extend(rome_logs_at(&fx.program, 4, &[0x41], 0, "Succeed(Returned)", 41));
        logs.push(close(&fx.other));
        logs.push(close(&fx.token));
        logs.extend(rome_logs_at(&fx.program, 2, &[0x21], 0, "Succeed(Returned)", 21));
        logs.push(close(&fx.caller));

        let txs = run_cpi_tx(
            &fx,
            vec![top_ix(CALLER, vec![0u8])],
            Some(vec![(
                0,
                vec![
                    inner_ix(TOKEN, vec![], vec![0], Some(2)),
                    inner_ix(OTHER, vec![], vec![0], Some(3)),
                    rome_call(1, 4),
                    rome_call(2, 2),
                ],
            )]),
            logs,
            true,
            true,
        );

        assert_eq!(txs.len(), 2);
        assert_eq!(event_addresses(&txs[0]), vec![Address::from([0x41; 20])]);
        assert_eq!(txs[0].tx_result.gas_report.gas_value, U256::from(41));
        assert_eq!(txs[0].tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, 2));
        assert_eq!(event_addresses(&txs[1]), vec![Address::from([0x21; 20])]);
        assert_eq!(txs[1].tx_result.gas_report.gas_value, U256::from(21));
        assert_eq!(txs[1].tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, 3));
    }

    /// A log that does not line up with the instructions - a stack height missing, an
    /// instruction the log never shows, an unclosed invoke - indexes no CPI'd call, says so
    /// (at error level), and leaves the top-level result as it is without the setting.
    #[test]
    fn cpi_walk_that_does_not_line_up_indexes_no_cpi_call() {
        let fx = CpiFixture::new();
        let top_logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        let instructions = || {
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
            ]
        };
        let good_tail = {
            let mut tail = vec![open(&fx.caller, 1)];
            tail.extend(rome_logs_at(&fx.program, 2, &[0xB1], 0, "Succeed(Returned)", 20));
            tail.push(close(&fx.caller));
            tail
        };

        let cases: Vec<(&str, Vec<String>, Vec<UiInstruction>)> = vec![
            (
                "no stack height",
                [top_logs.clone(), good_tail.clone()].concat(),
                vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], do_tx_unsigned_data(2), None)],
            ),
            (
                "an inner instruction the log does not show",
                [top_logs.clone(), good_tail.clone()].concat(),
                vec![rome_call(2, 2), rome_call(3, 2)],
            ),
            (
                "another depth than the log",
                [top_logs.clone(), good_tail.clone()].concat(),
                vec![rome_call(2, 3)],
            ),
            (
                "an unclosed invoke",
                {
                    let mut logs = top_logs.clone();
                    logs.extend(good_tail.clone());
                    logs.pop(); // the caller's success
                    logs
                },
                vec![rome_call(2, 2)],
            ),
        ];

        for (name, logs, inner) in cases {
            let (on, warned) = warnings_of(|| {
                run_cpi_tx(&fx, instructions(), Some(vec![(1, inner.clone())]), logs.clone(), true, true)
            });
            let without_setting = run_cpi_tx(
                &fx,
                instructions(),
                Some(vec![(1, inner.clone())]),
                logs.clone(),
                true,
                false,
            );
            assert_eq!(on, without_setting, "{name}: top-level output unchanged");
            assert_eq!(on.len(), 1, "{name}: only the top-level call");
            assert_eq!(on[0].tx.hash, unsigned_tx_hash(&cpi_sig(), 0), "{name}");
            assert!(
                warned.contains("did not line up"),
                "{name}: must warn; got: {warned}"
            );
        }
    }

    /// Setting off: the indexer's output is the same whether or not the tx carries inner
    /// instructions, with per-instruction slicing on or off; and the CPI setting without
    /// per-instruction slicing does nothing.
    #[test]
    fn cpi_setting_off_is_byte_identical_to_ignoring_inner_instructions() {
        let fx = CpiFixture::new();
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        logs.extend(rome_logs_at(&fx.program, 2, &[0xB1], 0, "Succeed(Returned)", 20));
        logs.push(close(&fx.caller));
        let instructions = || {
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
            ]
        };
        let inner = || Some(vec![(1u8, vec![rome_call(2, 2)])]);

        for (per_instruction, index_cpi) in [(false, false), (true, false), (false, true)] {
            let with_inner = run_cpi_tx(&fx, instructions(), inner(), logs.clone(), per_instruction, index_cpi);
            let without_inner =
                run_cpi_tx(&fx, instructions(), None, logs.clone(), per_instruction, index_cpi);
            assert_eq!(with_inner, without_inner, "per={per_instruction} cpi={index_cpi}");
            assert_eq!(with_inner.len(), 1);
            assert_eq!(with_inner[0].tx.hash, unsigned_tx_hash(&cpi_sig(), 0));
        }
        // Per-instruction alone: the top-level call still gets the
        // whole tx's events, the CPI'd call's included.
        let per_only = run_cpi_tx(&fx, instructions(), inner(), logs.clone(), true, false);
        assert_eq!(
            event_addresses(&per_only[0]),
            vec![Address::from([0xA1; 20]), Address::from([0xB1; 20])]
        );
        // On: the top-level call has its own events and the CPI'd call is there.
        let on = run_cpi_tx(&fx, instructions(), inner(), logs, true, true);
        assert_eq!(on.len(), 2);
        assert_eq!(event_addresses(&on[0]), vec![Address::from([0xA1; 20])]);
    }

    /// Who signed: the fee payer when the caller passes it through as the signer, the PDA
    /// when it signs; with several candidates the first account wins and it warns; with no
    /// balance account of any candidate the call is not indexed.
    #[test]
    fn cpi_signer_is_the_account_whose_sender_balance_the_call_carries() {
        let fx = CpiFixture::new();
        let run = |accounts: Vec<u8>| {
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
            logs.push(close(&fx.caller));
            warnings_of(|| {
                run_cpi_tx(
                    &fx,
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(
                        0,
                        vec![inner_ix(ROME, accounts, do_tx_unsigned_data(1), Some(2))],
                    )]),
                    logs,
                    true,
                    true,
                )
            })
        };

        // The caller passes the fee payer through as the signer.
        let (txs, _) = run(vec![PAYER, PAYER_BALANCE, CALLER]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&fx.payer));
        assert_eq!(txs[0].solana_signer, Some(fx.payer));

        // The PDA signs; unrelated accounts (read-only programs, a token program) around it.
        let (txs, warned) = run(vec![TOKEN, PDA_BALANCE, PDA, OTHER]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&fx.pda));
        assert!(!warned.contains("several accounts"), "{warned}");

        // Two candidates with balances (the tx's signer and a PDA): an unknown sender, an
        // error, whatever the account order. The call is recorded, not dropped.
        let (txs, warned) = run(vec![PDA, PDA_BALANCE, PAYER, PAYER_BALANCE]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, Address::zero());
        assert_eq!(txs[0].solana_signer, None);
        assert!(warned.contains("several accounts") && warned.contains("ERROR"), "{warned}");
        let (txs, _) = run(vec![PAYER_BALANCE, PAYER, PDA_BALANCE, PDA]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, Address::zero());
        assert_eq!(txs[0].solana_signer, None);

        // The sender's balance account is not among the call's accounts: no signer.
        let (txs, warned) = run(vec![PDA, TOKEN]);
        assert!(txs.is_empty());
        assert!(warned.contains("no signer found"), "{warned}");

        // A read-only account is never the signer, balance account or not.
        let (txs, _) = run(vec![CALLER, PAYER_BALANCE]);
        assert!(txs.is_empty());
    }

    /// A call for another chain co-hosted on the program is skipped, like a top-level one.
    #[test]
    fn cpi_call_for_a_sibling_chain_is_skipped() {
        let fx = CpiFixture::new();
        let mut sibling = vec![crate::instruction::Instruction::DoTxUnsigned as u8];
        sibling.extend_from_slice(&build_unsigned_rlp(
            2002, 1, 0, 0, 1_500_000, [0xab; 20], 0, &[],
        ));
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
        logs.push(close(&fx.caller));

        let txs = run_cpi_tx(
            &fx,
            vec![top_ix(CALLER, vec![0u8])],
            Some(vec![(
                0,
                vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], sibling, Some(2))],
            )]),
            logs,
            true,
            true,
        );
        assert!(txs.is_empty());
    }

    /// The CPI hash: the normative layout, deterministic, one per (signature, top, inner),
    /// and apart from a top-level hash of the same signature.
    #[test]
    fn cpi_unsigned_tx_hash_layout_and_separation() {
        let sig = cpi_sig();
        let mut preimage = b"rome-cpi-unsigned-tx-v1".to_vec();
        preimage.extend_from_slice(sig.as_ref());
        preimage.extend_from_slice(&[0x00, 0x03, 0x00, 0x02]);
        assert_eq!(
            cpi_unsigned_tx_hash(&sig, 3, 2),
            H256::from(solana_sdk::keccak::hash(&preimage).to_bytes())
        );
        assert_eq!(cpi_unsigned_tx_hash(&sig, 3, 2), cpi_unsigned_tx_hash(&sig, 3, 2));

        let mut seen = HashSet::new();
        for top in 0..4u16 {
            for inner in 0..4u16 {
                assert!(seen.insert(cpi_unsigned_tx_hash(&sig, top, inner)));
            }
            assert!(seen.insert(unsigned_tx_hash(&sig, top as u8)), "top-level apart");
        }
        let other_sig = SolSignature::from([8u8; 64]);
        assert!(seen.insert(cpi_unsigned_tx_hash(&other_sig, 0, 0)));
    }

    /// A top-level instruction sorts at its position, a CPI'd call right after the
    /// top-level instruction it runs under and before the next one.
    #[test]
    fn instruction_order_puts_a_cpi_call_after_its_top_level_instruction() {
        use crate::indexer::parsers::tx_parser::instr_order_key;
        let key = |instr: usize| instr_order_key(instr);
        let cpi = |top: usize, inner: usize| instr_order_key(cpi_instr_idx(top, inner).unwrap());
        assert!(key(0) < key(1) && key(1) < key(2));
        assert!(key(1) < cpi(1, 0));
        assert!(cpi(1, 0) < cpi(1, 1));
        assert!(cpi(1, 1023) < key(2));
        assert!(cpi(0, 5) < key(1));
        assert_eq!(cpi_instr_idx(256, 0), None);
        assert_eq!(cpi_instr_idx(0, 1024), None);
        // A CPI'd call never takes a top-level position.
        assert!(cpi_instr_idx(0, 0).unwrap() > 255);
    }

    #[test]
    fn nested_log_ranges_walks_every_depth_and_refuses_what_does_not_line_up() {
        let ed: Pubkey = "Ed25519SigVerify111111111111111111111111111".parse().unwrap();
        let (a, b, c) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let logs: Vec<String> = vec![
            format!("Program {a} invoke [1]"),
            format!("Program log: Program {b} invoke [9]"),
            format!("Program {c} invoke [2]"),
            format!("Program {c} success"),
            format!("Program {a} success"),
            format!("Program {b} invoke [1]"),
            format!("Program {b} success"),
        ];
        let ids = vec![ed, a, b];
        let inner = vec![vec![], vec![(c, Some(2))], vec![]];

        let walked = nested_log_ranges(&ids, &inner, &logs).unwrap();
        assert_eq!(walked.top, vec![None, Some(0..5), Some(5..7)]);
        assert_eq!(walked.inner.len(), 1);
        assert_eq!(walked.inner[&(1, 0)], 2..4);

        // A wrong depth, a missing depth, an inner instruction too many or too few.
        assert_eq!(nested_log_ranges(&ids, &[vec![], vec![(c, Some(3))], vec![]], &logs), None);
        assert_eq!(nested_log_ranges(&ids, &[vec![], vec![(c, None)], vec![]], &logs), None);
        assert_eq!(nested_log_ranges(&ids, &[vec![], vec![], vec![]], &logs), None);
        assert_eq!(
            nested_log_ranges(&ids, &[vec![], vec![(c, Some(2)), (c, Some(2))], vec![]], &logs),
            None
        );
        // A close line of another program, an unclosed invoke in a log that was not cut.
        let mut wrong_close = logs.clone();
        wrong_close[3] = format!("Program {b} success");
        assert_eq!(nested_log_ranges(&ids, &inner, &wrong_close), None);
        assert_eq!(nested_log_ranges(&ids, &inner, &logs[..4]), None);
        // A line that is not a program id where one belongs.
        let mut junk = logs.clone();
        junk[2] = "Program not-a-key invoke [2]".to_string();
        assert_eq!(nested_log_ranges(&ids, &inner, &junk), None);
    }

    /// A log the runtime cut (`Log truncated`, always the last line) shows a prefix of the
    /// execution: the calls closed before the cut keep their exact range, the ones the cut
    /// reached are absent; the top-level instructions shown have their range as in a complete
    /// log (the one open at the cut runs to the end), the ones never shown stay `None`; a log
    /// that shows something the instructions do not have still does not line up.
    #[test]
    fn nested_log_ranges_of_a_truncated_log_keep_the_calls_closed_before_the_cut() {
        let ed: Pubkey = "Ed25519SigVerify111111111111111111111111111".parse().unwrap();
        let (a, b, c) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let logs: Vec<String> = vec![
            format!("Program {a} invoke [1]"),
            format!("Program {c} invoke [2]"),
            format!("Program {c} success"),
            format!("Program {c} invoke [2]"),
            format!("Program {c} success"),
            format!("Program {a} success"),
            format!("Program {b} invoke [1]"),
            format!("Program {b} success"),
        ];
        let ids = vec![ed, a, b];
        let inner = vec![vec![], vec![(c, Some(2)), (c, Some(2))], vec![]];
        let cut = |end: usize| {
            let mut cut = logs[..end].to_vec();
            cut.push("Log truncated".to_string());
            cut
        };

        // Cut after the first call closed (the caller is still open): the first call stays.
        let walked = nested_log_ranges(&ids, &inner, &cut(3)).unwrap();
        assert_eq!(walked.top, vec![None, Some(0..4), None]);
        assert_eq!(walked.inner.len(), 1);
        assert_eq!(walked.inner[&(1, 0)], 1..3);

        // Cut inside the second call: only the first stays, the second is open at the cut.
        let walked = nested_log_ranges(&ids, &inner, &cut(4)).unwrap();
        assert_eq!(walked.inner.len(), 1);
        assert_eq!(walked.inner[&(1, 0)], 1..3);

        // Cut after both closed but before the caller's own close line.
        let walked = nested_log_ranges(&ids, &inner, &cut(5)).unwrap();
        assert_eq!(walked.inner.len(), 2);
        assert_eq!(walked.inner[&(1, 1)], 3..5);

        // Cut before the first call is shown, and cut at the very start.
        let walked = nested_log_ranges(&ids, &inner, &cut(1)).unwrap();
        assert!(walked.inner.is_empty());
        assert_eq!(walked.top, vec![None, Some(0..2), None]);
        let walked = nested_log_ranges(&ids, &inner, &cut(0)).unwrap();
        assert!(walked.inner.is_empty());
        assert_eq!(walked.top, vec![None, None, None]);

        // Cut inside the second top-level instruction: the first ends where the second begins,
        // the second runs to the end of the log.
        let walked = nested_log_ranges(&ids, &inner, &cut(7)).unwrap();
        assert_eq!(walked.top, vec![None, Some(0..6), Some(6..8)]);
        assert_eq!(walked.inner.len(), 2);

        // Cut at the end of a log that lined up completely: nothing is lost.
        let walked = nested_log_ranges(&ids, &inner, &cut(8)).unwrap();
        assert_eq!(walked.inner.len(), 2);

        // A truncated log that shows a call the instructions do not have, or another
        // program than the instructions, does not line up.
        assert_eq!(nested_log_ranges(&ids, &[vec![], vec![(c, Some(2))], vec![]], &cut(5)), None);
        assert_eq!(nested_log_ranges(&[ed, b, a], &inner, &cut(3)), None);
        // "Log truncated" that a program printed is a program message, not the cut.
        let mut printed = logs[..3].to_vec();
        printed.push("Program log: Log truncated".to_string());
        assert_eq!(nested_log_ranges(&ids, &inner, &printed), None);
    }

    /// The runtime cuts a log at its size limit and ends it with `Log truncated`. A CPI'd
    /// call whose lines were all logged before the cut is still indexed (the caller logging
    /// after the CPI returned must not hide it); a call the cut reached is not, and says so
    /// at error level. The top-level result is what it is without the setting.
    #[test]
    fn a_truncated_log_still_indexes_the_cpi_calls_logged_before_the_cut() {
        let fx = CpiFixture::new();
        let instructions = || vec![top_ix(CALLER, vec![0u8])];
        let first_call = |logs: &mut Vec<String>| {
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
        };

        // The caller logs past the limit after the call returned.
        let mut logs = vec![open(&fx.caller, 1)];
        first_call(&mut logs);
        logs.push("Program log: a long message the cut ends here".to_string());
        logs.push("Log truncated".to_string());
        let (txs, warned) = warnings_of(|| {
            run_cpi_tx(&fx, instructions(), Some(vec![(0, vec![rome_call(1, 2)])]), logs, true, true)
        });
        assert_eq!(txs.len(), 1);
        assert_eq!(event_addresses(&txs[0]), vec![Address::from([0x11; 20])]);
        assert_eq!(txs[0].tx_result.gas_report.gas_value, U256::from(111));
        assert_eq!(txs[0].tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, 0));
        assert!(!warned.contains("not indexed"), "{warned}");

        // The cut is inside the second call: the first is indexed, the second reported.
        let mut logs = vec![open(&fx.caller, 1)];
        first_call(&mut logs);
        logs.push(open(&fx.program, 2));
        logs.push("Program log: Instruction: Atomic unsigned transaction".to_string());
        logs.push("Log truncated".to_string());
        let (txs, warned) = warnings_of(|| {
            run_cpi_tx(
                &fx,
                instructions(),
                Some(vec![(0, vec![rome_call(1, 2), rome_call(2, 2)])]),
                logs,
                true,
                true,
            )
        });
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.nonce.as_u64(), 1);
        assert!(warned.contains("ERROR"), "an error, not a warning: {warned}");
        assert!(warned.contains("not indexed") && warned.contains("cut off"), "{warned}");

        // The second call's own invoke line is past the cut: same.
        let mut logs = vec![open(&fx.caller, 1)];
        first_call(&mut logs);
        logs.push("Log truncated".to_string());
        let (txs, warned) = warnings_of(|| {
            run_cpi_tx(
                &fx,
                instructions(),
                Some(vec![(0, vec![rome_call(1, 2), rome_call(2, 2)])]),
                logs,
                true,
                true,
            )
        });
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.nonce.as_u64(), 1);
        assert!(warned.contains("cut off"), "{warned}");

        // Behind a top-level Rome call, the CPI'd call after it is indexed, and no line is
        // taken twice: the top-level call has its own lines (up to the caller's invoke), the
        // CPI'd call its own, though the log was cut. Without the setting the top-level call
        // takes the whole log, the CPI'd call's event included.
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        first_call(&mut logs);
        logs.push("Log truncated".to_string());
        let top_and_cpi = |per, cpi| {
            run_cpi_tx(
                &fx,
                vec![top_ix(ROME, do_tx_unsigned_data(1)), top_ix(CALLER, vec![0u8])],
                Some(vec![(1, vec![rome_call(2, 2)])]),
                logs.clone(),
                per,
                cpi,
            )
        };
        let on = top_and_cpi(true, true);
        let off = top_and_cpi(true, false);
        assert_eq!(off.len(), 1);
        assert_eq!(
            event_addresses(&off[0]),
            vec![Address::from([0xA1; 20]), Address::from([0x11; 20])]
        );
        assert_eq!(on.len(), 2);
        assert_eq!(event_addresses(&on[0]), vec![Address::from([0xA1; 20])]);
        assert_eq!(event_addresses(&on[1]), vec![Address::from([0x11; 20])]);
        assert_eq!(on[0].tx.hash, off[0].tx.hash);
        assert_eq!(on[1].tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 1, 0));

        // The same with a third instruction that logs past the limit: no event in two receipts.
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        first_call(&mut logs);
        logs.push(close(&fx.caller));
        logs.push(open(&fx.other, 1));
        logs.push("Program log: a long message the cut ends here".to_string());
        logs.push("Log truncated".to_string());
        let on = run_cpi_tx(
            &fx,
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
                top_ix(OTHER, vec![0u8]),
            ],
            Some(vec![(1, vec![rome_call(2, 2)])]),
            logs.clone(),
            true,
            true,
        );
        assert_eq!(on.len(), 2);
        assert_eq!(event_addresses(&on[0]), vec![Address::from([0xA1; 20])]);
        assert_eq!(event_addresses(&on[1]), vec![Address::from([0x11; 20])]);
        let mut seen = HashSet::new();
        for tx in &on {
            for log in &tx.tx_result.logs {
                assert!(seen.insert(log.address), "an event is in two receipts");
            }
        }

        // A top-level Rome call the cut never shows keeps the whole log, which holds the CPI'd
        // call's lines: the CPI'd call is reported, not indexed, so no event is in two
        // receipts. The result is what it is without the setting.
        let mut logs = vec![open(&fx.caller, 1)];
        first_call(&mut logs);
        logs.push(close(&fx.caller));
        logs.push("Log truncated".to_string());
        let behind_cut = |cpi| {
            warnings_of(|| {
                run_cpi_tx(
                    &fx,
                    vec![top_ix(CALLER, vec![0u8]), top_ix(ROME, do_tx_unsigned_data(1))],
                    Some(vec![(0, vec![rome_call(2, 2)])]),
                    logs.clone(),
                    true,
                    cpi,
                )
            })
        };
        let (on, warned) = behind_cut(true);
        let (off, _) = behind_cut(false);
        assert_eq!(on, off);
        assert_eq!(on.len(), 1);
        assert!(warned.contains("ERROR") && warned.contains("past the cut"), "{warned}");
    }

    /// One CPI'd `DoTxUnsigned` whose instruction carries the fixture accounts `accounts`,
    /// run with the CPI setting on: the indexed txs and what was logged at warn or above.
    fn run_cpi_with_accounts(fx: &CpiFixture, accounts: Vec<u8>) -> (Vec<FinalizedTx>, String) {
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
        logs.push(close(&fx.caller));
        warnings_of(|| {
            run_cpi_tx(
                fx,
                vec![top_ix(CALLER, vec![0u8])],
                Some(vec![(
                    0,
                    vec![inner_ix(ROME, accounts, do_tx_unsigned_data(1), Some(2))],
                )]),
                logs,
                true,
                true,
            )
        })
    }

    /// A wallet key that is writable but did not sign the tx is no signer candidate, even with
    /// its Rome balance account among the call's accounts: such a key can never sign a CPI. A
    /// PDA (off the curve) and a signer of the tx are candidates.
    #[test]
    fn a_wallet_key_that_did_not_sign_the_tx_is_never_the_cpi_signer() {
        let fx = CpiFixture::new();

        let (txs, warned) = run_cpi_with_accounts(&fx, vec![UNSIGNED_WALLET, UNSIGNED_WALLET_BALANCE, PDA, PDA_BALANCE]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&fx.pda));
        assert_ne!(txs[0].tx.from, derive_synthetic_sender(&fx.unsigned_wallet));
        assert_eq!(txs[0].solana_signer, Some(fx.pda));
        assert!(!warned.contains("several accounts"), "{warned}");

        // The unsigned wallet first, the tx's own signer after: the signer, not the wallet.
        let (txs, _) = run_cpi_with_accounts(&fx, vec![UNSIGNED_WALLET, UNSIGNED_WALLET_BALANCE, PAYER, PAYER_BALANCE]);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].solana_signer, Some(fx.payer));

        // With only the unsigned wallet and its balance account there is no signer, and it is an error.
        let (txs, warned) = run_cpi_with_accounts(&fx, vec![UNSIGNED_WALLET, UNSIGNED_WALLET_BALANCE]);
        assert!(txs.is_empty());
        assert!(warned.contains("no signer found") && warned.contains("ERROR"), "{warned}");

        // A real PDA stays a candidate even though no signature covers it.
        let (txs, _) = run_cpi_with_accounts(&fx, vec![PDA, PDA_BALANCE]);
        assert_eq!(txs[0].solana_signer, Some(fx.pda));
    }

    /// A tx of the fixture whose one inner call has the fixture accounts plus `extra_writable`
    /// (loaded from a lookup table, so writable and not signers), `accounts` indexing both:
    /// the fixture's 11 keys first, then the extra ones from index 11.
    fn run_cpi_with_extra_writable(
        fx: &CpiFixture,
        extra_writable: Vec<Pubkey>,
        accounts: Vec<u8>,
    ) -> (Vec<FinalizedTx>, String) {
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
        logs.push(close(&fx.caller));
        let tx = build_cpi_tx_with(
            cpi_sig(),
            fx.accounts(),
            Some((extra_writable, vec![])),
            vec![top_ix(CALLER, vec![0u8])],
            Some(vec![(
                0,
                vec![inner_ix(ROME, accounts, do_tx_unsigned_data(1), Some(2))],
            )]),
            logs,
        );
        warnings_of(|| {
            parse_cpi_block(fx, &[tx], true, true)
                .finalize_slot(SLOT_NUMBER)
                .expect("slot finalizes")
        })
    }

    /// When two accounts match, the indexer cannot tell which one the program used: it records
    /// the call with an unknown sender (the zero address, no Solana signer), keeps the call's
    /// events, and logs an error next to the alarm counter.
    #[test]
    fn a_second_off_curve_account_is_an_error_not_silent() {
        let fx = CpiFixture::new();
        let other_program = Pubkey::new_unique();
        let second_pda = Pubkey::find_program_address(&[b"vault"], &other_program).0;
        assert!(!second_pda.is_on_curve());
        let second_pda_balance = balance_pda_of(&fx.program, CPI_CHAIN, &second_pda);
        // Indices 11 and 12 are the extra writable keys (from the lookup table).
        let (txs, warned) = run_cpi_with_extra_writable(
            &fx,
            vec![second_pda, second_pda_balance],
            vec![11, 12, PDA, PDA_BALANCE],
        );
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].tx.from, Address::zero(), "an unknown sender, never the second account's");
        assert_ne!(txs[0].tx.from, derive_synthetic_sender(&second_pda));
        assert_ne!(txs[0].tx.from, derive_synthetic_sender(&fx.pda));
        assert_eq!(txs[0].solana_signer, None);
        assert_eq!(txs[0].origination, Origination::SolanaUnsigned);
        assert_eq!(event_addresses(&txs[0]), vec![Address::from([0x11; 20])]);
        assert!(
            warned.contains("ERROR")
                && warned.contains("several accounts")
                && warned.contains("could be the signer of a CPI'd Rome call")
                && warned.contains("unknown sender (0x0)"),
            "{warned}"
        );
        // Without the second account in the call it is the PDA, with no alarm.
        let (txs, warned) = run_cpi_with_extra_writable(&fx, vec![second_pda, second_pda_balance], vec![PDA, PDA_BALANCE]);
        assert_eq!(txs[0].solana_signer, Some(fx.pda));
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&fx.pda));
        assert!(!warned.contains("several accounts"), "{warned}");
    }

    /// Two plausible PDAs (the caller's own and another program's), each with its Rome balance
    /// account, in either order: the call is recorded with the zero address and no Solana
    /// signer, with its events; the tx hash is the CPI scheme's (it does not use the sender),
    /// so it is the same as when a single candidate is listed. Each call is an error line
    /// (the alarm counter is bumped next to it); with one candidate there is none.
    #[test]
    fn several_signer_candidates_record_the_call_with_an_unknown_sender() {
        let fx = CpiFixture::new();
        let second = Pubkey::find_program_address(&[b"second-signer"], &Pubkey::new_unique()).0;
        assert!(!second.is_on_curve());
        let second_balance = balance_pda_of(&fx.program, CPI_CHAIN, &second);

        let (single, warned) = run_cpi_with_extra_writable(&fx, vec![second, second_balance], vec![PDA, PDA_BALANCE]);
        assert_eq!(single.len(), 1);
        assert!(!warned.contains("several accounts"), "{warned}");

        for accounts in [vec![PDA, PDA_BALANCE, 11, 12], vec![11, 12, PDA, PDA_BALANCE]] {
            let (txs, warned) = run_cpi_with_extra_writable(&fx, vec![second, second_balance], accounts);
            assert_eq!(txs.len(), 1);
            assert_eq!(txs[0].tx.from, Address::zero());
            assert_eq!(txs[0].solana_signer, None);
            assert_eq!(txs[0].origination, Origination::SolanaUnsigned);
            assert_eq!(event_addresses(&txs[0]), vec![Address::from([0x11; 20])]);
            assert_eq!(txs[0].tx.hash, single[0].tx.hash, "the hash does not use the sender");
            assert!(warned.contains("ERROR") && warned.contains("several accounts"), "{warned}");
        }
    }

    /// At most `MAX_SIGNER_CANDIDATES` keys are tried per call: a signer listed after that
    /// many writable off-curve keys is not found (an error), one listed within them is.
    #[test]
    fn the_signer_search_is_bounded() {
        let fx = CpiFixture::new();
        let fillers: Vec<Pubkey> = (0..MAX_SIGNER_CANDIDATES as u8)
            .map(|n| Pubkey::find_program_address(&[b"filler", &[n]], &fx.caller).0)
            .collect();
        let extra = fillers.len() as u8;
        // Fillers (indices 11..), then the real PDA and its balance account.
        let mut accounts: Vec<u8> = (11..11 + extra).collect();
        accounts.extend([PDA, PDA_BALANCE]);
        let (txs, warned) = run_cpi_with_extra_writable(&fx, fillers.clone(), accounts);
        assert!(txs.is_empty());
        assert!(warned.contains("no signer found") && warned.contains("ERROR"), "{warned}");

        let mut accounts = vec![PDA, PDA_BALANCE];
        accounts.extend(11..11 + extra);
        let (txs, _) = run_cpi_with_extra_writable(&fx, fillers, accounts);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].solana_signer, Some(fx.pda));
    }

    /// A Rome program that sits in a lookup table (the loaded branch of `is_program_at`) is
    /// found like a static one: a CPI into it is indexed with the setting on and not with it
    /// off; a lookup-table key that is another program is not Rome and costs the CPI path
    /// nothing.
    #[test]
    fn a_cpi_into_a_rome_program_loaded_from_a_lookup_table_is_indexed() {
        let fx = CpiFixture::new();
        // The fixture's program slot holds an unrelated key; Rome is loaded: index 11.
        let mut keys = fx.accounts();
        keys[ROME as usize] = Pubkey::new_unique();
        const ROME_LOADED: u8 = 11;
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
        logs.push(close(&fx.caller));
        let tx = |loaded_readonly: Vec<Pubkey>| {
            build_cpi_tx_with(
                cpi_sig(),
                keys.clone(),
                Some((vec![], loaded_readonly)),
                vec![top_ix(CALLER, vec![0u8])],
                Some(vec![(
                    0,
                    vec![inner_ix(
                        ROME_LOADED,
                        vec![PDA, PDA_BALANCE],
                        do_tx_unsigned_data(1),
                        Some(2),
                    )],
                )]),
                logs.clone(),
            )
        };

        let loaded_rome = tx(vec![fx.program]);
        let on = parse_cpi_block(&fx, &[loaded_rome.clone()], true, true)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert_eq!(on.len(), 1);
        assert_eq!(on[0].solana_signer, Some(fx.pda));
        assert_eq!(on[0].tx.hash, cpi_unsigned_tx_hash(&cpi_sig(), 0, 0));
        assert_eq!(event_addresses(&on[0]), vec![Address::from([0x11; 20])]);
        let off = parse_cpi_block(&fx, &[loaded_rome], true, false)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert!(off.is_empty());

        // The loaded key is another program: not a CPI into Rome, the CPI path is not entered.
        reset_cpi_path_entries();
        let on = parse_cpi_block(&fx, &[tx(vec![Pubkey::new_unique()])], true, true)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert!(on.is_empty());
        assert_eq!(cpi_path_entries(), 0);
    }

    fn signer_candidate_tests() -> usize {
        SIGNER_CANDIDATE_TESTS.with(|n| n.get())
    }

    /// Signer work (the curve test of every writable account, the account list) is done for
    /// a CPI'd `DoTxUnsigned` only: the other kinds take their sender from the instruction,
    /// so a CPI'd call of another kind with many writable accounts pays none of it.
    #[test]
    fn only_a_cpi_do_tx_unsigned_pays_for_the_signer_search() {
        let fx = CpiFixture::new();
        let writable: Vec<Pubkey> = (0..16u8)
            .map(|n| Pubkey::find_program_address(&[b"w", &[n]], &fx.caller).0)
            .collect();
        let call = |data: Vec<u8>| {
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
            logs.push(close(&fx.caller));
            let mut accounts = vec![PDA, PDA_BALANCE];
            accounts.extend(11..27u8);
            let tx = build_cpi_tx_with(
                cpi_sig(),
                fx.accounts(),
                Some((writable.clone(), vec![])),
                vec![top_ix(CALLER, vec![0u8])],
                Some(vec![(0, vec![inner_ix(ROME, accounts, data, Some(2))])]),
                logs,
            );
            CPI_PATH_ENTRIES.with(|n| n.set(0));
            SIGNER_CANDIDATE_TESTS.with(|n| n.set(0));
            let txs = parse_cpi_block(&fx, &[tx], true, true)
                .finalize_slot(SLOT_NUMBER)
                .unwrap();
            (txs, signer_candidate_tests())
        };

        let (txs, tested) = call(do_tx_unsigned_data(1));
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].solana_signer, Some(fx.pda));
        // The PDA, and the balance accounts and the 16 extra keys, all writable and off the curve.
        assert!(tested >= 17, "{tested}");

        // A holder call (a kind with its sender in the instruction): no candidate is tested.
        let (_, tested) = call(vec![crate::instruction::Instruction::DoTxHolder as u8, 0, 0, 0]);
        assert_eq!(tested, 0);
        let (_, tested) = call(vec![crate::instruction::Instruction::DoTxIterative as u8, 0, 0, 0]);
        assert_eq!(tested, 0);
    }

    /// A program can host several chains, and each chain's indexer sees every chain's calls.
    /// A CPI'd call that cannot be indexed is an alarm only for the chain it is for: the same
    /// failure for a call of a sibling chain is silent, in the cut-off and in the walk-failed
    /// case alike.
    #[test]
    fn unindexed_cpi_calls_alarm_only_for_their_own_chain() {
        let fx = CpiFixture::new();
        let mut sibling = vec![crate::instruction::Instruction::DoTxUnsigned as u8];
        sibling.extend_from_slice(&build_unsigned_rlp(2002, 1, 0, 0, 1_500_000, [0xab; 20], 0, &[]));
        let run = |data: Vec<u8>, logs: Vec<String>, depth: Option<u32>| {
            warnings_of(|| {
                run_cpi_tx(
                    &fx,
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(0, vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], data, depth)])]),
                    logs,
                    true,
                    true,
                )
            })
            .1
        };
        // The call's own lines are cut off.
        let cut = || vec![open(&fx.caller, 1), "Log truncated".to_string()];
        assert!(run(do_tx_unsigned_data(1), cut(), Some(2)).contains("ERROR"));
        assert!(!run(sibling.clone(), cut(), Some(2)).contains("ERROR"));
        // The walk does not line up (no stack height).
        let whole = || {
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
            logs.push(close(&fx.caller));
            logs
        };
        assert!(run(do_tx_unsigned_data(1), whole(), None).contains("ERROR"));
        assert!(!run(sibling, whole(), None).contains("ERROR"));
    }

    /// The alarm lists every kind the parser indexes: `SettleInboundBridgeV2` too (its chain
    /// is the first field), so a CPI'd settle that cannot be indexed is an alarm for its own
    /// chain only, like a CPI'd `DoTxUnsigned` or `Deposit`.
    #[test]
    fn unindexed_cpi_alarm_covers_settle_inbound_bridge_v2() {
        let settle_tag = crate::instruction::Instruction::SettleInboundBridgeV2 as u8;
        let settle_for = |chain: u64| {
            let mut payload = live_settle_v2_payload();
            payload[..8].copy_from_slice(&chain.to_le_bytes());
            let mut data = vec![settle_tag];
            data.extend(payload);
            data
        };
        let mut deposit = vec![crate::instruction::Instruction::Deposit as u8];
        deposit.extend_from_slice(&CPI_CHAIN.to_le_bytes());
        deposit.extend_from_slice(&[0x7e, 0xc0]);

        assert_eq!(rome_call_chain(&settle_for(CPI_CHAIN)), Some(CPI_CHAIN));
        assert_eq!(rome_call_chain(&settle_for(200010)), Some(200010));
        assert_eq!(rome_call_chain(&deposit), Some(CPI_CHAIN));
        // A kind the parser does not index, or data that does not decode, names no chain.
        assert_eq!(rome_call_chain(&[settle_tag, 1, 2, 3]), None);
        assert_eq!(rome_call_chain(&[crate::instruction::Instruction::ActivateAta as u8]), None);

        // End to end: the call's own lines are cut off.
        let fx = CpiFixture::new();
        let cut_off = |data: Vec<u8>| {
            warnings_of(|| {
                run_cpi_tx(
                    &fx,
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(0, vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], data, Some(2))])]),
                    vec![open(&fx.caller, 1), "Log truncated".to_string()],
                    true,
                    true,
                )
            })
            .1
        };
        assert!(cut_off(settle_for(CPI_CHAIN)).contains("ERROR"));
        assert!(cut_off(deposit).contains("ERROR"));
        // A settle of a sibling chain co-hosted on the program is silent.
        assert!(!cut_off(settle_for(200010)).contains("ERROR"));
    }

    // ---- Real probe transactions of CPI'd Rome calls (test chain 200010) ----
    //
    // Fetched with getTransaction (base64, maxSupportedTransactionVersion 1) from the
    // chain's Solana cluster after a test program sent them: a funded
    // PDA signs `n` CPIs of Rome's DoTxUnsigned, each calling `CpiEventEmitter.emitProbe`,
    // which logs `ProbeEvent(address indexed caller, uint256 seq, bytes32 tag)`.
    // Run A: one CPI. Run B: three CPIs in one instruction. Run C: a top-level
    // DoTxUnsigned of the payer wallet and, in the next instruction, one CPI.

    const PROBE_CHAIN: u64 = 200010;
    const PROBE_ROME_PROGRAM: &str = "RPTWwELXAY4KC9ZPHhaxp7Sq1hHtU3HNEgLbSegCcWf";
    const PROBE_PDA: &str = "2HstvvhQeuE8pyNHnSbsp36GXU8ipcUoR1dEgEH34s45";
    const PROBE_PAYER: &str = "5FiiZDArnB79VFftPkby9hgQWAptgMuLS9zKgeeNa5Z5";
    const PROBE_PDA_SENDER: &str = "0xf20a5a904f5ce0e5a0048c7ebb20d7184b50cb55";
    const PROBE_PAYER_SENDER: &str = "0xc8c2cf2c06308fe6818a4df849b8c9d88b9d24e3";
    const PROBE_EMITTER: &str = "0x44f753d5934ce2a86a96b0b17550b9d423909ced";
    const PROBE_EVENT_TOPIC0: &str =
        "0x394dcda0f19e28adbe46d409cb337c32524a763d34c968983fa16ba431bf3591";
    const PROBE_RUN_A: &str = include_str!("testdata/cpi_probe_run_A_slot_521209242.json");
    const PROBE_RUN_B: &str = include_str!("testdata/cpi_probe_run_B_slot_521209257.json");
    const PROBE_RUN_C: &str = include_str!("testdata/cpi_probe_run_C_slot_521209276.json");

    /// Parse the fixture `json` as its own block with the two settings, and give back the
    /// Solana signature and the slot's EVM txs in block order.
    fn parse_probe_run(json: &str, per_instruction: bool, index_cpi: bool) -> (SolSignature, Vec<FinalizedTx>) {
        #[derive(Deserialize)]
        struct ProbeFixture {
            signature: String,
            result: serde_json::Value,
        }
        let fixture: ProbeFixture = serde_json::from_str(json).expect("fixture parses");
        let slot = fixture.result["slot"].as_u64().expect("slot");
        let tx: EncodedTransactionWithStatusMeta =
            serde_json::from_value(fixture.result).expect("getTransaction result parses");
        let signature: SolSignature = fixture.signature.parse().expect("signature");
        assert!(tx.transaction.decode().is_some(), "the tx decodes");
        let program: Pubkey = PROBE_ROME_PROGRAM.parse().unwrap();
        let mut tx_parser = DefaultTxParser::new();
        SolanaBlockParser::new(PROBE_CHAIN, &mut tx_parser, slot, None)
            .with_per_instruction_tx_result(per_instruction)
            .with_index_cpi_rome_calls(index_cpi)
            .parse_block_transactions(slot, &[tx], &program)
            .expect("block parses");
        let txs = tx_parser.finalize_slot(slot).expect("slot finalizes");
        (signature, txs)
    }

    /// The `ProbeEvent`s of one EVM tx: (emitter, topic0, caller, seq).
    fn probe_events(tx: &FinalizedTx) -> Vec<(Address, H256, Address, u64)> {
        tx.tx_result
            .logs
            .iter()
            .map(|log| {
                assert_eq!(log.data.len(), 64, "seq then tag");
                (
                    log.address,
                    log.topics[0],
                    Address::from(log.topics[1]),
                    U256::from_big_endian(&log.data[..32]).as_u64(),
                )
            })
            .collect()
    }

    fn probe_addr(hex: &str) -> Address {
        hex.parse().unwrap()
    }

    /// The probe's expected event: the emitter, the `ProbeEvent` topic, the caller, `seq`.
    fn probe_event(caller: &str, seq: u64) -> (Address, H256, Address, u64) {
        (
            probe_addr(PROBE_EMITTER),
            PROBE_EVENT_TOPIC0.parse().unwrap(),
            probe_addr(caller),
            seq,
        )
    }

    #[test]
    fn real_probe_senders_are_what_the_probe_documents() {
        let pda: Pubkey = PROBE_PDA.parse().unwrap();
        let payer: Pubkey = PROBE_PAYER.parse().unwrap();
        assert_eq!(derive_synthetic_sender(&pda), probe_addr(PROBE_PDA_SENDER));
        assert_eq!(derive_synthetic_sender(&payer), probe_addr(PROBE_PAYER_SENDER));
    }

    /// Run A: one CPI'd call. With the settings on it is one EVM tx from the PDA's Rome
    /// address, with its one event; off, the call is not indexed.
    #[test]
    fn real_probe_run_a_one_cpi() {
        let pda: Pubkey = PROBE_PDA.parse().unwrap();
        let (sig, txs) = parse_probe_run(PROBE_RUN_A, true, true);
        assert_eq!(txs.len(), 1);
        let tx = &txs[0];
        assert_eq!(tx.tx.from, probe_addr(PROBE_PDA_SENDER));
        assert_eq!(tx.solana_signer, Some(pda));
        assert_eq!(tx.origination, Origination::SolanaUnsigned);
        assert_eq!(tx.tx.nonce, U256::from(0));
        assert_eq!(tx.tx.hash, cpi_unsigned_tx_hash(&sig, 0, 0));
        assert_eq!(probe_events(tx), vec![probe_event(PROBE_PDA_SENDER, 1)]);
        assert_eq!(tx.sol_txs, vec![(521_209_242, sig)]);

        for (per_instruction, index_cpi) in [(false, false), (true, false)] {
            assert!(
                parse_probe_run(PROBE_RUN_A, per_instruction, index_cpi).1.is_empty(),
                "per={per_instruction} cpi={index_cpi}"
            );
        }
    }

    /// Run B: three CPI'd calls in one instruction: three EVM txs in order, each with its
    /// own hash, its own one event, the PDA as sender and its nonce advancing by one.
    #[test]
    fn real_probe_run_b_three_cpis() {
        let (sig, txs) = parse_probe_run(PROBE_RUN_B, true, true);
        assert_eq!(txs.len(), 3);
        // The calls sit at inner positions 0, 2 and 4: a system transfer follows each.
        for (n, (tx, inner_idx)) in txs.iter().zip([0u16, 2, 4]).enumerate() {
            assert_eq!(tx.tx.from, probe_addr(PROBE_PDA_SENDER), "call {n}");
            assert_eq!(tx.tx.nonce, U256::from(1 + n as u64), "call {n}");
            assert_eq!(tx.tx.hash, cpi_unsigned_tx_hash(&sig, 0, inner_idx), "call {n}");
            assert_eq!(
                probe_events(tx),
                vec![probe_event(PROBE_PDA_SENDER, 11 + n as u64)],
                "call {n}"
            );
        }
        let hashes: HashSet<_> = txs.iter().map(|tx| tx.tx.hash).collect();
        assert_eq!(hashes.len(), 3);

        for (per_instruction, index_cpi) in [(false, false), (true, false)] {
            assert!(
                parse_probe_run(PROBE_RUN_B, per_instruction, index_cpi).1.is_empty(),
                "per={per_instruction} cpi={index_cpi}"
            );
        }
    }

    /// Run C: a top-level call and a CPI'd call in one Solana tx. On, each is its own EVM tx
    /// with only its own event (the top-level one from the payer, then the CPI'd one from
    /// the PDA). Off, today's output: one tx, from the payer, carrying both events.
    #[test]
    fn real_probe_run_c_top_level_and_cpi() {
        let (sig, txs) = parse_probe_run(PROBE_RUN_C, true, true);
        assert_eq!(txs.len(), 2);
        let (top, cpi) = (&txs[0], &txs[1]);
        assert_eq!(top.tx.from, probe_addr(PROBE_PAYER_SENDER));
        assert_eq!(top.tx.nonce, U256::from(0));
        assert_eq!(top.tx.hash, unsigned_tx_hash(&sig, 0));
        assert_eq!(probe_events(top), vec![probe_event(PROBE_PAYER_SENDER, 21)]);
        assert_eq!(cpi.tx.from, probe_addr(PROBE_PDA_SENDER));
        assert_eq!(cpi.tx.nonce, U256::from(4));
        assert_eq!(cpi.tx.hash, cpi_unsigned_tx_hash(&sig, 1, 0));
        assert_eq!(probe_events(cpi), vec![probe_event(PROBE_PDA_SENDER, 22)]);

        for (per_instruction, index_cpi) in [(false, false), (true, false)] {
            let (_, off) = parse_probe_run(PROBE_RUN_C, per_instruction, index_cpi);
            assert_eq!(off.len(), 1, "per={per_instruction} cpi={index_cpi}");
            assert_eq!(off[0].tx.from, probe_addr(PROBE_PAYER_SENDER));
            assert_eq!(off[0].tx.hash, unsigned_tx_hash(&sig, 0));
            assert_eq!(
                probe_events(&off[0]),
                vec![
                    probe_event(PROBE_PAYER_SENDER, 21),
                    probe_event(PROBE_PDA_SENDER, 22)
                ],
                "per={per_instruction} cpi={index_cpi}"
            );
        }
    }

    /// The program picks the authorizer of an iterative leg by the tx's type (only the
    /// unsigned EIP-1559 type reads the Ed25519 verifier), not by whether a verifier
    /// instruction exists. A CPI'd ECDSA leg in a tx whose first instruction is an Ed25519
    /// verify is indexed, a CPI'd
    /// wallet-authorized leg still takes its sender from the verifier at instruction 0, and
    /// with the setting on a top-level ECDSA leg after a verifier is indexed too.
    #[tokio::test]
    async fn an_iterative_leg_is_authorized_by_its_tx_type_not_by_an_ed25519_instruction() {
        use ethers::{
            signers::Signer,
            types::{transaction::eip2718::TypedTransaction, TransactionRequest},
        };
        let fx = CpiFixture::new();
        let tag = crate::instruction::Instruction::DoTxIterative as u8;

        // An ECDSA-signed leg.
        let wallet = create_wallet();
        let request: TypedTransaction = TransactionRequest::new()
            .from(wallet.address())
            .to(Address::from([0xab; 20]))
            .value(0u64)
            .gas(21_000u64)
            .gas_price(1u64)
            .nonce(5u64)
            .chain_id(1001u64)
            .into();
        let signature = wallet.sign_transaction(&request).await.unwrap();
        let ecdsa_rlp = request.rlp_signed(&signature);
        let mut ecdsa_leg = vec![tag];
        ecdsa_leg.extend(iterative_leg_data(&ecdsa_rlp));
        // A verifier instruction in front that authorizes nothing here.
        let stray_verifier = || top_ix(ED25519, vec![1u8, 0u8]);

        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
        logs.push(close(&fx.caller));
        let cpi_instructions = || vec![stray_verifier(), top_ix(CALLER, vec![0u8])];
        let cpi_inner = |data: &[u8]| {
            Some(vec![(1u8, vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], data.to_vec(), Some(2))])])
        };

        let txs = run_cpi_tx(&fx, cpi_instructions(), cpi_inner(ecdsa_leg.as_slice()), logs.clone(), true, true);
        assert_eq!(txs.len(), 1, "the ECDSA leg is indexed");
        assert_eq!(txs[0].origination, Origination::Ecdsa);
        assert_eq!(txs[0].solana_signer, None);
        assert_eq!(txs[0].tx.from, wallet.address());
        assert_eq!(txs[0].tx.nonce.as_u64(), 5);

        // A wallet-authorized leg: the sender is the key the verifier at instruction 0 checked.
        let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let wallet_key = Pubkey::from(signing.verifying_key().to_bytes());
        let mut wallet_rlp = vec![0x02];
        wallet_rlp.extend_from_slice(&build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]));
        let hash = H256::from(solana_sdk::keccak::hash(&wallet_rlp).to_bytes());
        let mut wallet_leg = vec![tag];
        wallet_leg.extend(iterative_leg_data(&wallet_rlp));
        let verified = vec![
            top_ix(ED25519, ed25519_verifier_data(&signing, hash.as_bytes())),
            top_ix(CALLER, vec![0u8]),
        ];
        let txs = run_cpi_tx(&fx, verified, cpi_inner(wallet_leg.as_slice()), logs.clone(), true, true);
        assert_eq!(txs.len(), 1, "the wallet leg is indexed");
        assert_eq!(txs[0].origination, Origination::SolanaUnsigned);
        assert_eq!(txs[0].solana_signer, Some(wallet_key));
        assert_eq!(txs[0].tx.from, derive_synthetic_sender(&wallet_key));
        assert_eq!(txs[0].tx.hash, hash);

        // Without the CPI setting the CPI'd call is not indexed at all.
        let off = run_cpi_tx(&fx, cpi_instructions(), cpi_inner(ecdsa_leg.as_slice()), logs, true, false);
        assert!(off.is_empty());

        // A top-level ECDSA leg right after a verifier instruction: indexed with the setting
        // on, and exactly as before (the verifier decides) with it off.
        let top_logs = rome_logs(&fx.program, &[0x11], 0, "Succeed(Returned)", 111);
        let top_level = |per, cpi| {
            run_cpi_tx(
                &fx,
                vec![stray_verifier(), top_ix(ROME, ecdsa_leg.clone())],
                None,
                top_logs.clone(),
                per,
                cpi,
            )
        };
        let on = top_level(true, true);
        assert_eq!(on.len(), 1);
        assert_eq!(on[0].tx.from, wallet.address());
        assert!(top_level(true, false).is_empty());
        assert!(top_level(false, false).is_empty());
    }

    #[test]
    fn writable_accounts_follow_the_message_header_and_loaded_addresses() {
        let header = MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 1,
            num_readonly_unsigned_accounts: 2,
        };
        let meta = UiTransactionStatusMeta {
            loaded_addresses: OptionSerializer::Some(solana_transaction_status::UiLoadedAddresses {
                writable: vec![Pubkey::new_unique().to_string()],
                readonly: vec![Pubkey::new_unique().to_string()],
            }),
            ..empty_meta()
        };
        // 5 static keys: signer rw, signer ro, rw, ro, ro; then 1 loaded rw, 1 loaded ro.
        let writable: Vec<bool> = (0..8)
            .map(|index| is_account_writable(&header, 5, &meta, index))
            .collect();
        assert_eq!(
            writable,
            vec![true, false, true, false, false, true, false, false]
        );
        let keys = full_account_keys(&[Pubkey::new_unique(); 5], &meta).unwrap();
        assert_eq!(keys.len(), 7);
    }

    // ---- cost of the setting ------------------------------------------------------

    /// A distinct signature per tx of a synthetic block.
    fn block_sig(n: usize) -> SolSignature {
        let mut bytes = [0u8; 64];
        bytes[..8].copy_from_slice(&(n as u64 + 1).to_le_bytes());
        SolSignature::from(bytes)
    }

    /// A synthetic block of `count` txs. Every `cpi_every`-th tx (`0` = none) is a caller
    /// program that CPIs two Rome `DoTxUnsigned`; the others are what a busy slot holds
    /// that does not use CPI into Rome, in three shapes: a top-level Rome call alone, a
    /// top-level Rome call plus a caller program whose inner instructions are token calls
    /// only, and a Rome call that itself CPIs a token program.
    fn synthetic_block(
        fx: &CpiFixture,
        count: usize,
        cpi_every: usize,
    ) -> Vec<EncodedTransactionWithStatusMeta> {
        (0..count)
            .map(|n| {
                if cpi_every != 0 && n % cpi_every == 0 {
                    let mut logs = vec![open(&fx.caller, 1)];
                    logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
                    logs.extend(rome_logs_at(&fx.program, 2, &[0x22], 0, "Succeed(Returned)", 2));
                    logs.push(close(&fx.caller));
                    return build_cpi_tx(
                        fx,
                        block_sig(n),
                        vec![top_ix(CALLER, vec![0u8])],
                        Some(vec![(0, vec![rome_call(1, 2), rome_call(2, 2)])]),
                        logs,
                    );
                }
                let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
                match n % 3 {
                    0 => build_cpi_tx(
                        fx,
                        block_sig(n),
                        vec![top_ix(ROME, do_tx_unsigned_data(1))],
                        None,
                        logs,
                    ),
                    1 => {
                        logs.push(open(&fx.caller, 1));
                        logs.push(open(&fx.token, 2));
                        logs.push(close(&fx.token));
                        logs.push(open(&fx.token, 2));
                        logs.push(close(&fx.token));
                        logs.push(close(&fx.caller));
                        build_cpi_tx(
                            fx,
                            block_sig(n),
                            vec![top_ix(ROME, do_tx_unsigned_data(1)), top_ix(CALLER, vec![0u8])],
                            Some(vec![(
                                1,
                                vec![
                                    inner_ix(TOKEN, vec![], vec![3u8], Some(2)),
                                    inner_ix(TOKEN, vec![], vec![3u8], Some(2)),
                                ],
                            )]),
                            logs,
                        )
                    }
                    _ => {
                        let end = logs.len() - 1;
                        logs.insert(end, close(&fx.token));
                        logs.insert(end, open(&fx.token, 2));
                        build_cpi_tx(
                            fx,
                            block_sig(n),
                            vec![top_ix(ROME, do_tx_unsigned_data(1))],
                            Some(vec![(0, vec![inner_ix(TOKEN, vec![], vec![3u8], Some(2))])]),
                            logs,
                        )
                    }
                }
            })
            .collect()
    }

    /// `count` txs, each a caller program that CPIs two Rome `DoTxUnsigned`, each call
    /// carrying `writable_pdas` writable accounts that are PDAs off the curve (loaded from a
    /// lookup table) besides the signer's: what a real call, which names its sender's, the
    /// token and the pool accounts, looks like. Every one is a signer candidate.
    fn wide_cpi_block(
        fx: &CpiFixture,
        count: usize,
        writable_pdas: u8,
    ) -> Vec<EncodedTransactionWithStatusMeta> {
        let extra: Vec<Pubkey> = (0..writable_pdas)
            .map(|n| Pubkey::find_program_address(&[b"w", &[n]], &fx.caller).0)
            .collect();
        let mut accounts = vec![PDA, PDA_BALANCE];
        accounts.extend(11..11 + writable_pdas);
        (0..count)
            .map(|n| {
                let mut logs = vec![open(&fx.caller, 1)];
                logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 1));
                logs.extend(rome_logs_at(&fx.program, 2, &[0x22], 0, "Succeed(Returned)", 2));
                logs.push(close(&fx.caller));
                let call = |nonce| {
                    inner_ix(ROME, accounts.clone(), do_tx_unsigned_data(nonce), Some(2))
                };
                build_cpi_tx_with(
                    block_sig(n),
                    fx.accounts(),
                    Some((extra.clone(), vec![])),
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(0, vec![call(1), call(2)])]),
                    logs,
                )
            })
            .collect()
    }

    fn cpi_path_entries() -> usize {
        CPI_PATH_ENTRIES.with(|n| n.get())
    }

    fn reset_cpi_path_entries() {
        CPI_PATH_ENTRIES.with(|n| n.set(0));
    }

    /// The cheap skip: with the setting on, a block of txs none of which has an inner
    /// instruction on the Rome program never enters the CPI path (the one that walks logs
    /// and allocates), and its output is exactly the output with the setting off. A tx
    /// that does have one enters it, once, and only that tx.
    #[test]
    fn txs_without_a_cpi_rome_call_never_enter_the_cpi_path() {
        let fx = CpiFixture::new();
        let plain = synthetic_block(&fx, 2_000, 0);

        reset_cpi_path_entries();
        let on = parse_cpi_block(&fx, &plain, true, true)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert_eq!(cpi_path_entries(), 0, "no tx of the block calls Rome by CPI");
        let off = parse_cpi_block(&fx, &plain, true, false)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert_eq!(on, off, "setting on, no CPI'd call: the same output as off");
        assert_eq!(on.len(), 2_000);
        // The setting that is on without per-instruction slicing does nothing either.
        reset_cpi_path_entries();
        parse_cpi_block(&fx, &plain, false, true);
        assert_eq!(cpi_path_entries(), 0);

        // 1% of the block calls Rome by CPI (two calls each): only those txs take the path.
        let mixed = synthetic_block(&fx, 2_000, 100);
        reset_cpi_path_entries();
        let on = parse_cpi_block(&fx, &mixed, true, true)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert_eq!(cpi_path_entries(), 20);
        assert_eq!(on.len(), 1_980 + 20 * 2);
        let off = parse_cpi_block(&fx, &mixed, true, false)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert_eq!(off.len(), 1_980, "off: the CPI'd calls are not indexed");
        // Every tx the setting leaves alone comes out as it does with the setting off.
        let kept: Vec<&FinalizedTx> = on
            .iter()
            .filter(|tx| tx.solana_signer != Some(fx.pda))
            .collect();
        assert_eq!(kept.len(), off.len());
        for (a, b) in kept.iter().zip(&off) {
            assert_eq!(*a, b);
        }
    }

    /// Parse time of a 2,000-tx synthetic block, 1% of it calling Rome by CPI, with the
    /// setting off and on; of the same block without those txs, on and off (the cost
    /// the setting adds to a block that has no CPI'd call); and of a 500-tx block where
    /// every tx calls Rome by CPI twice (the cost of the CPI path itself, per tx). The txs
    /// are Base64, as the indexer fetches them. Not asserted (timing is the runner's),
    /// printed as a CI annotation.
    #[test]
    fn report_parse_time_of_a_large_block_with_the_setting_off_and_on() {
        use std::io::Write;
        use std::time::Instant;

        let fx = CpiFixture::new();
        let mixed = synthetic_block(&fx, 2_000, 100);
        let plain = synthetic_block(&fx, 2_000, 0);
        let all_cpi = synthetic_block(&fx, 500, 1);
        // 200 txs of two calls each, every call carrying 16 writable PDAs besides the signer's.
        let wide_cpi = wide_cpi_block(&fx, 200, 16);
        let off_wide = parse_cpi_block(&fx, &wide_cpi, true, false)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        let on_wide = parse_cpi_block(&fx, &wide_cpi, true, true)
            .finalize_slot(SLOT_NUMBER)
            .unwrap();
        assert!(off_wide.is_empty() && on_wide.len() == 400);
        let median_us = |block: &[EncodedTransactionWithStatusMeta], per: bool, cpi: bool| {
            let mut runs: Vec<u128> = (0..3)
                .map(|_| {
                    let started = Instant::now();
                    let parsed = parse_cpi_block(&fx, block, per, cpi);
                    let took = started.elapsed().as_micros();
                    drop(parsed);
                    took
                })
                .collect();
            runs.sort();
            runs[runs.len() / 2]
        };

        let line = format!(
            "cpi-perf block=2000txs cpi_txs=1% | with CPI txs: off(per_instruction only)={}us on={}us | \
             without CPI txs: off={}us on={}us | block=500txs all CPI (2 calls each): off={}us on={}us | \
             block=200txs all CPI (2 calls each, 16 writable PDAs per call): off={}us on={}us | \
             median of 3 parses, base64 txs, unoptimized test build (decode + parse, no DB)",
            median_us(&mixed, true, false),
            median_us(&mixed, true, true),
            median_us(&plain, true, false),
            median_us(&plain, true, true),
            median_us(&all_cpi, true, false),
            median_us(&all_cpi, true, true),
            median_us(&wide_cpi, true, false),
            median_us(&wide_cpi, true, true),
        );
        println!("{line}");
        // The test harness hides the output of passing tests; a direct write to stdout is
        // shown in the CI log (and as a workflow annotation).
        let _ = writeln!(std::io::stdout(), "::notice title=cpi-perf::{line}");
    }

    // ---- Rome log lines written by other programs (`rome_program_logs_only`) ----
    //
    // With the setting on only the `Program data:` lines the Rome program itself wrote count,
    // and each ignored marker line is an error line. The `*_off_*` tests pin the setting-off
    // behaviour, which reads every line of the log (or of the instruction's slice).

    const UNATTRIBUTED_MSG: &str =
        "Rome log lines could not be attributed to their program; parsed as with rome_program_logs_only off";
    const FOREIGN_MSG: &str = "a program other than Rome wrote a Rome log marker; line ignored";

    /// The (`per_instruction_tx_result`, `index_cpi_rome_calls`) combinations the tests run.
    const ALL_SETTINGS: [(bool, bool); 3] = [(false, false), (true, false), (true, true)];

    const OTHER_PROGRAM_FILL: u8 = 0xEE;
    const LIGHTHOUSE: &str = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95";
    const KLEND: &str = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD";

    /// A well-formed `EVENT_LOG` line exactly as the Rome program writes it, written by a
    /// program that is not Rome.
    fn other_program_event_line() -> String {
        data_line(&[
            b"EVENT_LOG",
            &[OTHER_PROGRAM_FILL; 20],
            &[1u8],
            &[OTHER_PROGRAM_FILL; 32],
            &[OTHER_PROGRAM_FILL; 8],
        ])
    }

    /// A well-formed `EXIT_REASON` success line exactly as the Rome program writes it.
    fn other_program_exit_success_line() -> String {
        let reason = "Succeed(Returned)";
        data_line(&[
            b"EXIT_REASON",
            &[0u8],
            &reason.len().to_le_bytes(),
            reason.as_bytes(),
        ])
    }

    /// An `EVENT_LOG` line whose address item is too short: it makes the parser fail.
    fn malformed_marker_line() -> String {
        data_line(&[b"EVENT_LOG", &[1u8, 2, 3]])
    }

    fn insert_lines(logs: &mut Vec<String>, at: usize, lines: Vec<String>) {
        let tail = logs.split_off(at);
        logs.extend(lines);
        logs.extend(tail);
    }

    /// The logs of one top-level Rome call with one event 0x11, with no line of another program.
    fn plain_rome_logs(fx: &CpiFixture) -> Vec<String> {
        rome_logs(&fx.program, &[0x11], 0, "Succeed(Returned)", 111)
    }

    /// A line another program writes: the lines of `program` at `depth` around `line`.
    fn written_by(program: &Pubkey, depth: u32, line: String) -> Vec<String> {
        vec![open(program, depth), line, close(program)]
    }

    /// The Rome txs of a Solana tx made of `instructions` over the fixture's accounts, and
    /// what the parser logged at warning level and above.
    fn run_logged(
        fx: &CpiFixture,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
        settings: (bool, bool),
        logs_only: bool,
    ) -> (Vec<FinalizedTx>, String) {
        warnings_of(|| {
            run_cpi_tx_with(fx, instructions, inner, logs, settings.0, settings.1, logs_only)
        })
    }

    fn occurrences(text: &str, message: &str) -> usize {
        text.matches(message).count()
    }

    fn assert_no_findings(text: &str, what: &str) {
        assert_eq!(occurrences(text, FOREIGN_MSG), 0, "{what}: {text}");
        assert_eq!(occurrences(text, UNATTRIBUTED_MSG), 0, "{what}: {text}");
    }

    /// The setting on gives exactly the result of the setting off, and says nothing, for an
    /// honest tx; `expected` is the number of Rome txs each setting pair indexes.
    fn assert_on_equals_off(
        what: &str,
        fx: &CpiFixture,
        instructions: Vec<CompiledInstruction>,
        inner: Option<Vec<(u8, Vec<UiInstruction>)>>,
        logs: Vec<String>,
        expected: impl Fn((bool, bool)) -> usize,
    ) {
        for settings in ALL_SETTINGS {
            let (off, off_text) =
                run_logged(fx, instructions.clone(), inner.clone(), logs.clone(), settings, false);
            let (on, on_text) =
                run_logged(fx, instructions.clone(), inner.clone(), logs.clone(), settings, true);
            assert_eq!(off.len(), expected(settings), "{what} {settings:?}: txs indexed");
            assert_eq!(on, off, "{what} {settings:?}: setting on must equal setting off");
            assert_no_findings(&off_text, what);
            assert_no_findings(&on_text, what);
        }
    }

    #[test]
    fn marker_tokens_are_the_base64_of_the_rome_constants() {
        use base64::{engine::general_purpose, Engine};
        let constants: [(&[u8], &str); 7] = [
            (rome_evm::EVENT_LOG, "EVENT_LOG"),
            (rome_evm::EXIT_REASON, "EXIT_REASON"),
            (rome_evm::GAS_VALUE, "GAS_VALUE"),
            (rome_evm::GAS_PRICE, "GAS_PRICE"),
            (rome_evm::GAS_RECIPIENT, "GAS_RECIPIENT"),
            (rome_evm::SLOT, "SLOT"),
            (rome_evm::TIMESTAMP, "TIMESTAMP"),
        ];
        assert_eq!(ROME_MARKER_TOKENS.len(), constants.len());
        for (constant, name) in constants {
            let token = general_purpose::STANDARD.encode(constant);
            assert!(
                ROME_MARKER_TOKENS
                    .iter()
                    .any(|(t, n)| *t == token.as_str() && *n == name),
                "{name} is not in the table as {token}"
            );
            // A line with the marker in any position names it.
            assert_eq!(rome_marker_of(&format!("Program data: AAAA {token}")), Some(name));
        }
        assert_eq!(rome_marker_of("Program data: AAAA BBBB"), None);
        assert_eq!(rome_marker_of("Program log: RVZFTlRfTE9H"), None);
    }

    /// The walk: which program is open at each data line, and what is not attributable.
    #[test]
    fn rome_written_data_lines_follows_the_open_invocation() {
        let rome = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let rome_text = rome.to_string();
        let mine = data_line(&[b"SLOT", &1u64.to_le_bytes()]);
        let theirs = other_program_event_line();
        let anchor = data_line(&[&[9u8; 16]]);

        let logs = vec![
            open(&other, 1),
            theirs.clone(),
            close(&other),
            open(&rome, 1),
            mine.clone(),
            open(&other, 2),
            anchor.clone(),
            theirs.clone(),
            close(&other),
            // Back in Rome: its line counts again.
            mine.clone(),
            close(&rome),
        ];
        let (kept, findings) = rome_written_data_lines(&rome_text, &logs).expect("attributable");
        assert_eq!(kept, vec![&logs[4], &logs[9]]);
        assert_eq!(
            findings.foreign_markers,
            vec![
                (other.to_string(), "EVENT_LOG"),
                (other.to_string(), "EVENT_LOG")
            ]
        );
        assert!(!findings.unattributed);

        // Invocations left open at the end: a cut log.
        let cut = vec![open(&rome, 1), mine.clone(), open(&other, 2), "Log truncated".to_string()];
        let (kept, findings) = rome_written_data_lines(&rome_text, &cut).expect("a cut log");
        assert_eq!(kept, vec![&cut[1]]);
        assert_eq!(findings, RomeLogFindings::default());

        // A program's own `Program log:` / `Program data:` / `Program return:` lines never
        // move the stack, whatever the text after them.
        let quoted = vec![
            open(&other, 1),
            format!("Program log: Program {rome} invoke [2]"),
            format!("Program {rome}: invoke [2]"),
            theirs.clone(),
            close(&other),
        ];
        let (kept, findings) = rome_written_data_lines(&rome_text, &quoted).expect("attributable");
        assert!(kept.is_empty());
        assert_eq!(findings.foreign_markers.len(), 1);

        // Not a runtime log: an exit that closes nothing, an exit of another program, a
        // data line with nothing open.
        assert!(rome_written_data_lines(&rome_text, &[close(&rome)]).is_none());
        assert!(
            rome_written_data_lines(&rome_text, &[open(&rome, 1), close(&other)]).is_none()
        );
        assert!(rome_written_data_lines(&rome_text, &[mine.clone()]).is_none());
        assert!(
            rome_written_data_lines(&rome_text, &[open(&rome, 1), close(&rome), mine]).is_none()
        );
    }

    // -- Honest shapes: the same result with the setting on --

    /// ComputeBudget plus one Rome instruction, the common shape.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_compute_budget_plus_rome() {
        let mut fx = CpiFixture::new();
        fx.other = "ComputeBudget111111111111111111111111111111".parse().unwrap();
        let mut logs = vec![open(&fx.other, 1), close(&fx.other)];
        logs.extend(plain_rome_logs(&fx));
        assert_on_equals_off(
            "compute budget + rome",
            &fx,
            vec![top_ix(OTHER, vec![2u8]), top_ix(ROME, do_tx_unsigned_data(1))],
            None,
            logs,
            |_| 1,
        );
    }

    /// An Ed25519 verifier before a `DoTx` leaves no `invoke [1]` line; the two Rome
    /// instructions after it give the same result with the setting on and off.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_an_ed25519_verifier_before_a_do_tx() {
        let program = Pubkey::new_unique();
        let bare = build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]);
        let mut typed = vec![0x02];
        typed.extend_from_slice(&bare);
        let hash = H256::from(solana_sdk::keccak::hash(&typed).to_bytes());
        let verifier = verifier_over(&envelope_for(&hash), &Pubkey::new_unique());
        let mut do_tx = vec![crate::instruction::Instruction::DoTx as u8, 0u8];
        do_tx.extend_from_slice(&0u64.to_le_bytes());
        do_tx.extend_from_slice(&typed);

        let mut logs = rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111);
        logs.extend(rome_logs(&program, &[], 2, "Revert", 222));
        for (per_instruction, index_cpi) in ALL_SETTINGS {
            let run = |logs_only: bool| {
                warnings_of(|| {
                    parse_instruction_results_with(
                        1001,
                        &program,
                        vec![
                            Pubkey::new_unique(),
                            program,
                            solana_sdk::ed25519_program::id(),
                        ],
                        vec![
                            (2, verifier.clone()),
                            (1, do_tx.clone()),
                            (1, do_tx_unsigned_data(1)),
                        ],
                        logs.clone(),
                        per_instruction,
                        index_cpi,
                        logs_only,
                    )
                })
            };
            let (off, off_text) = run(false);
            let (on, on_text) = run(true);
            let what = format!("ed25519 verifier before a DoTx {:?}", (per_instruction, index_cpi));
            assert_eq!(on, off, "{what}: setting on must equal setting off");
            assert_eq!(on.len(), 2, "{what}: two results");
            assert_no_findings(&off_text, &what);
            assert_no_findings(&on_text, &what);
        }
    }

    /// A Lighthouse sibling a wallet appended, which writes only `Program log:` lines.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_a_lighthouse_sibling() {
        let mut fx = CpiFixture::new();
        fx.other = LIGHTHOUSE.parse().unwrap();
        let mut logs = plain_rome_logs(&fx);
        logs.extend([
            open(&fx.other, 1),
            "Program log: Instruction: AssertAccountInfo".to_string(),
            format!("Program {} consumed 2000 of 150000 compute units", fx.other),
            close(&fx.other),
        ]);
        assert_on_equals_off(
            "lighthouse sibling",
            &fx,
            vec![top_ix(ROME, do_tx_unsigned_data(1)), top_ix(OTHER, vec![0u8])],
            None,
            logs,
            |_| 1,
        );
    }

    /// Rome calls an Anchor program that logs an Anchor event (one base64 item: an 8-byte
    /// discriminator and borsh), which is not a Rome event.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_an_anchor_event_from_a_callee() {
        let mut fx = CpiFixture::new();
        fx.other = KLEND.parse().unwrap();
        let mut anchor_event = vec![0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d];
        anchor_event.extend_from_slice(&42u64.to_le_bytes());
        anchor_event.extend_from_slice(&7u64.to_le_bytes());
        let mut logs = plain_rome_logs(&fx);
        insert_lines(
            &mut logs,
            2,
            vec![
                open(&fx.other, 2),
                "Program log: Instruction: RefreshReserve".to_string(),
                data_line(&[anchor_event.as_slice()]),
                close(&fx.other),
            ],
        );
        assert_on_equals_off(
            "anchor event from a callee",
            &fx,
            vec![top_ix(ROME, do_tx_unsigned_data(1))],
            Some(vec![(0, vec![inner_ix(OTHER, vec![], vec![0u8], Some(2))])]),
            logs,
            |_| 1,
        );
    }

    /// Two top-level Rome instructions that each call Token (a pack), as fixture 5A1kbYAJ
    /// does with real logs.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_a_pack_of_rome_calls() {
        let fx = CpiFixture::new();
        let mut first = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        insert_lines(&mut first, 2, vec![open(&fx.token, 2), close(&fx.token)]);
        let mut second = rome_logs(&fx.program, &[0xB1, 0xB2], 0, "Succeed(Returned)", 20);
        insert_lines(&mut second, 2, vec![open(&fx.token, 2), close(&fx.token)]);
        let mut logs = first;
        logs.extend(second);
        assert_on_equals_off(
            "pack of rome calls",
            &fx,
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(ROME, do_tx_unsigned_data(2)),
            ],
            Some(vec![
                (0, vec![inner_ix(TOKEN, vec![], vec![3u8], Some(2))]),
                (1, vec![inner_ix(TOKEN, vec![], vec![3u8], Some(2))]),
            ]),
            logs,
            |_| 2,
        );
    }

    /// A CPI'd Rome call that calls Token, with top-level Rome calls around it: the CPI
    /// slice, the per-instruction slices and, with the settings off, the whole log that
    /// holds Rome's lines of every call.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_a_cpi_rome_call() {
        let fx = CpiFixture::new();
        let mut cpi_call = rome_logs_at(&fx.program, 2, &[0xB1], 0, "Succeed(Returned)", 20);
        insert_lines(&mut cpi_call, 2, vec![open(&fx.token, 3), close(&fx.token)]);
        let mut logs = rome_logs(&fx.program, &[0xA1], 0, "Succeed(Returned)", 10);
        logs.push(open(&fx.caller, 1));
        logs.extend(cpi_call);
        logs.push(close(&fx.caller));
        logs.extend(rome_logs(&fx.program, &[0xC1, 0xC2], 0, "Succeed(Returned)", 30));
        assert_on_equals_off(
            "cpi rome call",
            &fx,
            vec![
                top_ix(ROME, do_tx_unsigned_data(1)),
                top_ix(CALLER, vec![0u8]),
                top_ix(ROME, do_tx_unsigned_data(3)),
            ],
            Some(vec![(
                1,
                vec![rome_call(2, 2), inner_ix(TOKEN, vec![], vec![3u8], Some(3))],
            )]),
            logs,
            |(per_instruction, index_cpi)| if per_instruction && index_cpi { 3 } else { 2 },
        );
    }

    /// A log the runtime cut: after Rome's last line, and before its exit reason.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_a_cut_log() {
        let fx = CpiFixture::new();
        let mut after = plain_rome_logs(&fx);
        after.pop();
        after.push("Log truncated".to_string());
        assert_on_equals_off(
            "cut after rome's lines",
            &fx,
            vec![top_ix(ROME, do_tx_unsigned_data(1))],
            None,
            after,
            |_| 1,
        );

        let mut before = plain_rome_logs(&fx);
        before.truncate(3);
        before.push("Log truncated".to_string());
        assert_on_equals_off(
            "cut before the exit reason",
            &fx,
            vec![top_ix(ROME, do_tx_unsigned_data(1))],
            None,
            before,
            |_| 0,
        );
    }

    // -- A marker line written by another program, in each position --

    /// The scenario `run` builds, which has a line another program wrote, with the setting off
    /// and on for each of `settings`: off gives `with_line`, on gives `without_line`, and on
    /// reports the one line.
    fn assert_other_line_ignored_only_when_on(
        what: &str,
        settings: &[(bool, bool)],
        writer: &Pubkey,
        marker: &str,
        run: impl Fn((bool, bool), bool) -> (Vec<FinalizedTx>, String),
        with_line: impl Fn(&[FinalizedTx]),
        without_line: impl Fn(&[FinalizedTx]),
    ) {
        for &setting in settings {
            let (off, off_text) = run(setting, false);
            with_line(&off);
            assert_no_findings(&off_text, &format!("{what} {setting:?} off"));

            let (on, on_text) = run(setting, true);
            without_line(&on);
            assert_eq!(occurrences(&on_text, FOREIGN_MSG), 1, "{what} {setting:?} on: {on_text}");
            assert_eq!(occurrences(&on_text, UNATTRIBUTED_MSG), 0, "{what} {setting:?} on");
            assert!(on_text.contains(&writer.to_string()), "{what} {setting:?}: writer in {on_text}");
            assert!(on_text.contains(marker), "{what} {setting:?}: marker in {on_text}");
        }
    }

    fn events_of_one(txs: &[FinalizedTx]) -> Vec<Address> {
        assert_eq!(txs.len(), 1, "one Rome tx");
        event_addresses(&txs[0])
    }

    const OTHER_PROGRAM_ADDR: [u8; 20] = [OTHER_PROGRAM_FILL; 20];
    const ROME_EVENT_ADDR: [u8; 20] = [0x11; 20];

    /// A sibling program that runs before Rome writes an EVENT_LOG line.
    #[test]
    fn an_event_line_of_a_sibling_program_reaches_the_rome_tx_only_with_the_setting_off() {
        let fx = CpiFixture::new();
        let mut logs = written_by(&fx.other, 1, other_program_event_line());
        logs.extend(plain_rome_logs(&fx));
        assert_other_line_ignored_only_when_on(
            "event line of a sibling",
            &[(false, false), (true, false), (true, true)],
            &fx.other,
            "EVENT_LOG",
            |settings, on| {
                run_logged(
                    &fx,
                    vec![top_ix(OTHER, vec![0u8]), top_ix(ROME, do_tx_unsigned_data(1))],
                    None,
                    logs.clone(),
                    settings,
                    on,
                )
            },
            |txs| {
                assert_eq!(
                    events_of_one(txs),
                    vec![Address::from(OTHER_PROGRAM_ADDR), Address::from(ROME_EVENT_ADDR)],
                    "setting off: the sibling's EVENT_LOG line becomes an event of the Rome tx"
                )
            },
            |txs| assert_eq!(events_of_one(txs), vec![Address::from(ROME_EVENT_ADDR)]),
        );
    }

    /// Rome reverts, then a later sibling writes an EXIT_REASON success line.
    #[test]
    fn an_exit_line_of_a_later_sibling_replaces_the_rome_revert_only_with_the_setting_off() {
        let fx = CpiFixture::new();
        let mut logs = rome_logs(&fx.program, &[], 2, "Revert", 111);
        logs.extend(written_by(&fx.other, 1, other_program_exit_success_line()));
        let exit = |txs: &[FinalizedTx]| {
            assert_eq!(txs.len(), 1);
            (txs[0].tx_result.exit_reason.code, txs[0].tx_result.exit_reason.reason.clone())
        };
        assert_other_line_ignored_only_when_on(
            "exit reason line of a later sibling",
            &[(false, false), (true, false), (true, true)],
            &fx.other,
            "EXIT_REASON",
            |settings, on| {
                run_logged(
                    &fx,
                    vec![top_ix(ROME, do_tx_unsigned_data(1)), top_ix(OTHER, vec![0u8])],
                    None,
                    logs.clone(),
                    settings,
                    on,
                )
            },
            |txs| {
                assert_eq!(
                    exit(txs),
                    (0, "Succeed(Returned)".to_string()),
                    "setting off: the sibling's EXIT_REASON line replaces Rome's revert"
                )
            },
            |txs| assert_eq!(exit(txs), (2, "Revert".to_string())),
        );
    }

    /// A program Rome calls (depth 2) writes an EVENT_LOG line: slicing does not help, the
    /// slice holds it.
    #[test]
    fn an_event_line_of_a_program_rome_calls_reaches_the_rome_tx_only_with_the_setting_off() {
        let fx = CpiFixture::new();
        let mut logs = plain_rome_logs(&fx);
        insert_lines(&mut logs, 2, written_by(&fx.other, 2, other_program_event_line()));
        assert_other_line_ignored_only_when_on(
            "event line of a program Rome calls",
            &ALL_SETTINGS,
            &fx.other,
            "EVENT_LOG",
            |settings, on| {
                run_logged(
                    &fx,
                    vec![top_ix(ROME, do_tx_unsigned_data(1))],
                    Some(vec![(0, vec![inner_ix(OTHER, vec![], vec![0u8], Some(2))])]),
                    logs.clone(),
                    settings,
                    on,
                )
            },
            |txs| {
                assert_eq!(
                    events_of_one(txs),
                    vec![Address::from(OTHER_PROGRAM_ADDR), Address::from(ROME_EVENT_ADDR)],
                    "setting off: the callee's EVENT_LOG line becomes an event of the Rome tx"
                )
            },
            |txs| assert_eq!(events_of_one(txs), vec![Address::from(ROME_EVENT_ADDR)]),
        );
    }

    /// A program that a CPI'd Rome call calls (depth 3) writes an EVENT_LOG line.
    #[test]
    fn an_event_line_of_a_program_a_cpi_rome_call_calls_reaches_the_rome_tx_only_with_the_setting_off() {
        let fx = CpiFixture::new();
        let mut cpi_call = rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111);
        insert_lines(&mut cpi_call, 2, written_by(&fx.other, 3, other_program_event_line()));
        let mut logs = vec![open(&fx.caller, 1)];
        logs.extend(cpi_call);
        logs.push(close(&fx.caller));
        assert_other_line_ignored_only_when_on(
            "event line under a CPI'd Rome call",
            &[(true, true)],
            &fx.other,
            "EVENT_LOG",
            |settings, on| {
                run_logged(
                    &fx,
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(
                        0,
                        vec![rome_call(1, 2), inner_ix(OTHER, vec![], vec![0u8], Some(3))],
                    )]),
                    logs.clone(),
                    settings,
                    on,
                )
            },
            |txs| {
                assert_eq!(
                    events_of_one(txs),
                    vec![Address::from(OTHER_PROGRAM_ADDR), Address::from(ROME_EVENT_ADDR)],
                    "setting off: the line becomes an event of the CPI'd Rome call"
                )
            },
            |txs| assert_eq!(events_of_one(txs), vec![Address::from(ROME_EVENT_ADDR)]),
        );
    }

    /// A sibling writes a marker line that does not parse: with the setting off the Rome tx is not
    /// indexed.
    #[test]
    fn a_malformed_marker_line_from_a_sibling_keeps_the_rome_tx_out_only_with_the_setting_off() {
        let fx = CpiFixture::new();
        let mut logs = written_by(&fx.other, 1, malformed_marker_line());
        logs.extend(plain_rome_logs(&fx));
        for settings in [(false, false), (true, false), (true, true)] {
            let run = |on| {
                run_logged(
                    &fx,
                    vec![top_ix(OTHER, vec![0u8]), top_ix(ROME, do_tx_unsigned_data(1))],
                    None,
                    logs.clone(),
                    settings,
                    on,
                )
            };
            let (off, off_text) = run(false);
            assert!(off.is_empty(), "setting off: the Rome tx is not indexed {settings:?}");
            assert!(off_text.contains("parsing failed"), "{off_text}");
            assert_no_findings(&off_text, "malformed marker, off");

            let (on, on_text) = run(true);
            assert_eq!(events_of_one(&on), vec![Address::from(ROME_EVENT_ADDR)], "{settings:?}");
            assert_eq!(occurrences(&on_text, FOREIGN_MSG), 1, "{on_text}");
            assert_eq!(occurrences(&on_text, UNATTRIBUTED_MSG), 0, "{on_text}");
            assert!(!on_text.contains("parsing failed"), "{on_text}");
        }
    }

    // -- A slice that cannot be attributed: the result of the setting off, and one line --

    /// An exit line that closes nothing, after another program's line: the slice is read as with
    /// the setting off, that line included, and the line is reported once.
    #[test]
    fn an_exit_line_that_closes_nothing_is_read_as_with_the_setting_off_and_reported() {
        let fx = CpiFixture::new();
        let mut logs = written_by(&fx.other, 1, other_program_event_line());
        logs.extend(plain_rome_logs(&fx));
        logs.push(close(&fx.other));
        let instructions = vec![top_ix(OTHER, vec![0u8]), top_ix(ROME, do_tx_unsigned_data(1))];
        let (off, off_text) =
            run_logged(&fx, instructions.clone(), None, logs.clone(), (false, false), false);
        let (on, on_text) = run_logged(&fx, instructions, None, logs, (false, false), true);
        assert_eq!(off.len(), 1);
        assert_eq!(
            event_addresses(&off[0]),
            vec![Address::from(OTHER_PROGRAM_ADDR), Address::from(ROME_EVENT_ADDR)]
        );
        assert_eq!(on, off, "the result is the setting-off result");
        assert_no_findings(&off_text, "off");
        assert_eq!(occurrences(&on_text, UNATTRIBUTED_MSG), 1, "{on_text}");
        assert_eq!(occurrences(&on_text, FOREIGN_MSG), 0, "{on_text}");
    }

    /// A data line with nothing open (Rome's own invoke line is missing from the log).
    #[test]
    fn a_data_line_with_nothing_open_is_read_as_with_the_setting_off_and_reported() {
        let fx = CpiFixture::new();
        let mut logs = plain_rome_logs(&fx);
        logs.remove(0);
        let instructions = vec![top_ix(ROME, do_tx_unsigned_data(1))];
        let (off, off_text) =
            run_logged(&fx, instructions.clone(), None, logs.clone(), (false, false), false);
        let (on, on_text) = run_logged(&fx, instructions, None, logs, (false, false), true);
        assert_eq!(off.len(), 1);
        assert_eq!(events_of_one(&off), vec![Address::from(ROME_EVENT_ADDR)]);
        assert_eq!(on, off);
        assert_no_findings(&off_text, "off");
        assert_eq!(occurrences(&on_text, UNATTRIBUTED_MSG), 1, "{on_text}");
        assert_eq!(occurrences(&on_text, FOREIGN_MSG), 0, "{on_text}");
    }

    // -- Real transactions: the same result with the setting on --

    /// What the block parser registered for a slot: `(tx_idx, instr_idx, tx_result)` of
    /// every Rome tx or leg, in order. A holder tx or an iterative leg is not a whole EVM tx
    /// on its own, so this is read before finalizing.
    fn registered_results(parsed: ParsedTxs) -> Vec<(usize, usize, Option<TxResult>)> {
        let mut out = Vec::new();
        for steps in parsed.values() {
            for (tx_idx, step) in steps {
                match step {
                    ParsedTxStep::SmallTx {
                        instr_idx,
                        tx_result,
                        ..
                    }
                    | ParsedTxStep::BigTx {
                        instr_idx,
                        tx_result,
                        ..
                    } => out.push((*tx_idx, *instr_idx, tx_result.clone())),
                    ParsedTxStep::TransmitTx { .. } => {}
                }
            }
        }
        out.sort_by_key(|(tx_idx, instr_idx, _)| (*tx_idx, *instr_idx));
        out
    }

    /// Parse one real `getTransaction` fixture (`{"signature", "result"}`) as its own block
    /// with per-instruction and CPI indexing on, with
    /// `rome_program_logs_only` as given, and give back what the block parser registered
    /// and what it logged.
    fn parse_real_tx(
        json: &str,
        chain: u64,
        program: &str,
        logs_only: bool,
    ) -> (Vec<(usize, usize, Option<TxResult>)>, String) {
        parse_real_tx_with(json, chain, program, logs_only, false)
    }

    /// `parse_real_tx` with `reject_truncated_logs` as given.
    fn parse_real_tx_with(
        json: &str,
        chain: u64,
        program: &str,
        logs_only: bool,
        reject_truncated: bool,
    ) -> (Vec<(usize, usize, Option<TxResult>)>, String) {
        #[derive(Deserialize)]
        struct Fixture {
            result: serde_json::Value,
        }
        let fixture: Fixture = serde_json::from_str(json).expect("fixture parses");
        let slot = fixture.result["slot"].as_u64().expect("slot");
        let tx: EncodedTransactionWithStatusMeta =
            serde_json::from_value(fixture.result).expect("getTransaction result parses");
        assert!(tx.transaction.decode().is_some(), "the tx decodes");
        let program: Pubkey = program.parse().unwrap();
        warnings_of(|| {
            let mut tx_parser = CaptureTxParser::default();
            SolanaBlockParser::new(chain, &mut tx_parser, slot, None)
                .with_per_instruction_tx_result(true)
                .with_index_cpi_rome_calls(true)
                .with_rome_program_logs_only(logs_only)
                .with_reject_truncated_logs(reject_truncated)
                .parse_block_transactions(slot, &[tx], &program)
                .expect("block parses");
            registered_results(tx_parser.registered.expect("the slot was registered"))
        })
    }

    const RUBICON_CHAIN: u64 = 7531;
    const RUBICON_PROGRAM: &str = "RomePq9X3iAoTr813HR7uRarafFDUJty6GdiEceYpzX";
    const HADRIAN_CHAIN: u64 = 200010;
    const HADRIAN_PROGRAM: &str = "RPTWwELXAY4KC9ZPHhaxp7Sq1hHtU3HNEgLbSegCcWf";

    // Not included, as none was found on these chains: a transaction with a cut log ("Log
    // truncated"), and a recent Rome call into Token-2022 on mainnet.
    /// (name, fixture, chain, Rome program, has_result): every real tx fixture of the Rome
    /// program. `has_result` is false for a tx whose log holds no exit reason (a leg that is
    /// not the last, a cut log).
    fn real_txs() -> Vec<(&'static str, &'static str, u64, &'static str, bool)> {
        vec![
            ("cpi_probe_run_A", PROBE_RUN_A, PROBE_CHAIN, PROBE_ROME_PROGRAM, true),
            ("cpi_probe_run_B", PROBE_RUN_B, PROBE_CHAIN, PROBE_ROME_PROGRAM, true),
            ("cpi_probe_run_C", PROBE_RUN_C, PROBE_CHAIN, PROBE_ROME_PROGRAM, true),
            ("rubicon_deposit_slot_466512609", include_str!("testdata/rubicon_deposit_slot_466512609.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("rubicon_lighthouse_sibling_slot_459022310", include_str!("testdata/rubicon_lighthouse_sibling_slot_459022310.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("rubicon_rome_cctp_message_transmitter_slot_468115371", include_str!("testdata/rubicon_rome_cctp_message_transmitter_slot_468115371.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("rubicon_rome_cctp_token_messenger_slot_467333533", include_str!("testdata/rubicon_rome_cctp_token_messenger_slot_467333533.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("rubicon_rome_kamino_slot_467129446", include_str!("testdata/rubicon_rome_kamino_slot_467129446.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("rubicon_rome_only_system_cpi_slot_468513768", include_str!("testdata/rubicon_rome_only_system_cpi_slot_468513768.json"), RUBICON_CHAIN, RUBICON_PROGRAM, true),
            ("hadrian_ed25519_unsigned_dotx_slot_521203015", include_str!("testdata/hadrian_ed25519_unsigned_dotx_slot_521203015.json"), HADRIAN_CHAIN, HADRIAN_PROGRAM, true),
            ("hadrian_holder_slot_521450444", include_str!("testdata/hadrian_holder_slot_521450444.json"), HADRIAN_CHAIN, HADRIAN_PROGRAM, true),
            ("hadrian_iterative_last_leg_slot_521427075", include_str!("testdata/hadrian_iterative_last_leg_slot_521427075.json"), HADRIAN_CHAIN, HADRIAN_PROGRAM, true),
            ("hadrian_iterative_leg_slot_521427075", include_str!("testdata/hadrian_iterative_leg_slot_521427075.json"), HADRIAN_CHAIN, HADRIAN_PROGRAM, false),
        ]
    }

    /// With per-instruction and CPI indexing on, every real tx parses to the same result with
    /// `rome_program_logs_only` on as off, and neither run reports a foreign or an
    /// unattributed line.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_real_transactions() {
        for (name, json, chain, program, has_result) in real_txs() {
            let (off, off_text) = parse_real_tx(json, chain, program, false);
            let (on, on_text) = parse_real_tx(json, chain, program, true);
            assert_eq!(
                off.iter().any(|(_, _, result)| result.is_some()),
                has_result,
                "{name}: a result with the setting off: {off:?}"
            );
            assert_eq!(on, off, "{name}: setting on must equal setting off");
            assert_no_findings(&off_text, name);
            assert_no_findings(&on_text, name);
        }
    }

    /// Hadrian devnet tx 5A1kbYAJ... (slot 521060446), real instructions and logs: two
    /// `DoTxUnsigned` among ATA, System, Token and ActivateAta instructions. Setting on equals
    /// setting off, with per-instruction results on and off.
    #[test]
    fn rome_program_logs_only_changes_nothing_for_the_real_hadrian_pack() {
        #[derive(Deserialize)]
        struct RealIx {
            program_id: String,
            data_b58: String,
        }
        #[derive(Deserialize)]
        struct RealTx {
            fee_payer: String,
            instructions: Vec<RealIx>,
            log_messages: Vec<String>,
        }
        let real: RealTx = serde_json::from_str(include_str!(
            "testdata/solana_tx_5A1kbYAJ_slot_521060446.json"
        ))
        .expect("fixture parses");
        let mut accounts: Vec<Pubkey> = vec![real.fee_payer.parse().unwrap()];
        let mut instructions = Vec::new();
        for ix in &real.instructions {
            let program: Pubkey = ix.program_id.parse().unwrap();
            let index = match accounts.iter().position(|key| *key == program) {
                Some(index) => index,
                None => {
                    accounts.push(program);
                    accounts.len() - 1
                }
            };
            instructions.push((
                index as u8,
                bs58::decode(&ix.data_b58).into_vec().expect("base58 data"),
            ));
        }
        let rome: Pubkey = real.instructions[6].program_id.parse().unwrap();
        for (per_instruction, index_cpi) in ALL_SETTINGS {
            let run = |logs_only: bool| {
                warnings_of(|| {
                    parse_instruction_results_with(
                        200010,
                        &rome,
                        accounts.clone(),
                        instructions.clone(),
                        real.log_messages.clone(),
                        per_instruction,
                        index_cpi,
                        logs_only,
                    )
                })
            };
            let (off, off_text) = run(false);
            let (on, on_text) = run(true);
            assert_eq!(off.len(), 2, "two Rome instructions");
            assert_eq!(on, off, "per_instruction {per_instruction} cpi {index_cpi}");
            assert_no_findings(&off_text, "5A1kbYAJ off");
            assert_no_findings(&on_text, "5A1kbYAJ on");
        }
    }

    // ---- A log the runtime cut, anywhere (`reject_truncated_logs`) ----
    //
    // The runtime adds `Log truncated` at the first line it drops for the size limit and
    // keeps every later line that still fits: a large event line is dropped, and the short
    // exit reason, slot, timestamp and gas lines after it survive.

    mod reject_truncated {
        use super::*;

        const CUT: &str = "Log truncated";

        fn counted() -> usize {
            LOG_TRUNCATED_COUNTED.with(|n| n.get())
        }

        /// `rome_logs` with its first `events` event lines (lines 2..) dropped and the cut
        /// marker in their place: what the runtime leaves when a large event does not fit.
        fn cut_events(mut logs: Vec<String>, events: usize) -> Vec<String> {
            logs.splice(2..2 + events, [CUT.to_string()]);
            logs
        }

        fn one_do_tx_unsigned(
            program: &Pubkey,
            logs: Vec<String>,
            per_instruction: bool,
            reject: bool,
        ) -> (std::collections::BTreeMap<usize, TxResult>, String) {
            warnings_of(|| {
                parse_instruction_results_full(
                    1001,
                    program,
                    vec![Pubkey::new_unique(), *program],
                    vec![(1, do_tx_unsigned_data(1))],
                    logs,
                    per_instruction,
                    false,
                    false,
                    reject,
                )
            })
        }

        #[test]
        fn the_metric_has_its_name() {
            assert_eq!(ROME_LOG_TRUNCATED_METRIC, "rome_log_truncated_total");
        }

        /// The event line is dropped and the exit lines after the marker survive. On: nothing
        /// is indexed, an error line and the counter say why.
        #[test]
        fn a_dropped_event_line_followed_by_surviving_exit_lines_is_not_indexed_when_on() {
            let program = Pubkey::new_unique();
            let logs = cut_events(
                rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111),
                2,
            );
            assert_eq!(logs[2], CUT);
            for per_instruction in [false, true] {
                let before = counted();
                let (off, off_text) = one_do_tx_unsigned(&program, logs.clone(), per_instruction, false);
                assert_eq!(off.len(), 1, "setting off: a result is written");
                assert!(off[&0].logs.is_empty(), "setting off: without the event");
                assert_eq!(off[&0].exit_reason.reason, "Succeed(Returned)");
                assert_eq!(off[&0].gas_report.gas_value, U256::from(111));
                assert_eq!(counted(), before, "off counts nothing");
                assert!(!off_text.contains("cut"), "{off_text}");

                let (on, on_text) = one_do_tx_unsigned(&program, logs.clone(), per_instruction, true);
                assert!(on.is_empty(), "no partial receipt");
                assert_eq!(counted(), before + 1);
                assert!(on_text.contains("ERROR"), "an error, not a warning: {on_text}");
                assert!(on_text.contains("Log truncated") && on_text.contains("not indexed"), "{on_text}");
            }
        }

        /// The cut is the last line, before any exit line: nothing to read (with the setting off
        /// the tx has no result and is dropped with a warning). On, it is the same error and counter.
        #[test]
        fn a_cut_as_the_last_line_is_not_indexed_when_on() {
            let program = Pubkey::new_unique();
            let mut logs = rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111);
            logs.truncate(3);
            logs.push(CUT.to_string());
            let before = counted();
            let (off, off_text) = one_do_tx_unsigned(&program, logs.clone(), true, false);
            assert!(off.is_empty());
            assert_eq!(counted(), before);
            assert!(!off_text.contains("Log truncated"), "{off_text}");
            let (on, on_text) = one_do_tx_unsigned(&program, logs, true, true);
            assert!(on.is_empty());
            assert_eq!(counted(), before + 1);
            assert!(on_text.contains("ERROR") && on_text.contains("Log truncated"), "{on_text}");
        }

        /// A log with no cut gives the same result on as off and counts nothing; a program
        /// that prints the words itself is not a cut.
        #[test]
        fn an_untruncated_log_is_unchanged() {
            let program = Pubkey::new_unique();
            let honest = rome_logs(&program, &[0x11, 0x22], 0, "Succeed(Returned)", 111);
            let mut printed = honest.clone();
            printed.insert(1, "Program log: Log truncated".to_string());
            let before = counted();
            for logs in [honest, printed] {
                for per_instruction in [false, true] {
                    let (off, off_text) = one_do_tx_unsigned(&program, logs.clone(), per_instruction, false);
                    let (on, on_text) = one_do_tx_unsigned(&program, logs.clone(), per_instruction, true);
                    assert_eq!(off.len(), 1);
                    assert_eq!(off[&0].logs.len(), 2);
                    assert_eq!(on, off);
                    assert_eq!(on_text, off_text);
                    assert!(!on_text.contains("ERROR"), "{on_text}");
                }
            }
            assert_eq!(counted(), before);
        }

        /// Every real tx fixture (none has a cut log) parses to the same result with the
        /// setting on as off, and counts nothing.
        #[test]
        fn real_transactions_are_unchanged() {
            let before = counted();
            for (name, json, chain, program, _) in real_txs() {
                let (off, _) = parse_real_tx_with(json, chain, program, false, false);
                let (on, on_text) = parse_real_tx_with(json, chain, program, false, true);
                assert_eq!(on, off, "{name}");
                assert!(!on_text.contains("Log truncated"), "{name}: {on_text}");
            }
            assert_eq!(counted(), before);
        }

        /// A pack of two Rome instructions whose first event line was dropped: the per-
        /// instruction walk does not trust any range of a cut log, so both instructions
        /// parse the whole log, and both are refused (one count each).
        #[test]
        fn a_pack_in_a_cut_log_is_refused_whole() {
            let program = Pubkey::new_unique();
            let mut logs = cut_events(rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111), 1);
            logs.extend(rome_logs(&program, &[0x33], 0, "Succeed(Returned)", 222));
            let before = counted();
            let (off, _) = warnings_of(|| two_do_tx_unsigned(logs.clone(), &program, true));
            assert_eq!(off.len(), 2, "setting off: both get a result");
            let (on, text) = warnings_of(|| {
                parse_instruction_results_full(
                    1001,
                    &program,
                    vec![Pubkey::new_unique(), program],
                    vec![(1, do_tx_unsigned_data(1)), (1, do_tx_unsigned_data(2))],
                    logs,
                    true,
                    false,
                    false,
                    true,
                )
            });
            assert!(on.is_empty(), "{on:?}");
            assert_eq!(counted(), before + 2);
            assert!(text.contains("ERROR"), "{text}");
        }

        /// The slice an instruction reads is incomplete when the marker is at or before its
        /// end: the marker itself, or any line after it (the runtime drops lines there with no
        /// marker of their own). A slice that ends before the marker is complete.
        #[test]
        fn a_slice_is_incomplete_when_it_reaches_the_marker_or_lies_after_it() {
            let program = Pubkey::new_unique();
            let mut logs = rome_logs(&program, &[0x11], 0, "Succeed(Returned)", 111);
            let first = logs.len();
            logs.push(CUT.to_string());
            logs.extend(rome_logs(&program, &[], 2, "Revert", 222));
            let meta = UiTransactionStatusMeta {
                log_messages: OptionSerializer::Some(logs.clone()),
                ..empty_meta()
            };
            let sig = SolSignature::default();
            let read = |range: Option<Range<usize>>, reject: bool| {
                warnings_of(|| {
                    parse_tx_result(SLOT_NUMBER, range.as_ref(), None, reject, 0, 0, &sig, &meta)
                })
                .0
            };
            let before = counted();

            // Before the marker: complete.
            let result = read(Some(0..first), true).expect("complete").expect("a result");
            assert_eq!(result.gas_report.gas_value, U256::from(111));
            assert_eq!(counted(), before);
            // The marker line is in the slice, or the slice is after it, or it is the whole log.
            assert!(read(Some(0..first + 1), true).is_err());
            assert!(read(Some(first + 1..logs.len()), true).is_err());
            assert!(read(None, true).is_err());
            assert_eq!(counted(), before + 3);
            // Off reads all of them as before.
            assert!(read(Some(first + 1..logs.len()), false).expect("setting off").is_some());
            assert!(read(None, false).expect("setting off").is_some());
            assert_eq!(counted(), before + 3);
        }

        fn run_reject(
            fx: &CpiFixture,
            logs: Vec<String>,
            calls: Vec<UiInstruction>,
            reject: bool,
        ) -> (Vec<FinalizedTx>, String) {
            warnings_of(|| {
                let tx = build_cpi_tx(
                    fx,
                    cpi_sig(),
                    vec![top_ix(CALLER, vec![0u8])],
                    Some(vec![(0, calls)]),
                    logs,
                );
                parse_cpi_block_full(fx, &[tx], true, true, false, reject)
                    .finalize_slot(SLOT_NUMBER)
                    .expect("slot finalizes")
            })
        }

        /// A Rome call made by CPI whose event line was dropped, the exit lines and the
        /// caller's closing line surviving after the marker. Setting off: reported and not indexed
        /// (`cpi_rome_call_not_indexed`). On: the same, and counted in
        /// `rome_log_truncated_total` as well.
        #[test]
        fn a_cpi_call_in_a_cut_log_keeps_its_alarm_and_is_counted_when_on() {
            let fx = CpiFixture::new();
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(cut_events(
                rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111),
                1,
            ));
            logs.push(close(&fx.caller));
            let before = counted();
            let (off, off_text) = run_reject(&fx, logs.clone(), vec![rome_call(1, 2)], false);
            assert!(off.is_empty());
            assert!(off_text.contains("not indexed") && off_text.contains("cut off"), "{off_text}");
            assert_eq!(counted(), before);
            let (on, on_text) = run_reject(&fx, logs, vec![rome_call(1, 2)], true);
            assert!(on.is_empty());
            assert!(on_text.contains("ERROR"), "{on_text}");
            assert!(on_text.contains("not indexed") && on_text.contains("cut off"), "{on_text}");
            assert_eq!(counted(), before + 1);
        }

        /// The first call is whole, the cut falls in the second: the first is indexed, the
        /// second reported and counted once.
        #[test]
        fn a_whole_cpi_call_before_the_cut_is_indexed_and_the_one_after_it_is_not() {
            let fx = CpiFixture::new();
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
            logs.extend(cut_events(
                rome_logs_at(&fx.program, 2, &[0x22], 0, "Succeed(Returned)", 222),
                1,
            ));
            logs.push(close(&fx.caller));
            let calls = || vec![rome_call(1, 2), rome_call(2, 2)];
            let before = counted();
            let (on, text) = run_reject(&fx, logs, calls(), true);
            assert_eq!(on.len(), 1);
            assert_eq!(on[0].tx.nonce.as_u64(), 1);
            assert_eq!(event_addresses(&on[0]), vec![Address::from([0x11; 20])]);
            assert!(text.contains("cut off"), "{text}");
            assert_eq!(counted(), before + 1);
        }

        /// Both calls closed before the marker (the caller logged past the limit afterwards):
        /// both are indexed, nothing is counted, on as off.
        #[test]
        fn cpi_calls_closed_before_the_cut_are_unchanged() {
            let fx = CpiFixture::new();
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
            logs.extend(rome_logs_at(&fx.program, 2, &[0x22], 0, "Succeed(Returned)", 222));
            logs.push("Program log: a long message the cut ends here".to_string());
            logs.push(CUT.to_string());
            logs.push(close(&fx.caller));
            let calls = || vec![rome_call(1, 2), rome_call(2, 2)];
            let before = counted();
            let (off, _) = run_reject(&fx, logs.clone(), calls(), false);
            let (on, text) = run_reject(&fx, logs, calls(), true);
            assert_eq!(off.len(), 2);
            assert_eq!(on.len(), 2);
            for (a, b) in on.iter().zip(&off) {
                assert_eq!(a.tx.hash, b.tx.hash);
                assert_eq!(a.tx_result, b.tx_result);
            }
            assert!(!text.contains("not indexed"), "{text}");
            assert_eq!(counted(), before);
        }

        /// A CPI log with no cut: on equals off, nothing counted.
        #[test]
        fn an_untruncated_cpi_log_is_unchanged() {
            let fx = CpiFixture::new();
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", 111));
            logs.push(close(&fx.caller));
            let before = counted();
            let (off, _) = run_reject(&fx, logs.clone(), vec![rome_call(1, 2)], false);
            let (on, text) = run_reject(&fx, logs, vec![rome_call(1, 2)], true);
            assert_eq!(off.len(), 1);
            assert_eq!(on.len(), 1);
            assert_eq!(on[0].tx_result, off[0].tx_result);
            assert!(!text.contains("ERROR"), "{text}");
            assert_eq!(counted(), before);
        }
    }

    /// `solana_v1_sender_bound_id_slot`: a Solana-wallet external-V1 tx is keyed by
    /// `solana_v1_tx_id(keccak(0x02 || body), wallet)`, decided leg by leg from its own slot.
    mod sender_bound_id {
        use super::*;
        use crate::indexer::parsers::unsigned_tx::solana_v1_tx_id;
        use crate::instruction::Instruction as RomeIx;

        const GAS_A: u64 = 11;
        const GAS_B: u64 = 22;

        fn typed_body() -> Vec<u8> {
            let mut rlp = vec![0x02];
            rlp.extend_from_slice(&build_unsigned_rlp(1001, 7, 0, 0, 1_500_000, [0xab; 20], 0, &[]));
            rlp
        }

        fn signing_hash_of(rlp: &[u8]) -> H256 {
            H256::from(solana_sdk::keccak::hash(rlp).to_bytes())
        }

        fn wallet(n: u8) -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&[n; 32])
        }

        fn key_of(wallet: &ed25519_dalek::SigningKey) -> Pubkey {
            Pubkey::from(wallet.verifying_key().to_bytes())
        }

        fn sig(n: u8) -> SolSignature {
            SolSignature::from([n; 64])
        }

        /// `split_fee` | rlp, after the tag.
        fn do_tx_ix(rlp: &[u8]) -> Vec<u8> {
            let mut data = vec![RomeIx::DoTx as u8, 0];
            data.extend(0u64.to_le_bytes());
            data.extend_from_slice(rlp);
            data
        }

        fn leg_ix(rlp: &[u8]) -> Vec<u8> {
            let mut data = vec![RomeIx::DoTxIterative as u8];
            data.extend(iterative_leg_data(rlp));
            data
        }

        fn transmit_ix(hash: &H256, chunk: &[u8]) -> Vec<u8> {
            let mut data = vec![RomeIx::TransmitTx as u8];
            data.extend(0u64.to_le_bytes()); // holder
            data.extend(0u64.to_le_bytes()); // offset
            data.extend_from_slice(hash.as_bytes());
            data.extend(1001u64.to_le_bytes()); // chain
            data.extend_from_slice(chunk);
            data
        }

        fn holder_ix(hash: &H256) -> Vec<u8> {
            let mut data = vec![RomeIx::DoTxHolder as u8];
            data.extend(0u64.to_le_bytes()); // holder
            data.extend_from_slice(hash.as_bytes());
            data.extend(1001u64.to_le_bytes()); // chain
            data.push(0); // no fee recipient
            data.extend(0u64.to_le_bytes()); // priority fee
            data
        }

        fn holder_iterative_ix(hash: &H256) -> Vec<u8> {
            let mut data = vec![RomeIx::DoTxHolderIterative as u8];
            for n in [1u64, 2, 0, 3] {
                data.extend(n.to_le_bytes()); // unique, session, holder, limit
            }
            data.extend_from_slice(hash.as_bytes());
            data.extend(1001u64.to_le_bytes()); // chain
            data.push(0); // no fee recipient
            data.extend(0u64.to_le_bytes()); // priority fee
            data
        }

        /// A Solana tx with the verifier of `wallet` over `signed_hash`, then one Rome
        /// instruction; `gas` is the result's, `None` a leg that carries no exit reason.
        fn wallet_tx(
            fx: &CpiFixture,
            signature: SolSignature,
            wallet: &ed25519_dalek::SigningKey,
            signed_hash: &H256,
            rome_ix: Vec<u8>,
            gas: Option<u64>,
        ) -> EncodedTransactionWithStatusMeta {
            let logs = match gas {
                Some(gas) => rome_logs(&fx.program, &[], 0, "Succeed(Returned)", gas),
                None => vec![
                    format!("Program {} invoke [1]", fx.program),
                    format!("Program {} success", fx.program),
                ],
            };
            build_cpi_tx(
                fx,
                signature,
                vec![
                    top_ix(ED25519, ed25519_verifier_data(wallet, signed_hash.as_bytes())),
                    top_ix(ROME, rome_ix),
                ],
                None,
                logs,
            )
        }

        /// A Solana tx with one Rome instruction and nothing before it.
        fn plain_tx(
            fx: &CpiFixture,
            signature: SolSignature,
            rome_ix: Vec<u8>,
            gas: Option<u64>,
        ) -> EncodedTransactionWithStatusMeta {
            let logs = match gas {
                Some(gas) => rome_logs(&fx.program, &[], 0, "Succeed(Returned)", gas),
                None => vec![
                    format!("Program {} invoke [1]", fx.program),
                    format!("Program {} success", fx.program),
                ],
            };
            build_cpi_tx(fx, signature, vec![top_ix(ROME, rome_ix)], None, logs)
        }

        /// Parse each (slot, block) in order into one `DefaultTxParser`, with the setting as given.
        fn parse(
            fx: &CpiFixture,
            bound_from: Option<Slot>,
            blocks: &[(Slot, Vec<EncodedTransactionWithStatusMeta>)],
        ) -> DefaultTxParser {
            let mut tx_parser = DefaultTxParser::new();
            for (slot, txs) in blocks {
                SolanaBlockParser::new(CPI_CHAIN, &mut tx_parser, *slot, None)
                    .with_solana_v1_sender_bound_id_slot(bound_from)
                    .parse_block_transactions(*slot, txs, &fx.program)
                    .expect("block parses");
            }
            tx_parser
        }

        fn gas_of(tx: &FinalizedTx) -> U256 {
            tx.tx_result.gas_report.gas_value
        }

        fn by_from(txs: &[FinalizedTx], key: &Pubkey) -> FinalizedTx {
            txs.iter()
                .find(|tx| tx.tx.from == derive_synthetic_sender(key))
                .unwrap_or_else(|| panic!("no tx from {key}"))
                .clone()
        }

        /// Two wallets, one body, one slot: two txs, two results, the right sender on each.
        #[test]
        fn two_wallets_with_the_same_body_in_one_slot_are_two_txs() {
            let fx = CpiFixture::new();
            let (a, b) = (wallet(9), wallet(10));
            let (ka, kb) = (key_of(&a), key_of(&b));
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let block = || {
                vec![(
                    SLOT_NUMBER,
                    vec![
                        wallet_tx(&fx, sig(1), &a, &h, do_tx_ix(&rlp), Some(GAS_A)),
                        wallet_tx(&fx, sig(2), &b, &h, do_tx_ix(&rlp), Some(GAS_B)),
                    ],
                )]
            };

            for from in [SLOT_NUMBER, SLOT_NUMBER - 1] {
                let parser = parse(&fx, Some(from), &block());
                assert!(parser.is_slot_complete(SLOT_NUMBER));
                let txs = parser.finalize_slot(SLOT_NUMBER).unwrap();
                assert_eq!(txs.len(), 2, "from slot {from}");
                for (key, gas, signature) in [(ka, GAS_A, sig(1)), (kb, GAS_B, sig(2))] {
                    let tx = by_from(&txs, &key);
                    assert_eq!(tx.tx.hash, solana_v1_tx_id(&h, &key));
                    assert_ne!(tx.tx.hash, h);
                    assert_eq!(tx.signing_hash, Some(h));
                    assert_eq!(tx.origination, Origination::SolanaUnsigned);
                    assert_eq!(tx.solana_signer, Some(key));
                    assert_eq!(gas_of(&tx), U256::from(gas), "each wallet keeps its own result");
                    assert_eq!(tx.sol_txs, vec![(SLOT_NUMBER, signature)]);
                    assert_eq!(tx.tx.nonce.as_u64(), 7);
                }
                assert_ne!(txs[0].tx.hash, txs[1].tx.hash);
            }
        }

        /// Unset, or a slot not reached: the output is what it was before the setting, byte for byte
        /// (both wallets under the signing hash).
        #[test]
        fn below_the_slot_or_unset_the_output_is_unchanged() {
            let fx = CpiFixture::new();
            let (a, b) = (wallet(9), wallet(10));
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let block = || {
                vec![(
                    SLOT_NUMBER,
                    vec![
                        wallet_tx(&fx, sig(1), &a, &h, do_tx_ix(&rlp), Some(GAS_A)),
                        wallet_tx(&fx, sig(2), &b, &h, do_tx_ix(&rlp), Some(GAS_B)),
                        wallet_tx(&fx, sig(3), &a, &h, leg_ix(&rlp), Some(GAS_A)),
                    ],
                )]
            };
            let off = parse(&fx, None, &block()).finalize_slot(SLOT_NUMBER).unwrap();
            let before = parse(&fx, Some(SLOT_NUMBER + 1), &block())
                .finalize_slot(SLOT_NUMBER)
                .unwrap();
            assert_eq!(off, before);
            assert_eq!(off.len(), 1, "setting off: one entry under the signing hash");
            assert_eq!(off[0].tx.hash, h);
            assert_eq!(off[0].signing_hash, None);
            assert_eq!(off[0].origination, Origination::SolanaUnsigned);
        }

        /// Iterative legs of two wallets with the same body interleave across slots; every
        /// leg is keyed by its own slot, each wallet's session stays its own.
        #[test]
        fn interleaved_iterative_legs_across_slots_keep_each_wallet_apart() {
            let fx = CpiFixture::new();
            let (a, b) = (wallet(9), wallet(10));
            let (ka, kb) = (key_of(&a), key_of(&b));
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let blocks = vec![
                (
                    120,
                    vec![
                        wallet_tx(&fx, sig(1), &a, &h, leg_ix(&rlp), None),
                        wallet_tx(&fx, sig(2), &b, &h, leg_ix(&rlp), None),
                    ],
                ),
                (
                    121,
                    vec![
                        wallet_tx(&fx, sig(4), &b, &h, leg_ix(&rlp), Some(GAS_B)),
                        wallet_tx(&fx, sig(3), &a, &h, leg_ix(&rlp), Some(GAS_A)),
                    ],
                ),
            ];

            let txs = parse(&fx, Some(120), &blocks).finalize_slot(121).unwrap();
            assert_eq!(txs.len(), 2);
            let (ta, tb) = (by_from(&txs, &ka), by_from(&txs, &kb));
            assert_eq!(ta.tx.hash, solana_v1_tx_id(&h, &ka));
            assert_eq!(tb.tx.hash, solana_v1_tx_id(&h, &kb));
            assert_eq!(gas_of(&ta), U256::from(GAS_A));
            assert_eq!(gas_of(&tb), U256::from(GAS_B));
            assert_eq!(ta.sol_txs, vec![(120, sig(1)), (121, sig(3))]);
            assert_eq!(tb.sol_txs, vec![(120, sig(2)), (121, sig(4))]);
            assert_eq!(ta.signing_hash, Some(h));

            // N between the two slots: no boundary guard. The slot-120 legs sit under the signing
            // hash, the slot-121 legs under the bound ids, with only the legs from 121 on.
            let straddle = parse(&fx, Some(121), &blocks).finalize_slot(121).unwrap();
            assert_eq!(straddle.len(), 2);
            for (key, signature) in [(ka, sig(3)), (kb, sig(4))] {
                let tx = by_from(&straddle, &key);
                assert_eq!(tx.tx.hash, solana_v1_tx_id(&h, &key));
                assert_eq!(tx.sol_txs, vec![(121, signature)]);
            }

            // Unset: one tx under the signing hash, as before.
            let off = parse(&fx, None, &blocks).finalize_slot(121).unwrap();
            assert_eq!(off.len(), 1);
            assert_eq!(off[0].tx.hash, h);
        }

        /// A holder route with an unsigned body gets the bound id, the synthetic sender and
        /// `SolanaUnsigned`; the wallet is kept with each result.
        #[test]
        fn a_holder_route_unsigned_body_gets_the_bound_id_and_its_own_wallet() {
            let fx = CpiFixture::new();
            let (a, b) = (wallet(9), wallet(10));
            let (ka, kb) = (key_of(&a), key_of(&b));
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let block = |first: (&ed25519_dalek::SigningKey, u8, u64), second: (&ed25519_dalek::SigningKey, u8, u64)| {
                vec![(
                    SLOT_NUMBER,
                    vec![
                        plain_tx(&fx, sig(9), transmit_ix(&h, &rlp), None),
                        wallet_tx(&fx, sig(first.1), first.0, &h, holder_ix(&h), Some(first.2)),
                        wallet_tx(&fx, sig(second.1), second.0, &h, holder_ix(&h), Some(second.2)),
                    ],
                )]
            };

            // Wallet A's execute comes first in the block, then B's.
            let parser = parse(&fx, Some(SLOT_NUMBER), &block((&a, 1, GAS_A), (&b, 2, GAS_B)));
            assert!(parser.is_slot_complete(SLOT_NUMBER));
            let txs = parser.finalize_slot(SLOT_NUMBER).unwrap();
            assert_eq!(txs.len(), 1, "the chunks carry no verifier: one entry per holder hash");
            let tx = &txs[0];
            assert_eq!(tx.tx.hash, solana_v1_tx_id(&h, &ka));
            assert_eq!(tx.tx.from, derive_synthetic_sender(&ka));
            assert_eq!(gas_of(tx), U256::from(GAS_A), "A's result under A's id, never B's wallet");
            assert_eq!(tx.signing_hash, Some(h));
            assert_eq!(tx.origination, Origination::SolanaUnsigned);
            assert_eq!(tx.solana_signer, Some(ka));
            assert_eq!(tx.tx.nonce.as_u64(), 7);

            // Order swapped: B's result is the first, and B is its wallet.
            let txs = parse(&fx, Some(SLOT_NUMBER), &block((&b, 2, GAS_B), (&a, 1, GAS_A)))
                .finalize_slot(SLOT_NUMBER)
                .unwrap();
            assert_eq!(txs.len(), 1);
            assert_eq!(txs[0].tx.hash, solana_v1_tx_id(&h, &kb));
            assert_eq!(txs[0].tx.from, derive_synthetic_sender(&kb));
            assert_eq!(gas_of(&txs[0]), U256::from(GAS_B));

            // Off, or a slot not reached: 0x0, no sender, `Ecdsa`, as today.
            for bound_from in [None, Some(SLOT_NUMBER + 1)] {
                let txs = parse(&fx, bound_from, &block((&a, 1, GAS_A), (&b, 2, GAS_B)))
                    .finalize_slot(SLOT_NUMBER)
                    .unwrap();
                assert_eq!(txs.len(), 1);
                assert_eq!(txs[0].tx.hash, H256::zero());
                assert_eq!(txs[0].tx.from, Address::zero());
                assert_eq!(txs[0].origination, Origination::Ecdsa);
                assert_eq!(txs[0].solana_signer, None);
                assert_eq!(txs[0].signing_hash, None);
            }
        }

        /// The same through `DoTxHolderIterative`.
        #[test]
        fn a_holder_iterative_leg_gets_the_bound_id() {
            let fx = CpiFixture::new();
            let a = wallet(9);
            let ka = key_of(&a);
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let blocks = vec![(
                SLOT_NUMBER,
                vec![
                    plain_tx(&fx, sig(9), transmit_ix(&h, &rlp), None),
                    wallet_tx(&fx, sig(1), &a, &h, holder_iterative_ix(&h), Some(GAS_A)),
                ],
            )];
            let txs = parse(&fx, Some(SLOT_NUMBER), &blocks).finalize_slot(SLOT_NUMBER).unwrap();
            assert_eq!(txs.len(), 1);
            assert_eq!(txs[0].tx.hash, solana_v1_tx_id(&h, &ka));
            assert_eq!(txs[0].tx.from, derive_synthetic_sender(&ka));
            assert_eq!(txs[0].origination, Origination::SolanaUnsigned);
            assert_eq!(txs[0].signing_hash, Some(h));

            let off = parse(&fx, None, &blocks).finalize_slot(SLOT_NUMBER).unwrap();
            assert_eq!(off[0].tx.hash, H256::zero());
        }

        /// A signed (ECDSA) body through a holder is not turned into a wallet tx by a verifier
        /// that happens to authorise its hash: the body decides, as the program does.
        #[tokio::test]
        async fn a_signed_holder_body_ignores_a_verifier_over_its_hash() {
            use ethers::{
                signers::Signer,
                types::{transaction::eip2718::TypedTransaction, TransactionRequest},
            };
            let fx = CpiFixture::new();
            let ecdsa = create_wallet();
            let request: TypedTransaction = TransactionRequest::new()
                .from(ecdsa.address())
                .to(Address::from([0xab; 20]))
                .value(0u64)
                .gas(21_000u64)
                .gas_price(1u64)
                .nonce(5u64)
                .chain_id(1001u64)
                .into();
            let signature = ecdsa.sign_transaction(&request).await.unwrap();
            let rlp = request.rlp_signed(&signature).to_vec();
            let h = signing_hash_of(&rlp);
            let stray = wallet(9);
            let blocks = vec![(
                SLOT_NUMBER,
                vec![
                    plain_tx(&fx, sig(9), transmit_ix(&h, &rlp), None),
                    wallet_tx(&fx, sig(1), &stray, &h, holder_ix(&h), Some(GAS_A)),
                ],
            )];
            let on = parse(&fx, Some(SLOT_NUMBER), &blocks).finalize_slot(SLOT_NUMBER).unwrap();
            let off = parse(&fx, None, &blocks).finalize_slot(SLOT_NUMBER).unwrap();
            assert_eq!(on, off);
            assert_eq!(on.len(), 1);
            assert_eq!(on[0].tx.from, ecdsa.address());
            assert_eq!(on[0].origination, Origination::Ecdsa);
            assert_eq!(on[0].solana_signer, None);
            assert_eq!(on[0].signing_hash, None);
        }

        /// A `DoTx` issued by CPI (`index_cpi_rome_calls`) goes through the same handler: bound
        /// id with the setting reached, the signing hash without.
        #[test]
        fn a_cpi_do_tx_gets_the_bound_id_too() {
            let fx = CpiFixture::new();
            let a = wallet(9);
            let ka = key_of(&a);
            let rlp = typed_body();
            let h = signing_hash_of(&rlp);
            let mut logs = vec![open(&fx.caller, 1)];
            logs.extend(rome_logs_at(&fx.program, 2, &[0x11], 0, "Succeed(Returned)", GAS_A));
            logs.push(close(&fx.caller));
            let run = |bound_from: Option<Slot>| {
                let tx = build_cpi_tx(
                    &fx,
                    sig(1),
                    vec![
                        top_ix(ED25519, ed25519_verifier_data(&a, h.as_bytes())),
                        top_ix(CALLER, vec![0u8]),
                    ],
                    Some(vec![(
                        1u8,
                        vec![inner_ix(ROME, vec![PDA, PDA_BALANCE], do_tx_ix(&rlp), Some(2))],
                    )]),
                    logs.clone(),
                );
                let mut tx_parser = DefaultTxParser::new();
                SolanaBlockParser::new(CPI_CHAIN, &mut tx_parser, SLOT_NUMBER, None)
                    .with_per_instruction_tx_result(true)
                    .with_index_cpi_rome_calls(true)
                    .with_solana_v1_sender_bound_id_slot(bound_from)
                    .parse_block_transactions(SLOT_NUMBER, &[tx], &fx.program)
                    .expect("block parses");
                tx_parser.finalize_slot(SLOT_NUMBER).unwrap()
            };
            let on = run(Some(SLOT_NUMBER));
            assert_eq!(on.len(), 1);
            assert_eq!(on[0].tx.hash, solana_v1_tx_id(&h, &ka));
            assert_eq!(on[0].tx.from, derive_synthetic_sender(&ka));
            assert_eq!(on[0].signing_hash, Some(h));
            for off in [run(None), run(Some(SLOT_NUMBER + 1))] {
                assert_eq!(off.len(), 1);
                assert_eq!(off[0].tx.hash, h);
                assert_eq!(off[0].signing_hash, None);
            }
        }
    }
}
