use {
    crate::{
        emulation_api::{EmulationApi, ExitReasonKind},
        error::{ProgramResult, RomeEvmError},
        indexer::parsers::log_parser,
        Emulation,
    },
    ethers::{
        prelude::transaction::eip2718::TypedTransaction,
        types::{NameOrAddress, TransactionRequest, TxHash, U256, Bytes,}
    },
    rome_evm::{
        tx::legacy::Legacy as LegacyTx, H160 as EvmH160, HEAP_USAGE_LOG,
    },
    rome_obs::{meter::OtelMeter, KeyValue, Value},
    rome_solana::{batch::V1_MAX_ACCOUNTS, solana_rpc_client::SolanaRpcClient},
    solana_bincode::limited_deserialize,
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    solana_sdk::{
        pubkey::Pubkey, account::Account, clock::Clock, sysvar::clock,
    },
    solana_sdk_ids::bpf_loader_upgradeable,
    std::{
        sync::Arc, rc::Rc, cell::RefCell, collections::HashMap,
    },
    solana_svm_log_collector::LogCollector,
    rlp::{
        Decodable, Rlp,
    },
};

pub struct RomeEvmUtil;

// The emulator must never produce more account entries than v1 can encode.
// The authoritative admission check is deliberately deferred to the v1
// message composer: it compiles the complete instruction set, deduplicates
// payer/program ids against emulator accounts, then checks its actual static
// key array against `v1::MAX_ADDRESSES`. A pre-compose `64 - N` budget is
// unsound because N depends on whether those keys were already reported.
const MAX_ALLOWED_ACCOUNTS: usize = V1_MAX_ACCOUNTS;

impl RomeEvmUtil {
    /// Convert [U256] to [rome_evm::U256]
    pub fn cast_u256(value: U256) -> rome_evm::U256 {
        let mut buf = [0; 32];

        value.to_big_endian(&mut buf);

        rome_evm::U256::from_big_endian(&buf)
    }

    /// Convert eth [TransactionRequest] to rome [Legacy]
    pub fn cast_transaction_request(value: &TransactionRequest, chain_id: u64) -> LegacyTx {
        LegacyTx {
            nonce: value.nonce.unwrap_or_default().as_u64(), // todo: load from chain?
            gas_price: value.gas_price.map(Self::cast_u256).unwrap_or_default(),
            gas_limit: value.gas.map(Self::cast_u256).unwrap_or_default(),
            to: value.to.clone().map(|v| match v {
                NameOrAddress::Address(addr) => EvmH160::from(addr.0),
                NameOrAddress::Name(_) => EvmH160::default(),
            }),
            value: value.value.map(Self::cast_u256).unwrap_or_default(),
            data: Some(value.data.clone().unwrap_or_default().to_vec()),
            chain_id: value
                .chain_id
                .map(|a| a.as_u64().into())
                .unwrap_or(chain_id.into()),
            from: value.from.map(|v| EvmH160::from(v.0)).unwrap_or_default(),
            ..Default::default()
        }
    }
}

// check for revert
pub fn check_exit_reason(emulation: &Emulation) -> ProgramResult<()> {
    let Some(vm) = emulation.vm() else {
        return Ok(());
    };

    match vm.exit_reason_kind() {
        ExitReasonKind::Succeed => Ok(()),
        ExitReasonKind::Revert => {
            let mes = vm
                .return_value()
                .and_then(log_parser::decode_revert)
                .map(|a| format!("execution reverted: {}", a))
                .unwrap_or("execution reverted".to_string());

            let hex = vm
                .return_value()
                .map(|a| format!("0x{}", hex::encode(a)))
                .unwrap_or("0x".to_string());

            Err(RomeEvmError::EmulationRevert(mes, hex))
        }
        // Under emulator-inproc the inner ExitError/ExitFatal variant is
        // Debug-formatted; under emulator-rpc the wire only carries the
        // outer tag. EmulationApi::vm().exit_reason_kind() intentionally
        // exposes only the tag so both paths agree.
        ExitReasonKind::Error => Err(RomeEvmError::EmulationError("Error".to_string())),
        ExitReasonKind::Fatal => Err(RomeEvmError::EmulationError("Fatal".to_string())),
        ExitReasonKind::StepLimitReached => {
            Err(RomeEvmError::EmulationError("StepLimitReached".to_string()))
        }
    }
}

pub fn check_accounts_len(emulation: &Emulation) -> ProgramResult<()> {
    if emulation.accounts_len() > MAX_ALLOWED_ACCOUNTS {
        return Err(RomeEvmError::TooManyAccounts(emulation.accounts_len()));
    }

    Ok(())
}

pub fn metric_err(err: String, hash: TxHash, prefix: String) {
    let attr = vec![
        KeyValue::new("hash", Value::String(hash.to_string().into())),
        KeyValue::new("type", Value::String(prefix.into())),
        KeyValue::new("err", Value::String(err.into())),
    ];

    if let Some(metrics) = OtelMeter::get() {
        metrics.count("error".into(), Some(&attr))
    }
}

pub fn metric_count(name: &str) {
    if let Some(metrics) = OtelMeter::get() {
        metrics.count(name.into(), None)
    }
}

pub fn load_upgradeable_program (
    cli: &Arc<dyn SolanaRpcClient>,
    program_id: &Pubkey
) -> ProgramResult<(Account, Pubkey, Account)> {
    let acc = cli
        .get_account_storage()
        .get_account(&program_id)?
        .ok_or(RomeEvmError::Custom(format!("Failed to read program from chain: {}", program_id)))?;

    if acc.owner != bpf_loader_upgradeable::id() {
        let err = format!("rome-evm program owned by {}, expected {}", acc.owner, bpf_loader_upgradeable::id());
        return Err(RomeEvmError::Custom(err))
    }

    match limited_deserialize(&acc.data, u64::MAX)? {
        UpgradeableLoaderState::Program { programdata_address: key } => {
            let upgradeable = cli
                .get_account_storage()
                .get_account(&key)?
                .ok_or(RomeEvmError::Custom(format!("Failed to read upgradeable program from chain: {}", key)))?;

            Ok((acc, key, upgradeable))
        },
        _ => Err(RomeEvmError::Custom(format!("expected upgradeable program_id {}", program_id))),
    }
}

/// The log collector of one Mollusk measurement run. With `unlimited` off it is the runtime default
/// (10,000 bytes: a line that would pass the limit is dropped, which can drop the closing
/// `Heap` line `heap_usage` reads). With it on there is no limit, so the `Heap` line is always
/// present. It changes only what the measurement can read, never the transaction.
pub fn measure_log_collector(unlimited: bool) -> Rc<RefCell<LogCollector>> {
    if unlimited {
        LogCollector::new_ref_with_limit(None)
    } else {
        LogCollector::new_ref()
    }
}

pub fn heap_usage(logger: Rc<RefCell<LogCollector>>) -> ProgramResult<u32> {
    let borrow = logger.borrow();
    let lines = borrow.get_recorded_content();
    
    for line in lines {
        if let Some(rest) = line.strip_prefix(&format!("Program log: {}", HEAP_USAGE_LOG)) {

            match rest.trim().parse::<u32>() {
                Ok(used) => {
                    let used = used.div_ceil(1024) * 1024;  // round up to 1 KiB
                    return Ok(used)
                },
                Err(e) => return Err(RomeEvmError::Custom(format!("cannot parse heap log: {}", e)))
            }
        }
    }

    Err(RomeEvmError::Custom("heap log not found".to_string()))
}


pub fn rlp_to_tx_typed (rlp: &Bytes, ed25519_path: bool) -> ProgramResult<TypedTransaction> {
    let vec = rlp.to_vec();
    let rlp_ = Rlp::new(&vec);
    let tx_typed = if ed25519_path {
        TypedTransaction::decode(&rlp_)?
    } else {
        TypedTransaction::decode_signed(&rlp_)?.0
    };

    Ok(tx_typed)
}

/// Chain Clock advanced to the NEXT block — the earliest block a SENT leg can
/// land in. Decoded from the Clock sysvar account the emulation already fetched
/// into `original` (zero new RPC; the emulator records it there for exactly
/// this). Returns None when the account is absent or undecodable, so the caller
/// falls back to today's `Clock::get()` sizing path.
///
/// Why next-block is ACCURATE, not merely a safe over-estimate: the emulation
/// runs in ~10ms, a Solana slot is ~400ms, and sign->submit->land spans at least
/// one slot. So a sent leg virtually always lands in a LATER slot than the one
/// the emulation read the clock at — on-chain `timeElapsed >= 1` — and a monotone
/// `now > last` time-gated branch that fires on-chain also fires in the sizing.
///
/// Transform: `unix_timestamp + 1` — block.timestamp is second-granular, so +1s
/// makes any such branch (e.g. UniswapV2Pair `_update`'s oracle-accumulation
/// step, +31,673 CU) also fire in the sizing run. `slot + 1` — the next block,
/// for slot/number-gated logic.
///
/// Same-slot landing (deliberate, known trade): we cannot know the landing slot
/// at compose time, so we assume next-block unconditionally. On the RARE case a
/// leg lands in the same second (`timeElapsed == 0` on-chain, branch NOT taken),
/// the sized budget over-includes the branch step — a small over-budget (spare
/// CU, minor fee). That is the SAFE direction, never an under-request — the
/// failure this fix removes. The over-budget is bounded by the branch step
/// (~31.7K CU) and, on the atomic route, cannot silently over-request past the
/// per-tx CU cap: `AtomicTx::is_atomic` catches `cu > MAX_COMPUTE_UNIT_LIMIT`
/// first (routes iterative on Unknown flow, or fails closed client-side on a
/// known-atomic flow) so an over-cap request is never submitted to Solana.
pub fn next_block_clock(original: &HashMap<Pubkey, Account>) -> Option<Clock> {
    let acc = original.get(&clock::ID)?;
    let mut clk: Clock = limited_deserialize(&acc.data, u64::MAX).ok()?;
    clk.unix_timestamp += 1;
    clk.slot += 1;
    Some(clk)
}

#[cfg(test)]
mod next_block_clock_tests {
    use super::*;
    use solana_sdk::{clock::Clock, sysvar};

    fn clock_account(unix: i64, slot: u64) -> Account {
        let clock = Clock { unix_timestamp: unix, slot, ..Default::default() };
        Account {
            lamports: 1,
            data: bincode::serialize(&clock).unwrap(),
            owner: sysvar::id(),
            executable: false,
            rent_epoch: 0,
        }
    }

    // Decoding the Clock sysvar account already in `original` and advancing it
    // one block: +1 second (block.timestamp is second-granular) and +1 slot.
    #[test]
    fn advances_to_next_block() {
        let mut original = HashMap::new();
        original.insert(sysvar::clock::ID, clock_account(1_777_000_000, 100));

        let got = next_block_clock(&original).expect("clock account present");
        assert_eq!(got.unix_timestamp, 1_777_000_001);
        assert_eq!(got.slot, 101);
    }

    // No Clock account → None, so the caller falls back to today's Clock::get().
    #[test]
    fn absent_clock_returns_none() {
        let original: HashMap<Pubkey, Account> = HashMap::new();
        assert!(next_block_clock(&original).is_none());
    }
}

/// The emulator-side ceiling is the v1 maximum itself. The precise wire
/// decision belongs to `rome_solana::batch::v1::check_v1_account_bound`,
/// after `try_compile_with_config` has accounted for every instruction,
/// payer and program id.
#[cfg(all(test, feature = "emulator-inproc"))]
mod max_allowed_accounts_tests {
    use super::*;
    use crate::ItemInput;
    use emulator::Flow;
    use std::collections::{BTreeMap, HashMap};

    fn emulation_with_n_accounts(n: usize) -> Emulation {
        let mut emu = Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls: 0,
            flow: Flow::Unknown,
        };
        for _ in 0..n {
            emu.insert_account(
                Pubkey::new_unique(),
                ItemInput::new(solana_sdk_ids::system_program::ID),
            );
        }
        emu
    }

    #[test]
    fn accounts_at_63_are_accepted() {
        assert!(check_accounts_len(&emulation_with_n_accounts(63)).is_ok());
    }

    #[test]
    fn accounts_at_64_are_accepted_pending_exact_v1_composition() {
        assert!(check_accounts_len(&emulation_with_n_accounts(64)).is_ok());
    }

    #[test]
    fn accounts_over_64_are_rejected() {
        assert!(check_accounts_len(&emulation_with_n_accounts(65)).is_err());
    }
}

#[cfg(test)]
mod measure_log_tests {
    use super::*;

    // `measure_unlimited_log`: the runtime drops a log line that would take the log past
    // 10,000 bytes. In a ~200-600 byte band the big line fits but the closing `Heap` line does
    // not, and `heap_usage` refused the transaction.
    fn program_log(collector: &Rc<RefCell<LogCollector>>, lines: &[String]) {
        let mut c = collector.borrow_mut();
        for line in lines {
            c.log(line);
        }
    }

    fn big_event_then_heap(event_len: usize) -> Vec<String> {
        vec![
            "Program Rome111111111111111111111111111111111111111 invoke [1]".to_string(),
            format!("Program data: {}", "A".repeat(event_len)),
            "Program log: Heap 5000".to_string(),
        ]
    }

    #[test]
    fn heap_line_dropped_by_the_default_limit_is_an_error() {
        let c = measure_log_collector(false);
        program_log(&c, &big_event_then_heap(9_910));
        assert!(c.borrow().get_recorded_content().iter().any(|l| l == "Log truncated"));
        assert!(heap_usage(c).is_err());
    }

    #[test]
    fn unlimited_collector_measures_a_log_over_10_kb() {
        for event_len in [9_910, 9_950, 10_500, 40_000] {
            let c = measure_log_collector(true);
            program_log(&c, &big_event_then_heap(event_len));
            assert!(!c.borrow().get_recorded_content().iter().any(|l| l == "Log truncated"));
            assert_eq!(heap_usage(c).unwrap(), 5 * 1024, "event of {event_len} bytes");
        }
    }

    #[test]
    fn logs_under_10_kb_measure_the_same_with_and_without_the_limit() {
        for event_len in [0, 100, 9_000] {
            let lines = big_event_then_heap(event_len);
            let (limited, unlimited) = (measure_log_collector(false), measure_log_collector(true));
            program_log(&limited, &lines);
            program_log(&unlimited, &lines);
            assert_eq!(limited.borrow().get_recorded_content(), unlimited.borrow().get_recorded_content());
            assert_eq!(heap_usage(limited).unwrap(), heap_usage(unlimited).unwrap());
        }
    }
}
