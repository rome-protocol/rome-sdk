//! Account discovery that sees the instructions running BEFORE the call in the
//! same Solana tx.
//!
//! A Solana wallet folds fund-in (create ATA, `ActivateAta`, token transfers)
//! and the call into one v1 tx. Discovery that emulates the call alone reads the
//! state before the fund-in, so the discovered account set is wrong for the real
//! tx. This module runs the earlier instructions first and hands the call's
//! emulation the resulting state.
//!
//! How: [`apply_pre_instructions`] runs each instruction in Mollusk, in order,
//! against an [`OverlayStore`] over the live storage, and merges each
//! instruction's account writes into the overlay, so instruction N+1 and the
//! call see instruction N's writes (the same post-state threading the pack path
//! does between `DoTx` instructions). Program ELFs are read from the storage
//! like any other account (SPL Token, Token-2022, the ATA program and the Rome
//! program are on chain); the System program is a Mollusk builtin and needs no
//! ELF.
//!
//! Hard rules:
//! - Opt-in only. With no pre-instructions, [`emulate_after_pre_instructions`]
//!   calls the emulation closure with the storage it was given, unchanged, and
//!   does not look at the exit reason: the answer is exactly today's. Nothing
//!   here sits on the pack path, `emulate_call`, the send path or `eth_call`.
//! - Never the Rome EVM emulator for tags 17 / 18 (`DoTxUnsigned` /
//!   `ActivateAta`): the emulator maps both to `unimplemented!()`. `ActivateAta`
//!   is a plain SPL transfer, so it runs as an ordinary instruction on the Rome
//!   program's real ELF in Mollusk; `DoTxUnsigned` is refused.
//! - Fail closed when the option is used: a pre-instruction that fails (or runs
//!   past the CU bound) is an error naming its index; a call that does not
//!   succeed on the post-fund-in state is an error carrying the revert data.
//! - Nothing app-specific: no contract, program id, instruction form or account
//!   pattern of any app is a rule here. The rules are generic (counts, sizes,
//!   CU, allowed programs); an app that needs more programs gets a
//!   [`PreIxProfile`] in configuration.
//!
//! Bounds ([`PreIxLimits`], the defaults; a profile may set its own, never above
//! the fixed [`CEILINGS`]): at most 8 instructions, 16 accounts per instruction,
//! 16 distinct data accounts, 16 KiB per account, 64 KiB in total, 1.4M compute
//! units. Everything that can be refused without a read is refused first (counts,
//! allowed programs). Then ONE bounded read fetches all the distinct listed data
//! accounts with a `dataSlice` of `cap + 1` bytes ([`BoundedAccountReader`]): an
//! account longer than the cap, or all of them together over the total, is
//! refused before anything runs, and a large account is never downloaded. The
//! bytes that come back are the account data (complete when at most the cap).
//! After each instruction an account it grew past the cap (System `Allocate` /
//! `CreateAccount`) is refused before it is merged. The instructions run in
//! Mollusk with a per-call CU limit equal to what remains of the profile's
//! limit; the total is checked again after the fact.
//!
//! Programs (the standard set, the Rome program for `ActivateAta`, the profile's
//! added programs) are never sliced: they keep the program cache and their own
//! reads. An added program's code is
//! bounded first by a sliced read of the code ceiling + 1 bytes (its program
//! account, and its program data account for the upgradeable loader); the full
//! account is fetched only when it fits. An instruction may list an executable or loader-owned account only if
//! it is an allowed program of the selected profile, so a Token-2022 transfer
//! hook program or another program's CPI target that the profile did not add is
//! refused before it runs.
//!
//! The Mollusk run installs the chain's clock and rent into the process-wide
//! sysvar stubs from the same storage, exactly as `emulator::State::new` does
//! at the start of every emulation, and pins the current-block clock.

use {
    crate::{
        error::{ProgramResult, RomeEvmError},
        instruction::Instruction as RomeInstruction,
        tx::{overlay::OverlayStore, SENT_CU_PAD},
        util::check_exit_reason,
        AccountStorage, Emulation,
    },
    ethers::types::Address,
    mollusk::Mollusk,
    rome_solana::{
        batch::OwnedAtomicIxBatch,
        failover::no_answer_from_node,
        redact::{redact_urls_in, sanitize_client_error},
        solana_rpc_client::SolanaRpcClient,
    },
    serde::{Deserialize, Serialize},
    solana_bincode::limited_deserialize,
    solana_loader_v3_interface::state::UpgradeableLoaderState,
    solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT,
    solana_sdk::{
        account::Account, clock::Clock, hash::Hash, instruction::Instruction, pubkey::Pubkey,
        sysvar, transaction::VersionedTransaction,
    },
    solana_sdk_ids::{
        bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable,
        compute_budget, config, ed25519_program, feature, incinerator, loader_v4, native_loader,
        secp256k1_program, secp256r1_program, stake, system_program, vote,
        zk_elgamal_proof_program, zk_token_proof_program,
    },
    std::{
        collections::{HashMap, HashSet},
        panic::{catch_unwind, AssertUnwindSafe},
        str::FromStr,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    },
};

/// Default: most instructions one request may carry (ComputeBudget ones, which
/// are skipped, count toward the limit).
pub const MAX_PRE_INSTRUCTIONS: usize = 8;
/// Most data bytes one pre-instruction may carry (the v1 tx size limit).
pub const MAX_PRE_IX_DATA: usize = 4096;
/// Default: most compute units all pre-instructions together may use (the tx
/// limit).
pub const MAX_PRE_IX_CU: u64 = 1_400_000;

/// The bounds of a pre-instruction request. [`PreIxLimits::default`] is the
/// built-in default profile's; a [`PreIxProfile`] may carry its own, never above
/// [`CEILINGS`] ([`PreIxLimits::validate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PreIxLimits {
    /// Most instructions in the request (ComputeBudget ones included).
    pub max_instructions: usize,
    /// Most accounts one instruction may list.
    pub max_accounts_per_instruction: usize,
    /// Most distinct data (non-program) accounts the whole request may list.
    pub max_distinct_accounts: usize,
    /// Most data bytes any one account may hold, read or written.
    pub max_account_bytes: usize,
    /// Most data bytes all the listed data accounts may hold together.
    pub max_total_bytes: usize,
    /// Most compute units all the instructions may use together.
    pub max_cu: u64,
}

impl Default for PreIxLimits {
    fn default() -> Self {
        Self {
            max_instructions: MAX_PRE_INSTRUCTIONS,
            max_accounts_per_instruction: 16,
            max_distinct_accounts: 16,
            max_account_bytes: 16 * 1024,
            max_total_bytes: 64 * 1024,
            max_cu: MAX_PRE_IX_CU,
        }
    }
}

/// The fixed ceilings: no setting and no profile may be above them. They are
/// code, not configuration.
pub const CEILINGS: PreIxLimits = PreIxLimits {
    max_instructions: 8,
    max_accounts_per_instruction: 32,
    max_distinct_accounts: 32,
    max_account_bytes: 64 * 1024,
    max_total_bytes: 256 * 1024,
    max_cu: 1_400_000,
};

/// Most programs one profile may add to the allowed set.
pub const MAX_ADDED_PROGRAMS: usize = 4;

/// Most bytes of code an added program may have: its program account (a
/// non-upgradeable loader keeps the ELF there) and its program data account
/// (the upgradeable loader) are each at most this long. A fixed ceiling, code
/// and not configuration: whoever controls an added program's upgrades cannot
/// make a request copy more than this per instruction. The Rome program and the
/// standard programs are not added programs and are not limited by it.
pub const MAX_ADDED_PROGRAM_CODE_BYTES: usize = 2 * 1024 * 1024;

impl PreIxLimits {
    /// `Err(why)` when any value is above its fixed ceiling ([`CEILINGS`]).
    pub fn validate(&self) -> Result<(), String> {
        fn check<T: PartialOrd + std::fmt::Display>(
            name: &str,
            value: T,
            ceiling: T,
        ) -> Result<(), String> {
            if value > ceiling {
                return Err(format!(
                    "pre-instruction limit {name} is {value}, above the fixed ceiling {ceiling}"
                ));
            }
            Ok(())
        }
        check("max_instructions", self.max_instructions, CEILINGS.max_instructions)?;
        check(
            "max_accounts_per_instruction",
            self.max_accounts_per_instruction,
            CEILINGS.max_accounts_per_instruction,
        )?;
        check(
            "max_distinct_accounts",
            self.max_distinct_accounts,
            CEILINGS.max_distinct_accounts,
        )?;
        check("max_account_bytes", self.max_account_bytes, CEILINGS.max_account_bytes)?;
        check("max_total_bytes", self.max_total_bytes, CEILINGS.max_total_bytes)?;
        check("max_cu", self.max_cu, CEILINGS.max_cu)
    }
}

/// An app's configuration for pre-instructions: the EVM contracts it calls, the
/// Solana programs it adds to the allowed set, and its limits. The built-in
/// default profile ([`PreIxProfile::default`]) adds nothing and uses the default
/// limits: today's programs only. Profiles come from configuration; no app is
/// known to the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreIxProfile {
    /// The profile's name (`opts.profile` selects it).
    pub name: String,
    /// EVM contract addresses a call to which selects this profile.
    pub contracts: Vec<Address>,
    /// Solana programs added to the allowed set (at most [`MAX_ADDED_PROGRAMS`];
    /// never the Rome program, a loader or a builtin).
    pub added_programs: Vec<Pubkey>,
    /// This profile's bounds, at or below [`CEILINGS`].
    pub limits: PreIxLimits,
}

/// The built-in default profile's name.
pub const DEFAULT_PROFILE_NAME: &str = "default";

impl Default for PreIxProfile {
    fn default() -> Self {
        Self {
            name: DEFAULT_PROFILE_NAME.to_string(),
            contracts: Vec::new(),
            added_programs: Vec::new(),
            limits: PreIxLimits::default(),
        }
    }
}

/// Loaders and builtins: a profile can never add one as a program.
fn reserved_program_kind(key: &Pubkey) -> Option<&'static str> {
    let loaders = [
        bpf_loader::ID,
        bpf_loader_deprecated::ID,
        bpf_loader_upgradeable::ID,
        loader_v4::ID,
    ];
    if loaders.contains(key) {
        return Some("a loader");
    }
    let builtins = [
        system_program::ID,
        compute_budget::ID,
        native_loader::ID,
        // The address lookup table program (its id as text: the SDK carries no
        // ALT surface, see `rome-sdk/tests/no_alt_surface.rs`).
        parse_const("AddressLookupTab1e1111111111111111111111111"),
        config::ID,
        ed25519_program::ID,
        secp256k1_program::ID,
        secp256r1_program::ID,
        feature::ID,
        incinerator::ID,
        stake::ID,
        stake::config::ID,
        vote::ID,
        zk_token_proof_program::ID,
        zk_elgamal_proof_program::ID,
        sysvar::id(),
    ];
    builtins.contains(key).then_some("a builtin")
}

impl PreIxProfile {
    /// `Err(why)` when the profile is not allowed: limits above a ceiling, more
    /// than [`MAX_ADDED_PROGRAMS`] added programs, or an added program that is the
    /// Rome program (`rome_program`, when known), a loader or a builtin.
    pub fn validate(&self, rome_program: Option<&Pubkey>) -> Result<(), String> {
        self.limits
            .validate()
            .map_err(|why| format!("{why} (profile {})", self.name))?;
        if self.added_programs.len() > MAX_ADDED_PROGRAMS {
            return Err(format!(
                "pre-instruction profile {}: {} added programs, maximum is {MAX_ADDED_PROGRAMS}",
                self.name,
                self.added_programs.len()
            ));
        }
        for key in &self.added_programs {
            if Some(key) == rome_program {
                return Err(format!(
                    "pre-instruction profile {}: cannot add the Rome program {key}",
                    self.name
                ));
            }
            if let Some(kind) = reserved_program_kind(key) {
                return Err(format!(
                    "pre-instruction profile {}: cannot add {key}, it is {kind}",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

fn parse_const(s: &str) -> Pubkey {
    Pubkey::from_str(s).expect("static program id is valid base58")
}

/// The SPL Associated Token Account program id.
pub fn ata_program_id() -> Pubkey {
    parse_const(ATA_PROGRAM)
}

/// The SPL Token program id.
pub fn token_program_id() -> Pubkey {
    parse_const(TOKEN_PROGRAM)
}

/// The SPL Token-2022 program id.
pub fn token_2022_program_id() -> Pubkey {
    parse_const(TOKEN_2022_PROGRAM)
}

/// How long a cached program (and its program data) is served before it is read
/// again. An upgrade of an allow-listed program shows up within this time.
pub const DEFAULT_PROGRAM_CACHE_TTL: Duration = Duration::from_secs(60);

struct CachedProgram {
    fetched: Instant,
    program: Account,
    /// The program data account (address, account) of an upgradeable program.
    data: Option<(Pubkey, Account)>,
}

/// Small cache of the allow-listed programs' accounts and ELFs (Rome ~1 MB,
/// Token-2022 ~711 KB, ATA, Token): without it every request re-reads them from
/// the RPC. Bounded by construction: only allowed program ids are ever cached
/// (the five fixed ones plus at most [`MAX_ADDED_PROGRAMS`] per configured
/// profile), each for at most the TTL. Programs cannot be written by an allowed
/// pre-instruction, so the overlay never changes them.
pub struct PreIxProgramCache {
    ttl: Duration,
    entries: Mutex<HashMap<Pubkey, CachedProgram>>,
}

impl PreIxProgramCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, key: &Pubkey) -> Option<(Account, Option<(Pubkey, Account)>)> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        match entries.get(key) {
            Some(entry) if entry.fetched.elapsed() < self.ttl => {
                Some((entry.program.clone(), entry.data.clone()))
            }
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    fn put(&self, key: Pubkey, program: Account, data: Option<(Pubkey, Account)>) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.insert(
            key,
            CachedProgram {
                fetched: Instant::now(),
                program,
                data,
            },
        );
    }
}

impl Default for PreIxProgramCache {
    fn default() -> Self {
        Self::new(DEFAULT_PROGRAM_CACHE_TTL)
    }
}

impl std::fmt::Debug for PreIxProgramCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreIxProgramCache")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

/// Which programs a pre-instruction may call. Always allowed: System, SPL
/// Token, Token-2022, the ATA program, and the selected [`PreIxProfile`]'s added
/// programs. ComputeBudget instructions are accepted and skipped (they do not
/// change account state). The Rome program is allowed only for `ActivateAta`
/// (tag 18), and only when its id is set here; a Rome program instruction with
/// any other tag, `DoTxUnsigned` (17) included, is refused.
///
/// The same list bounds the instruction's ACCOUNTS: Mollusk loads and can run
/// every executable account an instruction lists (a Token-2022 transfer on a
/// mint with a transfer hook CPIs into the hook program, which anyone can
/// deploy). So an instruction that lists an executable or program/program data
/// account that is not an allowed program is refused before it runs, and the
/// Rome program may never be listed as an account.
///
/// Cloning shares the program cache: build one allowlist at start-up and clone
/// it per request; [`PreIxAllowlist::with_profile`] selects the request's
/// profile on the clone and keeps the shared cache.
#[derive(Debug, Clone, Default)]
pub struct PreIxAllowlist {
    rome_program: Option<Pubkey>,
    profile: PreIxProfile,
    cache: Arc<PreIxProgramCache>,
}

fn is_standard_program(key: &Pubkey) -> bool {
    *key == system_program::ID
        || *key == token_program_id()
        || *key == token_2022_program_id()
        || *key == ata_program_id()
}

fn is_loader_owned(account: &Account) -> bool {
    account.owner == bpf_loader::ID
        || account.owner == bpf_loader_deprecated::ID
        || account.owner == bpf_loader_upgradeable::id()
}

impl PreIxAllowlist {
    /// Standard programs plus the Rome program's `ActivateAta`, default profile.
    pub fn new(rome_program: Pubkey) -> Self {
        Self {
            rome_program: Some(rome_program),
            profile: PreIxProfile::default(),
            cache: Arc::default(),
        }
    }

    /// Standard programs only; any Rome program instruction is refused.
    pub fn standard_only() -> Self {
        Self::default()
    }

    /// Replace the program cache with one that serves entries for `ttl`
    /// (`Duration::ZERO` turns caching off).
    pub fn with_program_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache = Arc::new(PreIxProgramCache::new(ttl));
        self
    }

    /// The same allowlist (and cache) for the selected `profile`: allowed
    /// programs become the standard ones, the Rome `ActivateAta` and the
    /// profile's added programs; the limits become the profile's. `Err` when the
    /// profile is not valid ([`PreIxProfile::validate`]).
    pub fn with_profile(mut self, profile: PreIxProfile) -> Result<Self, String> {
        profile.validate(self.rome_program.as_ref())?;
        self.profile = profile;
        Ok(self)
    }

    /// The selected profile.
    pub fn profile(&self) -> &PreIxProfile {
        &self.profile
    }

    /// The selected profile's limits.
    pub fn limits(&self) -> &PreIxLimits {
        &self.profile.limits
    }

    fn is_added_program(&self, key: &Pubkey) -> bool {
        self.profile.added_programs.contains(key)
    }

    /// An added program's code must not be longer than
    /// [`MAX_ADDED_PROGRAM_CODE_BYTES`] (`account` is the program account or its
    /// program data account). Checked on the fetched account, before it is
    /// cached or run; the standard programs and the Rome program are not limited.
    fn check_added_program_size(&self, key: &Pubkey, account: &Account) -> Result<(), String> {
        if self.is_added_program(key) && account.data.len() > MAX_ADDED_PROGRAM_CODE_BYTES {
            return Err(format!(
                "added program {key} has more than {MAX_ADDED_PROGRAM_CODE_BYTES} bytes of code; \
                 the code of an added program may be at most {MAX_ADDED_PROGRAM_CODE_BYTES} bytes \
                 (a fixed proxy limit, not a setting)"
            ));
        }
        Ok(())
    }

    /// A program of the selected profile that may be listed as an account and
    /// is never read as data: the standard set and the profile's added programs.
    fn is_allowed_program(&self, key: &Pubkey) -> bool {
        is_standard_program(key) || self.is_added_program(key)
    }

    /// `Ok(true)` run it, `Ok(false)` skip it (ComputeBudget), `Err(why)` refuse it.
    fn classify(&self, ix: &Instruction) -> Result<bool, String> {
        let id = ix.program_id;
        if id == compute_budget::ID {
            return Ok(false);
        }
        if self.is_allowed_program(&id) {
            return Ok(true);
        }
        if self.rome_program == Some(id) {
            return match ix.data.first() {
                Some(tag) if *tag == RomeInstruction::ActivateAta as u8 => Ok(true),
                Some(tag) => Err(format!(
                    "Rome program instruction with tag {tag} is not allowed \
                     (only ActivateAta, tag {})",
                    RomeInstruction::ActivateAta as u8
                )),
                None => Err("Rome program instruction without data is not allowed".to_string()),
            };
        }
        Err(format!("program {id} is not allowed"))
    }

    /// Programs whose account and ELF are cached: the allowed programs (System
    /// is a builtin and has none) and the Rome program.
    fn is_cacheable(&self, key: &Pubkey) -> bool {
        *key != system_program::ID
            && (self.is_allowed_program(key) || self.rome_program == Some(*key))
    }

    /// The Rome program is never a listed account (checked without any read).
    fn check_listed_keys(&self, ix: &Instruction) -> Result<(), String> {
        for meta in &ix.accounts {
            if self.rome_program == Some(meta.pubkey) {
                return Err(format!(
                    "the Rome program {} may only be the top-level program of an \
                     ActivateAta instruction, not a listed account",
                    meta.pubkey
                ));
            }
        }
        Ok(())
    }

    /// One listed account must be data, not code: refuse an executable or
    /// program/program data account unless it is an allowed program.
    fn check_data_account(&self, key: &Pubkey, account: &Account) -> Result<(), String> {
        if !self.is_allowed_program(key) && (account.executable || is_loader_owned(account)) {
            return Err(format!(
                "account {key} is a program or program data account that is not allowed"
            ));
        }
        Ok(())
    }

    /// Every account the instruction lists must be data, not code (see
    /// [`Self::check_data_account`]); the Rome program is never allowed as a
    /// listed account.
    fn check_listed_accounts(
        &self,
        ix: &Instruction,
        store: &HashMap<Pubkey, Account>,
    ) -> Result<(), String> {
        self.check_listed_keys(ix)?;
        for meta in &ix.accounts {
            if let Some(account) = store.get(&meta.pubkey) {
                self.check_data_account(&meta.pubkey, account)?;
            }
        }
        Ok(())
    }
}

/// The one bounded read up front: `getMultipleAccounts` with a `dataSlice` of
/// `slice_len` bytes from offset 0 (see
/// `SolanaRpcClient::get_multiple_accounts_sliced`). One entry per key, in
/// order; each account's data is at most `slice_len` bytes. Errors are plain
/// text and must not carry a provider URL.
pub trait BoundedAccountReader: Send + Sync {
    fn get_multiple_accounts_sliced(
        &self,
        keys: &[Pubkey],
        slice_len: usize,
    ) -> Result<Vec<Option<Account>>, String>;
}

/// [`BoundedAccountReader`] over the SDK's Solana RPC client (the
/// `LoadSplitClient` or a plain node client). Blocking: it waits for the async
/// read on the runtime it was built in, so call the functions that take it from
/// a blocking context (`spawn_blocking`), as for the rest of this module.
pub struct RpcBoundedReader {
    client: Arc<dyn SolanaRpcClient>,
    runtime: tokio::runtime::Handle,
    unanswered: Arc<AtomicBool>,
}

impl RpcBoundedReader {
    /// Build it on a tokio runtime (async context or a `spawn_blocking` thread).
    pub fn new(client: Arc<dyn SolanaRpcClient>) -> ProgramResult<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            RomeEvmError::Custom("pre-instruction accounts: no tokio runtime".to_string())
        })?;
        let unanswered = Arc::new(AtomicBool::new(false));
        Ok(Self {
            client,
            runtime,
            unanswered,
        })
    }

    /// Set once a read of this reader got no answer from the node. The error of the
    /// read is only text, so this is how a caller tells.
    pub fn unanswered_reads(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.unanswered)
    }
}

impl RpcBoundedReader {
    /// The account storage AND the bounded reader of one request, both from ONE
    /// read node. With a client that spreads reads over several nodes
    /// (`LoadSplitClient`), `get_account_storage()` and a separate
    /// `RpcBoundedReader::new` would each take the next node, so one request could
    /// read the listed accounts from one node and the programs, sysvars and EVM
    /// state from another (at a different slot). A single-node client behaves
    /// exactly as before. Build it on a tokio runtime, like [`Self::new`].
    pub fn pinned(
        client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<(Arc<dyn AccountStorage>, Self)> {
        let node = client.pinned_read_client().unwrap_or(client);
        let storage = node.get_account_storage();
        let reader = Self::new(node)?;
        Ok((storage, reader))
    }
}

impl BoundedAccountReader for RpcBoundedReader {
    fn get_multiple_accounts_sliced(
        &self,
        keys: &[Pubkey],
        slice_len: usize,
    ) -> Result<Vec<Option<Account>>, String> {
        self.runtime
            .block_on(self.client.get_multiple_accounts_sliced(keys, slice_len))
            .map_err(|e| {
                if no_answer_from_node(&e) {
                    self.unanswered.store(true, Ordering::SeqCst);
                }
                redact_urls_in(&sanitize_client_error(e).to_string())
            })
    }
}

fn pre_err(index: usize, why: impl std::fmt::Display) -> RomeEvmError {
    RomeEvmError::Custom(format!("pre-instruction {index}: {why}"))
}

/// A refusal that belongs to the request as a whole, not to one instruction.
fn pre_err_request(why: impl std::fmt::Display) -> RomeEvmError {
    RomeEvmError::Custom(format!("pre-instruction accounts: {why}"))
}

/// A System program account as Mollusk expects a builtin: native-loader owned.
fn native_system_account() -> Account {
    Account {
        lamports: 1,
        data: b"system_program".to_vec(),
        owner: native_loader::ID,
        executable: true,
        rent_epoch: 0,
    }
}

/// What a refusal says about the limits of the transaction itself: the proxy
/// bounds what a pre-instruction lists, never the transaction's own accounts.
const OWN_ACCOUNTS_NOT_LIMITED: &str = "the transaction's own accounts are not limited by this";

/// Where a limit is set, for the refusal texts: the proxy setting that holds it
/// for the profile in use (`pre_instruction_limits.<key>`, or the `limits` of the
/// selected named profile).
fn limit_setting(allow: &PreIxAllowlist, key: &str) -> String {
    let name = &allow.profile().name;
    if name == DEFAULT_PROFILE_NAME {
        format!("proxy setting pre_instruction_limits.{key}")
    } else {
        format!(
            "proxy setting pre_instruction_limits.{key}, or limits.{key} of the profile {name}"
        )
    }
}

/// The refusal for pre-instructions that use more compute units than the profile
/// allows in total.
fn cu_refusal(allow: &PreIxAllowlist, max_cu: u64) -> String {
    format!(
        "pre-instructions use more than {max_cu} CU; all pre-instructions together may use at \
         most {max_cu} CU ({})",
        limit_setting(allow, "max_cu"),
    )
}

/// Bound an added program's code with a sliced read BEFORE any full download:
/// each `(read, program)` pair names the account to read and the program its code
/// belongs to (the program account itself, or its program data account). Only
/// the profile's added programs are read; one bounded read of
/// [`MAX_ADDED_PROGRAM_CODE_BYTES`] + 1 bytes tells code over the ceiling from
/// code that fits without downloading the rest. A missing account is left to the
/// full read that follows, which names it.
///
/// Returns the accounts the slice holds whole (code at or under the ceiling is
/// shorter than the slice, so nothing was cut): the caller uses them in place of
/// a second download of the same account.
fn check_added_code_sizes(
    allow: &PreIxAllowlist,
    reader: &dyn BoundedAccountReader,
    pairs: &[(Pubkey, Pubkey)],
) -> Result<HashMap<Pubkey, Account>, String> {
    let pairs: Vec<&(Pubkey, Pubkey)> = pairs
        .iter()
        .filter(|(_, program)| allow.is_added_program(program))
        .collect();
    let mut held = HashMap::new();
    if pairs.is_empty() {
        return Ok(held);
    }
    let keys: Vec<Pubkey> = pairs.iter().map(|(read, _)| *read).collect();
    let accounts = reader
        .get_multiple_accounts_sliced(&keys, MAX_ADDED_PROGRAM_CODE_BYTES + 1)
        .map_err(|why| format!("account read failed: {why}"))?;
    if accounts.len() != keys.len() {
        return Err("account read returned the wrong number of accounts".to_string());
    }
    for ((read, program), account) in pairs.iter().zip(accounts) {
        if let Some(account) = account {
            allow.check_added_program_size(program, &account)?;
            // Past the check the account has at most the ceiling in bytes, below
            // the slice length: the slice is the whole account.
            held.insert(*read, account);
        }
    }
    Ok(held)
}

/// Read `keys` through the overlay, except the accounts `held` already has whole
/// from the sliced size check. An account an earlier instruction wrote is always
/// read through the overlay (its write wins over the chain).
fn read_reusing(
    overlay: &OverlayStore,
    keys: &[Pubkey],
    held: &HashMap<Pubkey, Account>,
) -> Result<Vec<Option<Account>>, String> {
    let to_read: Vec<Pubkey> = keys
        .iter()
        .filter(|key| !held.contains_key(key) || overlay.get_written(key).is_some())
        .copied()
        .collect();
    let mut read: HashMap<Pubkey, Option<Account>> = HashMap::with_capacity(to_read.len());
    if !to_read.is_empty() {
        let accounts = overlay.get_multiple_accounts(&to_read).map_err(read_err)?;
        if accounts.len() != to_read.len() {
            return Err("account read returned the wrong number of accounts".to_string());
        }
        read.extend(to_read.into_iter().zip(accounts));
    }
    Ok(keys
        .iter()
        .map(|key| match read.get(key) {
            Some(account) => account.clone(),
            None => held.get(key).cloned(),
        })
        .collect())
}

fn read_err(e: rome_evm::error::RomeProgramError) -> String {
    // Through `From<RomeProgramError>` so provider URLs are scrubbed.
    format!("account read failed: {}", RomeEvmError::from(e))
}

/// Run one instruction in Mollusk against the overlay. Returns the compute units
/// used and the accounts it changed (writable accounts whose state differs from
/// what was read), for the caller to merge. A data account is resolved from the
/// overlay's writes first, then from `prefetched` (the bounded read); programs
/// come from the cache or the overlay's base storage. `cu_limit` is the CU limit
/// of the Mollusk run (what remains of the profile's limit). `reader` bounds an
/// added program's code with a sliced read before it is downloaded in full.
fn run_one(
    overlay: &OverlayStore,
    reader: &dyn BoundedAccountReader,
    prefetched: &HashMap<Pubkey, Account>,
    allow: &PreIxAllowlist,
    ix: &Instruction,
    clock: &Option<Clock>,
    cu_limit: u64,
) -> Result<(u64, Vec<(Pubkey, Account)>), String> {
    // Unique keys, in order: every listed account, then the program.
    let mut seen = HashSet::new();
    let keys: Vec<Pubkey> = ix
        .accounts
        .iter()
        .map(|m| m.pubkey)
        .chain(std::iter::once(ix.program_id))
        .filter(|k| seen.insert(*k))
        .collect();

    let mut store: HashMap<Pubkey, Account> = HashMap::with_capacity(keys.len());
    let mut elfs: HashMap<Pubkey, Account> = HashMap::new();
    let mut to_fetch: Vec<Pubkey> = Vec::new();
    for key in &keys {
        if *key == system_program::ID {
            store.insert(*key, native_system_account());
        } else if let Some((program, data)) = allow.is_cacheable(key).then(|| allow.cache.get(key)).flatten() {
            store.insert(*key, program);
            if let Some((data_key, data_account)) = data {
                elfs.insert(data_key, data_account);
            }
        } else if allow.is_cacheable(key) {
            to_fetch.push(*key);
        } else if let Some(account) = overlay.get_written(key) {
            // A data account an earlier instruction wrote.
            store.insert(*key, account);
        } else if let Some(account) = prefetched.get(key) {
            store.insert(*key, account.clone());
        } else {
            return Err(format!("account {key} was not read up front"));
        }
    }

    if !to_fetch.is_empty() {
        // An added program whose account holds the code (non-upgradeable loader) is
        // bounded by a sliced read first; one that fits is used as sliced (the
        // slice holds the whole account), never downloaded a second time.
        let pairs: Vec<(Pubkey, Pubkey)> = to_fetch.iter().map(|key| (*key, *key)).collect();
        let held = check_added_code_sizes(allow, reader, &pairs)?;
        let fetched = read_reusing(overlay, &to_fetch, &held)?;
        for (key, account) in to_fetch.iter().zip(fetched) {
            let account = match account {
                Some(account) => account,
                None if *key == ix.program_id => {
                    return Err(format!("program {key} not found"));
                }
                // A missing account runs as an empty one, as on chain.
                None => Account::default(),
            };
            store.insert(*key, account);
        }
    }

    // Before anything runs: no listed account may be code beyond the allowed
    // programs (a hook program would run under Mollusk's CU limit).
    allow.check_listed_accounts(ix, &store)?;
    // An added program's code is bounded before it is cached or run.
    for key in &to_fetch {
        allow.check_added_program_size(key, &store[key])?;
    }

    // Programs read now (cache misses): upgradeable ones keep their ELF in a
    // separate program data account. After the check above, the only executable
    // accounts left here are allowed programs and the top-level program.
    let mut upgradeable: Vec<(Pubkey, Pubkey)> = Vec::new(); // (program, program data)
    for key in &to_fetch {
        let account = &store[key];
        if account.executable && account.owner == bpf_loader_upgradeable::id() {
            match limited_deserialize::<UpgradeableLoaderState>(&account.data, u64::MAX) {
                Ok(UpgradeableLoaderState::Program {
                    programdata_address,
                }) => upgradeable.push((*key, programdata_address)),
                _ => return Err(format!("{key} is not an upgradeable program account")),
            }
        }
    }
    if !upgradeable.is_empty() {
        let data_keys: Vec<Pubkey> = upgradeable.iter().map(|(_, data)| *data).collect();
        // The program data account is bounded by a sliced read BEFORE it is
        // downloaded in full: a program upgraded past the ceiling is refused
        // without ever fetching its whole account, and one that fits is used as
        // sliced.
        let pairs: Vec<(Pubkey, Pubkey)> =
            upgradeable.iter().map(|(program, data)| (*data, *program)).collect();
        let held = check_added_code_sizes(allow, reader, &pairs)?;
        let data_accounts = read_reusing(overlay, &data_keys, &held)?;
        for ((program, data_key), account) in upgradeable.iter().zip(data_accounts) {
            let account =
                account.ok_or_else(|| format!("program data account {data_key} not found"))?;
            // The program data account belongs to its program: the program's
            // bound applies to it.
            allow.check_added_program_size(program, &account)?;
            elfs.insert(*data_key, account);
        }
    }
    for key in &to_fetch {
        let account = &store[key];
        if account.executable && allow.is_cacheable(key) {
            let data = upgradeable
                .iter()
                .find(|(program, _)| program == key)
                .map(|(_, data_key)| (*data_key, elfs[data_key].clone()));
            allow.cache.put(*key, account.clone(), data);
        }
    }

    let originals = store.clone();
    // The payload of a panic is never returned (it can carry an upstream URL).
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mollusk = Mollusk::new(store, &elfs).map_err(|e| e.to_string())?;
        mollusk
            .execute_with_sysvar_at_cu_limit(ix, None, clock.clone(), cu_limit)
            .map_err(|e| e.to_string())
    }))
    .map_err(|_| "emulation panicked".to_string())??;

    if !Mollusk::is_success(&result) {
        // The CU limit is enforced inside Mollusk (what remains of max_cu): an
        // instruction that runs out fails here with its whole budget consumed.
        if result.compute_units_consumed >= cu_limit {
            return Err(cu_refusal(allow, allow.limits().max_cu));
        }
        return Err(format!("failed: {:?}", result.program_result));
    }

    let cu = result.compute_units_consumed;
    let writable: HashSet<Pubkey> = ix
        .accounts
        .iter()
        .filter(|m| m.is_writable)
        .map(|m| m.pubkey)
        .collect();
    let writes = result
        .resulting_accounts
        .into_iter()
        .filter(|(key, account)| writable.contains(key) && originals.get(key) != Some(account))
        .collect();
    Ok((cu, writes))
}

/// What running the pre-instructions produced.
pub struct PreIxOutcome {
    /// The live storage with the instructions' writes on top.
    pub overlay: OverlayStore,
    /// Compute units the instructions used in total (Mollusk-measured,
    /// ComputeBudget instructions excluded).
    pub cu: u64,
}

/// Run `pre_ixs` in order over `base` and return the overlay holding their
/// writes. Every instruction is checked against `allow` and the count and size
/// limits BEFORE anything is read or run, so a refused request costs no reads;
/// then `reader` makes the one bounded read of the listed data accounts and the
/// size limits are checked on what it returns, still before anything runs.
/// ComputeBudget instructions are skipped. An instruction that fails, or the CU
/// limit being passed, is an error naming the instruction's index in `pre_ixs`.
///
/// Blocking and CPU-bound: call it from a blocking context.
pub fn apply_pre_instructions(
    base: Arc<dyn AccountStorage>,
    reader: &dyn BoundedAccountReader,
    pre_ixs: &[Instruction],
    allow: &PreIxAllowlist,
) -> ProgramResult<OverlayStore> {
    apply_pre_instructions_measured(base, reader, pre_ixs, allow).map(|outcome| outcome.overlay)
}

/// [`apply_pre_instructions`] that also returns the measured compute units.
pub fn apply_pre_instructions_measured(
    base: Arc<dyn AccountStorage>,
    reader: &dyn BoundedAccountReader,
    pre_ixs: &[Instruction],
    allow: &PreIxAllowlist,
) -> ProgramResult<PreIxOutcome> {
    let limits = *allow.limits();
    if pre_ixs.len() > limits.max_instructions {
        return Err(RomeEvmError::Custom(format!(
            "too many pre-instructions: the request has {}; a request may carry at most {} \
             ({}; ComputeBudget instructions count)",
            pre_ixs.len(),
            limits.max_instructions,
            limit_setting(allow, "max_instructions"),
        )));
    }

    // Counts and programs, no read. `data_keys` are the distinct listed data
    // accounts of the instructions that run, in order, with the index of the
    // first instruction that lists them.
    let mut runnable: Vec<(usize, &Instruction)> = Vec::new();
    let mut data_keys: Vec<(Pubkey, usize)> = Vec::new();
    let mut data_seen: HashSet<Pubkey> = HashSet::new();
    for (index, ix) in pre_ixs.iter().enumerate() {
        if ix.accounts.len() > limits.max_accounts_per_instruction {
            return Err(pre_err(
                index,
                format!(
                    "lists {} accounts; a pre-instruction may list at most {} ({}; {})",
                    ix.accounts.len(),
                    limits.max_accounts_per_instruction,
                    limit_setting(allow, "max_accounts_per_instruction"),
                    OWN_ACCOUNTS_NOT_LIMITED,
                ),
            ));
        }
        if ix.data.len() > MAX_PRE_IX_DATA {
            return Err(pre_err(
                index,
                format!(
                    "carries {} data bytes; a pre-instruction may carry at most {MAX_PRE_IX_DATA} \
                     (a fixed proxy limit, not a setting)",
                    ix.data.len()
                ),
            ));
        }
        if allow.classify(ix).map_err(|why| pre_err(index, why))? {
            allow
                .check_listed_keys(ix)
                .map_err(|why| pre_err(index, why))?;
            for meta in &ix.accounts {
                if !allow.is_allowed_program(&meta.pubkey) && data_seen.insert(meta.pubkey) {
                    data_keys.push((meta.pubkey, index));
                }
            }
            if data_keys.len() > limits.max_distinct_accounts {
                return Err(pre_err(
                    index,
                    format!(
                        "lists {} distinct data accounts across all pre-instructions; the request \
                         may list at most {} ({}; {})",
                        data_keys.len(),
                        limits.max_distinct_accounts,
                        limit_setting(allow, "max_distinct_accounts"),
                        OWN_ACCOUNTS_NOT_LIMITED,
                    ),
                ));
            }
            runnable.push((index, ix));
        }
    }

    let overlay = OverlayStore::new(Arc::clone(&base));
    if runnable.is_empty() {
        return Ok(PreIxOutcome { overlay, cu: 0 });
    }

    // The one bounded read up front. A slice of cap + 1 bytes tells an account
    // longer than the cap from one that fits, and what comes back is the whole
    // account data when it fits.
    let mut prefetched: HashMap<Pubkey, Account> = HashMap::with_capacity(data_keys.len());
    if !data_keys.is_empty() {
        let keys: Vec<Pubkey> = data_keys.iter().map(|(key, _)| *key).collect();
        let slice_len = limits.max_account_bytes.saturating_add(1);
        let accounts = reader
            .get_multiple_accounts_sliced(&keys, slice_len)
            .map_err(|why| pre_err_request(format!("account read failed: {why}")))?;
        if accounts.len() != keys.len() {
            return Err(pre_err_request(
                "account read returned the wrong number of accounts",
            ));
        }
        let mut total: usize = 0;
        for ((key, index), account) in data_keys.iter().zip(accounts) {
            // A missing account runs as an empty one, as on chain.
            let account = account.unwrap_or_default();
            allow
                .check_data_account(key, &account)
                .map_err(|why| pre_err(*index, why))?;
            if account.data.len() > limits.max_account_bytes {
                return Err(pre_err(
                    *index,
                    format!(
                        "account {key} is longer than {} bytes; a listed account may hold at most {} \
                         bytes ({})",
                        limits.max_account_bytes,
                        limits.max_account_bytes,
                        limit_setting(allow, "max_account_bytes"),
                    ),
                ));
            }
            total = total.saturating_add(account.data.len());
            prefetched.insert(*key, account);
        }
        if total > limits.max_total_bytes {
            return Err(pre_err_request(format!(
                "the listed accounts hold {total} bytes together; they may hold at most {} bytes ({})",
                limits.max_total_bytes,
                limit_setting(allow, "max_total_bytes"),
            )));
        }
    }

    // Chain clock and rent, as `emulator::State::new` installs them.
    let (stubs, sysvars) = emulator::stubs::Stubs::from_chain_with_accounts(Arc::clone(&base))
        .map_err(RomeEvmError::from)?;
    let _ = solana_sdk::program_stubs::set_syscall_stubs(stubs);
    let clock: Option<Clock> = sysvars
        .iter()
        .find(|(key, _)| *key == sysvar::clock::ID)
        .and_then(|(_, account)| limited_deserialize::<Clock>(&account.data, u64::MAX).ok());

    let mut total_cu: u64 = 0;
    for (index, ix) in runnable {
        // What remains of the CU limit is this instruction's Mollusk limit.
        let remaining = limits.max_cu.saturating_sub(total_cu);
        let (cu, writes) = run_one(&overlay, reader, &prefetched, allow, ix, &clock, remaining)
            .map_err(|why| pre_err(index, why))?;
        total_cu = total_cu.saturating_add(cu);
        if total_cu > limits.max_cu {
            return Err(pre_err(index, cu_refusal(allow, limits.max_cu)));
        }
        // Write bound, before the writes are merged: no account an instruction
        // leaves behind may be longer than the cap (System Allocate / CreateAccount).
        for (key, account) in &writes {
            if account.data.len() > limits.max_account_bytes {
                return Err(pre_err(
                    index,
                    format!(
                        "account {key} would be {} bytes after the instruction; one account may hold \
                         at most {} bytes ({})",
                        account.data.len(),
                        limits.max_account_bytes,
                        limit_setting(allow, "max_account_bytes"),
                    ),
                ));
            }
        }
        overlay.merge_writes(writes);
    }
    Ok(PreIxOutcome {
        overlay,
        cu: total_cu,
    })
}

/// Compute-unit limit for a tx that carries the pre-instructions and then the
/// deposit: the deposit's own padded estimate plus the pre-instructions'
/// measured CU padded the same way ([`SENT_CU_PAD`]). `None` (the deposit's
/// estimate failed) stays `None`, the full budget, as in the plain composer.
/// Over the 1.4M tx limit is an error.
pub(crate) fn sized_cu(deposit_cu: Option<u32>, pre_cu: u64) -> ProgramResult<Option<u32>> {
    let Some(deposit_cu) = deposit_cu else {
        return Ok(None);
    };
    let pre_cu = u32::try_from(pre_cu).unwrap_or(u32::MAX);
    let total = deposit_cu.saturating_add(SENT_CU_PAD.apply(pre_cu));
    if total > MAX_COMPUTE_UNIT_LIMIT {
        return Err(pre_err_request(format!(
            "pre-instructions and the deposit need {total} CU; a transaction may use at most \
             {MAX_COMPUTE_UNIT_LIMIT} (a fixed Solana limit, not a setting)"
        )));
    }
    Ok(Some(total))
}

/// The instructions that go into the composed tx ahead of the deposit: the
/// pre-instructions in order, without ComputeBudget ones (the v1 transaction
/// carries its own compute limit).
pub(crate) fn tx_prefix(pre_ixs: &[Instruction]) -> Vec<Instruction> {
    pre_ixs
        .iter()
        .filter(|ix| ix.program_id != compute_budget::ID)
        .cloned()
        .collect()
}

/// Compose the unsigned v1 tx: `prefix` first, then the deposit instruction,
/// with `cu` / `heap` as its compute limit and heap frame.
pub(crate) fn compose_with_prefix(
    prefix: Vec<Instruction>,
    deposit_ix: Instruction,
    cu: Option<u32>,
    heap: Option<u32>,
    payer: &Pubkey,
    recent_blockhash: Hash,
) -> ProgramResult<VersionedTransaction> {
    OwnedAtomicIxBatch::new_composible_with_prefix_owned(prefix, deposit_ix, cu, heap, None)
        .compose_v1_solana_unsigned_tx_with_blockhash(payer, recent_blockhash)
        .map_err(|error| {
            RomeEvmError::Custom(format!("external deposit V1 compose failed: {error}"))
        })
}

/// Emulate with `emulate` over the state AFTER `pre_ixs`.
///
/// - `pre_ixs` empty: `emulate(base)` is returned as is, exactly today's answer
///   (same storage, no exit-reason check, `reader` never touched).
/// - otherwise: [`apply_pre_instructions`], then `emulate` over the overlay, then
///   the emulation must have succeeded: a revert (or any non-success exit) is
///   `Err` carrying the revert data ([`RomeEvmError::EmulationRevert`]).
pub fn emulate_after_pre_instructions<F>(
    base: Arc<dyn AccountStorage>,
    reader: &dyn BoundedAccountReader,
    pre_ixs: &[Instruction],
    allow: &PreIxAllowlist,
    emulate: F,
) -> ProgramResult<Emulation>
where
    F: FnOnce(Arc<dyn AccountStorage>) -> ProgramResult<Emulation>,
{
    if pre_ixs.is_empty() {
        return emulate(base);
    }
    let overlay = apply_pre_instructions(base, reader, pre_ixs, allow)?;
    let emulation = emulate(Arc::new(overlay))?;
    check_exit_reason(&emulation)?;
    Ok(emulation)
}

/// `rome_emulateCallAccounts` with pre-instructions: `emulator::emulate_call`
/// over the state after `pre_ixs`, returning the same [`Emulation`] the proxy
/// maps to its account list today. Blocking and CPU-bound, like `emulate_call`.
pub fn emulate_call_accounts_after(
    program_id: &Pubkey,
    legacy: rome_evm::tx::legacy::Legacy,
    storage: Arc<dyn AccountStorage>,
    reader: &dyn BoundedAccountReader,
    signer: &Pubkey,
    pre_ixs: &[Instruction],
    allow: &PreIxAllowlist,
) -> ProgramResult<Emulation> {
    emulate_after_pre_instructions(storage, reader, pre_ixs, allow, |storage| {
        emulator::emulate_call(program_id, legacy, storage, signer).map_err(RomeEvmError::from)
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        emulator::Flow,
        solana_sdk::{instruction::AccountMeta, rent::Rent},
        solana_sdk::message::VersionedMessage,
        std::{
            collections::BTreeMap,
            sync::{
                atomic::{AtomicUsize, Ordering},
                Mutex,
            },
        },
    };

    // Fixtures vendored in rome-evm (checked out beside this repo, as
    // Cargo.toml's path dependencies already require): the deployed SPL programs.
    const TOKENKEG_ELF: &[u8] =
        include_bytes!("../../../../rome-evm/program/tests/fixtures/elf/tokenkeg.so");
    const ATA_ELF: &[u8] =
        include_bytes!("../../../../rome-evm/program/tests/fixtures/elf/ata.so");
    // Hand-assembled SBPF v3 programs (agave's bpf-loader test ELFs, as in the
    // mollusk repo's fixtures): `mov r0, 0; exit`. Stand-ins for the Rome program
    // (`ActivateAta`) and for an app program a profile adds.
    const OK_ELF: &[u8] = include_bytes!("../../tests/fixtures/sbpfv3_return_ok.so");

    const LAMPORTS: u64 = 10_000_000_000;

    /// In-memory storage that counts its reads, and the bounded reader over the
    /// same accounts (its slices, calls and keys are recorded).
    struct MockStore {
        accounts: HashMap<Pubkey, Account>,
        reads: AtomicUsize,
        requested: Mutex<Vec<Pubkey>>,
        sliced_calls: AtomicUsize,
        sliced_lens: Mutex<Vec<usize>>,
        sliced_keys: Mutex<Vec<Pubkey>>,
        /// Keys asked of the full (unbounded) storage reads.
        full_keys: Mutex<Vec<Pubkey>>,
    }

    impl MockStore {
        fn new(accounts: Vec<(Pubkey, Account)>) -> Arc<Self> {
            Arc::new(Self {
                accounts: accounts.into_iter().collect(),
                reads: AtomicUsize::new(0),
                requested: Mutex::new(Vec::new()),
                sliced_calls: AtomicUsize::new(0),
                sliced_lens: Mutex::new(Vec::new()),
                sliced_keys: Mutex::new(Vec::new()),
                full_keys: Mutex::new(Vec::new()),
            })
        }
        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
        /// Bounded reads made so far.
        fn sliced_calls(&self) -> usize {
            self.sliced_calls.load(Ordering::SeqCst)
        }
        /// Every key asked for since the last call.
        fn take_requested(&self) -> Vec<Pubkey> {
            std::mem::take(&mut *self.requested.lock().unwrap())
        }
    }

    impl BoundedAccountReader for MockStore {
        fn get_multiple_accounts_sliced(
            &self,
            keys: &[Pubkey],
            slice_len: usize,
        ) -> Result<Vec<Option<Account>>, String> {
            self.sliced_calls.fetch_add(1, Ordering::SeqCst);
            self.sliced_lens.lock().unwrap().push(slice_len);
            self.sliced_keys.lock().unwrap().extend_from_slice(keys);
            self.requested.lock().unwrap().extend_from_slice(keys);
            Ok(keys
                .iter()
                .map(|key| {
                    self.accounts.get(key).cloned().map(|mut account| {
                        account.data.truncate(slice_len);
                        account
                    })
                })
                .collect())
        }
    }

    /// The old call shape: the mock is both the base storage and the bounded reader.
    fn apply_pre_instructions(
        base: Arc<MockStore>,
        ixs: &[Instruction],
        allow: &PreIxAllowlist,
    ) -> ProgramResult<OverlayStore> {
        let reader = Arc::clone(&base);
        super::apply_pre_instructions(base, reader.as_ref(), ixs, allow)
    }

    fn emulate_after_pre_instructions<F>(
        base: Arc<MockStore>,
        ixs: &[Instruction],
        allow: &PreIxAllowlist,
        emulate: F,
    ) -> ProgramResult<Emulation>
    where
        F: FnOnce(Arc<dyn AccountStorage>) -> ProgramResult<Emulation>,
    {
        let reader = Arc::clone(&base);
        super::emulate_after_pre_instructions(base, reader.as_ref(), ixs, allow, emulate)
    }

    /// A reader that must never be asked.
    struct PanicReader;
    impl BoundedAccountReader for PanicReader {
        fn get_multiple_accounts_sliced(
            &self,
            _: &[Pubkey],
            _: usize,
        ) -> Result<Vec<Option<Account>>, String> {
            panic!("the bounded read must not be touched");
        }
    }

    impl AccountStorage for MockStore {
        fn get_account(&self, pubkey: &Pubkey) -> rome_evm::error::Result<Option<Account>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.requested.lock().unwrap().push(*pubkey);
            self.full_keys.lock().unwrap().push(*pubkey);
            Ok(self.accounts.get(pubkey).cloned())
        }
        fn get_multiple_accounts(
            &self,
            pubkeys: &[Pubkey],
        ) -> rome_evm::error::Result<Vec<Option<Account>>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.requested.lock().unwrap().extend_from_slice(pubkeys);
            self.full_keys.lock().unwrap().extend_from_slice(pubkeys);
            Ok(pubkeys.iter().map(|p| self.accounts.get(p).cloned()).collect())
        }
    }

    fn sysvars() -> Vec<(Pubkey, Account)> {
        let clock = Clock {
            slot: 100,
            unix_timestamp: 1_700_000_000,
            ..Default::default()
        };
        vec![
            (
                sysvar::clock::ID,
                Account {
                    lamports: 1,
                    data: bincode::serialize(&clock).unwrap(),
                    owner: sysvar::id(),
                    executable: false,
                    rent_epoch: 0,
                },
            ),
            (
                sysvar::rent::ID,
                Account {
                    lamports: 1,
                    data: bincode::serialize(&Rent::default()).unwrap(),
                    owner: sysvar::id(),
                    executable: false,
                    rent_epoch: 0,
                },
            ),
        ]
    }

    fn wallet(lamports: u64) -> Account {
        Account {
            lamports,
            owner: system_program::ID,
            ..Default::default()
        }
    }

    fn system_transfer(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
        let mut data = vec![2, 0, 0, 0];
        data.extend_from_slice(&lamports.to_le_bytes());
        Instruction {
            program_id: system_program::ID,
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data,
        }
    }

    fn token_program_account() -> Account {
        Account {
            lamports: 1,
            data: TOKENKEG_ELF.to_vec(),
            owner: solana_sdk_ids::bpf_loader::ID,
            executable: true,
            rent_epoch: 0,
        }
    }

    /// The ATA program account and its program data account.
    fn ata_program_accounts() -> Vec<(Pubkey, Account)> {
        let data_key = Pubkey::new_unique();
        let program = bincode::serialize(&UpgradeableLoaderState::Program {
            programdata_address: data_key,
        })
        .unwrap();
        // The loader's 45-byte header, then the ELF.
        let mut data = vec![0u8; UpgradeableLoaderState::size_of_programdata_metadata()];
        bincode::serialize_into(
            &mut data[..],
            &UpgradeableLoaderState::ProgramData {
                slot: 0,
                upgrade_authority_address: Some(Pubkey::new_unique()),
            },
        )
        .unwrap();
        data.extend_from_slice(ATA_ELF);
        vec![
            (
                ata_program_id(),
                Account {
                    lamports: 1,
                    data: program,
                    owner: bpf_loader_upgradeable::id(),
                    executable: true,
                    rent_epoch: 0,
                },
            ),
            (
                data_key,
                Account {
                    lamports: 1,
                    data,
                    owner: bpf_loader_upgradeable::id(),
                    executable: false,
                    rent_epoch: 0,
                },
            ),
        ]
    }

    fn mint_account(token_program: Pubkey) -> Account {
        let mut data = vec![0u8; 82];
        data[44] = 6; // decimals
        data[45] = 1; // initialized
        Account {
            lamports: LAMPORTS,
            data,
            owner: token_program,
            executable: false,
            rent_epoch: 0,
        }
    }

    /// A 165-byte SPL token account: `mint`, `owner`, `amount`, state initialized.
    fn token_account(mint: Pubkey, owner: Pubkey, amount: u64) -> Account {
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(owner.as_ref());
        data[64..72].copy_from_slice(&amount.to_le_bytes());
        data[108] = 1; // initialized
        Account {
            lamports: LAMPORTS,
            data,
            owner: token_program_id(),
            executable: false,
            rent_epoch: 0,
        }
    }

    fn token_amount(account: &Account) -> u64 {
        u64::from_le_bytes(account.data[64..72].try_into().unwrap())
    }

    fn token_transfer(source: Pubkey, dest: Pubkey, owner: Pubkey, amount: u64) -> Instruction {
        let mut data = vec![3];
        data.extend_from_slice(&amount.to_le_bytes());
        Instruction {
            program_id: token_program_id(),
            accounts: vec![
                AccountMeta::new(source, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(owner, true),
            ],
            data,
        }
    }

    fn compute_budget_ix() -> Instruction {
        // SetComputeUnitLimit(1_400_000)
        let mut data = vec![2];
        data.extend_from_slice(&1_400_000u32.to_le_bytes());
        Instruction {
            program_id: compute_budget::ID,
            accounts: vec![],
            data,
        }
    }

    fn allow() -> PreIxAllowlist {
        PreIxAllowlist::new(Pubkey::new_unique())
    }

    /// `RomeEvmError::Custom` displays as `custom error: <message>`; the message is
    /// what carries the `pre-instruction ` / `too many pre-instructions` prefix.
    fn inner(text: &str) -> &str {
        text.strip_prefix("custom error: ").unwrap_or(text)
    }

    fn err_text(res: ProgramResult<OverlayStore>) -> String {
        match res {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    fn emulation(vm: Option<emulator::api::Vm>) -> Emulation {
        Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls: 0,
            flow: Flow::Unknown,
        }
    }

    fn reverted(data: Vec<u8>) -> Emulation {
        emulation(Some(emulator::api::Vm {
            exit_reason: ::rome_evm::ExitReason::Revert(evm::ExitRevert::Reverted),
            return_value: Some(data),
            steps_executed: 0,
            iteration_count: 0,
            exec_iteration_count: None,
        }))
    }

    // ---- allowlist and bounds: refused before any read ----

    #[test]
    fn program_not_allowed_is_refused_naming_its_index() {
        let base = MockStore::new(vec![]);
        let ixs = vec![
            system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1),
            Instruction {
                program_id: Pubkey::new_unique(),
                accounts: vec![],
                data: vec![],
            },
        ];
        let text = err_text(apply_pre_instructions(base.clone(), &ixs, &allow()));
        assert!(text.contains("pre-instruction 1"), "{text}");
        assert!(text.contains("not allowed"), "{text}");
        assert_eq!(base.reads(), 0, "refused before any read or run");
    }

    #[test]
    fn rome_program_with_a_tag_other_than_18_is_refused() {
        let rome = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome);
        for tag in [0u8, 1, 17, 19] {
            let base = MockStore::new(vec![]);
            let ix = Instruction {
                program_id: rome,
                accounts: vec![],
                data: vec![tag],
            };
            let text = err_text(apply_pre_instructions(base.clone(), &[ix], &allow));
            assert!(text.contains("pre-instruction 0"), "{text}");
            assert!(text.contains(&format!("tag {tag}")), "{text}");
            assert_eq!(base.reads(), 0);
        }
        // No data at all.
        let ix = Instruction {
            program_id: rome,
            accounts: vec![],
            data: vec![],
        };
        assert!(apply_pre_instructions(MockStore::new(vec![]), &[ix], &allow).is_err());
    }

    #[test]
    fn rome_program_is_refused_when_the_allowlist_has_none() {
        let rome = Pubkey::new_unique();
        let ix = Instruction {
            program_id: rome,
            accounts: vec![],
            data: vec![RomeInstruction::ActivateAta as u8],
        };
        let text = err_text(apply_pre_instructions(
            MockStore::new(vec![]),
            &[ix],
            &PreIxAllowlist::standard_only(),
        ));
        assert!(text.contains("not allowed"), "{text}");
    }

    #[test]
    fn activate_ata_on_the_rome_program_passes_the_allowlist() {
        let rome = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome);
        let ix = Instruction {
            program_id: rome,
            accounts: vec![],
            data: vec![RomeInstruction::ActivateAta as u8, 0, 0],
        };
        assert_eq!(allow.classify(&ix), Ok(true));
        // Past the allowlist it is run like any instruction: with the Rome
        // program absent from the storage it stops at the program read.
        let base = MockStore::new(sysvars());
        let text = err_text(apply_pre_instructions(base, &[ix], &allow));
        assert!(text.contains("pre-instruction 0"), "{text}");
        assert!(text.contains("not found"), "{text}");
    }

    #[test]
    fn more_than_eight_instructions_are_refused() {
        let ixs: Vec<Instruction> = (0..=MAX_PRE_INSTRUCTIONS).map(|_| compute_budget_ix()).collect();
        assert_eq!(ixs.len(), 9);
        let base = MockStore::new(vec![]);
        let text = err_text(apply_pre_instructions(base.clone(), &ixs, &allow()));
        assert!(text.contains("too many pre-instructions"), "{text}");
        assert_eq!(base.reads(), 0);

        // Exactly eight is fine.
        assert!(apply_pre_instructions(base, &ixs[..MAX_PRE_INSTRUCTIONS], &allow()).is_ok());
    }

    #[test]
    fn oversized_instruction_is_refused() {
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.data = vec![0u8; MAX_PRE_IX_DATA + 1];
        let text = err_text(apply_pre_instructions(MockStore::new(vec![]), &[ix], &allow()));
        assert!(text.contains("data bytes"), "{text}");

        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..=PreIxLimits::default().max_accounts_per_instruction)
            .map(|_| AccountMeta::new(Pubkey::new_unique(), false))
            .collect();
        let text = err_text(apply_pre_instructions(MockStore::new(vec![]), &[ix], &allow()));
        assert!(text.contains("accounts; a pre-instruction may list at most"), "{text}");
    }

    #[test]
    fn compute_budget_is_skipped_and_costs_no_read() {
        let base = MockStore::new(vec![]);
        let overlay = apply_pre_instructions(
            base.clone(),
            &[compute_budget_ix(), compute_budget_ix()],
            &allow(),
        )
        .expect("ComputeBudget instructions are accepted");
        assert_eq!(base.reads(), 0, "skipped, not run");
        // An empty overlay: a read falls through to the base.
        assert!(overlay.get_account(&Pubkey::new_unique()).unwrap().is_none());
    }

    // ---- running instructions in Mollusk ----

    #[test]
    fn system_transfer_to_a_missing_key_is_merged_and_visible() {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique(); // not in the storage
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([(from, wallet(LAMPORTS))])
                .collect(),
        );

        let overlay = apply_pre_instructions(
            base.clone(),
            &[compute_budget_ix(), system_transfer(from, to, 5_000_000)],
            &allow(),
        )
        .expect("transfer runs");

        let to_after = overlay.get_account(&to).unwrap().expect("created by the transfer");
        assert_eq!(to_after.lamports, 5_000_000);
        let from_after = overlay.get_account(&from).unwrap().unwrap();
        assert_eq!(from_after.lamports, LAMPORTS - 5_000_000);
        // The base is untouched.
        assert!(base.accounts.get(&to).is_none());
        assert_eq!(base.accounts.get(&from).unwrap().lamports, LAMPORTS);
    }

    #[test]
    fn instructions_run_in_order_over_each_others_writes() {
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let c = Pubkey::new_unique();
        let base = MockStore::new(sysvars().into_iter().chain([(a, wallet(LAMPORTS))]).collect());
        // b has no lamports in the storage: the second transfer only works on
        // the first one's result.
        let overlay = apply_pre_instructions(
            base,
            &[
                system_transfer(a, b, 6_000_000),
                system_transfer(b, c, 2_000_000),
            ],
            &allow(),
        )
        .expect("both run");
        assert_eq!(overlay.get_account(&b).unwrap().unwrap().lamports, 4_000_000);
        assert_eq!(overlay.get_account(&c).unwrap().unwrap().lamports, 2_000_000);
    }

    #[test]
    fn failing_pre_instruction_is_an_error_naming_its_index() {
        let funded = Pubkey::new_unique();
        let poor = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([(funded, wallet(LAMPORTS)), (poor, wallet(10))])
                .collect(),
        );
        let text = err_text(apply_pre_instructions(
            base,
            &[
                system_transfer(funded, Pubkey::new_unique(), 5_000_000),
                system_transfer(poor, Pubkey::new_unique(), 5_000_000),
            ],
            &allow(),
        ));
        assert!(text.contains("pre-instruction 1"), "{text}");
        assert!(text.contains("failed"), "{text}");
    }

    #[test]
    fn spl_token_transfer_is_merged_and_visible_to_the_following_read() {
        let mint = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_program_id(), token_program_account()),
                    (source, token_account(mint, owner, 1_000)),
                    (dest, token_account(mint, Pubkey::new_unique(), 5)),
                ])
                .collect(),
        );

        let overlay = apply_pre_instructions(
            base.clone(),
            &[token_transfer(source, dest, owner, 400)],
            &allow(),
        )
        .expect("SPL transfer runs on the real Token program");

        assert_eq!(token_amount(&overlay.get_account(&source).unwrap().unwrap()), 600);
        assert_eq!(token_amount(&overlay.get_account(&dest).unwrap().unwrap()), 405);
        assert_eq!(token_amount(base.accounts.get(&source).unwrap()), 1_000, "base untouched");
    }

    #[test]
    fn spl_transfer_over_the_balance_fails_naming_its_index() {
        let mint = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_program_id(), token_program_account()),
                    (source, token_account(mint, owner, 100)),
                    (dest, token_account(mint, Pubkey::new_unique(), 0)),
                ])
                .collect(),
        );
        let text = err_text(apply_pre_instructions(
            base,
            &[
                compute_budget_ix(),
                token_transfer(source, dest, owner, 100),
                token_transfer(source, dest, owner, 1),
            ],
            &allow(),
        ));
        assert!(text.contains("pre-instruction 2"), "{text}");
    }

    #[test]
    fn create_idempotent_ata_runs_on_the_real_ata_and_token_programs() {
        let wallet_key = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let (ata, _) = Pubkey::find_program_address(
            &[wallet_key.as_ref(), token_program_id().as_ref(), mint.as_ref()],
            &ata_program_id(),
        );
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain(ata_program_accounts())
                .chain([
                    (token_program_id(), token_program_account()),
                    (mint, mint_account(token_program_id())),
                    (payer, wallet(LAMPORTS)),
                ])
                .collect(),
        );
        // CreateIdempotent: payer, ata, wallet, mint, system, token.
        let ix = Instruction {
            program_id: ata_program_id(),
            accounts: vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(ata, false),
                AccountMeta::new_readonly(wallet_key, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(token_program_id(), false),
            ],
            data: vec![1],
        };

        let overlay = apply_pre_instructions(base, &[ix], &allow()).expect("ATA is created");

        let created = overlay.get_account(&ata).unwrap().expect("ATA exists after");
        assert_eq!(created.owner, token_program_id());
        assert_eq!(created.data.len(), 165);
        assert_eq!(&created.data[0..32], mint.as_ref());
        assert_eq!(&created.data[32..64], wallet_key.as_ref());
        assert_eq!(token_amount(&created), 0);
    }

    // ---- listed accounts may not be code (hook-program bypass) ----

    fn executable_account(owner: Pubkey) -> Account {
        Account {
            lamports: 1,
            data: vec![1, 2, 3],
            owner,
            executable: true,
            rent_epoch: 0,
        }
    }

    #[test]
    fn an_extra_executable_account_is_refused_before_anything_runs() {
        // A Token-2022 transfer on a hooked mint lists the hook program. The
        // standard program account holds garbage: had the instruction run, the
        // error would be a failed run, not the refusal below.
        let hook = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let mut ix = system_transfer(from, to, 1_000_000);
        ix.program_id = token_2022_program_id();
        ix.accounts.push(AccountMeta::new_readonly(hook, false));
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_2022_program_id(), executable_account(solana_sdk_ids::bpf_loader::ID)),
                    (hook, executable_account(bpf_loader_upgradeable::id())),
                    (from, wallet(LAMPORTS)),
                ])
                .collect(),
        );
        let text = err_text(apply_pre_instructions(base, &[ix], &allow()));
        assert!(text.contains("pre-instruction 0"), "{text}");
        assert!(text.contains(&hook.to_string()), "{text}");
        assert!(text.contains("not allowed"), "{text}");
    }

    #[test]
    fn a_listed_program_data_account_is_refused() {
        let data_account = Pubkey::new_unique();
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts.push(AccountMeta::new_readonly(data_account, false));
        let mut not_executable = executable_account(bpf_loader_upgradeable::id());
        not_executable.executable = false; // a program data account
        let base = MockStore::new(sysvars().into_iter().chain([(data_account, not_executable)]).collect());
        let text = err_text(apply_pre_instructions(base, &[ix], &allow()));
        assert!(text.contains(&data_account.to_string()), "{text}");
        assert!(text.contains("not allowed"), "{text}");
    }

    #[test]
    fn the_rome_program_listed_as_an_account_is_refused() {
        let rome = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome);
        // As an extra account of a Token instruction.
        let mut ix = token_transfer(Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts.push(AccountMeta::new_readonly(rome, false));
        let base = MockStore::new(sysvars().into_iter().chain([(token_program_id(), token_program_account())]).collect());
        let text = err_text(apply_pre_instructions(base, &[ix], &allow));
        assert!(text.contains("Rome program"), "{text}");
        assert!(text.contains("top-level"), "{text}");

        // And an ActivateAta listing its own program as an account.
        let ix = Instruction {
            program_id: rome,
            accounts: vec![AccountMeta::new_readonly(rome, false)],
            data: vec![RomeInstruction::ActivateAta as u8],
        };
        let base = MockStore::new(sysvars().into_iter().chain([(rome, executable_account(bpf_loader_upgradeable::id()))]).collect());
        let text = err_text(apply_pre_instructions(base, &[ix], &allow));
        assert!(text.contains("top-level"), "{text}");
    }

    // ---- program cache ----

    fn create_ata_ix(payer: Pubkey, wallet_key: Pubkey, mint: Pubkey) -> (Instruction, Pubkey) {
        let (ata, _) = Pubkey::find_program_address(
            &[wallet_key.as_ref(), token_program_id().as_ref(), mint.as_ref()],
            &ata_program_id(),
        );
        let ix = Instruction {
            program_id: ata_program_id(),
            accounts: vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(ata, false),
                AccountMeta::new_readonly(wallet_key, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(token_program_id(), false),
            ],
            data: vec![1],
        };
        (ix, ata)
    }

    #[test]
    fn programs_are_read_once_then_served_from_the_cache() {
        let payer = Pubkey::new_unique();
        let wallet_key = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let (ix, ata) = create_ata_ix(payer, wallet_key, mint);
        let ata_accounts = ata_program_accounts();
        let ata_data_key = ata_accounts[1].0;
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain(ata_accounts)
                .chain([
                    (token_program_id(), token_program_account()),
                    (mint, mint_account(token_program_id())),
                    (payer, wallet(LAMPORTS)),
                ])
                .collect(),
        );
        let allow = allow(); // one allowlist = one cache, shared by its clones

        let first = apply_pre_instructions(base.clone(), &[ix.clone()], &allow).expect("first run");
        let requested = base.take_requested();
        for key in [ata_program_id(), ata_data_key, token_program_id()] {
            assert!(requested.contains(&key), "first run reads {key}");
        }

        let second =
            apply_pre_instructions(base.clone(), &[ix.clone()], &allow.clone()).expect("cached run");
        let requested = base.take_requested();
        for key in [ata_program_id(), ata_data_key, token_program_id()] {
            assert!(!requested.contains(&key), "second run must not re-read {key}");
        }
        assert!(requested.contains(&payer), "accounts that are data are still read");
        for overlay in [first, second] {
            assert_eq!(overlay.get_account(&ata).unwrap().expect("created").data.len(), 165);
        }
    }

    #[test]
    fn a_zero_ttl_turns_the_cache_off() {
        let mint = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_program_id(), token_program_account()),
                    (source, token_account(mint, owner, 100)),
                    (dest, token_account(mint, Pubkey::new_unique(), 0)),
                ])
                .collect(),
        );
        let allow = allow().with_program_cache_ttl(Duration::ZERO);
        for _ in 0..2 {
            apply_pre_instructions(base.clone(), &[token_transfer(source, dest, owner, 1)], &allow)
                .expect("runs");
            assert!(base.take_requested().contains(&token_program_id()), "read every time");
        }
    }

    // ---- composed tx ----

    #[test]
    fn sized_cu_adds_the_padded_pre_instruction_cu_and_stays_within_the_limit() {
        // pre 20_000 CU -> + 10% = 22_000
        assert_eq!(sized_cu(Some(100_000), 20_000).unwrap(), Some(122_000));
        assert_eq!(sized_cu(Some(100_000), 0).unwrap(), Some(100_000));
        assert_eq!(sized_cu(None, 20_000).unwrap(), None, "no estimate stays the full budget");
        let text = sized_cu(Some(1_390_000), 20_000).unwrap_err().to_string();
        let text = inner(&text);
        // 1_390_000 + 22_000: names the value and the limit, says the limit is
        // fixed, and keeps the prefix the proxy maps to invalid params.
        assert_eq!(
            text,
            "pre-instruction accounts: pre-instructions and the deposit need 1412000 CU; a \
             transaction may use at most 1400000 (a fixed Solana limit, not a setting)"
        );
    }

    #[test]
    fn composed_tx_carries_the_pre_instructions_then_the_deposit() {
        let payer = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let transfer = system_transfer(payer, Pubkey::new_unique(), 5);
        let token = token_transfer(Pubkey::new_unique(), Pubkey::new_unique(), payer, 7);
        let deposit = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![AccountMeta::new(payer, true), AccountMeta::new_readonly(mint, false)],
            data: vec![0xAB, 0xCD],
        };

        // ComputeBudget instructions are dropped, the rest keep their order.
        let prefix = tx_prefix(&[compute_budget_ix(), transfer.clone(), compute_budget_ix(), token.clone()]);
        assert_eq!(prefix.len(), 2);

        let tx = compose_with_prefix(prefix, deposit.clone(), Some(150_000), Some(40 * 1024), &payer, Hash::default())
            .expect("composes");
        let VersionedMessage::V1(msg) = &tx.message else {
            panic!("expected a v1 message");
        };
        let program_of = |i: usize| msg.account_keys[msg.instructions[i].program_id_index as usize];
        assert_eq!(msg.instructions.len(), 3);
        assert_eq!(program_of(0), system_program::ID);
        assert_eq!(program_of(1), token_program_id());
        assert_eq!(program_of(2), deposit.program_id);
        assert_eq!(msg.instructions[0].data, transfer.data);
        assert_eq!(msg.instructions[1].data, token.data);
        assert_eq!(msg.instructions[2].data, deposit.data);
        assert_eq!(msg.config.compute_unit_limit, Some(150_000));
        assert_eq!(msg.config.heap_size, Some(40 * 1024));
    }

    // ---- emulate_after_pre_instructions ----

    #[test]
    fn the_call_is_emulated_over_the_post_pre_instruction_state() {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let base = MockStore::new(sysvars().into_iter().chain([(from, wallet(LAMPORTS))]).collect());
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_in = Arc::clone(&seen);

        let out = emulate_after_pre_instructions(
            base,
            &[system_transfer(from, to, 3_000_000)],
            &allow(),
            move |storage| {
                let lamports = storage.get_account(&to).unwrap().map(|a| a.lamports).unwrap_or(0);
                seen_in.store(lamports as usize, Ordering::SeqCst);
                Ok(emulation(None))
            },
        );
        assert!(out.is_ok());
        assert_eq!(seen.load(Ordering::SeqCst), 3_000_000, "the call saw the fund-in");
    }

    #[test]
    fn a_reverting_call_is_an_error_carrying_the_revert_data() {
        let from = Pubkey::new_unique();
        let base = MockStore::new(sysvars().into_iter().chain([(from, wallet(LAMPORTS))]).collect());
        let res = emulate_after_pre_instructions(
            base,
            &[system_transfer(from, Pubkey::new_unique(), 3_000_000)],
            &allow(),
            |_| Ok(reverted(vec![1, 2, 3, 4, 5])),
        );
        match res {
            Err(RomeEvmError::EmulationRevert(_, data)) => assert_eq!(data, "0x0102030405"),
            other => panic!("expected a revert error, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn a_failing_pre_instruction_never_reaches_the_emulation() {
        let called = Arc::new(AtomicUsize::new(0));
        let called_in = Arc::clone(&called);
        let res = emulate_after_pre_instructions(
            MockStore::new(sysvars()),
            &[system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1_000_000)],
            &allow(),
            move |_| {
                called_in.fetch_add(1, Ordering::SeqCst);
                Ok(emulation(None))
            },
        );
        assert!(res.unwrap_err().to_string().contains("pre-instruction 0"));
        assert_eq!(called.load(Ordering::SeqCst), 0);
    }

    /// Non-regression requirement: without the option the
    /// emulation gets the very storage it was given, nothing is read or run
    /// first (the bounded reader is never touched), the emulation's answer is
    /// returned untouched, and the exit reason is not examined (today's endpoint
    /// ignores it).
    #[test]
    fn no_option_is_exactly_the_old_path() {
        let base = MockStore::new(vec![]);
        let base_dyn: Arc<dyn AccountStorage> = base.clone();
        let received: Arc<std::sync::Mutex<Option<Arc<dyn AccountStorage>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let received_in = Arc::clone(&received);

        // Even a profile that adds programs changes nothing without instructions.
        let profiled = allow()
            .with_profile(PreIxProfile {
                added_programs: vec![Pubkey::new_unique()],
                ..PreIxProfile::default()
            })
            .unwrap();
        let out = super::emulate_after_pre_instructions(
            Arc::clone(&base_dyn),
            &PanicReader,
            &[],
            &profiled,
            move |s| {
                *received_in.lock().unwrap() = Some(s);
                // A reverted emulation: with no option it is returned, not refused.
                Ok(reverted(vec![9]))
            },
        )
        .expect("no option never refuses on the exit reason");

        let got = received.lock().unwrap().take().expect("emulation ran");
        assert!(Arc::ptr_eq(&got, &base_dyn), "same storage object, no overlay");
        assert_eq!(base.reads(), 0, "nothing read before the emulation");
        assert_eq!(base.sliced_calls(), 0);
        assert_eq!(out.vm.as_ref().unwrap().return_value.as_deref(), Some(&[9u8][..]));
    }

    // ======================================================================
    // Bounded, profile-based pre-instructions
    // ======================================================================

    fn loader_v2(elf: &[u8]) -> Account {
        Account {
            lamports: 1,
            data: elf.to_vec(),
            owner: solana_sdk_ids::bpf_loader::ID,
            executable: true,
            rent_epoch: 0,
        }
    }

    /// `OK_ELF` with its `mov r0, 0` replaced by `ja -1`: an endless loop.
    fn loop_elf() -> Vec<u8> {
        let mut elf = OK_ELF.to_vec();
        let mov = [0xb7u8, 0, 0, 0, 0, 0, 0, 0];
        let at = elf
            .windows(8)
            .position(|w| w == mov)
            .expect("mov r0, 0 in the fixture");
        elf[at..at + 8].copy_from_slice(&[0x05, 0, 0xff, 0xff, 0, 0, 0, 0]);
        elf
    }

    fn profile(name: &str, programs: Vec<Pubkey>) -> PreIxProfile {
        PreIxProfile {
            name: name.to_string(),
            added_programs: programs,
            ..PreIxProfile::default()
        }
    }

    fn profile_limits(limits: PreIxLimits) -> PreIxProfile {
        PreIxProfile {
            name: "limited".to_string(),
            limits,
            ..PreIxProfile::default()
        }
    }

    fn call_program(program: Pubkey) -> Instruction {
        Instruction {
            program_id: program,
            accounts: vec![],
            data: vec![],
        }
    }

    /// A system-owned account carrying `len` data bytes.
    fn data_account(len: usize) -> Account {
        Account {
            lamports: 1,
            data: vec![7u8; len],
            owner: system_program::ID,
            executable: false,
            rent_epoch: 0,
        }
    }

    fn system_allocate(account: Pubkey, space: u64) -> Instruction {
        let mut data = vec![8, 0, 0, 0];
        data.extend_from_slice(&space.to_le_bytes());
        Instruction {
            program_id: system_program::ID,
            accounts: vec![AccountMeta::new(account, true)],
            data,
        }
    }

    fn system_create_account(from: Pubkey, new: Pubkey, lamports: u64, space: u64) -> Instruction {
        let mut data = vec![0, 0, 0, 0];
        data.extend_from_slice(&lamports.to_le_bytes());
        data.extend_from_slice(&space.to_le_bytes());
        data.extend_from_slice(system_program::ID.as_ref());
        Instruction {
            program_id: system_program::ID,
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(new, true)],
            data,
        }
    }

    /// Storage for the System-only tests: sysvars and a funded `from`.
    fn system_base(extra: Vec<(Pubkey, Account)>, from: Pubkey) -> Arc<MockStore> {
        MockStore::new(
            sysvars()
                .into_iter()
                .chain([(from, wallet(LAMPORTS))])
                .chain(extra)
                .collect(),
        )
    }

    // ---- limits, ceilings, profiles ----

    #[test]
    fn the_defaults_are_the_agreed_bounds_and_the_ceilings_are_fixed() {
        let d = PreIxLimits::default();
        assert_eq!(d.max_instructions, 8);
        assert_eq!(d.max_accounts_per_instruction, 16);
        assert_eq!(d.max_distinct_accounts, 16);
        assert_eq!(d.max_account_bytes, 16 * 1024);
        assert_eq!(d.max_total_bytes, 64 * 1024);
        assert_eq!(d.max_cu, 1_400_000);
        assert!(d.validate().is_ok());

        assert_eq!(CEILINGS.max_instructions, 8);
        assert_eq!(CEILINGS.max_accounts_per_instruction, 32);
        assert_eq!(CEILINGS.max_distinct_accounts, 32);
        assert_eq!(CEILINGS.max_account_bytes, 64 * 1024);
        assert_eq!(CEILINGS.max_total_bytes, 256 * 1024);
        assert_eq!(CEILINGS.max_cu, 1_400_000);
        assert_eq!(MAX_ADDED_PROGRAMS, 4);
        assert!(CEILINGS.validate().is_ok(), "a setting AT the ceiling is allowed");
    }

    #[test]
    fn a_limit_above_its_ceiling_is_refused() {
        let c = CEILINGS;
        let cases = [
            ("max_instructions", PreIxLimits { max_instructions: c.max_instructions + 1, ..c }),
            (
                "max_accounts_per_instruction",
                PreIxLimits { max_accounts_per_instruction: c.max_accounts_per_instruction + 1, ..c },
            ),
            (
                "max_distinct_accounts",
                PreIxLimits { max_distinct_accounts: c.max_distinct_accounts + 1, ..c },
            ),
            ("max_account_bytes", PreIxLimits { max_account_bytes: c.max_account_bytes + 1, ..c }),
            ("max_total_bytes", PreIxLimits { max_total_bytes: c.max_total_bytes + 1, ..c }),
            ("max_cu", PreIxLimits { max_cu: c.max_cu + 1, ..c }),
        ];
        for (name, limits) in cases {
            let text = limits.validate().unwrap_err();
            assert!(inner(&text).starts_with("pre-instruction "), "{text}");
            assert!(text.contains(name), "{text}");
            assert!(text.contains("fixed ceiling"), "{text}");
            // The same refusal through a profile and through the allowlist.
            let p = profile_limits(limits);
            let text = p.validate(None).unwrap_err();
            assert!(inner(&text).starts_with("pre-instruction "), "{text}");
            assert!(PreIxAllowlist::new(Pubkey::new_unique()).with_profile(p).is_err());
        }
        // Lower than the defaults is fine.
        let low = PreIxLimits { max_instructions: 1, max_cu: 1, ..PreIxLimits::default() };
        assert!(low.validate().is_ok());
    }

    #[test]
    fn a_profile_cannot_add_the_rome_program_a_loader_or_a_builtin() {
        let rome = Pubkey::new_unique();

        let text = profile("app", vec![rome]).validate(Some(&rome)).unwrap_err();
        assert!(inner(&text).starts_with("pre-instruction "), "{text}");
        assert!(text.contains("Rome program"), "{text}");
        assert!(PreIxAllowlist::new(rome).with_profile(profile("app", vec![rome])).is_err());

        for key in [
            bpf_loader::ID,
            bpf_loader_deprecated::ID,
            bpf_loader_upgradeable::id(),
            loader_v4::ID,
        ] {
            let text = profile("app", vec![key]).validate(Some(&rome)).unwrap_err();
            assert!(inner(&text).starts_with("pre-instruction "), "{text}");
            assert!(text.contains("a loader"), "{text}");
        }
        for key in [
            system_program::ID,
            compute_budget::ID,
            native_loader::ID,
            vote::ID,
            stake::ID,
            ed25519_program::ID,
            secp256k1_program::ID,
            parse_const("AddressLookupTab1e1111111111111111111111111"),
            sysvar::id(),
        ] {
            let text = profile("app", vec![key]).validate(Some(&rome)).unwrap_err();
            assert!(inner(&text).starts_with("pre-instruction "), "{text}");
            assert!(text.contains("a builtin"), "{text}");
        }

        // A bad program anywhere in the list is found.
        let text = profile("app", vec![Pubkey::new_unique(), system_program::ID])
            .validate(Some(&rome))
            .unwrap_err();
        assert!(text.contains("a builtin"), "{text}");
    }

    #[test]
    fn a_profile_adds_at_most_four_programs() {
        let four: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        assert!(profile("app", four.clone()).validate(Some(&Pubkey::new_unique())).is_ok());

        let mut five = four;
        five.push(Pubkey::new_unique());
        let text = profile("app", five).validate(None).unwrap_err();
        assert!(inner(&text).starts_with("pre-instruction "), "{text}");
        assert!(text.contains("5 added programs, maximum is 4"), "{text}");
    }

    #[test]
    fn the_default_profile_is_todays_programs_with_the_default_limits() {
        let p = PreIxProfile::default();
        assert_eq!(p.name, DEFAULT_PROFILE_NAME);
        assert!(p.contracts.is_empty());
        assert!(p.added_programs.is_empty());
        assert_eq!(p.limits, PreIxLimits::default());
        assert!(p.validate(Some(&Pubkey::new_unique())).is_ok());

        let rome = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome);
        assert_eq!(allow.profile(), &p);
        for key in [system_program::ID, token_program_id(), token_2022_program_id(), ata_program_id()] {
            assert_eq!(allow.classify(&call_program(key)), Ok(true));
        }
        let activate = Instruction {
            program_id: rome,
            accounts: vec![],
            data: vec![RomeInstruction::ActivateAta as u8],
        };
        assert_eq!(allow.classify(&activate), Ok(true));
        let other = Pubkey::new_unique();
        assert!(allow.classify(&call_program(other)).is_err());
        assert!(!allow.is_cacheable(&other));
    }

    #[test]
    fn the_selected_profile_sets_the_allowed_programs_and_the_limits() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome);
        let chosen = allow
            .clone()
            .with_profile(PreIxProfile {
                limits: PreIxLimits { max_instructions: 3, ..PreIxLimits::default() },
                ..profile("app", vec![added])
            })
            .unwrap();
        assert_eq!(chosen.classify(&call_program(added)), Ok(true));
        assert!(chosen.is_cacheable(&added));
        assert_eq!(chosen.limits().max_instructions, 3);
        // The standard set and ActivateAta stay allowed.
        assert_eq!(chosen.classify(&call_program(token_program_id())), Ok(true));
        // The profile does not leak into the allowlist it was selected from.
        assert!(allow.classify(&call_program(added)).is_err());
        assert_eq!(allow.limits().max_instructions, 8);
        // Rome is still only ActivateAta.
        assert!(chosen.classify(&call_program(rome)).is_err());
    }

    #[test]
    fn the_profile_limits_are_the_requests_limits() {
        let allow = allow()
            .with_profile(profile_limits(PreIxLimits { max_instructions: 1, ..PreIxLimits::default() }))
            .unwrap();
        let base = MockStore::new(vec![]);
        let ixs = vec![compute_budget_ix(), compute_budget_ix()];
        let text = err_text(apply_pre_instructions(base.clone(), &ixs, &allow));
        assert!(inner(&text).starts_with("too many pre-instructions"), "{text}");
        assert!(text.contains("the request has 2; a request may carry at most 1"), "{text}");
        assert_eq!(base.sliced_calls(), 0);
    }

    // ---- refusals before any read ----

    #[test]
    fn too_many_accounts_in_one_instruction_is_refused_before_any_read() {
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..17).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        let base = MockStore::new(sysvars());
        let text = err_text(apply_pre_instructions(base.clone(), &[ix], &allow()));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(
            text.contains("lists 17 accounts; a pre-instruction may list at most 16"),
            "{text}"
        );
        assert_eq!((base.reads(), base.sliced_calls()), (0, 0));

        // Sixteen is the limit, not a refusal.
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..16).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        let text = err_text(apply_pre_instructions(MockStore::new(sysvars()), &[ix], &allow()));
        assert!(!text.contains("a pre-instruction may list at most"), "{text}");
    }

    #[test]
    fn too_many_distinct_data_accounts_is_refused_before_any_read() {
        // Program accounts (System, Token, ATA) do not count; data accounts do.
        let programs = [system_program::ID, token_program_id(), ata_program_id()];
        let ix_with = |data: usize| {
            let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
            ix.accounts = programs
                .iter()
                .map(|key| AccountMeta::new_readonly(*key, false))
                .chain((0..data).map(|_| AccountMeta::new(Pubkey::new_unique(), false)))
                .collect();
            ix
        };
        // 9 + 8 = 17 distinct data accounts.
        let base = MockStore::new(sysvars());
        let text = err_text(apply_pre_instructions(
            base.clone(),
            &[ix_with(9), ix_with(8)],
            &allow(),
        ));
        assert!(inner(&text).starts_with("pre-instruction 1: "), "{text}");
        assert!(
            text.contains(
                "lists 17 distinct data accounts across all pre-instructions; the request may list at most 16"
            ),
            "{text}"
        );
        assert_eq!((base.reads(), base.sliced_calls()), (0, 0));

        // 9 + 7 = 16 is within the limit: it gets as far as the read.
        let base = MockStore::new(sysvars());
        let text = err_text(apply_pre_instructions(
            base.clone(),
            &[ix_with(9), ix_with(7)],
            &allow(),
        ));
        assert!(!text.contains("distinct"), "{text}");
        assert_eq!(base.sliced_calls(), 1);

        // The same account listed twice counts once.
        let shared = Pubkey::new_unique();
        let mut ix = system_transfer(Pubkey::new_unique(), shared, 1);
        ix.accounts = (0..16).map(|_| AccountMeta::new(shared, false)).collect();
        let base = MockStore::new(sysvars());
        let text = err_text(apply_pre_instructions(base.clone(), &[ix.clone(), ix], &allow()));
        assert!(!text.contains("distinct"), "{text}");
    }

    #[test]
    fn a_disallowed_program_is_refused_before_any_read_under_every_profile() {
        let stranger = Pubkey::new_unique();
        let base = MockStore::new(sysvars());
        let allow = allow().with_profile(profile("app", vec![Pubkey::new_unique()])).unwrap();
        let text = err_text(apply_pre_instructions(base.clone(), &[call_program(stranger)], &allow));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains("not allowed"), "{text}");
        assert_eq!((base.reads(), base.sliced_calls()), (0, 0));
    }

    // ---- the bounded read ----

    #[test]
    fn one_bounded_read_covers_every_listed_data_account_and_never_a_program() {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_program_id(), token_program_account()),
                    (from, wallet(LAMPORTS)),
                    (source, token_account(mint, owner, 1_000)),
                    (dest, token_account(mint, Pubkey::new_unique(), 5)),
                ])
                .collect(),
        );
        let overlay = apply_pre_instructions(
            base.clone(),
            &[
                system_transfer(from, to, 5_000_000),
                token_transfer(source, dest, owner, 400),
            ],
            &allow(),
        )
        .expect("both run");
        assert_eq!(token_amount(&overlay.get_account(&dest).unwrap().unwrap()), 405);
        assert_eq!(overlay.get_account(&to).unwrap().unwrap().lamports, 5_000_000);

        assert_eq!(base.sliced_calls(), 1, "ONE read up front for the whole request");
        assert_eq!(
            base.sliced_lens.lock().unwrap().as_slice(),
            &[16 * 1024 + 1],
            "a slice of the per-account cap + 1"
        );
        let keys = base.sliced_keys.lock().unwrap().clone();
        for key in [from, to, owner, source, dest] {
            assert!(keys.contains(&key), "{key} is read up front");
        }
        for program in [system_program::ID, token_program_id(), ata_program_id()] {
            assert!(!keys.contains(&program), "program {program} is never sliced");
        }
        let mut distinct = keys.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), keys.len(), "every key once");
    }

    #[test]
    fn the_read_slice_follows_the_profile_cap() {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let allow = allow()
            .with_profile(profile_limits(PreIxLimits { max_account_bytes: 100, ..PreIxLimits::default() }))
            .unwrap();
        let base = system_base(vec![(to, data_account(101))], from);
        let text = err_text(apply_pre_instructions(base.clone(), &[system_transfer(from, to, 1)], &allow));
        assert!(text.contains("longer than 100 bytes"), "{text}");
        assert_eq!(base.sliced_lens.lock().unwrap().as_slice(), &[101]);
    }

    #[test]
    fn an_account_over_the_cap_is_refused_before_anything_runs() {
        let from = Pubkey::new_unique();
        let big = Pubkey::new_unique();
        let cap = PreIxLimits::default().max_account_bytes;
        let base = system_base(vec![(big, data_account(cap + 1))], from);
        let text = err_text(apply_pre_instructions(
            base.clone(),
            &[system_transfer(from, Pubkey::new_unique(), 1), system_transfer(from, big, 1)],
            &allow(),
        ));
        assert!(inner(&text).starts_with("pre-instruction 1: "), "{text}");
        assert!(text.contains(&big.to_string()), "{text}");
        assert!(text.contains("longer than 16384 bytes"), "{text}");
        // The reader was only ever asked for cap + 1 bytes of it, and nothing ran:
        // the first transfer's writes are not visible anywhere (an Err, no overlay).
        assert_eq!(base.sliced_lens.lock().unwrap().as_slice(), &[cap + 1]);

        // Exactly the cap is fine, and the run sees the complete data.
        let ok = Pubkey::new_unique();
        let base = system_base(vec![(ok, data_account(cap))], from);
        let overlay = apply_pre_instructions(base, &[system_transfer(from, ok, 1)], &allow())
            .expect("an account of exactly the cap runs");
        let after = overlay.get_account(&ok).unwrap().unwrap();
        assert_eq!(after.data.len(), cap, "the data is whole, not sliced");
        assert_eq!(after.lamports, 2);
    }

    #[test]
    fn the_accounts_together_over_the_total_are_refused_before_anything_runs() {
        let from = Pubkey::new_unique();
        let cap = PreIxLimits::default().max_account_bytes;
        let total = PreIxLimits::default().max_total_bytes;
        assert_eq!(total, 4 * cap);
        let dests: Vec<Pubkey> = (0..5).map(|_| Pubkey::new_unique()).collect();
        let extra: Vec<(Pubkey, Account)> = dests.iter().map(|d| (*d, data_account(cap))).collect();

        // Four accounts of exactly the cap are exactly the total: fine.
        let base = system_base(extra.clone(), from);
        let ixs: Vec<Instruction> = dests[..4].iter().map(|d| system_transfer(from, *d, 1)).collect();
        assert!(apply_pre_instructions(base, &ixs, &allow()).is_ok());

        // Five are over it.
        let base = system_base(extra, from);
        let ixs: Vec<Instruction> = dests.iter().map(|d| system_transfer(from, *d, 1)).collect();
        let text = err_text(apply_pre_instructions(base, &ixs, &allow()));
        assert!(inner(&text).starts_with("pre-instruction "), "{text}");
        assert!(
            text.contains(&format!(
                "the listed accounts hold {} bytes together; they may hold at most {total} bytes",
                5 * cap
            )),
            "{text}"
        );
    }

    #[test]
    fn a_failed_read_is_a_refusal_before_anything_runs() {
        struct Failing;
        impl BoundedAccountReader for Failing {
            fn get_multiple_accounts_sliced(
                &self,
                _: &[Pubkey],
                _: usize,
            ) -> Result<Vec<Option<Account>>, String> {
                Err("node unreachable".to_string())
            }
        }
        struct ShortRead;
        impl BoundedAccountReader for ShortRead {
            fn get_multiple_accounts_sliced(
                &self,
                _: &[Pubkey],
                _: usize,
            ) -> Result<Vec<Option<Account>>, String> {
                Ok(vec![])
            }
        }
        let from = Pubkey::new_unique();
        let ix = system_transfer(from, Pubkey::new_unique(), 1);
        for (reader, expect) in [
            (&Failing as &dyn BoundedAccountReader, "account read failed: node unreachable"),
            (&ShortRead as &dyn BoundedAccountReader, "wrong number of accounts"),
        ] {
            let base = system_base(vec![], from);
            let res = super::apply_pre_instructions(base, reader, &[ix.clone()], &allow());
            let text = err_text(res);
            assert!(inner(&text).starts_with("pre-instruction accounts: "), "{text}");
            assert!(text.contains(expect), "{text}");
        }
    }

    #[test]
    fn requests_that_run_nothing_never_touch_the_bounded_read() {
        // ComputeBudget only: nothing runs, so nothing is read.
        let base = MockStore::new(vec![]);
        let res = super::apply_pre_instructions(
            base.clone(),
            &PanicReader,
            &[compute_budget_ix(), compute_budget_ix()],
            &allow(),
        );
        assert!(res.is_ok());
        assert_eq!(base.reads(), 0);

        // An instruction that lists only programs has no data account to read.
        let ix = Instruction {
            program_id: system_program::ID,
            accounts: vec![AccountMeta::new_readonly(token_program_id(), false)],
            data: vec![],
        };
        let base = MockStore::new(sysvars().into_iter().chain([(token_program_id(), token_program_account())]).collect());
        let text = err_text(super::apply_pre_instructions(base, &PanicReader, &[ix], &allow()));
        assert!(text.contains("pre-instruction 0: failed"), "{text}");
    }

    #[test]
    fn the_reader_needs_a_tokio_runtime() {
        use solana_client::nonblocking::rpc_client::RpcClient as AsyncRpcClient;
        let client: Arc<dyn SolanaRpcClient> = Arc::new(AsyncRpcClient::new_mock("succeeds".to_string()));
        let text = RpcBoundedReader::new(client).err().map(|e| e.to_string());
        assert!(text.is_some_and(|t| t.starts_with("custom error: pre-instruction accounts")));
    }

    /// The storage and the bounded reader of one request come from ONE read
    /// node, with a client that spreads reads over several nodes.
    mod pinned {
        use {
            super::*,
            async_trait::async_trait,
            rome_solana::load_split_client::LoadSplitClient,
            solana_client::{
                client_error::Result as ClientResult,
                rpc_client::GetConfirmedSignaturesForAddress2Config,
                rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
                rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResult},
            },
            solana_commitment_config::CommitmentConfig,
            solana_sdk::{clock::Slot, signature::Signature},
            solana_transaction_status::{
                EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
            },
        };

        type Log = Arc<Mutex<Vec<(&'static str, u64)>>>;

        struct NodeStore {
            id: u64,
            log: Log,
        }

        impl AccountStorage for NodeStore {
            fn get_account(&self, _: &Pubkey) -> rome_evm::error::Result<Option<Account>> {
                self.log.lock().unwrap().push(("storage", self.id));
                Ok(None)
            }
            fn get_multiple_accounts(
                &self,
                keys: &[Pubkey],
            ) -> rome_evm::error::Result<Vec<Option<Account>>> {
                self.log.lock().unwrap().push(("storage", self.id));
                Ok(vec![None; keys.len()])
            }
        }

        /// A read node that records which node served which call.
        struct Node {
            id: u64,
            log: Log,
        }

        #[async_trait]
        impl SolanaRpcClient for Node {
            fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
                Arc::new(NodeStore { id: self.id, log: Arc::clone(&self.log) })
            }
            async fn get_multiple_accounts_sliced(
                &self,
                keys: &[Pubkey],
                _slice_len: usize,
            ) -> ClientResult<Vec<Option<Account>>> {
                self.log.lock().unwrap().push(("sliced", self.id));
                Ok(vec![None; keys.len()])
            }
            async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
                unimplemented!()
            }
            async fn get_slot(&self) -> ClientResult<Slot> {
                unimplemented!()
            }
            async fn send_and_confirm_transaction(
                &self,
                _tx: &VersionedTransaction,
            ) -> ClientResult<Signature> {
                unimplemented!()
            }
            async fn send_and_confirm_transaction_with_spinner_and_config(
                &self,
                _transaction: &VersionedTransaction,
                _commitment: CommitmentConfig,
                _config: RpcSendTransactionConfig,
            ) -> ClientResult<Signature> {
                unimplemented!()
            }
            fn commitment(&self) -> CommitmentConfig {
                CommitmentConfig::confirmed()
            }
            async fn get_first_available_block(&self) -> ClientResult<Slot> {
                unimplemented!()
            }
            async fn get_block_with_config(
                &self,
                _slot: Slot,
                _config: RpcBlockConfig,
            ) -> ClientResult<UiConfirmedBlock> {
                unimplemented!()
            }
            async fn get_signatures_for_address_with_config(
                &self,
                _address: &Pubkey,
                _config: GetConfirmedSignaturesForAddress2Config,
            ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
                unimplemented!()
            }
            async fn get_transaction_with_config(
                &self,
                _signature: &Signature,
                _config: RpcTransactionConfig,
            ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
                unimplemented!()
            }
            fn url(&self) -> String {
                format!("mock://{}", self.id)
            }
            async fn get_slot_with_commitment(
                &self,
                _commitment_config: CommitmentConfig,
            ) -> ClientResult<Slot> {
                unimplemented!()
            }
            async fn get_minimum_balance_for_rent_exemption(
                &self,
                _data_len: usize,
            ) -> ClientResult<u64> {
                unimplemented!()
            }
            async fn get_account_with_commitment(
                &self,
                _pubkey: &Pubkey,
                _commitment_config: CommitmentConfig,
            ) -> RpcResult<Option<Account>> {
                unimplemented!()
            }
            async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
                unimplemented!()
            }
            async fn get_signature_statuses(
                &self,
                _sigs: &[Signature],
            ) -> ClientResult<Vec<Option<TransactionStatus>>> {
                unimplemented!()
            }
            async fn send_transaction(
                &self,
                _tx: &VersionedTransaction,
            ) -> ClientResult<Signature> {
                unimplemented!()
            }
        }

        fn split(log: &Log) -> Arc<dyn SolanaRpcClient> {
            let node = |id| Arc::new(Node { id, log: Arc::clone(log) }) as Arc<dyn SolanaRpcClient>;
            Arc::new(LoadSplitClient::new(node(0), vec![node(1)]))
        }

        /// One request's reads, as the pre-instruction path makes them: the storage
        /// and the bounded reader, used on a blocking thread.
        async fn one_request(
            storage: Arc<dyn AccountStorage>,
            reader: RpcBoundedReader,
        ) {
            tokio::task::spawn_blocking(move || {
                storage.get_account(&Pubkey::new_unique()).unwrap();
                reader.get_multiple_accounts_sliced(&[Pubkey::new_unique()], 3).unwrap();
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn the_storage_and_the_reader_of_one_request_use_the_same_node() {
            let log: Log = Arc::new(Mutex::new(Vec::new()));
            let client = split(&log);

            // The old shape: two picks, so two nodes.
            let storage = client.get_account_storage();
            let reader = RpcBoundedReader::new(Arc::clone(&client)).unwrap();
            one_request(storage, reader).await;
            let seen = std::mem::take(&mut *log.lock().unwrap());
            assert_eq!(seen, vec![("storage", 0), ("sliced", 1)], "separate picks split the request");

            // Pinned: both from one node, and the next request takes the next node.
            let mut nodes = Vec::new();
            for _ in 0..4 {
                let (storage, reader) = RpcBoundedReader::pinned(Arc::clone(&client)).unwrap();
                one_request(storage, reader).await;
                let seen = std::mem::take(&mut *log.lock().unwrap());
                assert_eq!(seen.len(), 2, "{seen:?}");
                assert_eq!(seen[0].0, "storage");
                assert_eq!(seen[1].0, "sliced");
                assert_eq!(seen[0].1, seen[1].1, "one node for the whole request: {seen:?}");
                nodes.push(seen[0].1);
            }
            assert_ne!(nodes[0], nodes[1], "load still spreads between requests");
        }

        #[tokio::test]
        async fn a_single_node_client_is_used_as_it_is() {
            let log: Log = Arc::new(Mutex::new(Vec::new()));
            let client = Arc::new(Node { id: 7, log: Arc::clone(&log) }) as Arc<dyn SolanaRpcClient>;
            let (storage, reader) = RpcBoundedReader::pinned(client).unwrap();
            one_request(storage, reader).await;
            let seen = std::mem::take(&mut *log.lock().unwrap());
            assert_eq!(seen, vec![("storage", 7), ("sliced", 7)]);
        }
    }

    // ---- listed executables ----

    #[test]
    fn a_large_listed_program_is_refused_as_a_program_not_by_size() {
        let from = Pubkey::new_unique();
        let hook = Pubkey::new_unique();
        let mut hook_account = executable_account(bpf_loader_upgradeable::id());
        hook_account.data = vec![0u8; 700 * 1024];
        let mut ix = system_transfer(from, Pubkey::new_unique(), 1);
        ix.accounts.push(AccountMeta::new_readonly(hook, false));
        let base = system_base(vec![(hook, hook_account)], from);
        let text = err_text(apply_pre_instructions(base.clone(), &[ix], &allow()));
        assert!(text.contains("program or program data account that is not allowed"), "{text}");
        assert!(text.contains(&hook.to_string()), "{text}");
        // Only the slice was asked for, never the program's bytes.
        assert_eq!(base.sliced_lens.lock().unwrap().as_slice(), &[16 * 1024 + 1]);
    }

    #[test]
    fn a_profile_program_may_be_listed_and_run_and_no_other_may() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome).with_profile(profile("app", vec![added])).unwrap();
        let base = system_base(vec![(added, loader_v2(OK_ELF))], from);

        // The added program runs as a top-level program ...
        assert!(apply_pre_instructions(base.clone(), &[call_program(added)], &allow).is_ok());
        // ... and may be listed by another allowed program's instruction.
        let mut ix = system_transfer(from, Pubkey::new_unique(), 1);
        ix.accounts.push(AccountMeta::new_readonly(added, false));
        assert!(apply_pre_instructions(base.clone(), &[ix.clone()], &allow).is_ok());

        // Without the profile it is neither.
        let default = PreIxAllowlist::new(rome);
        let text = err_text(apply_pre_instructions(base.clone(), &[call_program(added)], &default));
        assert!(text.contains("not allowed"), "{text}");
        let text = err_text(apply_pre_instructions(base, &[ix], &default));
        assert!(text.contains("program or program data account that is not allowed"), "{text}");
    }

    // The CPI target of a program must be among the accounts its instruction
    // lists, and every listed executable must be an allowed program of the
    // selected profile: a program the profile did not add cannot be reached, even
    // when another profile's request has just put it in the shared program cache.
    //
    // Why listing is the whole rule (checked in mollusk-svm 0.15.0):
    // `process_instruction` (src/lib.rs, around line 1186) builds the
    // transaction context from the instruction's own accounts plus
    // `get_account_fallbacks` (src/lib.rs, around line 862), which adds only the
    // top-level program id and the Instructions sysvar. A CPI target that the
    // instruction does not list is therefore never in the transaction context and
    // the call fails, even when the program sits in the thread-local program
    // cache. So refusing the listing here is what stops the CPI.
    #[test]
    fn an_added_program_cannot_reach_a_cached_program_its_profile_did_not_add() {
        let rome = Pubkey::new_unique();
        let a = Pubkey::new_unique(); // app A's program
        let q = Pubkey::new_unique(); // app B's program
        let from = Pubkey::new_unique();
        let shared = PreIxAllowlist::new(rome);
        let profile_a = shared.clone().with_profile(profile("a", vec![a])).unwrap();
        let profile_b = shared.clone().with_profile(profile("b", vec![q])).unwrap();
        let base = system_base(vec![(a, loader_v2(OK_ELF)), (q, loader_v2(OK_ELF))], from);

        // B's request runs Q: it is now in the cache the clones share.
        assert!(apply_pre_instructions(base.clone(), &[call_program(q)], &profile_b).is_ok());
        assert!(shared.cache.get(&q).is_some(), "Q is cached");

        // A's instruction lists Q (as a CPI into it would need): refused, nothing runs.
        let mut ix = call_program(a);
        ix.accounts.push(AccountMeta::new_readonly(q, false));
        let text = err_text(apply_pre_instructions(base.clone(), &[ix], &profile_a));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains(&q.to_string()), "{text}");
        assert!(text.contains("not allowed"), "{text}");

        // Q as a top-level program under A's profile is refused too.
        let text = err_text(apply_pre_instructions(base.clone(), &[call_program(q)], &profile_a));
        assert!(text.contains("not allowed"), "{text}");
        // A under its own profile still runs.
        assert!(apply_pre_instructions(base, &[call_program(a)], &profile_a).is_ok());
    }

    // ---- added program code size ----

    #[test]
    fn an_added_program_over_the_code_ceiling_is_refused_before_it_is_cached_or_run() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let shared = PreIxAllowlist::new(rome);
        let allow = shared.clone().with_profile(profile("app", vec![added])).unwrap();

        // The program account holds the ELF (non-upgradeable loader).
        let too_big = loader_v2(&vec![0u8; MAX_ADDED_PROGRAM_CODE_BYTES + 1]);
        let base = system_base(vec![(added, too_big)], from);
        let text = err_text(apply_pre_instructions(base.clone(), &[call_program(added)], &allow));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains(&added.to_string()), "{text}");
        assert!(
            text.contains(&format!(
                "has more than {MAX_ADDED_PROGRAM_CODE_BYTES} bytes of code"
            )),
            "{text}"
        );
        assert!(shared.cache.get(&added).is_none(), "a refused program is never cached");
        assert!(
            !base.full_keys.lock().unwrap().contains(&added),
            "an oversized program account is never downloaded in full"
        );

        // Exactly at the ceiling is not refused for its size (it may fail to
        // load: the bytes are not an ELF).
        let at_ceiling = loader_v2(&vec![0u8; MAX_ADDED_PROGRAM_CODE_BYTES]);
        let base = system_base(vec![(added, at_ceiling)], from);
        if let Err(e) = apply_pre_instructions(base, &[call_program(added)], &allow) {
            assert!(!e.to_string().contains("bytes of code"), "{e}");
        }
    }

    #[test]
    fn an_added_upgradeable_program_data_over_the_code_ceiling_is_refused() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let data_key = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let shared = PreIxAllowlist::new(rome);
        let allow = shared.clone().with_profile(profile("app", vec![added])).unwrap();

        let program = Account {
            lamports: 1,
            data: bincode::serialize(&UpgradeableLoaderState::Program {
                programdata_address: data_key,
            })
            .unwrap(),
            owner: bpf_loader_upgradeable::id(),
            executable: true,
            rent_epoch: 0,
        };
        let mut data = vec![0u8; MAX_ADDED_PROGRAM_CODE_BYTES + 1];
        bincode::serialize_into(
            &mut data[..],
            &UpgradeableLoaderState::ProgramData {
                slot: 0,
                upgrade_authority_address: Some(Pubkey::new_unique()),
            },
        )
        .unwrap();
        let program_data = Account {
            lamports: 1,
            data,
            owner: bpf_loader_upgradeable::id(),
            executable: false,
            rent_epoch: 0,
        };
        let base = system_base(vec![(added, program), (data_key, program_data)], from);
        let text = err_text(apply_pre_instructions(base, &[call_program(added)], &allow));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains(&added.to_string()), "{text}");
        assert!(text.contains("bytes of code"), "{text}");
        assert!(shared.cache.get(&added).is_none(), "a refused program is never cached");
    }

    // An added program's code is bounded by a sliced read BEFORE any full download.

    fn upgradeable_program(data_key: Pubkey) -> Account {
        Account {
            lamports: 1,
            data: bincode::serialize(&UpgradeableLoaderState::Program {
                programdata_address: data_key,
            })
            .unwrap(),
            owner: bpf_loader_upgradeable::id(),
            executable: true,
            rent_epoch: 0,
        }
    }

    fn upgradeable_program_data(len: usize) -> Account {
        let mut data = vec![0u8; len];
        bincode::serialize_into(
            &mut data[..],
            &UpgradeableLoaderState::ProgramData {
                slot: 0,
                upgrade_authority_address: Some(Pubkey::new_unique()),
            },
        )
        .unwrap();
        Account {
            lamports: 1,
            data,
            owner: bpf_loader_upgradeable::id(),
            executable: false,
            rent_epoch: 0,
        }
    }

    #[test]
    fn an_oversized_added_program_data_is_refused_without_a_full_download() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let data_key = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome).with_profile(profile("app", vec![added])).unwrap();
        let base = system_base(
            vec![
                (added, upgradeable_program(data_key)),
                (data_key, upgradeable_program_data(MAX_ADDED_PROGRAM_CODE_BYTES + 1)),
            ],
            from,
        );
        let text = err_text(apply_pre_instructions(base.clone(), &[call_program(added)], &allow));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains("more than"), "{text}");
        // The code was read as a slice of ceiling + 1 bytes ...
        assert!(
            base.sliced_keys.lock().unwrap().contains(&data_key)
                && base
                    .sliced_lens
                    .lock()
                    .unwrap()
                    .contains(&(MAX_ADDED_PROGRAM_CODE_BYTES + 1)),
            "the program data account is sliced first"
        );
        // ... and the whole account was never fetched.
        assert!(
            !base.full_keys.lock().unwrap().contains(&data_key),
            "an oversized program data account is never downloaded in full"
        );
    }

    #[test]
    fn an_added_program_that_fits_is_sliced_once_and_not_downloaded_again() {
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome).with_profile(profile("app", vec![added])).unwrap();
        let base = system_base(vec![(added, loader_v2(OK_ELF))], from);
        assert!(apply_pre_instructions(base.clone(), &[call_program(added)], &allow).is_ok());
        assert!(base.sliced_keys.lock().unwrap().contains(&added), "sliced first");
        assert!(
            base.sliced_lens.lock().unwrap().contains(&(MAX_ADDED_PROGRAM_CODE_BYTES + 1)),
            "a slice of the ceiling + 1"
        );
        assert!(
            !base.full_keys.lock().unwrap().contains(&added),
            "the slice holds the whole account: no second download"
        );
    }

    #[test]
    fn a_standard_program_is_never_sliced_for_its_size() {
        // Only the profile's added programs are bounded by the code ceiling.
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let base = system_base(vec![], from);
        apply_pre_instructions(base.clone(), &[system_transfer(from, to, 1)], &allow()).unwrap();
        assert!(!base
            .sliced_lens
            .lock()
            .unwrap()
            .contains(&(MAX_ADDED_PROGRAM_CODE_BYTES + 1)));
    }

    #[test]
    fn a_failed_code_size_read_is_an_upstream_failure_not_an_input_error() {
        // The proxy maps `pre-instruction ` texts to -32602 unless they say the
        // read failed.
        struct Failing;
        impl BoundedAccountReader for Failing {
            fn get_multiple_accounts_sliced(
                &self,
                _: &[Pubkey],
                _: usize,
            ) -> Result<Vec<Option<Account>>, String> {
                Err("node unreachable".to_string())
            }
        }
        let rome = Pubkey::new_unique();
        let added = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome).with_profile(profile("app", vec![added])).unwrap();
        let base = system_base(vec![(added, loader_v2(OK_ELF))], from);
        let text = err_text(super::apply_pre_instructions(base, &Failing, &[call_program(added)], &allow));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains("account read failed: node unreachable"), "{text}");
    }

    // Every refusal names the limit, its value and the proxy setting; the
    // prefixes the proxy maps to -32602 stay.

    const OWN: &str = "the transaction's own accounts are not limited by this";

    #[test]
    fn refusals_name_the_limit_its_value_and_the_setting() {
        // Accounts in one instruction.
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..65).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        let text = err_text(apply_pre_instructions(MockStore::new(sysvars()), &[ix], &allow()));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction 0: lists 65 accounts; a pre-instruction may list at most 16 \
                 (proxy setting pre_instruction_limits.max_accounts_per_instruction; {OWN})"
            )
        );

        // Instructions in the request.
        let ixs: Vec<Instruction> = (0..9).map(|_| compute_budget_ix()).collect();
        let text = err_text(apply_pre_instructions(MockStore::new(vec![]), &ixs, &allow()));
        assert_eq!(
            inner(&text),
            "too many pre-instructions: the request has 9; a request may carry at most 8 \
             (proxy setting pre_instruction_limits.max_instructions; ComputeBudget instructions count)"
        );

        // Distinct data accounts across all instructions.
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..17).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        let allow17 = allow()
            .with_profile(profile_limits(PreIxLimits {
                max_accounts_per_instruction: 32,
                ..PreIxLimits::default()
            }))
            .unwrap();
        let text = err_text(apply_pre_instructions(MockStore::new(sysvars()), &[ix], &allow17));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction 0: lists 17 distinct data accounts across all pre-instructions; \
                 the request may list at most 16 (proxy setting \
                 pre_instruction_limits.max_distinct_accounts, or limits.max_distinct_accounts of \
                 the profile limited; {OWN})"
            )
        );

        // Bytes of one listed account.
        let from = Pubkey::new_unique();
        let big = Pubkey::new_unique();
        let cap = PreIxLimits::default().max_account_bytes;
        let base = system_base(vec![(big, data_account(cap + 1))], from);
        let text = err_text(apply_pre_instructions(base, &[system_transfer(from, big, 1)], &allow()));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction 0: account {big} is longer than 16384 bytes; a listed account may \
                 hold at most 16384 bytes (proxy setting pre_instruction_limits.max_account_bytes)"
            )
        );

        // Bytes of the listed accounts together.
        let dests: Vec<Pubkey> = (0..5).map(|_| Pubkey::new_unique()).collect();
        let extra: Vec<(Pubkey, Account)> = dests.iter().map(|d| (*d, data_account(cap))).collect();
        let base = system_base(extra, from);
        let ixs: Vec<Instruction> = dests.iter().map(|d| system_transfer(from, *d, 1)).collect();
        let text = err_text(apply_pre_instructions(base, &ixs, &allow()));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction accounts: the listed accounts hold {} bytes together; they may hold \
                 at most 65536 bytes (proxy setting pre_instruction_limits.max_total_bytes)",
                5 * cap
            )
        );

        // A write past the per-account cap.
        let target = Pubkey::new_unique();
        let text = err_text(apply_pre_instructions(
            system_base(vec![], from),
            &[system_allocate(target, cap as u64 + 1)],
            &allow(),
        ));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction 0: account {target} would be {} bytes after the instruction; one \
                 account may hold at most 16384 bytes (proxy setting \
                 pre_instruction_limits.max_account_bytes)",
                cap + 1
            )
        );

        // CU of all pre-instructions together (enforced inside Mollusk): a loop
        // that never stops runs out of the profile's budget.
        let looper = Pubkey::new_unique();
        let allow_cu = PreIxAllowlist::new(Pubkey::new_unique())
            .with_profile(profile("app", vec![looper]))
            .unwrap();
        let base = system_base(vec![(looper, loader_v2(&loop_elf()))], from);
        let text = err_text(apply_pre_instructions(base, &[call_program(looper)], &allow_cu));
        assert_eq!(
            inner(&text),
            "pre-instruction 0: pre-instructions use more than 1400000 CU; all pre-instructions \
             together may use at most 1400000 CU (proxy setting pre_instruction_limits.max_cu, or \
             limits.max_cu of the profile app)"
        );

        // Data bytes of one instruction: a fixed limit, not a setting.
        let mut ix = system_transfer(from, target, 1);
        ix.data = vec![0u8; MAX_PRE_IX_DATA + 1];
        let text = err_text(apply_pre_instructions(MockStore::new(vec![]), &[ix], &allow()));
        assert_eq!(
            inner(&text),
            format!(
                "pre-instruction 0: carries {} data bytes; a pre-instruction may carry at most \
                 {MAX_PRE_IX_DATA} (a fixed proxy limit, not a setting)",
                MAX_PRE_IX_DATA + 1
            )
        );
    }

    #[test]
    fn every_limit_refusal_keeps_the_prefix_the_proxy_maps_to_invalid_params() {
        // The proxy maps `pre-instruction ` and `too many pre-instructions` to
        // -32602, except texts that say an account read failed.
        let mut texts = Vec::new();
        let mut ix = system_transfer(Pubkey::new_unique(), Pubkey::new_unique(), 1);
        ix.accounts = (0..17).map(|_| AccountMeta::new(Pubkey::new_unique(), false)).collect();
        texts.push(err_text(apply_pre_instructions(MockStore::new(sysvars()), &[ix], &allow())));
        let ixs: Vec<Instruction> = (0..9).map(|_| compute_budget_ix()).collect();
        texts.push(err_text(apply_pre_instructions(MockStore::new(vec![]), &ixs, &allow())));
        let from = Pubkey::new_unique();
        let big = Pubkey::new_unique();
        let base = system_base(vec![(big, data_account(PreIxLimits::default().max_account_bytes + 1))], from);
        texts.push(err_text(apply_pre_instructions(base, &[system_transfer(from, big, 1)], &allow())));
        for text in texts {
            let inner = inner(&text);
            assert!(
                inner.starts_with("pre-instruction ") || inner.starts_with("too many pre-instructions"),
                "{text}"
            );
            assert!(!inner.contains("account read"), "{text}");
        }
    }

    #[test]
    fn a_named_profile_is_named_in_the_setting_text() {
        let ixs: Vec<Instruction> = (0..3).map(|_| compute_budget_ix()).collect();
        let allow = allow()
            .with_profile(profile_limits(PreIxLimits { max_instructions: 2, ..PreIxLimits::default() }))
            .unwrap();
        let text = err_text(apply_pre_instructions(MockStore::new(vec![]), &ixs, &allow));
        assert!(
            text.contains(
                "proxy setting pre_instruction_limits.max_instructions, or limits.max_instructions of the profile limited"
            ),
            "{text}"
        );
    }

    // ---- write bound ----

    #[test]
    fn an_instruction_that_grows_an_account_past_the_cap_is_refused() {
        let cap = PreIxLimits::default().max_account_bytes as u64;
        let target = Pubkey::new_unique();
        let from = Pubkey::new_unique();

        // Allocate to exactly the cap runs; one byte more is refused.
        let base = system_base(vec![], from);
        let overlay = apply_pre_instructions(base, &[system_allocate(target, cap)], &allow())
            .expect("allocating to the cap is allowed");
        assert_eq!(overlay.get_account(&target).unwrap().unwrap().data.len() as u64, cap);

        let base = system_base(vec![], from);
        let text = err_text(apply_pre_instructions(base, &[system_allocate(target, cap + 1)], &allow()));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains(&target.to_string()), "{text}");
        assert!(text.contains(&format!("would be {} bytes", cap + 1)), "{text}");

        // CreateAccount with a large space.
        let base = system_base(vec![], from);
        let text = err_text(apply_pre_instructions(
            base,
            &[system_create_account(from, target, 1_000_000_000, 20_000)],
            &allow(),
        ));
        assert!(text.contains("would be 20000 bytes"), "{text}");

        // CreateAccount within the cap runs.
        let base = system_base(vec![], from);
        let overlay = apply_pre_instructions(
            base,
            &[system_create_account(from, target, 1_000_000_000, 1_000)],
            &allow(),
        )
        .expect("a small CreateAccount runs");
        assert_eq!(overlay.get_account(&target).unwrap().unwrap().data.len(), 1_000);
    }

    #[test]
    fn the_write_bound_follows_the_profile_cap_and_a_refusal_merges_nothing() {
        let from = Pubkey::new_unique();
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let allow = allow()
            .with_profile(profile_limits(PreIxLimits { max_account_bytes: 500, ..PreIxLimits::default() }))
            .unwrap();
        let base = system_base(vec![], from);
        let text = err_text(apply_pre_instructions(
            base.clone(),
            &[system_allocate(a, 400), system_allocate(b, 501)],
            &allow,
        ));
        assert!(inner(&text).starts_with("pre-instruction 1: "), "{text}");
        assert!(text.contains("would be 501 bytes"), "{text}");
    }

    // ---- CU ----

    #[test]
    fn a_program_that_never_stops_hits_the_cu_limit_instead_of_running_forever() {
        let rome = Pubkey::new_unique();
        let looper = Pubkey::new_unique();
        let from = Pubkey::new_unique();
        let allow = PreIxAllowlist::new(rome).with_profile(profile("app", vec![looper])).unwrap();
        let base = system_base(vec![(looper, loader_v2(&loop_elf()))], from);
        let text = err_text(apply_pre_instructions(base, &[call_program(looper)], &allow));
        assert_eq!(
            inner(&text),
            "pre-instruction 0: pre-instructions use more than 1400000 CU; all pre-instructions \
             together may use at most 1400000 CU (proxy setting pre_instruction_limits.max_cu, or \
             limits.max_cu of the profile app)",
        );
    }

    #[test]
    fn each_instruction_runs_with_what_remains_of_the_profile_cu_limit() {
        let mint = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain([
                    (token_program_id(), token_program_account()),
                    (source, token_account(mint, owner, 1_000)),
                    (dest, token_account(mint, Pubkey::new_unique(), 0)),
                ])
                .collect(),
        );
        let transfer = token_transfer(source, dest, owner, 1);
        let measured = |allow: &PreIxAllowlist, ixs: &[Instruction]| {
            let reader = Arc::clone(&base);
            super::apply_pre_instructions_measured(base.clone(), reader.as_ref(), ixs, allow)
        };

        // One transfer under the default limit: measure it.
        let one = measured(&allow(), &[transfer.clone()]).expect("runs").cu;
        assert!(one > 0);

        // A limit below one transfer's cost refuses it ...
        let tight = allow()
            .with_profile(profile_limits(PreIxLimits { max_cu: one / 2, ..PreIxLimits::default() }))
            .unwrap();
        let text = err_text(measured(&tight, &[transfer.clone()]).map(|o| o.overlay));
        assert!(inner(&text).starts_with("pre-instruction 0: "), "{text}");
        assert!(text.contains(&format!("may use at most {} CU", one / 2)), "{text}");
        assert!(text.contains("proxy setting pre_instruction_limits.max_cu"), "{text}");

        // ... a limit for one and a half lets the first run and stops the second.
        let one_and_a_half = allow()
            .with_profile(profile_limits(PreIxLimits { max_cu: one + one / 2, ..PreIxLimits::default() }))
            .unwrap();
        assert!(measured(&one_and_a_half, &[transfer.clone()]).is_ok());
        // The second one is stopped by Mollusk itself, which only happens when its
        // per-call limit is what remains (one / 2), not the full max_cu; the
        // refusal names the profile's limit.
        let text = err_text(measured(&one_and_a_half, &[transfer.clone(), transfer.clone()]).map(|o| o.overlay));
        assert!(inner(&text).starts_with("pre-instruction 1: "), "{text}");
        assert!(
            text.contains(&format!("may use at most {} CU", one + one / 2)),
            "{text}"
        );
        assert!(!text.contains("failed:"), "{text}");
    }

    // ---- the Aave fund-in forms: the same results as the full-read path ----

    /// The full-read implementation (full reads through the overlay, the
    /// unbounded `execute_with_sysvar_at`, the earlier checks), kept here so the bounded
    /// code can be run against it on the same inputs.
    mod legacy {
        use super::*;

        fn check_listed_accounts(
            allow: &PreIxAllowlist,
            ix: &Instruction,
            store: &HashMap<Pubkey, Account>,
        ) -> Result<(), String> {
            for meta in &ix.accounts {
                let key = meta.pubkey;
                if is_standard_program(&key) {
                    continue;
                }
                if allow.rome_program == Some(key) {
                    return Err(format!("the Rome program {key} is listed"));
                }
                if let Some(account) = store.get(&key) {
                    if account.executable || is_loader_owned(account) {
                        return Err(format!("account {key} is a program that is not allowed"));
                    }
                }
            }
            Ok(())
        }

        fn run_one(
            overlay: &OverlayStore,
            allow: &PreIxAllowlist,
            ix: &Instruction,
            clock: &Option<Clock>,
        ) -> Result<(u64, Vec<(Pubkey, Account)>), String> {
            let mut seen = HashSet::new();
            let keys: Vec<Pubkey> = ix
                .accounts
                .iter()
                .map(|m| m.pubkey)
                .chain(std::iter::once(ix.program_id))
                .filter(|k| seen.insert(*k))
                .collect();
            let mut store: HashMap<Pubkey, Account> = HashMap::new();
            let mut elfs: HashMap<Pubkey, Account> = HashMap::new();
            let mut to_fetch: Vec<Pubkey> = Vec::new();
            for key in &keys {
                if *key == system_program::ID {
                    store.insert(*key, native_system_account());
                } else if let Some((program, data)) =
                    allow.is_cacheable(key).then(|| allow.cache.get(key)).flatten()
                {
                    store.insert(*key, program);
                    if let Some((data_key, data_account)) = data {
                        elfs.insert(data_key, data_account);
                    }
                } else {
                    to_fetch.push(*key);
                }
            }
            if !to_fetch.is_empty() {
                let fetched = overlay.get_multiple_accounts(&to_fetch).map_err(read_err)?;
                for (key, account) in to_fetch.iter().zip(fetched) {
                    let account = match account {
                        Some(account) => account,
                        None if *key == ix.program_id => {
                            return Err(format!("program {key} not found"));
                        }
                        None => Account::default(),
                    };
                    store.insert(*key, account);
                }
            }
            check_listed_accounts(allow, ix, &store)?;
            let mut upgradeable: Vec<(Pubkey, Pubkey)> = Vec::new();
            for key in &to_fetch {
                let account = &store[key];
                if account.executable && account.owner == bpf_loader_upgradeable::id() {
                    match limited_deserialize::<UpgradeableLoaderState>(&account.data, u64::MAX) {
                        Ok(UpgradeableLoaderState::Program { programdata_address }) => {
                            upgradeable.push((*key, programdata_address))
                        }
                        _ => return Err(format!("{key} is not an upgradeable program account")),
                    }
                }
            }
            if !upgradeable.is_empty() {
                let data_keys: Vec<Pubkey> = upgradeable.iter().map(|(_, d)| *d).collect();
                let data_accounts = overlay.get_multiple_accounts(&data_keys).map_err(read_err)?;
                for ((_, data_key), account) in upgradeable.iter().zip(data_accounts) {
                    let account = account.ok_or_else(|| format!("program data account {data_key} not found"))?;
                    elfs.insert(*data_key, account);
                }
            }
            for key in &to_fetch {
                let account = &store[key];
                if account.executable && allow.is_cacheable(key) {
                    let data = upgradeable
                        .iter()
                        .find(|(program, _)| program == key)
                        .map(|(_, data_key)| (*data_key, elfs[data_key].clone()));
                    allow.cache.put(*key, account.clone(), data);
                }
            }
            let originals = store.clone();
            let result = catch_unwind(AssertUnwindSafe(|| {
                let mollusk = Mollusk::new(store, &elfs).map_err(|e| e.to_string())?;
                mollusk
                    .execute_with_sysvar_at(ix, None, clock.clone())
                    .map_err(|e| e.to_string())
            }))
            .map_err(|_| "emulation panicked".to_string())??;
            if !Mollusk::is_success(&result) {
                return Err(format!("failed: {:?}", result.program_result));
            }
            let cu = result.compute_units_consumed;
            let writable: HashSet<Pubkey> =
                ix.accounts.iter().filter(|m| m.is_writable).map(|m| m.pubkey).collect();
            let writes = result
                .resulting_accounts
                .into_iter()
                .filter(|(key, account)| writable.contains(key) && originals.get(key) != Some(account))
                .collect();
            Ok((cu, writes))
        }

        /// The old `apply_pre_instructions_measured`: the overlay and the CU.
        pub fn apply(
            base: Arc<MockStore>,
            pre_ixs: &[Instruction],
            allow: &PreIxAllowlist,
        ) -> Result<(OverlayStore, u64), String> {
            assert!(pre_ixs.len() <= 8);
            let mut runnable: Vec<(usize, &Instruction)> = Vec::new();
            for (index, ix) in pre_ixs.iter().enumerate() {
                assert!(ix.accounts.len() <= 64 && ix.data.len() <= 4096);
                if allow.classify(ix).map_err(|why| format!("pre-instruction {index}: {why}"))? {
                    runnable.push((index, ix));
                }
            }
            let base_dyn: Arc<dyn AccountStorage> = base;
            let overlay = OverlayStore::new(Arc::clone(&base_dyn));
            if runnable.is_empty() {
                return Ok((overlay, 0));
            }
            let (stubs, sysvars) =
                emulator::stubs::Stubs::from_chain_with_accounts(Arc::clone(&base_dyn)).map_err(|e| e.to_string())?;
            let _ = solana_sdk::program_stubs::set_syscall_stubs(stubs);
            let clock: Option<Clock> = sysvars
                .iter()
                .find(|(key, _)| *key == sysvar::clock::ID)
                .and_then(|(_, account)| limited_deserialize::<Clock>(&account.data, u64::MAX).ok());
            let mut total_cu: u64 = 0;
            for (index, ix) in runnable {
                let (cu, writes) = run_one(&overlay, allow, ix, &clock)
                    .map_err(|why| format!("pre-instruction {index}: {why}"))?;
                total_cu = total_cu.saturating_add(cu);
                if total_cu > MAX_PRE_IX_CU {
                    return Err(format!("pre-instruction {index}: too many CU"));
                }
                overlay.merge_writes(writes);
            }
            Ok((overlay, total_cu))
        }
    }

    struct Forms {
        base: Arc<MockStore>,
        rome: Pubkey,
        wallet: Pubkey,
        synthetic: Pubkey,
        owner_info: Pubkey,
        mint: Pubkey,
        native_mint: Pubkey,
    }

    fn forms() -> Forms {
        let rome = Pubkey::new_unique();
        let wallet_key = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let native_mint = Pubkey::from_str("So11111111111111111111111111111111111111112").unwrap();
        let base = MockStore::new(
            sysvars()
                .into_iter()
                .chain(ata_program_accounts())
                .chain([
                    (token_program_id(), token_program_account()),
                    (rome, loader_v2(OK_ELF)),
                    (mint, mint_account(token_program_id())),
                    (native_mint, mint_account(token_program_id())),
                    (wallet_key, wallet(LAMPORTS)),
                ])
                .collect(),
        );
        Forms {
            base,
            rome,
            wallet: wallet_key,
            synthetic: Pubkey::new_unique(),
            owner_info: Pubkey::new_unique(),
            mint,
            native_mint,
        }
    }

    impl Forms {
        fn ata(&self, owner: Pubkey, mint: Pubkey) -> Pubkey {
            Pubkey::find_program_address(
                &[owner.as_ref(), token_program_id().as_ref(), mint.as_ref()],
                &ata_program_id(),
            )
            .0
        }
        fn create(&self, owner: Pubkey, mint: Pubkey) -> Instruction {
            create_ata_ix(self.wallet, owner, mint).0
        }
        fn activate(&self, mint: Pubkey) -> Instruction {
            let mut data = vec![RomeInstruction::ActivateAta as u8];
            data.extend_from_slice(&200_010u64.to_le_bytes());
            data.extend_from_slice(mint.as_ref());
            data.extend_from_slice(&1_000u64.to_le_bytes());
            Instruction {
                program_id: self.rome,
                accounts: vec![
                    AccountMeta::new(self.wallet, true),
                    AccountMeta::new_readonly(self.owner_info, false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new(self.ata(self.wallet, mint), false),
                    AccountMeta::new(self.ata(self.synthetic, mint), false),
                    AccountMeta::new_readonly(token_program_id(), false),
                ],
                data,
            }
        }
        fn sync_native(&self) -> Instruction {
            Instruction {
                program_id: token_program_id(),
                accounts: vec![AccountMeta::new(self.ata(self.wallet, self.native_mint), false)],
                data: vec![17],
            }
        }
        fn close_wsol(&self) -> Instruction {
            Instruction {
                program_id: token_program_id(),
                accounts: vec![
                    AccountMeta::new(self.ata(self.wallet, self.native_mint), false),
                    AccountMeta::new(self.wallet, false),
                    AccountMeta::new_readonly(self.wallet, true),
                ],
                data: vec![9],
            }
        }
        fn wrap(&self) -> Vec<Instruction> {
            vec![
                self.create(self.wallet, self.native_mint),
                system_transfer(self.wallet, self.ata(self.wallet, self.native_mint), 2_000_000),
                self.sync_native(),
            ]
        }
        /// Token fund-in.
        fn token_fund_in(&self) -> Vec<Instruction> {
            vec![self.create(self.synthetic, self.mint), self.activate(self.mint)]
        }
        /// wSOL fund-in: fund, wrap, no close.
        fn wsol_fund_in(&self) -> Vec<Instruction> {
            let mut ixs = self.wrap();
            ixs.push(self.create(self.synthetic, self.native_mint));
            ixs.push(self.activate(self.native_mint));
            ixs
        }
        /// The 6-instruction top-up: the wSOL fund-in, then close.
        fn wsol_top_up(&self) -> Vec<Instruction> {
            let mut ixs = self.wsol_fund_in();
            ixs.push(self.close_wsol());
            ixs
        }
        /// Token fund-in, then create the wallet's ATA.
        fn token_fund_in_with_wallet_ata(&self) -> Vec<Instruction> {
            let mut ixs = self.token_fund_in();
            ixs.push(self.create(self.wallet, self.mint));
            ixs
        }
        /// wSOL fund-in, then create the wallet's wSOL ATA again (idempotent).
        fn wsol_fund_in_with_wallet_ata(&self) -> Vec<Instruction> {
            let mut ixs = self.wsol_fund_in();
            ixs.push(self.create(self.wallet, self.native_mint));
            ixs
        }
        fn keys(&self, ixs: &[Instruction]) -> Vec<Pubkey> {
            let mut keys: Vec<Pubkey> = ixs
                .iter()
                .flat_map(|ix| ix.accounts.iter().map(|m| m.pubkey).chain([ix.program_id]))
                .collect();
            keys.sort();
            keys.dedup();
            keys
        }
        /// Run the old code and the new code on the same inputs; the writes of every
        /// key involved and the CU must be identical (or the failure text).
        fn same_as_before(&self, ixs: &[Instruction]) -> Result<(), String> {
            let old = legacy::apply(self.base.clone(), ixs, &PreIxAllowlist::new(self.rome));
            let reader = Arc::clone(&self.base);
            let new = super::apply_pre_instructions_measured(
                self.base.clone(),
                reader.as_ref(),
                ixs,
                &PreIxAllowlist::new(self.rome),
            );
            match (old, new) {
                (Ok((old_overlay, old_cu)), Ok(new_out)) => {
                    let snap = |o: &OverlayStore| -> Vec<(Pubkey, Option<Account>)> {
                        self.keys(ixs)
                            .into_iter()
                            .map(|k| (k, o.get_account(&k).unwrap()))
                            .collect()
                    };
                    assert_eq!(snap(&old_overlay), snap(&new_out.overlay), "same state after");
                    assert_eq!(old_cu, new_out.cu, "same compute units");
                    Ok(())
                }
                (Err(old), Err(new)) => {
                    let new = new.to_string();
                    let new = new.strip_prefix("custom error: ").unwrap_or(&new);
                    assert_eq!(old, new, "same refusal");
                    Err(old)
                }
                (old, new) => panic!(
                    "old and new disagree: old ok={} new ok={}",
                    old.is_ok(),
                    new.is_ok()
                ),
            }
        }
    }

    #[test]
    fn every_aave_form_gives_the_same_result_as_before() {
        let f = forms();
        for (name, ixs) in [
            ("token fund-in", f.token_fund_in()),
            ("wSOL fund-in", f.wsol_fund_in()),
            ("wSOL top-up (6 instructions)", f.wsol_top_up()),
            ("token fund-in with the wallet's ATA", f.token_fund_in_with_wallet_ata()),
            ("wSOL fund-in with the wallet's ATA (6 instructions)", f.wsol_fund_in_with_wallet_ata()),
        ] {
            if let Err(why) = f.same_as_before(&ixs) {
                panic!("{name}: both failed the same way, but they should run: {why}");
            }
        }
    }

    #[test]
    fn the_six_instruction_wsol_top_up_runs_and_leaves_the_expected_accounts() {
        let f = forms();
        let overlay = apply_pre_instructions(f.base.clone(), &f.wsol_top_up(), &PreIxAllowlist::new(f.rome))
            .expect("the 6-instruction top-up runs");
        // The synthetic's wSOL ATA was created by CreateIdempotent.
        let synthetic_ata = overlay
            .get_account(&f.ata(f.synthetic, f.native_mint))
            .unwrap()
            .expect("created");
        assert_eq!(synthetic_ata.data.len(), 165);
        assert_eq!(synthetic_ata.owner, token_program_id());
        // The wallet's wSOL ATA was closed at the end.
        let wallet_ata = overlay.get_account(&f.ata(f.wallet, f.native_mint)).unwrap();
        assert!(wallet_ata.is_none_or(|a| a.lamports == 0 && a.data.is_empty()), "closed");
    }

    #[test]
    fn a_failing_form_fails_the_same_way_as_before() {
        // The wallet cannot pay: the same instruction fails with the same text.
        let f = forms();
        let broke = Pubkey::new_unique();
        let mut ixs = f.token_fund_in();
        ixs[0].accounts[0].pubkey = broke;
        let why = f.same_as_before(&ixs).expect_err("the payer has nothing");
        assert!(why.starts_with("pre-instruction 0: "), "{why}");
    }

    /// A sliced read that reaches no node is remembered; its error is only text.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_bounded_reader_records_a_node_that_gave_no_answer() {
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/", listener.local_addr().unwrap())
        };
        let client: Arc<dyn SolanaRpcClient> = Arc::new(
            solana_client::nonblocking::rpc_client::RpcClient::new(closed),
        );
        let reader = RpcBoundedReader::new(client).unwrap();
        let unanswered = reader.unanswered_reads();
        assert!(!unanswered.load(Ordering::SeqCst));

        let read = tokio::task::spawn_blocking(move || {
            reader.get_multiple_accounts_sliced(&[Pubkey::new_unique()], 8)
        })
        .await
        .unwrap();

        assert!(read.is_err());
        assert!(unanswered.load(Ordering::SeqCst));
    }
}
