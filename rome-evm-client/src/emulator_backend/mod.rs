//! Backend-selection abstraction for the off-chain emulator.
//!
//! `EmulatorBackend` is the trait boundary between rome-sdk and however the
//! `emulator::*` dispatch actually runs — in-process today (`InprocEmulator`,
//! gated by the `emulator-inproc` feature) or over RPC
//! against a standalone `emulator-rpc` service (`RpcEmulator`, gated by
//! `emulator-rpc`). The method surface mirrors the 13 methods the standalone
//! emulator RPC service exposes (see `emulator_wire.rs` in this crate,
//! which mirrors that service's wire types).
//!
//! Not every consumer site has migrated to this trait yet: some
//! `RomeEVMClient` and `tx::*` paths still call `emulator::*` directly. The
//! abstraction gives those paths a stable target to migrate onto.
//!
//! Every method that crosses the trait boundary is typed in terms that exist
//! under *both* `emulator-inproc` and `emulator-rpc` — `solana_sdk::Pubkey` /
//! `solana_sdk::account::Account` / `solana_sdk::instruction::Instruction`
//! (core Solana SDK, not emulator-specific) and `ethers::types::{H160, H256,
//! U256}` (already a rome-sdk dependency regardless of backend). Nothing
//! from `rome_evm::*` or `emulator::*` (both `emulator-inproc`-only) appears
//! in a trait signature — see `EmulationLike` below, which is a hand-mirror
//! of `emulator::Emulation` using only feature-agnostic types, analogous to
//! `emulator_wire::EmulationWire` but for in-process (non-serialized) use.

use {
    async_trait::async_trait,
    ethers::types::{H160, H256, U256},
    solana_sdk::{account::Account, instruction::Instruction, pubkey::Pubkey},
};

#[cfg(feature = "emulator-inproc")]
pub mod inproc;
#[cfg(feature = "emulator-inproc")]
pub use inproc::InprocEmulator;

#[cfg(feature = "emulator-rpc")]
pub mod rpc;
#[cfg(feature = "emulator-rpc")]
pub use rpc::RpcEmulator;

#[derive(Debug, thiserror::Error)]
pub enum EmulatorBackendError {
    #[error("emulator (inproc) error: {0}")]
    Inproc(String),
    #[cfg(feature = "emulator-rpc")]
    #[error("emulator RPC error: {0}")]
    Rpc(String),
    #[error("bad input: {0}")]
    BadInput(String),
    /// Typed origin for inproc errors that trace back to an on-chain
    /// `RomeProgramError` — callers that need to inspect the original
    /// variant (rather than a stringified message) convert through this,
    /// e.g. `rome-evm-client`'s `From<EmulatorBackendError> for RomeEvmError`
    /// unwraps it back into `RomeEvmError::RomeProgramError(_)`.
    #[cfg(feature = "emulator-inproc")]
    #[error("emulator (inproc) program error: {0}")]
    Rome(rome_evm::error::RomeProgramError),
    /// Typed origin for an `eth_call` execution revert — preserves the
    /// decoded revert message and raw hex-encoded return data (standard
    /// `eth_call` semantics; callers decode custom Solidity errors from the
    /// hex), rather than collapsing both into one opaque string. Produced by
    /// both backends: the inproc `check_exit_reason`, and the RPC path decoding
    /// the emulator's JSON-RPC code-3 revert error.
    #[cfg(any(feature = "emulator-inproc", feature = "emulator-rpc"))]
    #[error("execution reverted: {0}, data: {1}")]
    Revert(String, String),
    /// The failure of an emulation during which an account read got no answer from
    /// the node. It prints like the error it holds.
    #[error("{0}")]
    ReadUnanswered(Box<EmulatorBackendError>),
}

#[cfg(feature = "emulator-inproc")]
impl From<rome_evm::error::RomeProgramError> for EmulatorBackendError {
    fn from(e: rome_evm::error::RomeProgramError) -> Self {
        EmulatorBackendError::Rome(e)
    }
}

#[cfg(feature = "emulator-rpc")]
impl From<jsonrpsee_core::ClientError> for EmulatorBackendError {
    fn from(e: jsonrpsee_core::ClientError) -> Self {
        EmulatorBackendError::Rpc(e.to_string())
    }
}

/// Rust-domain (non-serialized) projection of `emulator::state::Item` — the
/// per-account entry `Emulation::accounts` carries. Field names/shapes match
/// `emulator_wire::ItemWire` one-for-one; unlike the wire type this one
/// holds `Pubkey`/`Vec<u8>` directly rather than base58/base64 strings,
/// since it never leaves process memory on the inproc path (and the RPC
/// path decodes straight from `*Wire` into this shape).
#[derive(Debug, Clone)]
pub struct RomeAccountLike {
    pub lamports: u64,
    pub data: Vec<u8>,
    pub owner: Pubkey,
    pub executable: bool,
    pub writable: bool,
    pub signer: bool,
}

#[derive(Debug, Clone)]
pub struct ItemLike {
    pub account: RomeAccountLike,
    pub address: Option<H160>,
}

#[derive(Debug, Clone)]
pub enum ExitReasonLike {
    StepLimitReached,
    Succeed(String),
    Error(String),
    Revert(String),
    Fatal(String),
}

#[derive(Debug, Clone)]
pub struct VmLike {
    pub exit_reason: ExitReasonLike,
    pub return_value: Option<Vec<u8>>,
    pub steps_executed: u64,
    pub iteration_count: u64,
    pub exec_iteration_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowLike {
    Atomic,
    Iterative,
    Unknown,
}

/// Rust-domain projection of `emulator::Emulation`. Narrower accessor
/// methods on the trait (`eth_call`, `eth_get_balance`, ...) return just the
/// field a caller needs; `emulate` is the one method that hands back a
/// tx-buildable report, so it needs (close to) the full shape.
#[derive(Debug, Clone)]
pub struct EmulationLike {
    pub accounts: Vec<(Pubkey, ItemLike)>,
    pub original: Vec<(Pubkey, Account)>,
    pub upgradeable_elf: Vec<(Pubkey, Account)>,
    pub storage: Vec<(H160, Vec<(U256, bool)>)>,
    pub vm: Option<VmLike>,
    pub alloc: u64,
    pub dealloc: u64,
    pub alloc_payed: u64,
    pub dealloc_payed: u64,
    pub gas: u64,
    pub syscalls: u64,
    pub flow: FlowLike,
}

/// Rust-domain projection of `rome_evm::accounts::OwnerInfo` (one entry per
/// registered rollup chain on a given rome-evm program). Mirrors
/// `emulator_wire::RollupInfo` field-for-field, `Pubkey`-typed instead of
/// base58-string-typed.
#[derive(Debug, Clone)]
pub struct RollupInfoLocal {
    pub chain: u64,
    pub mint: Option<Pubkey>,
    pub slot: u64,
    pub single_state: bool,
}

/// Backend-selection trait: everything rome-sdk needs from "the emulator",
/// regardless of whether that emulator runs in-process or behind an RPC
/// boundary. Mirrors the 13-method surface of the standalone
/// emulator RPC service (`emulate`, `eth_call`,
/// `eth_get_balance`, `eth_get_code`, `eth_get_storage_at`,
/// `eth_get_tx_count`, `confirm_tx_iterative`, `confirm_tx_iterative_opt`,
/// `get_rollups`, `upgrade_auth_key`, `rent_exempt`, `version`).
#[async_trait]
pub trait EmulatorBackend: Send + Sync {
    /// Emulate an arbitrary rome-evm instruction (the general-purpose entry
    /// point used to build atomic/iterative tx instructions). `data` is the
    /// raw instruction bytes (discriminant byte + payload, as built by the
    /// `tx::*` builders). `account_overrides` layers caller-supplied account
    /// state over the backend's base account source (empty = no overrides).
    /// `ed25519_ix` threads through an optional accompanying Ed25519
    /// sysvar-verification instruction (iterative-tx signature flows).
    async fn emulate(
        &self,
        program_id: Pubkey,
        data: Vec<u8>,
        payer: Pubkey,
        account_overrides: Vec<(Pubkey, Account)>,
        ed25519_ix: Option<Instruction>,
    ) -> Result<EmulationLike, EmulatorBackendError>;

    /// Pure `eth_call` emulation (no state mutation) — returns the call's
    /// return-data bytes. `signer` is the read-only resource signer used to
    /// authorize the emulation; `chain_id` selects the rollup.
    #[allow(clippy::too_many_arguments)]
    async fn eth_call(
        &self,
        program_id: Pubkey,
        signer: Pubkey,
        from: H160,
        to: H160,
        data: Vec<u8>,
        value: U256,
        gas_limit: u64,
        chain_id: u64,
        account_overrides: Vec<(Pubkey, Account)>,
    ) -> Result<Vec<u8>, EmulatorBackendError>;

    async fn eth_get_balance(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError>;

    async fn eth_get_code(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<Vec<u8>, EmulatorBackendError>;

    async fn eth_get_storage_at(
        &self,
        program_id: Pubkey,
        address: H160,
        slot: U256,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError>;

    async fn eth_get_tx_count(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<u64, EmulatorBackendError>;

    /// Blocks until the iterative tx linked to `(holder, hash, session)` is
    /// complete or errors; `Ok(true)` = succeeded, `Ok(false)` = failed.
    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative(
        &self,
        program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<bool, EmulatorBackendError>;

    /// Non-blocking variant: `None` means "still in progress", distinct from
    /// `Some(false)` ("failed").
    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative_opt(
        &self,
        program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<Option<bool>, EmulatorBackendError>;

    /// Every rollup chain registered against this rome-evm program.
    async fn get_rollups(
        &self,
        program_id: Pubkey,
    ) -> Result<Vec<RollupInfoLocal>, EmulatorBackendError>;

    /// The program's current BPF-loader upgrade authority.
    async fn upgrade_auth_key(&self, program_id: Pubkey) -> Result<Pubkey, EmulatorBackendError>;

    /// `Rent::get()?.minimum_balance(data_len)` for the backend's Solana
    /// cluster.
    async fn rent_exempt(&self, data_len: usize) -> Result<u64, EmulatorBackendError>;

    /// The backend's own build version (inproc: the `emulator` crate's
    /// `CARGO_PKG_VERSION`; rpc: the `emulator-rpc` service's version).
    async fn version(&self) -> Result<String, EmulatorBackendError>;
}
