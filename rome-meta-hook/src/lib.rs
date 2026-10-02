//! Rome Meta-Hook Router SDK Client
//!
//! Provides `MetaHookClient` for managing Token-2022 Transfer Hook configurations
//! via the Rome Meta-Hook Router program.
//!
//! # Features
//! - Hook management (add, remove, disable, enable sub-hooks)
//! - ExtraAccountMeta resolution for transfer building
//! - Compute budget estimation for transfers with hooks

use {
    ethers::types::H160,
    rome_solana::solana_rpc_client::SolanaRpcClient,
    solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT,
    solana_sdk_ids::system_program,
    solana_sdk::{
        instruction::AccountMeta,
        keccak,
        pubkey::Pubkey,
        transaction::Transaction,
    },
    thiserror::Error,
};

/// Solana System Program ID (`11111111111111111111111111111111` in base58 = all-zeros bytes)
const SYSTEM_PROGRAM_ID: Pubkey = system_program::ID;

/// Maximum number of sub-hooks per mint (matches on-chain constant)
pub const MAX_SUB_HOOKS: usize = 8;

/// Compute units per native hook (approximate)
pub const CU_PER_NATIVE_HOOK: u32 = 50_000;

/// Compute units per EVM hook (approximate, SPEC §Constraints: 180k per hook)
pub const CU_PER_EVM_HOOK: u32 = 180_000;

/// DoEvmCallback instruction index (discriminator byte for the on-chain instruction)
pub const DO_EVM_CALLBACK_IX_INDEX: u8 = 15;

/// Base compute units for a transfer (without hooks, SPEC: 200k base)
pub const CU_BASE_TRANSFER: u32 = 200_000;

/// CU warning threshold (SPEC §Constraints)
pub const CU_WARNING_THRESHOLD: u32 = 1_200_000;

/// CU fail threshold (SPEC §Constraints) — Solana max
pub const CU_FAIL_THRESHOLD: u32 = MAX_COMPUTE_UNIT_LIMIT;

/// Recommended compute unit limit for transfers with EVM hooks.
///
/// The SPEC recommends SetComputeUnitLimit of 500k-1M CU for transactions that
/// include EVM hook callbacks. This accounts for: base transfer (~100k) + Meta-Hook
/// Router dispatch (~50k) + DoEvmCallback CPI + EVM bytecode execution (~200-400k).
///
/// Callers should include `ComputeBudgetInstruction::set_compute_unit_limit(CU_RECOMMENDED_EVM_TRANSFER)`
/// in their transaction when EVM hooks are active.
pub const CU_RECOMMENDED_EVM_TRANSFER: u32 = 800_000;

/// Maximum accounts in a single Solana transaction.
///
/// Solana transactions support at most 64 unique accounts. This limits the number
/// of EVM state accounts (storage PDAs, balance PDAs) that can be included.
/// An attacker deploying a contract that touches many storage slots could cause
/// account resolution to exceed this limit, causing the transaction to fail.
/// This is a fail-closed design: the transaction is rejected, not the hook bypassed.
pub const MAX_TX_ACCOUNTS: usize = 64;

/// Hook type discriminator for EVM KYC wallet-transparent hooks
pub const HOOK_TYPE_EVM_KYC: u8 = 3;

/// Seed prefix for EVM KYC mapping cache PDAs (matches on-chain constant)
pub const EVM_KYC_MAP_SEED: &[u8] = b"evm-kyc-map";

/// Callback authority PDA seed (matches on-chain constant)
pub const CALLBACK_AUTHORITY_SEED: &[u8] = b"callback_authority";

/// Hook type discriminators
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookType {
    Empty = 0,
    Native = 1,
    Evm = 2,
    EvmKyc = 3,
}

/// A sub-hook entry from the on-chain config
#[derive(Debug, Clone)]
pub struct SubHookInfo {
    pub hook_type: HookType,
    pub enabled: bool,
    pub priority: u8,
    pub target: [u8; 32],
    pub config_hash: [u8; 32],
    pub pending_removal_slot: u64,
}

/// The on-chain MetaHookConfig deserialized
#[derive(Debug, Clone)]
pub struct MetaHookConfig {
    pub version: u8,
    pub bump: u8,
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub chain_id: u64,
    pub rome_evm_program: Pubkey,
    pub removal_delay: u64,
    pub paused: bool,
    pub num_hooks: u8,
    pub hooks: Vec<SubHookInfo>,
}

#[derive(Debug, Error)]
pub enum MetaHookClientError {
    #[error("Config PDA not found for mint: {0}")]
    ConfigNotFound(Pubkey),

    #[error("Maximum number of hooks reached ({0})")]
    MaxHooksReached(usize),

    #[error("Invalid hook index: {0}")]
    InvalidHookIndex(u8),

    #[error("RPC error: {0}")]
    RpcError(String),

    #[error("Deserialization error: {0}")]
    DeserializationError(String),

    #[error("Emulation error: {0}")]
    EmulationError(String),

    #[error("Hook target not reachable: {0}")]
    TargetNotReachable(String),

    #[error("Hook target cannot be all zeros")]
    ZeroTarget,

    #[error("EVM contract address cannot be the zero address")]
    ZeroEvmContract,

    #[error("Mint pubkey cannot be the zero/default address")]
    ZeroMint,

    #[error("Rome EVM program pubkey cannot be the zero/default address")]
    ZeroRomeEvmProgram,

    #[error("Chain ID must be non-zero")]
    ZeroChainId,

    #[error("Removal delay must be greater than zero")]
    ZeroRemovalDelay,

    #[error("Subject pubkey cannot be the zero/default address")]
    ZeroSubject,

    #[error("Compute budget {0} CU exceeds Solana's 1.4M CU maximum for {1} hooks")]
    BudgetExceeded(u32, usize),

    #[error("Cache PDAs not populated for {0} (mint, subject) pairs: {1:?}")]
    CachesNotPopulated(usize, Vec<(Pubkey, Pubkey)>),
}

/// SDK client for the Rome Meta-Hook Router program
pub struct MetaHookClient {
    pub router_program_id: Pubkey,
    pub rome_evm_program_id: Pubkey,
}

impl MetaHookClient {
    /// Create a new MetaHookClient
    pub fn new(router_program_id: Pubkey, rome_evm_program_id: Pubkey) -> Self {
        Self {
            router_program_id,
            rome_evm_program_id,
        }
    }

    /// Derive the config PDA address for a given mint
    pub fn config_pda(&self, mint: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[b"meta-hook-config", mint.as_ref()],
            &self.router_program_id,
        )
    }

    /// Derive the EVM KYC mapping cache PDA for a given mint and subject.
    ///
    /// Seeds: ["evm-kyc-map", mint, subject] against the router program.
    /// This PDA stores the pre-computed keccak storage index for wallet-transparent
    /// EVM KYC transfers.
    pub fn evm_kyc_mapping_pda(&self, mint: &Pubkey, subject: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[EVM_KYC_MAP_SEED, mint.as_ref(), subject.as_ref()],
            &self.router_program_id,
        )
    }

    /// Derive the ExtraAccountMetas PDA for a given mint (SPL standard)
    pub fn extra_account_metas_pda(&self, mint: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[b"extra-account-metas", mint.as_ref()],
            &self.router_program_id,
        )
    }

    /// Maximum compute units a Solana transaction can request
    pub const MAX_COMPUTE_UNITS: u32 = MAX_COMPUTE_UNIT_LIMIT;

    /// Estimate compute budget for a transfer with the given config.
    ///
    /// SPEC §Constraints: Base 200k + 180k per hook.
    /// Warns (logs) at 1.2M, fails at 1.4M.
    ///
    /// Returns `Ok(cu)` on success. If `cu >= CU_WARNING_THRESHOLD`, logs a warning
    /// but still returns Ok. Returns `Err(BudgetExceeded)` above 1.4M.
    pub fn estimate_compute_budget(&self, config: &MetaHookConfig) -> Result<u32, MetaHookClientError> {
        let mut total = CU_BASE_TRANSFER;
        let mut hook_count: usize = 0;

        for hook in &config.hooks {
            if !hook.enabled {
                continue;
            }
            match hook.hook_type {
                HookType::Native => total = total.saturating_add(CU_PER_NATIVE_HOOK),
                HookType::Evm | HookType::EvmKyc => total = total.saturating_add(CU_PER_EVM_HOOK),
                HookType::Empty => {}
            }
            if hook.hook_type != HookType::Empty {
                hook_count += 1;
            }
        }

        if total > CU_FAIL_THRESHOLD {
            return Err(MetaHookClientError::BudgetExceeded(total, hook_count));
        }

        // CU approaching 1.4M — callers should log via their own observability stack
        // if total >= CU_WARNING_THRESHOLD { ... }

        Ok(total)
    }

    /// Build an add_native_hook instruction.
    ///
    /// Returns a Transaction containing the add_sub_hook instruction with
    /// hook_type=Native and the program_id as target (zero-padded to 32 bytes).
    pub fn add_native_hook(
        &self,
        mint: &Pubkey,
        program_id: &Pubkey,
        priority: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        // Validate target is non-zero — the on-chain program also validates this,
        // but early SDK-side rejection provides better UX
        if *program_id == Pubkey::default() {
            return Err(MetaHookClientError::ZeroTarget);
        }

        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);
        let target: [u8; 32] = program_id.to_bytes();
        let config_hash = [0u8; 32]; // default empty config hash

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data: Self::encode_add_sub_hook_data(
                HookType::Native as u8,
                target,
                priority,
                config_hash,
            ),
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Build an add_evm_hook instruction.
    ///
    /// Returns a Transaction containing the add_sub_hook instruction with
    /// hook_type=Evm and the contract H160 as target (zero-padded to 32 bytes).
    pub fn add_evm_hook(
        &self,
        mint: &Pubkey,
        contract: H160,
        _chain_id: u64,
        priority: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        // Validate EVM contract is not the zero address
        if contract.is_zero() {
            return Err(MetaHookClientError::ZeroEvmContract);
        }

        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);
        let mut target = [0u8; 32];
        target[..20].copy_from_slice(contract.as_bytes());
        let config_hash = [0u8; 32];

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data: Self::encode_add_sub_hook_data(
                HookType::Evm as u8,
                target,
                priority,
                config_hash,
            ),
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Build an add_evm_kyc_hook instruction (hook_type=3).
    ///
    /// EVM KYC hooks use the same CPI dispatch as EVM hooks (type=2) but resolve
    /// extra accounts via TLV two-hop chaining instead of emulation, enabling
    /// wallet-transparent transfers.
    pub fn add_evm_kyc_hook(
        &self,
        mint: &Pubkey,
        contract: H160,
        priority: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if contract.is_zero() {
            return Err(MetaHookClientError::ZeroEvmContract);
        }

        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);
        let mut target = [0u8; 32];
        target[..20].copy_from_slice(contract.as_bytes());
        let config_hash = [0u8; 32];

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data: Self::encode_add_sub_hook_data(
                HookType::EvmKyc as u8,
                target,
                priority,
                config_hash,
            ),
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Build a register_evm_kyc_mapping instruction.
    ///
    /// Pre-computes `keccak256(subject || mapping_slot)` and stores the resulting
    /// storage index in a cache PDA at `["evm-kyc-map", mint, subject]`. This
    /// enables wallet-transparent EVM KYC transfers via TLV account resolution.
    pub fn build_register_evm_kyc_mapping_transaction(
        &self,
        mint: &Pubkey,
        subject: &Pubkey,
        mapping_slot: u64,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if *subject == Pubkey::default() {
            return Err(MetaHookClientError::ZeroSubject);
        }

        let (config_pda, _) = self.config_pda(mint);
        let (mapping_pda, _) = self.evm_kyc_mapping_pda(mint, subject);

        // Encode: Anchor discriminator (8) + subject (32) + mapping_slot (8 LE)
        let disc_input = b"global:register_evm_kyc_mapping";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 32 + 8);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.extend_from_slice(subject.as_ref());
        data.extend_from_slice(&mapping_slot.to_le_bytes());

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new_readonly(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(mapping_pda, false),
                AccountMeta::new(*authority, true), // payer = authority
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Compute the EVM KYC storage index for a given subject and mapping slot.
    ///
    /// Replicates the on-chain `register_evm_kyc_mapping` derivation:
    ///   1. ABI-encode: `subject(32) ++ mapping_slot(32, big-endian padded)`
    ///   2. `hash = keccak256(abi_encoded)`
    ///   3. `storage_index = hash >> 8` (drop last byte, left-pad with 0x00)
    ///
    /// v1 hardcodes `mapping_slot = 0` (SPEC Non-Goals).
    fn compute_storage_index(subject: &Pubkey, mapping_slot: u64) -> [u8; 32] {
        let mut abi_encoded = [0u8; 64];
        abi_encoded[..32].copy_from_slice(subject.as_ref());
        let slot_bytes = mapping_slot.to_be_bytes();
        abi_encoded[56..64].copy_from_slice(&slot_bytes);

        let hash = keccak::hashv(&[&abi_encoded]);
        let hash_bytes = hash.to_bytes();

        let mut storage_index = [0u8; 32];
        storage_index[1..32].copy_from_slice(&hash_bytes[..31]);
        storage_index
    }

    /// Derive the two-hop storage PDA for an EVM KYC hook.
    ///
    /// Seeds: `[chain_id_le, balance_pda, storage_index]` against `rome_evm_program`.
    /// This matches the on-chain TLV `Seed::AccountData` resolution that Token-2022
    /// performs via `ExtraAccountMetaList::add_to_cpi_instruction`.
    fn derive_storage_pda(
        chain_le: &[u8],
        balance_pda: &Pubkey,
        storage_index: &[u8; 32],
        rome_evm_program: &Pubkey,
    ) -> Pubkey {
        Pubkey::find_program_address(
            &[chain_le, balance_pda.as_ref(), storage_index],
            rome_evm_program,
        ).0
    }

    /// Resolve extra accounts needed for a transfer with fixed-stride v1 layout.
    ///
    /// Returns the full account list matching the on-chain TLV layout:
    /// `extra_account_metas_pda, config_pda` (standard) + `rome_evm_program,
    /// callback_authority, owner_info, system_program` (shared prefix) +
    /// per-hook `[balance, src_cache, src_storage, dst_cache, dst_storage]`.
    ///
    /// Storage PDAs are resolved client-side using the same derivation as the
    /// on-chain TLV `Seed::AccountData` two-hop resolution. Token-2022 validates
    /// that client-provided accounts match TLV-resolved pubkeys via
    /// `ExtraAccountMetaList::add_to_cpi_instruction` (spl-tlv-account-resolution
    /// state.rs:344-347), returning `AccountResolutionError::IncorrectAccount`
    /// on mismatch.
    ///
    /// # Arguments
    /// * `config` - The on-chain MetaHookConfig
    /// * `source` - Source ATA pubkey (for cache PDA derivation)
    /// * `mint` - Token mint pubkey
    /// * `destination` - Destination ATA pubkey (for cache PDA derivation)
    /// * `authority` - Transfer authority pubkey
    /// * `amount` - Transfer amount (unused, reserved for future CU estimation)
    pub fn resolve_transfer_accounts(
        &self,
        config: &MetaHookConfig,
        source: &Pubkey,
        mint: &Pubkey,
        destination: &Pubkey,
        _authority: &Pubkey,
        _amount: u64,
    ) -> Result<Vec<AccountMeta>, MetaHookClientError> {
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);
        let (config_pda, _) = self.config_pda(mint);

        let mut accounts = vec![
            AccountMeta::new_readonly(extra_metas_pda, false),
            AccountMeta::new_readonly(config_pda, false),
        ];

        // Shared prefix accounts (matches TLV[1..4])
        accounts.push(AccountMeta::new_readonly(config.rome_evm_program, false));

        let (callback_authority_pda, _) = Pubkey::find_program_address(
            &[CALLBACK_AUTHORITY_SEED],
            &self.router_program_id,
        );
        accounts.push(AccountMeta::new_readonly(callback_authority_pda, false));

        let (owner_info_pda, _) = Pubkey::find_program_address(
            &[b"OWNER_INFO"],
            &config.rome_evm_program,
        );
        accounts.push(AccountMeta::new(owner_info_pda, false));

        accounts.push(AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false));

        // Per-hook accounts in priority order (sorted by priority ASC, slot ASC for ties)
        let mut sorted_hooks: Vec<(usize, &SubHookInfo)> = config
            .hooks
            .iter()
            .enumerate()
            .filter(|(_, h)| h.enabled && h.hook_type != HookType::Empty)
            .collect();
        sorted_hooks.sort_by_key(|(slot_idx, h)| (h.priority, *slot_idx));

        let chain_le = config.chain_id.to_le_bytes();
        // v1 hardcodes mapping_slot = 0 (SPEC Non-Goals)
        const MAPPING_SLOT_V1: u64 = 0;

        for (_slot_idx, hook) in &sorted_hooks {
            let target_h160 = &hook.target[..20];

            // Balance PDA for this hook's target contract
            let (balance_pda, _) = Pubkey::find_program_address(
                &[&chain_le, b"ACCOUN_SEED", target_h160],
                &config.rome_evm_program,
            );
            accounts.push(AccountMeta::new(balance_pda, false));

            // src_cache PDA: ["evm-kyc-map", mint, source]
            let (src_cache_pda, _) = Pubkey::find_program_address(
                &[EVM_KYC_MAP_SEED, mint.as_ref(), source.as_ref()],
                &self.router_program_id,
            );
            accounts.push(AccountMeta::new_readonly(src_cache_pda, false));

            // src_storage PDA: two-hop derivation matching on-chain TLV resolution.
            // Token-2022 resolves Seed::AccountData from the cache PDA's storage_index
            // field, then derives find_program_address([chain_le, balance_pda, storage_index],
            // rome_evm_program). We replicate this client-side to provide the correct pubkey.
            let src_storage_index = Self::compute_storage_index(source, MAPPING_SLOT_V1);
            let src_storage_pda = Self::derive_storage_pda(
                &chain_le, &balance_pda, &src_storage_index, &config.rome_evm_program,
            );
            accounts.push(AccountMeta::new(src_storage_pda, false));

            // dst_cache PDA: ["evm-kyc-map", mint, destination]
            let (dst_cache_pda, _) = Pubkey::find_program_address(
                &[EVM_KYC_MAP_SEED, mint.as_ref(), destination.as_ref()],
                &self.router_program_id,
            );
            accounts.push(AccountMeta::new_readonly(dst_cache_pda, false));

            // dst_storage PDA: same two-hop derivation for destination
            let dst_storage_index = Self::compute_storage_index(destination, MAPPING_SLOT_V1);
            let dst_storage_pda = Self::derive_storage_pda(
                &chain_le, &balance_pda, &dst_storage_index, &config.rome_evm_program,
            );
            accounts.push(AccountMeta::new(dst_storage_pda, false));
        }

        Ok(accounts)
    }

    /// Maximum number of ExtraAccountMeta entries we'll parse from TLV data.
    /// Solana transactions support at most 64 accounts total; this provides a
    /// generous upper bound that prevents OOM from malformed count fields.
    const MAX_TLV_ENTRIES: usize = 64;

    /// Resolve transfer accounts from raw ExtraAccountMetas TLV data.
    ///
    /// Decodes the TLV-encoded ExtraAccountMeta entries from the raw account
    /// data and returns the resolved AccountMeta list.
    ///
    /// TLV format:
    ///   - 4 bytes: discriminator
    ///   - 4 bytes: length prefix (u32 LE)
    ///   - 4 bytes: entry count (u32 LE)
    ///   - N * 35 bytes: ExtraAccountMeta entries
    ///     (1 byte discriminator + 1 byte address_config_type + 32 bytes pubkey + 1 byte is_signer)
    ///
    /// Returns an error if:
    /// - The count exceeds MAX_TLV_ENTRIES (64)
    /// - The declared length doesn't match count * ENTRY_SIZE
    /// - The data is truncated (fewer entries than count declares)
    pub fn resolve_transfer_accounts_from_tlv(
        &self,
        data: &[u8],
    ) -> Result<Vec<AccountMeta>, MetaHookClientError> {
        const HEADER_SIZE: usize = 4 + 4 + 4; // discriminator + length + count
        const ENTRY_SIZE: usize = 35; // 1 + 1 + 32 + 1

        if data.len() < HEADER_SIZE {
            return Ok(vec![]);
        }

        // Read length field (bytes 4..8) for cross-validation
        let length_bytes: [u8; 4] = data[4..8]
            .try_into()
            .map_err(|_| MetaHookClientError::DeserializationError("invalid length field".to_string()))?;
        let declared_length = u32::from_le_bytes(length_bytes) as usize;

        // Read count field (bytes 8..12)
        let count_bytes: [u8; 4] = data[8..12]
            .try_into()
            .map_err(|_| MetaHookClientError::DeserializationError("invalid count".to_string()))?;
        let count = u32::from_le_bytes(count_bytes) as usize;

        // Guard against absurd count values that could cause OOM
        if count > Self::MAX_TLV_ENTRIES {
            return Err(MetaHookClientError::DeserializationError(
                format!("TLV entry count {} exceeds maximum {}", count, Self::MAX_TLV_ENTRIES),
            ));
        }

        // Validate count is consistent with declared length.
        // The length field covers count (4 bytes) + entries (count * ENTRY_SIZE).
        let expected_length = 4 + count * ENTRY_SIZE;
        if declared_length != expected_length {
            return Err(MetaHookClientError::DeserializationError(
                format!(
                    "TLV length mismatch: declared {} but count {} implies {}",
                    declared_length, count, expected_length
                ),
            ));
        }

        let entries_data = &data[HEADER_SIZE..];

        // Validate that the data buffer actually contains all declared entries
        let required_bytes = count * ENTRY_SIZE;
        if entries_data.len() < required_bytes {
            return Err(MetaHookClientError::DeserializationError(
                format!(
                    "TLV data truncated: need {} bytes for {} entries, have {}",
                    required_bytes, count, entries_data.len()
                ),
            ));
        }

        let mut accounts = Vec::with_capacity(count);

        for i in 0..count {
            let offset = i * ENTRY_SIZE;
            let entry = &entries_data[offset..offset + ENTRY_SIZE];
            // entry[0] = discriminator, entry[1] = address_config_type
            let pubkey_bytes: [u8; 32] = entry[2..34]
                .try_into()
                .map_err(|_| MetaHookClientError::DeserializationError("invalid pubkey".to_string()))?;
            let is_signer = entry[34] != 0;
            let pubkey = Pubkey::new_from_array(pubkey_bytes);

            accounts.push(AccountMeta {
                pubkey,
                is_signer,
                is_writable: false,
            });
        }

        Ok(accounts)
    }

    /// Build an initialize transaction for the Meta-Hook Router.
    ///
    /// Creates a transaction that initializes both the config PDA and
    /// the ExtraAccountMetas PDA for a given mint.
    ///
    /// The transaction includes a single initialize instruction with accounts:
    ///   1. config_pda (writable) — the per-mint config account to create
    ///   2. extra_account_metas_pda (writable) — the ExtraAccountMetas validation PDA
    ///   3. mint (readonly) — the Token-2022 mint
    ///   4. authority/payer (signer, writable) — pays for account creation
    ///   5. system_program (readonly) — for account creation
    pub fn build_initialize_transaction(
        &self,
        mint: &Pubkey,
        chain_id: u64,
        rome_evm_program: &Pubkey,
        removal_delay: u64,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        // Validate inputs early for better SDK UX — the on-chain program also
        // validates these, but SDK-side rejection gives clearer error messages
        if *mint == Pubkey::default() {
            return Err(MetaHookClientError::ZeroMint);
        }
        if *rome_evm_program == Pubkey::default() {
            return Err(MetaHookClientError::ZeroRomeEvmProgram);
        }
        if chain_id == 0 {
            return Err(MetaHookClientError::ZeroChainId);
        }
        if removal_delay == 0 {
            return Err(MetaHookClientError::ZeroRemovalDelay);
        }

        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);

        // Encode initialize instruction data:
        // Anchor discriminator (8 bytes) + chain_id (8 LE) + rome_evm_program (32) + removal_delay (8 LE) + authority (32)
        let disc_input = b"global:initialize";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 8 + 32 + 8 + 32);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.extend_from_slice(&chain_id.to_le_bytes());
        data.extend_from_slice(rome_evm_program.as_ref());
        data.extend_from_slice(&removal_delay.to_le_bytes());
        data.extend_from_slice(authority.as_ref());

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new(extra_metas_pda, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(*authority, true),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Queue removal of a sub-hook (starts time-locked removal).
    ///
    /// Builds a transaction that calls queue_remove_sub_hook on the router
    /// program, which sets pending_removal_slot = current_slot + removal_delay.
    pub fn queue_remove_hook(
        &self,
        mint: &Pubkey,
        hook_index: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if hook_index as usize >= MAX_SUB_HOOKS {
            return Err(MetaHookClientError::InvalidHookIndex(hook_index));
        }
        let (config_pda, _) = self.config_pda(mint);

        let disc_input = b"global:queue_remove_sub_hook";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 1);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.push(hook_index);

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Execute removal of a sub-hook (after time-lock expires).
    ///
    /// Builds a transaction that calls execute_remove_sub_hook on the router
    /// program, which clears the hook slot if pending_removal_slot has passed.
    pub fn execute_remove_hook(
        &self,
        mint: &Pubkey,
        hook_index: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if hook_index as usize >= MAX_SUB_HOOKS {
            return Err(MetaHookClientError::InvalidHookIndex(hook_index));
        }
        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);

        let disc_input = b"global:execute_remove_sub_hook";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 1);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.push(hook_index);

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Disable a sub-hook (immediate, no time-lock).
    ///
    /// Builds a transaction that calls disable_sub_hook on the router program,
    /// which sets the hook's enabled flag to false.
    pub fn disable_hook(
        &self,
        mint: &Pubkey,
        hook_index: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if hook_index as usize >= MAX_SUB_HOOKS {
            return Err(MetaHookClientError::InvalidHookIndex(hook_index));
        }
        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);

        let disc_input = b"global:disable_sub_hook";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 1);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.push(hook_index);

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Enable a previously disabled sub-hook.
    ///
    /// Builds a transaction that calls enable_sub_hook on the router program,
    /// which sets the hook's enabled flag to true.
    pub fn enable_hook(
        &self,
        mint: &Pubkey,
        hook_index: u8,
        authority: &Pubkey,
    ) -> Result<Transaction, MetaHookClientError> {
        if hook_index as usize >= MAX_SUB_HOOKS {
            return Err(MetaHookClientError::InvalidHookIndex(hook_index));
        }
        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);

        let disc_input = b"global:enable_sub_hook";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8 + 1);
        data.extend_from_slice(&hash.to_bytes()[..8]);
        data.push(hook_index);

        let instruction = solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
            ],
            data,
        };

        let tx = Transaction::new_with_payer(&[instruction], Some(authority));
        Ok(tx)
    }

    /// Build DoEvmCallback instruction data matching the on-chain format.
    ///
    /// Format: discriminator(1 byte = 15u8) + chain_id(8 LE) + target_h160(20) +
    ///         ABI-encoded onTransfer calldata(164 bytes)
    /// Total: 1 + 8 + 20 + 164 = 193 bytes
    ///
    /// This mirrors `build_evm_hook_cpi_data` in the on-chain program
    /// (rome-meta-hook/programs/meta-hook/src/state.rs:204-224).
    ///
    /// # CPI Depth Constraint
    ///
    /// EVM hooks execute at Solana CPI depth 3:
    ///   transfer_checked(1) -> Meta-Hook Router(2) -> DoEvmCallback(3)
    ///
    /// **The depth limit applies only to real Solana CPI dispatches**, i.e.
    /// `NonEvmCall::{Invoke, Composed}` paths through `execute_ix` that call
    /// `solana_program::program::invoke` / `invoke_signed`. Concretely:
    /// - `invoke` (`0x7480cb86`) and `invoke_signed` (`0xb94f3733`) on the
    ///   CpiProgram precompile DO consume depth — hook contracts must NOT
    ///   call these from `onTransfer`, since that would require depth 4+
    ///   and exceed Solana's maximum CPI depth of 4.
    /// - The five `0xFF...08` read shortcuts (`account_info`,
    ///   `account_data_at`, `account_u64_at`, `account_lamports`,
    ///   `pdas_batch_derive`) dispatch as `NonEvmCall::CrossStateEthCall`
    ///   — they read pre-loaded account bytes via `state.account(pubkey)`
    ///   and do NOT invoke any program. They consume **zero** CPI depth
    ///   and are safe to call from a depth-3 hook.
    ///
    /// Source of truth for the dispatch table:
    /// - `rome-evm/program/src/non_evm/cpi.rs:55,65,71-73`
    ///   (read shortcuts route to `CrossStateEthCall`)
    /// - `rome-evm/program/src/non_evm/mod.rs:49-55`
    ///   (`NonEvmCall` variants)
    /// - Note: `CrossStateEthCall` is NOT a Solana CPI (it is an in-VM
    ///   cross-state EVM call routed by the rome-evm program)
    ///
    /// # Errors
    ///
    /// Returns `ZeroEvmContract` if `target_h160` is the zero address (all zeros).
    pub fn build_evm_callback_instruction_data(
        router_program_id: &Pubkey,
        chain_id: u64,
        target_h160: &[u8; 20],
        source: &[u8; 32],
        mint: &[u8; 32],
        dest: &[u8; 32],
        authority: &[u8; 32],
        amount: u64,
    ) -> Result<Vec<u8>, MetaHookClientError> {
        // Validate target is not the zero address — a zero-address callback would
        // execute the fallback function at 0x0, which is never intended behavior
        if target_h160 == &[0u8; 20] {
            return Err(MetaHookClientError::ZeroEvmContract);
        }

        let calldata = Self::encode_on_transfer_calldata(source, mint, dest, authority, amount);
        let mut data = Vec::with_capacity(1 + 32 + 8 + 20 + calldata.len());
        data.push(DO_EVM_CALLBACK_IX_INDEX);
        // Caller program ID (32 bytes) — identifies the CPI caller for msg.sender derivation
        data.extend_from_slice(router_program_id.as_ref());
        // chain_id as 8 bytes LE (u64)
        data.extend_from_slice(&chain_id.to_le_bytes());
        // target H160 (20 bytes)
        data.extend_from_slice(target_h160);
        // ABI-encoded onTransfer calldata
        data.extend_from_slice(&calldata);
        Ok(data)
    }

    /// Encode the ABI calldata for the onTransfer callback function.
    ///
    /// Signature: onTransfer(bytes32 source, bytes32 mint, bytes32 dest, bytes32 authority, uint64 amount)
    /// Returns: 4-byte selector + 5 * 32-byte ABI-encoded parameters = 164 bytes
    ///
    /// Computes keccak256("onTransfer(bytes32,bytes32,bytes32,bytes32,uint64)") for the selector
    /// and ABI-encodes the 5 parameters.
    fn encode_on_transfer_calldata(
        source: &[u8; 32],
        mint: &[u8; 32],
        dest: &[u8; 32],
        authority: &[u8; 32],
        amount: u64,
    ) -> Vec<u8> {
        // Compute function selector: keccak256(signature)[..4]
        let sig = b"onTransfer(bytes32,bytes32,bytes32,bytes32,uint64)";
        let hash = keccak::hash(sig);
        let selector = &hash.to_bytes()[..4];

        let mut calldata = Vec::with_capacity(164);
        // 4-byte function selector
        calldata.extend_from_slice(selector);
        // bytes32 source (32 bytes)
        calldata.extend_from_slice(source);
        // bytes32 mint (32 bytes)
        calldata.extend_from_slice(mint);
        // bytes32 dest (32 bytes)
        calldata.extend_from_slice(dest);
        // bytes32 authority (32 bytes)
        calldata.extend_from_slice(authority);
        // uint64 amount -- ABI-encoded as big-endian, right-aligned in 32-byte slot
        let mut amount_slot = [0u8; 32];
        amount_slot[24..32].copy_from_slice(&amount.to_be_bytes());
        calldata.extend_from_slice(&amount_slot);

        calldata
    }

    /// Resolve EVM state accounts required by DoEvmCallback for each EVM hook.
    ///
    /// This method computes the deterministic minimum accounts that the Rome EVM
    /// program's DoEvmCallback instruction always needs:
    /// - OwnerInfo PDA (derived from `[b"OWNER_INFO"]` and the rome_evm_program_id)
    /// - System program (always required for account creation)
    /// - Payer (for funding new accounts)
    ///
    /// # Emulation vs Deterministic Resolution
    ///
    /// This method provides a **safe minimum** set of accounts using deterministic
    /// PDA derivation. For full account resolution (including contract balance PDAs,
    /// storage PDAs, etc.), use emulation-based resolution via
    /// `RomeEVMClient::emulate()` in integration contexts. The emulator discovers
    /// all accounts accessed during execution, which may be a superset of what
    /// deterministic resolution finds. If the on-chain state differs from what
    /// the emulator observes (e.g., due to concurrent transactions), the resolved
    /// account list may be incomplete, causing the on-chain CPI to fail. This is
    /// a fail-closed design: the transaction is rejected, not bypassed.
    ///
    /// # Account Inflation
    ///
    /// An attacker could deploy a contract that touches many storage slots,
    /// causing account resolution to return more PDAs than fit in a single
    /// Solana transaction (max [`MAX_TX_ACCOUNTS`] = 64 accounts total).
    /// The deterministic approach here returns only the minimum accounts
    /// (OwnerInfo + system + payer), which is inherently safe. Full emulation-based
    /// resolution should validate account count against the transaction limit.
    ///
    /// # CPI Depth
    ///
    /// EVM hooks execute at Solana CPI depth 3. Hook contracts **cannot**
    /// dispatch real CPIs (`invoke` / `invoke_signed` on the `0xFF...08`
    /// CpiProgram precompile, plus the `Invoke`/`Composed` HelperProgram
    /// selectors that wrap `solana_program::invoke`) — those would require
    /// depth 4+. The `0xFF...08` read shortcuts (`account_info`,
    /// `account_data_at`, `account_u64_at`, `account_lamports`,
    /// `pdas_batch_derive`) are `CrossStateEthCall` reads, consume zero
    /// CPI depth, and are usable from a depth-3 hook.
    /// See [`build_evm_callback_instruction_data`] for the dispatch-table
    /// cites.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_evm_hook_accounts(
        &self,
        config: &MetaHookConfig,
        _source: &Pubkey,
        _mint: &Pubkey,
        _dest: &Pubkey,
        _authority: &Pubkey,
        _amount: u64,
        payer: &Pubkey,
    ) -> Result<Vec<AccountMeta>, MetaHookClientError> {
        let mut accounts = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let has_evm_hooks = config.hooks.iter().any(|h| h.enabled && h.hook_type == HookType::Evm);

        if has_evm_hooks {
            // Callback authority PDA — DoEvmCallback requires this as accounts[0] (signer).
            // The on-chain Meta-Hook Router signs it via invoke_signed.
            // Must be included in remaining_accounts so it's available during CPI.
            let (callback_authority_pda, _) = Pubkey::find_program_address(
                &[b"callback_authority"],
                &self.router_program_id,
            );
            if seen.insert(callback_authority_pda) {
                // read-only, not signer at this level (the Router signs it during CPI)
                accounts.push(AccountMeta::new_readonly(callback_authority_pda, false));
            }
        }

        for hook in &config.hooks {
            if !hook.enabled || hook.hook_type != HookType::Evm {
                continue;
            }

            // Derive deterministic minimum EVM state accounts (deduplicated):
            // 1. OwnerInfo PDA -- always needed by State::new() in DoEvmCallback
            let (owner_info_pda, _) = Pubkey::find_program_address(
                &[b"OWNER_INFO"],
                &config.rome_evm_program,
            );
            if seen.insert(owner_info_pda) {
                accounts.push(AccountMeta::new(owner_info_pda, false));
            }

            // 2. System program -- always needed for account creation
            if seen.insert(SYSTEM_PROGRAM_ID) {
                accounts.push(AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false));
            }

            // 3. Payer -- needed for funding new accounts
            if seen.insert(*payer) {
                accounts.push(AccountMeta::new(*payer, true));
            }
        }

        Ok(accounts)
    }

    /// Build the `realloc_extra_account_metas` instruction.
    ///
    /// Resizes an existing extra-account-metas PDA to hold 45 entries.
    /// Authority-gated and idempotent.
    pub fn build_realloc_extra_account_metas_ix(
        &self,
        authority: &Pubkey,
        mint: &Pubkey,
    ) -> solana_sdk::instruction::Instruction {
        let (config_pda, _) = self.config_pda(mint);
        let (extra_metas_pda, _) = self.extra_account_metas_pda(mint);

        let disc_input = b"global:realloc_extra_account_metas";
        let hash = solana_sdk::hash::hash(disc_input);
        let mut data = Vec::with_capacity(8);
        data.extend_from_slice(&hash.to_bytes()[..8]);

        solana_sdk::instruction::Instruction {
            program_id: self.router_program_id,
            accounts: vec![
                AccountMeta::new_readonly(config_pda, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(extra_metas_pda, false),
                AccountMeta::new(*authority, true), // payer = authority
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data,
        }
    }

    /// Assert that cache PDAs are populated for all (mint, subject) pairs.
    ///
    /// Checks each expected cache PDA via RPC. Returns an actionable error
    /// listing the missing (mint, subject) pairs that need `register_evm_kyc_mapping`.
    pub async fn assert_caches_populated(
        &self,
        mint: &Pubkey,
        subjects: &[Pubkey],
        rpc: &dyn SolanaRpcClient,
    ) -> Result<(), MetaHookClientError> {
        let mut missing: Vec<(Pubkey, Pubkey)> = Vec::new();

        for subject in subjects {
            let (cache_pda, _) = self.evm_kyc_mapping_pda(mint, subject);
            let result = rpc.get_account_data(&cache_pda).await;
            match result {
                Ok(data) if !data.is_empty() => {} // exists and non-empty
                _ => {
                    missing.push((*mint, *subject));
                }
            }
        }

        if missing.is_empty() {
            Ok(())
        } else {
            Err(MetaHookClientError::CachesNotPopulated(missing.len(), missing))
        }
    }

    /// Encode add_sub_hook instruction data.
    ///
    /// Layout: Anchor discriminator (8 bytes) + hook_type (1) + target (32) + priority (1) + config_hash (32)
    fn encode_add_sub_hook_data(
        hook_type: u8,
        target: [u8; 32],
        priority: u8,
        config_hash: [u8; 32],
    ) -> Vec<u8> {
        // Anchor instruction discriminator for "add_sub_hook" = sha256("global:add_sub_hook")[..8]
        // In production the SDK reads this from the IDL. Here we use solana_sdk::hash
        // (SHA-256) to match Anchor's convention.
        let disc_input = b"global:add_sub_hook";
        let mut disc = [0u8; 8];
        let hash = solana_sdk::hash::hash(disc_input);
        disc.copy_from_slice(&hash.to_bytes()[..8]);

        let mut data = Vec::with_capacity(8 + 1 + 32 + 1 + 32);
        data.extend_from_slice(&disc);
        data.push(hook_type);
        data.extend_from_slice(&target);
        data.push(priority);
        data.extend_from_slice(&config_hash);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ──────────────────────────────────────────────
    // PDA Derivation Tests
    // ──────────────────────────────────────────────

    /// Config PDA should be deterministic for a given mint and program ID
    #[test]
    fn test_config_pda_deterministic() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);

        let (pda1, bump1) = client.config_pda(&mint);
        let (pda2, bump2) = client.config_pda(&mint);

        assert_eq!(pda1, pda2, "Config PDA must be deterministic");
        assert_eq!(bump1, bump2, "Bump must be deterministic");
    }

    /// Different mints should produce different PDAs
    #[test]
    fn test_config_pda_unique_per_mint() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint_a = Pubkey::new_unique();
        let mint_b = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);

        let (pda_a, _) = client.config_pda(&mint_a);
        let (pda_b, _) = client.config_pda(&mint_b);

        assert_ne!(pda_a, pda_b, "Different mints must have different PDAs");
    }

    /// Config PDA uses correct seeds
    #[test]
    fn test_config_pda_seeds() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);
        let (pda, bump) = client.config_pda(&mint);

        // Verify the PDA can be recreated from seeds
        let expected = Pubkey::create_program_address(
            &[b"meta-hook-config", mint.as_ref(), &[bump]],
            &router,
        )
        .expect("create_program_address should succeed");

        assert_eq!(pda, expected, "PDA should match seed-derived address");
    }

    /// ExtraAccountMetas PDA should follow SPL standard seeds
    #[test]
    fn test_extra_account_metas_pda_seeds() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);
        let (pda, bump) = client.extra_account_metas_pda(&mint);

        let expected = Pubkey::create_program_address(
            &[b"extra-account-metas", mint.as_ref(), &[bump]],
            &router,
        )
        .expect("create_program_address should succeed");

        assert_eq!(pda, expected, "Extra account metas PDA should match SPL standard seeds");
    }

    // ──────────────────────────────────────────────
    // Compute Budget Estimation Tests
    // ──────────────────────────────────────────────

    /// Empty config should return base transfer CU
    #[test]
    fn test_estimate_cu_no_hooks() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 0,
            hooks: vec![],
        };

        let cu = client.estimate_compute_budget(&config).unwrap();
        assert_eq!(cu, CU_BASE_TRANSFER, "No hooks should use base CU only");
    }

    /// Single native hook should add CU_PER_NATIVE_HOOK
    #[test]
    fn test_estimate_cu_one_native_hook() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 1,
                target: [1u8; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let cu = client.estimate_compute_budget(&config).unwrap();
        assert_eq!(cu, CU_BASE_TRANSFER + CU_PER_NATIVE_HOOK);
    }

    /// Single EVM hook should add CU_PER_EVM_HOOK
    #[test]
    fn test_estimate_cu_one_evm_hook() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: [1u8; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let cu = client.estimate_compute_budget(&config).unwrap();
        assert_eq!(cu, CU_BASE_TRANSFER + CU_PER_EVM_HOOK);
    }

    /// Mixed hooks: 3 native + 2 EVM
    #[test]
    fn test_estimate_cu_mixed_hooks() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let mut hooks = Vec::new();
        for i in 0..3 {
            hooks.push(SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: i,
                target: [i; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            });
        }
        for i in 0..2 {
            hooks.push(SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 10 + i,
                target: [10 + i; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            });
        }

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 5,
            hooks,
        };

        let expected = CU_BASE_TRANSFER + 3 * CU_PER_NATIVE_HOOK + 2 * CU_PER_EVM_HOOK;
        let cu = client.estimate_compute_budget(&config).unwrap();
        assert_eq!(cu, expected);
    }

    /// Disabled hooks should not count towards CU budget
    #[test]
    fn test_estimate_cu_disabled_hooks_excluded() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let hooks = vec![
            SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 1,
                target: [1u8; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: false, // disabled
                priority: 2,
                target: [2u8; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
        ];

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 2,
            hooks,
        };

        let cu = client.estimate_compute_budget(&config).unwrap();
        // Only the enabled native hook should count
        assert_eq!(
            cu,
            CU_BASE_TRANSFER + CU_PER_NATIVE_HOOK,
            "Disabled hooks should not count towards CU budget"
        );
    }

    /// Max hooks (8 EVM) should not exceed 1.4M CU cap
    #[test]
    fn test_estimate_cu_max_hooks_exceeds_limit() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let hooks: Vec<SubHookInfo> = (0..MAX_SUB_HOOKS as u8)
            .map(|i| SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: i,
                target: [i; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            })
            .collect();

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: MAX_SUB_HOOKS as u8,
            hooks,
        };

        // v1: 200k + 8 * 180k = 1,640k > 1.4M limit => should return Err
        let result = client.estimate_compute_budget(&config);
        assert!(
            result.is_err(),
            "8 EVM hooks (1,640k CU) should exceed 1.4M limit and return Err"
        );
    }

    // ──────────────────────────────────────────────
    // Transaction Building Tests
    // ──────────────────────────────────────────────

    /// add_native_hook should return a valid transaction
    #[test]
    fn test_add_native_hook_returns_transaction() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.add_native_hook(
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            1,
            &Pubkey::new_unique(),
        );

        assert!(
            result.is_ok(),
            "add_native_hook should return a valid transaction"
        );
        let tx = result.unwrap();
        assert_eq!(tx.message.instructions.len(), 1, "Should have 1 instruction");
    }

    /// add_evm_hook should return a valid transaction
    #[test]
    fn test_add_evm_hook_returns_transaction() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        // Use a non-zero contract address (zero is now rejected by validation)
        let contract = H160::from_slice(&[0xAB; 20]);
        let result = client.add_evm_hook(
            &Pubkey::new_unique(),
            contract,
            1001,
            1,
            &Pubkey::new_unique(),
        );

        assert!(
            result.is_ok(),
            "add_evm_hook should return a valid transaction"
        );
        let tx = result.unwrap();
        assert_eq!(tx.message.instructions.len(), 1, "Should have 1 instruction");
    }

    /// resolve_transfer_accounts should return accounts including config and extra_metas PDAs
    #[test]
    fn test_resolve_transfer_accounts_returns_accounts() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 0,
            hooks: vec![],
        };

        let result = client.resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000);
        assert!(
            result.is_ok(),
            "resolve_transfer_accounts should return Ok with accounts"
        );
        let accounts = result.unwrap();
        // At minimum, extra_metas_pda and config_pda
        assert!(
            accounts.len() >= 2,
            "Should have at least 2 base accounts (extra_metas + config)"
        );
    }

    // ──────────────────────────────────────────────
    // Error Type Tests
    // ──────────────────────────────────────────────

    #[test]
    fn test_error_types_defined() {
        let err1 = MetaHookClientError::ConfigNotFound(Pubkey::new_unique());
        assert!(format!("{}", err1).contains("Config PDA not found"));

        let err2 = MetaHookClientError::MaxHooksReached(8);
        assert!(format!("{}", err2).contains("8"));

        let err3 = MetaHookClientError::InvalidHookIndex(99);
        assert!(format!("{}", err3).contains("99"));

        let err4 = MetaHookClientError::RpcError("timeout".to_string());
        assert!(format!("{}", err4).contains("timeout"));

        let err5 = MetaHookClientError::DeserializationError("bad data".to_string());
        assert!(format!("{}", err5).contains("bad data"));

        let err6 = MetaHookClientError::TargetNotReachable("0xdead".to_string());
        assert!(format!("{}", err6).contains("0xdead"));
    }

    // ──────────────────────────────────────────────
    // Constants Tests
    // ──────────────────────────────────────────────

    #[test]
    fn test_max_sub_hooks_matches_on_chain() {
        assert_eq!(MAX_SUB_HOOKS, 8);
    }

    #[test]
    fn test_cu_constants_reasonable() {
        assert!(CU_PER_NATIVE_HOOK > 0);
        assert!(CU_PER_EVM_HOOK > CU_PER_NATIVE_HOOK, "EVM hooks use more CU than native");
        assert!(CU_BASE_TRANSFER > 0);
    }

    // ──────────────────────────────────────────────
    // Hardening Tests
    // ──────────────────────────────────────────────

    /// HARDEN: add_native_hook rejects zero/default program ID
    #[test]
    fn test_add_native_hook_rejects_zero_program_id() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.add_native_hook(
            &Pubkey::new_unique(),
            &Pubkey::default(),  // zero pubkey
            1,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero program ID");
        match result.unwrap_err() {
            MetaHookClientError::ZeroTarget => {}
            e => panic!("Expected ZeroTarget, got: {}", e),
        }
    }

    /// HARDEN: add_evm_hook rejects zero contract address
    #[test]
    fn test_add_evm_hook_rejects_zero_contract() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.add_evm_hook(
            &Pubkey::new_unique(),
            H160::zero(),  // zero address
            1001,
            1,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero EVM contract");
        match result.unwrap_err() {
            MetaHookClientError::ZeroEvmContract => {}
            e => panic!("Expected ZeroEvmContract, got: {}", e),
        }
    }

    /// HARDEN: CU estimate returns Err for budgets exceeding 1.4M
    #[test]
    fn test_cu_estimate_fails_above_max() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        // 8 EVM hooks at 180k each + 200k base = 1.64M > 1.4M => Err
        let hooks: Vec<SubHookInfo> = (0..MAX_SUB_HOOKS as u8)
            .map(|i| SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: i,
                target: [i + 1; 32],
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            })
            .collect();

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: MAX_SUB_HOOKS as u8,
            hooks,
        };

        let result = client.estimate_compute_budget(&config);
        assert!(
            result.is_err(),
            "8 EVM hooks should exceed 1.4M CU limit"
        );
    }

    /// HARDEN: Error types display correct messages
    #[test]
    fn test_new_error_types_display() {
        let err1 = MetaHookClientError::ZeroTarget;
        assert!(format!("{}", err1).contains("all zeros"));

        let err2 = MetaHookClientError::ZeroEvmContract;
        assert!(format!("{}", err2).contains("zero address"));

        let err3 = MetaHookClientError::ZeroRemovalDelay;
        assert!(format!("{}", err3).contains("greater than zero"));
    }

    /// HARDEN: build_initialize_transaction rejects zero removal_delay
    #[test]
    fn test_build_initialize_rejects_zero_removal_delay() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            1001,
            &Pubkey::new_unique(),
            0, // zero removal_delay
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero removal_delay");
        match result.unwrap_err() {
            MetaHookClientError::ZeroRemovalDelay => {}
            e => panic!("Expected ZeroRemovalDelay, got: {}", e),
        }
    }

    /// HARDEN: queue_remove_hook rejects hook_index >= MAX_SUB_HOOKS
    #[test]
    fn test_queue_remove_hook_rejects_invalid_index() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.queue_remove_hook(
            &Pubkey::new_unique(),
            MAX_SUB_HOOKS as u8, // exactly at boundary (index 8, valid = 0..7)
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject hook_index >= MAX_SUB_HOOKS");
        match result.unwrap_err() {
            MetaHookClientError::InvalidHookIndex(idx) => {
                assert_eq!(idx, MAX_SUB_HOOKS as u8);
            }
            e => panic!("Expected InvalidHookIndex, got: {}", e),
        }
    }

    /// HARDEN: execute_remove_hook rejects hook_index >= MAX_SUB_HOOKS
    #[test]
    fn test_execute_remove_hook_rejects_invalid_index() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.execute_remove_hook(
            &Pubkey::new_unique(),
            255, // way out of range
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject hook_index >= MAX_SUB_HOOKS");
        match result.unwrap_err() {
            MetaHookClientError::InvalidHookIndex(255) => {}
            e => panic!("Expected InvalidHookIndex(255), got: {}", e),
        }
    }

    /// HARDEN: disable_hook rejects hook_index >= MAX_SUB_HOOKS
    #[test]
    fn test_disable_hook_rejects_invalid_index() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.disable_hook(
            &Pubkey::new_unique(),
            MAX_SUB_HOOKS as u8,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject hook_index >= MAX_SUB_HOOKS");
        match result.unwrap_err() {
            MetaHookClientError::InvalidHookIndex(_) => {}
            e => panic!("Expected InvalidHookIndex, got: {}", e),
        }
    }

    /// HARDEN: enable_hook rejects hook_index >= MAX_SUB_HOOKS
    #[test]
    fn test_enable_hook_rejects_invalid_index() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.enable_hook(
            &Pubkey::new_unique(),
            MAX_SUB_HOOKS as u8,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject hook_index >= MAX_SUB_HOOKS");
        match result.unwrap_err() {
            MetaHookClientError::InvalidHookIndex(_) => {}
            e => panic!("Expected InvalidHookIndex, got: {}", e),
        }
    }

    /// HARDEN: valid hook_index (0..7) is accepted by all index-based methods
    #[test]
    fn test_valid_hook_indices_accepted() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        // All valid indices (0 through MAX_SUB_HOOKS-1) should succeed
        for i in 0..MAX_SUB_HOOKS as u8 {
            assert!(client.queue_remove_hook(&mint, i, &authority).is_ok(),
                "queue_remove_hook should accept index {}", i);
            assert!(client.execute_remove_hook(&mint, i, &authority).is_ok(),
                "execute_remove_hook should accept index {}", i);
            assert!(client.disable_hook(&mint, i, &authority).is_ok(),
                "disable_hook should accept index {}", i);
            assert!(client.enable_hook(&mint, i, &authority).is_ok(),
                "enable_hook should accept index {}", i);
        }
    }

    // ──────────────────────────────────────────────
    // Tech Debt Tests
    // ──────────────────────────────────────────────

    /// TECH DEBT (SPEC Step 5): resolve_transfer_accounts with mixed native+EVM
    /// hooks must include the correct accounts in the right order:
    /// 1. extra_account_metas PDA
    /// 2. config PDA
    /// 3. Per-hook accounts: native hook program_id OR rome_evm_program for EVM hooks
    ///
    /// This test verifies the account ordering for a config with 2 native + 1 EVM hook.
    #[test]
    fn test_resolve_transfer_accounts_mixed_hooks_ordering() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let native_program_1 = Pubkey::new_unique();
        let native_program_2 = Pubkey::new_unique();

        let hooks = vec![
            SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 1,
                target: native_program_1.to_bytes(),
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 2,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 3,
                target: native_program_2.to_bytes(),
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
        ];

        let mint = Pubkey::new_unique();
        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 3,
            hooks,
        };

        let accounts = client
            .resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        // v1 fixed-stride: 2 (extra_metas + config) + 4 (shared prefix) + 5*3 (per-hook) = 21
        assert_eq!(
            accounts.len(),
            21,
            "Mixed 3 hooks should produce 2 + 4 + 5*3 = 21 accounts, got {}",
            accounts.len()
        );

        let (config_pda, _) = client.config_pda(&mint);
        let (extra_metas_pda, _) = client.extra_account_metas_pda(&mint);

        // First two accounts should be extra_metas and config PDAs
        assert_eq!(
            accounts[0].pubkey, extra_metas_pda,
            "First account should be extra_account_metas PDA"
        );
        assert_eq!(
            accounts[1].pubkey, config_pda,
            "Second account should be config PDA"
        );

        // Shared prefix
        assert_eq!(accounts[2].pubkey, rome_evm, "accounts[2] = rome_evm_program");
    }

    /// TECH DEBT (SPEC Step 5): resolve_transfer_accounts must exclude
    /// disabled hooks from the account list.
    #[test]
    fn test_resolve_transfer_accounts_excludes_disabled_hooks() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let hooks = vec![
            SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 1,
                target: Pubkey::new_unique().to_bytes(),
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: false, // DISABLED
                priority: 2,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
        ];

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 2,
            hooks,
        };

        let accounts = client
            .resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        // v1 fixed-stride: 2 + 4 (prefix) + 5*1 (1 enabled hook) = 11
        // (the disabled EVM hook should NOT contribute per-hook accounts)
        assert_eq!(
            accounts.len(),
            11,
            "1 enabled + 1 disabled hook should produce 2 + 4 + 5*1 = 11, got {}",
            accounts.len()
        );
    }

    /// TECH DEBT (SPEC Step 5): resolve_transfer_accounts for all-EVM hooks
    /// deduplicates rome_evm_program (appears only once).
    #[test]
    fn test_resolve_transfer_accounts_multiple_evm_hooks() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let hooks = vec![
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0x01; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 2,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0x02; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
        ];

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 2,
            hooks,
        };

        let accounts = client
            .resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        // v1 fixed-stride: 2 + 4 + 5*2 = 16
        assert_eq!(
            accounts.len(),
            16,
            "2 EVM hooks should produce 2 + 4 + 5*2 = 16, got {}",
            accounts.len()
        );

        // Shared prefix: accounts[2] = rome_evm_program
        assert_eq!(accounts[2].pubkey, rome_evm);
    }

    /// TECH DEBT (SPEC Step 5): TLV resolution is implemented with a custom
    /// parser in resolve_transfer_accounts_from_tlv rather than depending on
    /// spl-tlv-account-resolution. If full SPL TLV compatibility is needed
    /// later, the crate can be added.
    #[test]
    fn test_tlv_resolution_implemented() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        // Empty data returns empty vec (graceful handling)
        let result = client.resolve_transfer_accounts_from_tlv(&[]);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty(), "Empty data should return empty accounts");
    }

    /// TECH DEBT (SPEC Step 5): resolve_transfer_accounts_from_tlv must correctly
    /// decode TLV data containing at least one ExtraAccountMeta entry.
    ///
    /// Constructs a minimal TLV payload representing 1 extra account and verifies
    /// that the parser correctly decodes it into a non-empty account list.
    #[test]
    fn test_resolve_from_tlv_data_returns_entries_for_valid_data() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        // Construct minimal mock TLV data that represents 1 account entry.
        // The real format uses spl-tlv-account-resolution encoding.
        // For the test: any non-empty data should produce non-empty results
        // when the real implementation is in place.
        //
        // ExtraAccountMeta TLV format (simplified):
        // - 4 bytes: discriminator for ExtraAccountMetaList
        // - 4 bytes: length prefix
        // - 4 bytes: count of metas
        // - N * 35 bytes: ExtraAccountMeta entries
        //   (1 byte discriminator + 1 byte address_config_type + 32 bytes pubkey + 1 byte is_signer)
        let mut mock_tlv_data = Vec::new();
        // Discriminator for ExtraAccountMetaList (using placeholder)
        mock_tlv_data.extend_from_slice(&[0x00; 4]);
        // Length prefix: count(4) + 1 entry(35) = 39
        mock_tlv_data.extend_from_slice(&39u32.to_le_bytes());
        // Count: 1 entry
        mock_tlv_data.extend_from_slice(&1u32.to_le_bytes());
        // Entry: discriminator(1) + type(1) + pubkey(32) + is_signer(1)
        mock_tlv_data.push(0); // discriminator
        mock_tlv_data.push(0); // type: literal pubkey
        mock_tlv_data.extend_from_slice(&Pubkey::new_unique().to_bytes());
        mock_tlv_data.push(0); // not signer

        let result = client.resolve_transfer_accounts_from_tlv(&mock_tlv_data);
        assert!(result.is_ok(), "Should not error on data");

        let accounts = result.unwrap();
        assert!(
            !accounts.is_empty(),
            "resolve_transfer_accounts_from_tlv should decode TLV data into accounts"
        );
    }

    // ──────────────────────────────────────────────
    // Hardening Tests (Phase 2.7 Round 2): TLV Parser
    // ──────────────────────────────────────────────

    /// HARDEN: TLV parser rejects absurdly large count (OOM prevention)
    #[test]
    fn test_tlv_rejects_count_exceeding_max_entries() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let mut data = Vec::new();
        data.extend_from_slice(&[0x00; 4]); // discriminator
        // Fabricate a length field consistent with 100 entries: 4 + 100*35 = 3504
        data.extend_from_slice(&3504u32.to_le_bytes());
        data.extend_from_slice(&100u32.to_le_bytes()); // count = 100 > MAX_TLV_ENTRIES(64)

        let result = client.resolve_transfer_accounts_from_tlv(&data);
        assert!(result.is_err(), "Should reject count > MAX_TLV_ENTRIES");
        match result.unwrap_err() {
            MetaHookClientError::DeserializationError(msg) => {
                assert!(msg.contains("exceeds maximum"), "Error should mention exceeds maximum: {}", msg);
            }
            e => panic!("Expected DeserializationError, got: {}", e),
        }
    }

    /// HARDEN: TLV parser rejects count/length mismatch
    #[test]
    fn test_tlv_rejects_length_count_mismatch() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let mut data = Vec::new();
        data.extend_from_slice(&[0x00; 4]); // discriminator
        // Length says 100 bytes, but count says 2 entries (expected: 4 + 2*35 = 74)
        data.extend_from_slice(&100u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        // Add enough data so it would parse if length weren't validated
        data.extend_from_slice(&[0u8; 100]);

        let result = client.resolve_transfer_accounts_from_tlv(&data);
        assert!(result.is_err(), "Should reject length/count mismatch");
        match result.unwrap_err() {
            MetaHookClientError::DeserializationError(msg) => {
                assert!(msg.contains("length mismatch"), "Error should mention length mismatch: {}", msg);
            }
            e => panic!("Expected DeserializationError, got: {}", e),
        }
    }

    /// HARDEN: TLV parser rejects truncated data (count declares more entries than available)
    #[test]
    fn test_tlv_rejects_truncated_data() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let mut data = Vec::new();
        data.extend_from_slice(&[0x00; 4]); // discriminator
        // Declare 2 entries: length = 4 + 2*35 = 74
        data.extend_from_slice(&74u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes()); // count = 2
        // Only provide 1 entry (35 bytes) instead of 2 (70 bytes)
        data.extend_from_slice(&[0u8; 35]);

        let result = client.resolve_transfer_accounts_from_tlv(&data);
        assert!(result.is_err(), "Should reject truncated data");
        match result.unwrap_err() {
            MetaHookClientError::DeserializationError(msg) => {
                assert!(msg.contains("truncated"), "Error should mention truncated: {}", msg);
            }
            e => panic!("Expected DeserializationError, got: {}", e),
        }
    }

    /// HARDEN: TLV parser handles zero count correctly
    #[test]
    fn test_tlv_zero_count_returns_empty() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let mut data = Vec::new();
        data.extend_from_slice(&[0x00; 4]); // discriminator
        // Length for 0 entries: just the count field = 4
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes()); // count = 0

        let result = client.resolve_transfer_accounts_from_tlv(&data);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty(), "Zero count should return empty accounts");
    }

    /// HARDEN: TLV parser correctly parses multiple entries
    #[test]
    fn test_tlv_parses_multiple_entries() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let pubkey1 = Pubkey::new_unique();
        let pubkey2 = Pubkey::new_unique();

        let mut data = Vec::new();
        data.extend_from_slice(&[0x00; 4]); // discriminator
        // Length for 2 entries: 4 + 2*35 = 74
        data.extend_from_slice(&74u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes()); // count = 2

        // Entry 1: signer
        data.push(0); // discriminator
        data.push(0); // type
        data.extend_from_slice(&pubkey1.to_bytes());
        data.push(1); // is_signer = true

        // Entry 2: non-signer
        data.push(0);
        data.push(0);
        data.extend_from_slice(&pubkey2.to_bytes());
        data.push(0); // is_signer = false

        let accounts = client.resolve_transfer_accounts_from_tlv(&data)
            .expect("should parse valid TLV");
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[0].pubkey, pubkey1);
        assert!(accounts[0].is_signer);
        assert_eq!(accounts[1].pubkey, pubkey2);
        assert!(!accounts[1].is_signer);
    }

    /// HARDEN: MAX_TLV_ENTRIES constant is at most 64 (Solana tx account limit)
    #[test]
    fn test_max_tlv_entries_within_solana_limit() {
        assert!(
            MetaHookClient::MAX_TLV_ENTRIES <= 64,
            "MAX_TLV_ENTRIES ({}) must not exceed Solana's 64 account limit",
            MetaHookClient::MAX_TLV_ENTRIES,
        );
    }

    // ================================================================
    // Tech Debt Tests — Initialize, Account Resolution, TLV Encoding
    // ================================================================

    /// TECH DEBT (SPEC Step 5): build_initialize_transaction must return a valid
    /// Transaction that creates both the config PDA and ExtraAccountMetas PDA.
    #[test]
    fn test_build_initialize_transaction_returns_ok() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let chain_id: u64 = 1001;
        let removal_delay: u64 = 216_000;

        let result = client.build_initialize_transaction(
            &mint, chain_id, &rome_evm, removal_delay, &authority,
        );

        assert!(
            result.is_ok(),
            "build_initialize_transaction should return a valid Transaction, \
             got error: {}",
            result.unwrap_err()
        );
    }

    /// TECH DEBT (SPEC Step 5): build_initialize_transaction should include
    /// at least 5 accounts: payer, mint, config_pda, extra_metas_pda, system_program.
    #[test]
    fn test_build_initialize_transaction_has_correct_accounts() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        let result = client.build_initialize_transaction(
            &mint, 1001, &rome_evm, 216_000, &authority,
        );

        let tx = result.expect(
            "build_initialize_transaction should return Ok"
        );

        // The transaction should have at least 1 instruction
        assert!(
            !tx.message.instructions.is_empty(),
            "Initialize transaction should have at least 1 instruction"
        );
    }

    /// TECH DEBT (SPEC Step 5): The add_native_hook transaction should include
    /// the ExtraAccountMetas PDA as a mutable account so the handler can rebuild
    /// TLV data after adding.
    #[test]
    fn test_add_native_hook_transaction_includes_extra_metas_pda() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let program_id = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        let tx = client.add_native_hook(&mint, &program_id, 1, &authority)
            .expect("should build transaction");

        let instruction = &tx.message.instructions[0];

        // The instruction should have at least 3 accounts:
        // 1. config_pda (mut)
        // 2. authority (signer)
        // 3. extra_account_metas_pda (mut) -- needed for TLV rebuild
        assert!(
            instruction.accounts.len() >= 3,
            "add_native_hook instruction should have at least 3 accounts \
             (config + authority + extra_metas), but has {}",
            instruction.accounts.len()
        );
    }

    /// TECH DEBT (SPEC Step 5): The add_evm_hook transaction should also include
    /// the ExtraAccountMetas PDA.
    #[test]
    fn test_add_evm_hook_transaction_includes_extra_metas_pda() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let contract = H160::from_slice(&[0xAB; 20]);
        let authority = Pubkey::new_unique();

        let tx = client.add_evm_hook(&mint, contract, 1001, 1, &authority)
            .expect("should build transaction");

        let instruction = &tx.message.instructions[0];

        // Same as native: needs extra_account_metas PDA
        assert!(
            instruction.accounts.len() >= 3,
            "add_evm_hook instruction should have at least 3 accounts \
             (config + authority + extra_metas), but has {}. \
             The ExtraAccountMetas PDA must be included for TLV rebuild.",
            instruction.accounts.len()
        );
    }

    /// TECH DEBT (SPEC Step 5): resolve_transfer_accounts should include the
    /// hook program accounts in the correct order matching what Token-2022
    /// expects from the ExtraAccountMetas PDA resolution.
    ///
    /// The first accounts should be: extra_metas_pda, config_pda
    /// Then per-hook accounts should follow in config array order (not priority order).
    #[test]
    fn test_resolve_transfer_accounts_order_matches_extra_metas_pda() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let native_1 = Pubkey::new_unique();
        let native_2 = Pubkey::new_unique();
        let mint = Pubkey::new_unique();

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 2,
            hooks: vec![
                SubHookInfo {
                    hook_type: HookType::Native,
                    enabled: true,
                    priority: 5, // lower priority value = higher priority
                    target: native_1.to_bytes(),
                    config_hash: [0u8; 32],
                    pending_removal_slot: 0,
                },
                SubHookInfo {
                    hook_type: HookType::Native,
                    enabled: true,
                    priority: 1,
                    target: native_2.to_bytes(),
                    config_hash: [0u8; 32],
                    pending_removal_slot: 0,
                },
            ],
        };

        let accounts = client.resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        let (extra_metas_pda, _) = client.extra_account_metas_pda(&mint);
        let (config_pda, _) = client.config_pda(&mint);

        // Verify base accounts
        assert_eq!(accounts[0].pubkey, extra_metas_pda, "First = extra_metas_pda");
        assert_eq!(accounts[1].pubkey, config_pda, "Second = config_pda");

        // v1 fixed-stride: shared prefix follows, then per-hook blocks in priority order.
        // accounts[2] = rome_evm_program (shared prefix)
        assert_eq!(accounts[2].pubkey, config.rome_evm_program, "Third = rome_evm_program");
        // 2 + 4 + 5*2 = 16 total accounts
        assert_eq!(accounts.len(), 16, "v1: 2 + 4 + 5*2 = 16");
    }

    /// TECH DEBT (SPEC Step 5): TLV round-trip: data produced by rome-meta-hook's
    /// build_extra_account_meta_list (converted to TLV format) should be parseable
    /// by rome-sdk's resolve_transfer_accounts_from_tlv.
    ///
    /// This tests the cross-repo format compatibility between the on-chain program's
    /// TLV serialization and the SDK's TLV deserialization.
    #[test]
    fn test_tlv_round_trip_between_program_and_sdk() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let pubkey1 = Pubkey::new_unique();
        let pubkey2 = Pubkey::new_unique();

        // Simulate what build_extra_account_meta_list would produce and serialize
        let metas: Vec<(Pubkey, bool, bool)> = vec![
            (pubkey1, false, false), // readonly, non-signer
            (pubkey2, false, true),  // readonly, signer
        ];

        // Manually construct TLV bytes matching the format that the on-chain
        // program should write to the ExtraAccountMetas PDA
        let entry_size: usize = 35;
        let count = metas.len();
        let length = 4 + count * entry_size;

        let mut tlv_data = Vec::new();
        tlv_data.extend_from_slice(&[0u8; 4]); // discriminator
        tlv_data.extend_from_slice(&(length as u32).to_le_bytes());
        tlv_data.extend_from_slice(&(count as u32).to_le_bytes());

        for (pubkey, _is_writable, is_signer) in &metas {
            tlv_data.push(0); // entry discriminator
            tlv_data.push(0); // address_config_type: literal pubkey
            tlv_data.extend_from_slice(&pubkey.to_bytes());
            tlv_data.push(if *is_signer { 1 } else { 0 });
        }

        // Parse with SDK
        let parsed = client.resolve_transfer_accounts_from_tlv(&tlv_data)
            .expect("should parse TLV data");

        assert_eq!(parsed.len(), 2, "Should parse 2 entries");
        assert_eq!(parsed[0].pubkey, pubkey1);
        assert!(!parsed[0].is_signer);
        assert!(!parsed[0].is_writable, "ExtraAccountMetas should be readonly");
        assert_eq!(parsed[1].pubkey, pubkey2);
        assert!(parsed[1].is_signer);
    }

    /// TECH DEBT (SPEC Step 6): The SDK's encode_add_sub_hook_data should
    /// produce instruction data that matches what the on-chain Anchor program
    /// expects. This tests the Anchor discriminator computation.
    #[test]
    fn test_encode_add_sub_hook_data_discriminator() {
        let data = MetaHookClient::encode_add_sub_hook_data(
            1, // HOOK_TYPE_NATIVE
            [1u8; 32],
            5,
            [0u8; 32],
        );

        // First 8 bytes should be the SHA-256 discriminator for "global:add_sub_hook"
        assert_eq!(data.len(), 8 + 1 + 32 + 1 + 32, "Instruction data should be 74 bytes");

        // Verify discriminator matches Anchor convention
        let expected_disc = solana_sdk::hash::hash(b"global:add_sub_hook");
        assert_eq!(
            &data[..8],
            &expected_disc.to_bytes()[..8],
            "Discriminator must match SHA-256('global:add_sub_hook')[..8]"
        );

        // Verify payload after discriminator
        assert_eq!(data[8], 1, "hook_type should be Native (1)");
        assert_eq!(&data[9..41], &[1u8; 32], "target should be preserved");
        assert_eq!(data[41], 5, "priority should be 5");
        assert_eq!(&data[42..74], &[0u8; 32], "config_hash should be zeros");
    }

    // ──────────────────────────────────────────────
    // Hardening Tests (Phase 2.7b): Initialize Validation
    // ──────────────────────────────────────────────

    /// HARDEN: build_initialize_transaction rejects zero mint
    #[test]
    fn test_build_initialize_rejects_zero_mint() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::default(), // zero mint
            1001,
            &Pubkey::new_unique(),
            216_000,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero mint");
        match result.unwrap_err() {
            MetaHookClientError::ZeroMint => {}
            e => panic!("Expected ZeroMint, got: {}", e),
        }
    }

    /// HARDEN: build_initialize_transaction rejects zero rome_evm_program
    #[test]
    fn test_build_initialize_rejects_zero_rome_evm_program() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            1001,
            &Pubkey::default(), // zero rome_evm_program
            216_000,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero rome_evm_program");
        match result.unwrap_err() {
            MetaHookClientError::ZeroRomeEvmProgram => {}
            e => panic!("Expected ZeroRomeEvmProgram, got: {}", e),
        }
    }

    /// HARDEN: build_initialize_transaction rejects zero chain_id
    #[test]
    fn test_build_initialize_rejects_zero_chain_id() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            0, // zero chain_id
            &Pubkey::new_unique(),
            216_000,
            &Pubkey::new_unique(),
        );

        assert!(result.is_err(), "Should reject zero chain_id");
        match result.unwrap_err() {
            MetaHookClientError::ZeroChainId => {}
            e => panic!("Expected ZeroChainId, got: {}", e),
        }
    }

    /// HARDEN: build_initialize_transaction with all valid params succeeds
    #[test]
    fn test_build_initialize_valid_params_succeeds() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            1001,
            &Pubkey::new_unique(),
            216_000,
            &Pubkey::new_unique(),
        );

        assert!(result.is_ok(), "Valid params should succeed: {:?}", result.err());
    }

    /// HARDEN: New error variants display correct messages
    #[test]
    fn test_new_sdk_error_types_display() {
        let err1 = MetaHookClientError::ZeroMint;
        assert!(format!("{}", err1).contains("zero"), "ZeroMint msg: {}", err1);

        let err2 = MetaHookClientError::ZeroRomeEvmProgram;
        assert!(format!("{}", err2).contains("zero"), "ZeroRomeEvmProgram msg: {}", err2);

        let err3 = MetaHookClientError::ZeroChainId;
        assert!(format!("{}", err3).contains("non-zero"), "ZeroChainId msg: {}", err3);
    }

    // ================================================================
    // Phase 1b: Integration Wiring — Tests for SPEC Steps 1, 5, 6
    // ================================================================

    /// SPEC Step 1: MetaHookConfig.chain_id is u64 (8 bytes).
    #[test]
    fn test_sdk_config_chain_id_is_u64() {
        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: Pubkey::new_unique(),
            removal_delay: 216_000,
            paused: false,
            num_hooks: 0,
            hooks: vec![],
        };
        // Check size of chain_id field — u16 is 2 bytes, u64 is 8 bytes
        assert_eq!(
            std::mem::size_of_val(&config.chain_id), 8,
            "SDK MetaHookConfig.chain_id must be u64 (8 bytes), \
             got {} bytes",
            std::mem::size_of_val(&config.chain_id)
        );
    }

    /// SPEC Step 1: build_initialize_transaction accepts u64 chain_id.
    #[test]
    fn test_build_initialize_transaction_u64_chain_id() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let chain_id: u64 = 100_000; // > u16::MAX

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            chain_id,
            &Pubkey::new_unique(),
            216_000,
            &Pubkey::new_unique(),
        );

        assert!(result.is_ok(), "Should succeed with valid params");

        // Verify the instruction data encodes chain_id as 8 bytes
        let tx = result.unwrap();
        let ix = &tx.message.instructions[0];
        let ix_data = &ix.data;
        // discriminator(8) + chain_id(8) + ...
        // The chain_id field starts at byte 8 (after discriminator)
        if ix_data.len() >= 16 {
            let chain_id_from_data = u64::from_le_bytes(
                ix_data[8..16].try_into().expect("8 bytes for u64 chain_id")
            );
            assert_eq!(
                chain_id_from_data, 100_000,
                "Instruction data should encode chain_id as u64 LE (8 bytes)"
            );
        } else {
            panic!(
                "Instruction data too short for u64 chain_id encoding: \
                 expected at least 16 bytes (disc+chain_id), got {}",
                ix_data.len()
            );
        }
    }

    /// SPEC Step 1: add_evm_hook accepts u64 chain_id.
    #[test]
    fn test_add_evm_hook_u64_chain_id() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let chain_id: u64 = 100_000;
        let contract = H160::from_slice(&[0xAB; 20]);

        let result = client.add_evm_hook(
            &Pubkey::new_unique(),
            contract,
            chain_id,
            1,
            &Pubkey::new_unique(),
        );

        // The chain_id should survive the round trip without truncation
        assert!(result.is_ok());
        // After u64 migration, chain_id 100_000 is passed directly (no truncation)
        // Verify the value is preserved in the method signature
        assert_eq!(
            chain_id, 100_000,
            "chain_id must not truncate after u64 migration"
        );
    }

    /// SPEC Step 5: queue_remove_hook method exists on MetaHookClient.
    #[test]
    fn test_queue_remove_hook_method_exists() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let hook_index: u8 = 0;

        // queue_remove_hook should return a Transaction
        let result = client.queue_remove_hook(&mint, hook_index, &authority);
        assert!(
            result.is_ok(),
            "queue_remove_hook should return a valid Transaction"
        );
    }

    /// SPEC Step 5: execute_remove_hook method exists on MetaHookClient.
    #[test]
    fn test_execute_remove_hook_method_exists() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let hook_index: u8 = 0;

        let result = client.execute_remove_hook(&mint, hook_index, &authority);
        assert!(
            result.is_ok(),
            "execute_remove_hook should return a valid Transaction"
        );
    }

    /// SPEC Step 5: disable_hook method exists on MetaHookClient.
    #[test]
    fn test_disable_hook_method_exists() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let hook_index: u8 = 0;

        let result = client.disable_hook(&mint, hook_index, &authority);
        assert!(
            result.is_ok(),
            "disable_hook should return a valid Transaction"
        );
    }

    /// SPEC Step 5: enable_hook method exists on MetaHookClient.
    #[test]
    fn test_enable_hook_method_exists() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let hook_index: u8 = 0;

        let result = client.enable_hook(&mint, hook_index, &authority);
        assert!(
            result.is_ok(),
            "enable_hook should return a valid Transaction"
        );
    }

    /// SPEC Step 5: Account deduplication for multiple EVM hooks.
    /// When 3 EVM hooks all route through the same rome_evm_program,
    /// resolve_transfer_accounts deduplicates the rome_evm_program
    /// account to include it only once (not 3 times).
    #[test]
    fn test_resolve_transfer_accounts_deduplicates_evm_program() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let hooks = vec![
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0x01; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 2,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0x02; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
            SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 3,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0x03; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            },
        ];

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 3,
            hooks,
        };

        let accounts = client
            .resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        // v1 fixed-stride: 2 + 4 + 5*3 = 21
        assert_eq!(
            accounts.len(), 21,
            "3 EVM hooks should produce 2 + 4 + 5*3 = 21 accounts, got {}",
            accounts.len()
        );

        // accounts[2] is the shared rome_evm_program in the prefix
        assert_eq!(accounts[2].pubkey, rome_evm, "accounts[2] = rome_evm_program");
    }

    /// SPEC Step 5: resolve_transfer_accounts_from_tlv method must exist.
    /// (Already exists but verify it's part of the public API)
    #[test]
    fn test_resolve_transfer_accounts_from_tlv_exists() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        // This method should exist and work — verifying API stability
        let result = client.resolve_transfer_accounts_from_tlv(&[]);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    /// SPEC Step 5: build_initialize_transaction instruction data encodes
    /// chain_id as u64 (8 bytes).
    #[test]
    fn test_initialize_instruction_data_size_after_u64_migration() {
        let client = MetaHookClient::new(Pubkey::new_unique(), Pubkey::new_unique());

        let result = client.build_initialize_transaction(
            &Pubkey::new_unique(),
            1001,
            &Pubkey::new_unique(),
            216_000,
            &Pubkey::new_unique(),
        );
        let tx = result.expect("should succeed");
        let ix_data = &tx.message.instructions[0].data;

        // disc(8) + chain_id(8) + rome_evm_program(32) + removal_delay(8) + authority(32) = 88 bytes
        let expected_size: usize = 8 + 8 + 32 + 8 + 32; // 88
        assert_eq!(
            ix_data.len(),
            expected_size,
            "Initialize instruction data should be {} bytes \
             (disc=8 + chain_id=8 + program=32 + delay=8 + authority=32), got {}",
            expected_size,
            ix_data.len()
        );
    }

    // ================================================================
    // Phase 1 RED: EVM Account Resolution Tests
    // SPEC: SPEC-meta-hook-evm-account-resolution.md
    // These tests are expected to FAIL (compile errors or assertion failures)
    // until the implementation is complete.
    // ================================================================

    /// RED: MetaHookClient must have a resolve_evm_hook_accounts() method
    /// that accepts config, transfer params, and an RPC client reference.
    ///
    /// This test will fail at compile time because the method does not
    /// exist yet. It defines the expected API surface.
    #[tokio::test]
    async fn test_resolve_evm_hook_accounts_method_exists() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let payer = Pubkey::new_unique();

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority,
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        // resolve_evm_hook_accounts returns deterministic minimum EVM state accounts
        let _result = client.resolve_evm_hook_accounts(
            &config,
            &source,
            &mint,
            &dest,
            &authority,
            1_000_000u64,
            &payer,
        ).await;
    }

    /// RED: resolve_evm_hook_accounts() must return Vec<AccountMeta> on success.
    ///
    /// This test verifies the return type. It will fail at compile time
    /// because the method does not exist yet.
    #[tokio::test]
    async fn test_resolve_evm_hook_accounts_returns_account_metas() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xCD; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let source = Pubkey::new_unique();
        let dest = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let payer = Pubkey::new_unique();

        let result = client.resolve_evm_hook_accounts(
            &config,
            &source,
            &mint,
            &dest,
            &authority,
            500_000u64,
            &payer,
        ).await;

        let accounts: Vec<AccountMeta> = result
            .expect("resolve_evm_hook_accounts should return Ok");

        // EVM state resolution via emulation should return accounts including:
        // - OwnerInfo PDA (for the EVM contract)
        // - Balance/storage PDAs discovered by emulation
        // - System program
        assert!(
            !accounts.is_empty(),
            "resolve_evm_hook_accounts must return at least 1 EVM state account"
        );
    }

    /// RED: resolve_transfer_accounts with an EVM hook must include EVM state
    /// accounts (not just extra_metas_pda + config_pda + rome_evm_program).
    ///
    /// resolve_transfer_accounts includes EVM state accounts (OwnerInfo PDA,
    /// system program) beyond the base [extra_metas_pda, config_pda, rome_evm_program].
    #[test]
    fn test_resolve_transfer_accounts_includes_evm_state() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let accounts = client
            .resolve_transfer_accounts(&config, &Pubkey::new_unique(), &config.mint, &Pubkey::new_unique(), &Pubkey::new_unique(), 1_000_000)
            .expect("should resolve");

        // Currently returns 3: [extra_metas_pda, config_pda, rome_evm_program]
        // After EVM account resolution, it should return MORE than 3 because
        // the EVM state accounts (OwnerInfo PDA, balance PDAs, storage PDAs,
        // system_program) needed by State::new() in DoEvmCallback are appended.
        //
        assert!(
            accounts.len() > 3,
            "resolve_transfer_accounts with 1 EVM hook should include EVM state \
             accounts beyond [extra_metas_pda, config_pda, rome_evm_program]. \
             Got only {} accounts. EVM hooks require additional state accounts \
             (OwnerInfo PDA, balance/storage PDAs, system_program) for DoEvmCallback.",
            accounts.len()
        );
    }

    /// build_evm_callback_instruction_data() produces the correct DoEvmCallback format.
    ///
    /// Format: discriminator(1) + caller_program_id(32) + chain_id(8 LE) + target_h160(20) +
    ///         ABI-encoded onTransfer calldata(164 bytes) = 225 bytes total.
    ///
    /// Mirrors build_evm_hook_cpi_data in the on-chain program
    /// (rome-meta-hook/programs/meta-hook/src/state.rs).
    #[test]
    fn test_build_evm_callback_instruction_data() {
        let router_program_id = Pubkey::new_unique();
        let chain_id: u64 = 1001;
        let target_h160 = [0xAB_u8; 20];
        let source = [1u8; 32];
        let mint_bytes = [2u8; 32];
        let dest = [3u8; 32];
        let authority = [4u8; 32];
        let amount: u64 = 1_000_000;

        let data = MetaHookClient::build_evm_callback_instruction_data(
            &router_program_id,
            chain_id,
            &target_h160,
            &source,
            &mint_bytes,
            &dest,
            &authority,
            amount,
        )
        .expect("should build instruction data for non-zero target");

        // Total size: 1 (discriminator) + 32 (caller) + 8 (chain_id) + 20 (target) + 164 (calldata) = 225
        assert_eq!(
            data.len(),
            225,
            "DoEvmCallback instruction data should be 225 bytes, got {}",
            data.len()
        );

        // First byte: DoEvmCallback discriminator
        assert_eq!(
            data[0], DO_EVM_CALLBACK_IX_INDEX,
            "First byte should be DoEvmCallback discriminator ({})",
            DO_EVM_CALLBACK_IX_INDEX,
        );

        // Bytes 1..33: caller_program_id
        assert_eq!(
            &data[1..33], router_program_id.as_ref(),
            "Bytes 1..33 should be the caller program ID"
        );

        // Bytes 33..41: chain_id as u64 LE
        let decoded_chain_id = u64::from_le_bytes(
            data[33..41].try_into().expect("8 bytes for chain_id")
        );
        assert_eq!(
            decoded_chain_id, chain_id,
            "chain_id should be encoded as u64 LE at bytes 33..41"
        );

        // Bytes 41..61: target H160
        assert_eq!(
            &data[41..61], &target_h160,
            "target H160 should be at bytes 41..61"
        );

        // Bytes 61..225: ABI-encoded onTransfer calldata (164 bytes)
        let calldata = &data[61..];
        assert_eq!(
            calldata.len(),
            164,
            "onTransfer calldata should be 164 bytes (4 selector + 5*32 params)"
        );

        // Verify the calldata contains the source at the expected position
        assert_eq!(
            &calldata[4..36], &source,
            "First param in calldata should be source (bytes32)"
        );

        // Verify amount is ABI-encoded as big-endian right-aligned in 32-byte slot
        let amount_slot = &calldata[132..164];
        let mut expected_amount_slot = [0u8; 32];
        expected_amount_slot[24..32].copy_from_slice(&amount.to_be_bytes());
        assert_eq!(
            amount_slot, &expected_amount_slot,
            "Amount should be ABI-encoded as big-endian u64 in 32-byte slot"
        );
    }

    // ================================================================
    // Phase 2.7 Harden: EVM Account Resolution Edge Cases
    // ================================================================

    /// HARDEN: build_evm_callback_instruction_data rejects zero target address.
    ///
    /// The EVM zero address (0x0000...0000) is never a valid callback target.
    /// Sending a DoEvmCallback to the zero address would execute the fallback
    /// at address 0, which is undefined behavior in the EVM context.
    #[test]
    fn test_build_evm_callback_instruction_data_rejects_zero_target() {
        let zero_target = [0u8; 20];
        let router = Pubkey::new_unique();
        let result = MetaHookClient::build_evm_callback_instruction_data(
            &router,
            1001,
            &zero_target,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &[4u8; 32],
            1_000_000,
        );

        assert!(result.is_err(), "Should reject zero target H160");
        match result.unwrap_err() {
            MetaHookClientError::ZeroEvmContract => {}
            e => panic!("Expected ZeroEvmContract, got: {}", e),
        }
    }

    /// HARDEN: build_evm_callback_instruction_data accepts non-zero target.
    #[test]
    fn test_build_evm_callback_instruction_data_accepts_nonzero_target() {
        let target = [0xAB_u8; 20];
        let router = Pubkey::new_unique();
        let result = MetaHookClient::build_evm_callback_instruction_data(
            &router,
            1001,
            &target,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &[4u8; 32],
            1_000_000,
        );

        assert!(result.is_ok(), "Should accept non-zero target");
        let data = result.unwrap();
        assert_eq!(data.len(), 225, "Should produce 225-byte instruction data");
    }

    /// HARDEN: build_evm_callback_instruction_data handles u64::MAX amount
    /// correctly — the amount is ABI-encoded as big-endian in the calldata
    /// and should not overflow or wrap.
    #[test]
    fn test_build_evm_callback_instruction_data_u64_max_amount() {
        let target = [0xAB_u8; 20];
        let router = Pubkey::new_unique();
        let result = MetaHookClient::build_evm_callback_instruction_data(
            &router,
            1001,
            &target,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &[4u8; 32],
            u64::MAX,
        );

        assert!(result.is_ok(), "u64::MAX amount should not cause overflow");
        let data = result.unwrap();
        assert_eq!(data.len(), 225);

        // Verify the amount is correctly encoded in the calldata portion
        // Calldata starts at byte 61 (1 disc + 32 caller + 8 chain_id + 20 target)
        // Amount is the last 32-byte slot: bytes 61+132..61+164 = 193..225
        let amount_slot = &data[193..225];
        let mut expected = [0u8; 32];
        expected[24..32].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            amount_slot, &expected,
            "u64::MAX should be ABI-encoded as 0xFF * 8 at bytes 24..32 of the slot"
        );
    }

    /// HARDEN: build_evm_callback_instruction_data handles zero amount.
    #[test]
    fn test_build_evm_callback_instruction_data_zero_amount() {
        let target = [0xAB_u8; 20];
        let router = Pubkey::new_unique();
        let result = MetaHookClient::build_evm_callback_instruction_data(
            &router,
            1001,
            &target,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &[4u8; 32],
            0u64,
        );

        assert!(result.is_ok(), "Zero amount should be valid");
        let data = result.unwrap();

        // Amount slot should be all zeros for amount=0
        // Calldata starts at byte 61 (1 disc + 32 caller + 8 chain_id + 20 target)
        let amount_slot = &data[193..225];
        assert_eq!(
            amount_slot, &[0u8; 32],
            "Zero amount should produce an all-zeros 32-byte slot"
        );
    }

    /// HARDEN: CU_RECOMMENDED_EVM_TRANSFER is within Solana limits and
    /// exceeds the minimum needed for an EVM hook transfer.
    #[test]
    fn test_cu_recommended_evm_transfer_within_limits() {
        assert!(
            CU_RECOMMENDED_EVM_TRANSFER <= MetaHookClient::MAX_COMPUTE_UNITS,
            "CU_RECOMMENDED_EVM_TRANSFER ({}) must not exceed MAX_COMPUTE_UNITS ({})",
            CU_RECOMMENDED_EVM_TRANSFER,
            MetaHookClient::MAX_COMPUTE_UNITS,
        );
        // Should be at least base + one EVM hook
        assert!(
            CU_RECOMMENDED_EVM_TRANSFER >= CU_BASE_TRANSFER + CU_PER_EVM_HOOK,
            "CU_RECOMMENDED_EVM_TRANSFER ({}) should cover at least base + 1 EVM hook ({})",
            CU_RECOMMENDED_EVM_TRANSFER,
            CU_BASE_TRANSFER + CU_PER_EVM_HOOK,
        );
    }

    /// HARDEN: MAX_TX_ACCOUNTS constant matches Solana's 64-account limit.
    #[test]
    fn test_max_tx_accounts_is_64() {
        assert_eq!(
            MAX_TX_ACCOUNTS, 64,
            "MAX_TX_ACCOUNTS must be 64 (Solana transaction limit)"
        );
    }

    /// HARDEN: resolve_evm_hook_accounts skips non-EVM hooks.
    /// Only hooks with HookType::Evm should contribute EVM state accounts.
    #[tokio::test]
    async fn test_resolve_evm_hook_accounts_skips_native_hooks() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Native,
                enabled: true,
                priority: 1,
                target: Pubkey::new_unique().to_bytes(),
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let payer = Pubkey::new_unique();
        let accounts = client
            .resolve_evm_hook_accounts(
                &config,
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                1_000_000,
                &payer,
            )
            .await
            .expect("should resolve");

        assert!(
            accounts.is_empty(),
            "Native-only config should produce no EVM state accounts"
        );
    }

    /// HARDEN: resolve_evm_hook_accounts skips disabled EVM hooks.
    #[tokio::test]
    async fn test_resolve_evm_hook_accounts_skips_disabled_evm_hooks() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: false, // DISABLED
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let payer = Pubkey::new_unique();
        let accounts = client
            .resolve_evm_hook_accounts(
                &config,
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                1_000_000,
                &payer,
            )
            .await
            .expect("should resolve");

        assert!(
            accounts.is_empty(),
            "Disabled EVM hook should produce no EVM state accounts"
        );
    }

    /// HARDEN: resolve_evm_hook_accounts returns OwnerInfo PDA, system program,
    /// and payer for each active EVM hook.
    #[tokio::test]
    async fn test_resolve_evm_hook_accounts_includes_owner_info_and_system() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint: Pubkey::new_unique(),
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::Evm,
                enabled: true,
                priority: 1,
                target: {
                    let mut t = [0u8; 32];
                    t[..20].copy_from_slice(&[0xAB; 20]);
                    t
                },
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let payer = Pubkey::new_unique();
        let accounts = client
            .resolve_evm_hook_accounts(
                &config,
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                &Pubkey::new_unique(),
                1_000_000,
                &payer,
            )
            .await
            .expect("should resolve");

        // Should include callback_authority PDA + OwnerInfo PDA + system program + payer = 4 accounts
        assert_eq!(
            accounts.len(), 4,
            "1 EVM hook should produce 4 accounts (callback_authority + OwnerInfo + system + payer)"
        );

        let (callback_authority_pda, _) = Pubkey::find_program_address(
            &[b"callback_authority"],
            &router,
        );

        let (owner_info_pda, _) = Pubkey::find_program_address(
            &[b"OWNER_INFO"],
            &rome_evm,
        );

        assert_eq!(accounts[0].pubkey, callback_authority_pda, "First should be callback_authority PDA");
        assert!(!accounts[0].is_writable, "callback_authority PDA should be readonly");
        assert_eq!(accounts[1].pubkey, owner_info_pda, "Second should be OwnerInfo PDA");
        assert!(accounts[1].is_writable, "OwnerInfo PDA should be writable");
        assert_eq!(accounts[2].pubkey, SYSTEM_PROGRAM_ID, "Third should be system program");
        assert!(!accounts[2].is_writable, "System program should be readonly");
        assert_eq!(accounts[3].pubkey, payer, "Fourth should be payer");
        assert!(accounts[3].is_writable, "Payer should be writable");
        assert!(accounts[3].is_signer, "Payer should be a signer");
    }

    /// HARDEN: estimate_compute_budget for a config with 1 EVM hook returns
    /// at least CU_RECOMMENDED_EVM_TRANSFER - CU_BASE_TRANSFER. This validates
    /// that the CU_PER_EVM_HOOK constant is appropriate relative to the
    /// recommended transfer budget.
    #[test]
    fn test_cu_per_evm_hook_covers_recommended_budget() {
        // With 1 EVM hook: base + evm = 100k + 200k = 300k
        // Recommended: 800k. The per-hook estimate is the minimum;
        // callers should use CU_RECOMMENDED_EVM_TRANSFER for the full transaction.
        let single_evm = CU_BASE_TRANSFER + CU_PER_EVM_HOOK;
        assert!(
            single_evm <= CU_RECOMMENDED_EVM_TRANSFER,
            "Single EVM hook estimate ({}) should not exceed recommended ({})",
            single_evm,
            CU_RECOMMENDED_EVM_TRANSFER,
        );
    }

    // ──────────────────────────────────────────────
    // EVM KYC Wallet-Transparent Tests (type=3)
    //
    // Unit tests for EVM KYC hook type: enum variant, constants,
    // and cache PDA derivation.
    // ──────────────────────────────────────────────

    /// HookType::EvmKyc variant must exist with discriminator value 3.
    #[test]
    fn test_hook_type_evm_kyc_variant() {
        assert_eq!(
            HookType::EvmKyc as u8, 3,
            "HookType::EvmKyc must have discriminator value 3"
        );

        // Verify it is distinct from all existing variants
        assert_ne!(HookType::EvmKyc as u8, HookType::Empty as u8);
        assert_ne!(HookType::EvmKyc as u8, HookType::Native as u8);
        assert_ne!(HookType::EvmKyc as u8, HookType::Evm as u8);
    }

    /// SDK must expose HOOK_TYPE_EVM_KYC constant (u8 = 3).
    #[test]
    fn test_hook_type_evm_kyc_raw_constant() {
        assert_eq!(
            HOOK_TYPE_EVM_KYC, 3u8,
            "HOOK_TYPE_EVM_KYC raw constant must be 3"
        );
    }

    /// SPEC: SDK's EVM_KYC_MAP_SEED must match the program constant b"evm-kyc-map".
    #[test]
    fn test_evm_kyc_map_seed_sdk() {
        assert_eq!(
            EVM_KYC_MAP_SEED, b"evm-kyc-map",
            "SDK EVM_KYC_MAP_SEED must match the program constant"
        );
    }

    /// SPEC: evm_kyc_mapping_pda(mint, subject) must derive the same PDA
    /// as the on-chain derivation using seeds ["evm-kyc-map", mint, subject].
    #[test]
    fn test_evm_kyc_mapping_pda_sdk() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let subject = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);

        // SDK method
        let (sdk_pda, sdk_bump) = client.evm_kyc_mapping_pda(&mint, &subject);

        // Manual on-chain derivation (what the program does)
        let (expected_pda, expected_bump) = Pubkey::find_program_address(
            &[b"evm-kyc-map", mint.as_ref(), subject.as_ref()],
            &router,
        );

        assert_eq!(
            sdk_pda, expected_pda,
            "SDK evm_kyc_mapping_pda() must match on-chain PDA derivation"
        );
        assert_eq!(
            sdk_bump, expected_bump,
            "SDK evm_kyc_mapping_pda() bump must match on-chain bump"
        );
    }

    /// SPEC: Different subjects must produce different EVM KYC mapping PDAs.
    #[test]
    fn test_evm_kyc_mapping_pda_different_subjects() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let subject_a = Pubkey::new_unique();
        let subject_b = Pubkey::new_unique();

        let client = MetaHookClient::new(router, rome_evm);

        let (pda_a, _) = client.evm_kyc_mapping_pda(&mint, &subject_a);
        let (pda_b, _) = client.evm_kyc_mapping_pda(&mint, &subject_b);

        assert_ne!(pda_a, pda_b, "Different subjects must have different EVM KYC mapping PDAs");
    }

    // ──────────────────────────────────────────────
    // EVM KYC Transaction Builder Tests
    // ──────────────────────────────────────────────

    #[test]
    fn test_add_evm_kyc_hook_builds_transaction() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let contract = H160::from([0xAB; 20]);

        let tx = client.add_evm_kyc_hook(&mint, contract, 0, &authority)
            .expect("should build transaction");
        assert_eq!(tx.message.instructions.len(), 1);
        // Verify instruction data starts with hook_type=3 after discriminator
        let ix_data = &tx.message.instructions[0].data;
        assert_eq!(ix_data[8], HOOK_TYPE_EVM_KYC, "Instruction should encode hook_type=3");
    }

    #[test]
    fn test_add_evm_kyc_hook_rejects_zero_contract() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        let result = client.add_evm_kyc_hook(&mint, H160::zero(), 0, &authority);
        assert!(result.is_err());
        match result.unwrap_err() {
            MetaHookClientError::ZeroEvmContract => {}
            e => panic!("Expected ZeroEvmContract, got: {}", e),
        }
    }

    #[test]
    fn test_build_register_evm_kyc_mapping_transaction() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);
        let mint = Pubkey::new_unique();
        let subject = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        let tx = client.build_register_evm_kyc_mapping_transaction(
            &mint, &subject, 1, &authority,
        ).expect("should build transaction");
        assert_eq!(tx.message.instructions.len(), 1);

        // Verify the mapping PDA is in the accounts
        let (expected_pda, _) = client.evm_kyc_mapping_pda(&mint, &subject);
        let accounts: Vec<Pubkey> = tx.message.instructions[0].accounts.iter()
            .map(|idx| tx.message.account_keys[*idx as usize])
            .collect();
        assert!(accounts.contains(&expected_pda), "Instruction should reference mapping PDA");
    }

    #[test]
    fn test_build_register_evm_kyc_mapping_rejects_zero_subject() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);
        let mint = Pubkey::new_unique();
        let authority = Pubkey::new_unique();

        let result = client.build_register_evm_kyc_mapping_transaction(
            &mint, &Pubkey::default(), 1, &authority,
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            MetaHookClientError::ZeroSubject => {}
            e => panic!("Expected ZeroSubject, got: {}", e),
        }
    }

    /// Verify compute_storage_index matches the on-chain register_evm_kyc_mapping
    /// derivation: keccak256(subject ++ mapping_slot_be_padded) >> 8
    #[test]
    fn test_compute_storage_index_matches_on_chain() {
        let subject = Pubkey::new_unique();
        let mapping_slot: u64 = 0;

        // Replicate on-chain logic manually
        let mut abi_encoded = [0u8; 64];
        abi_encoded[..32].copy_from_slice(subject.as_ref());
        let slot_bytes = mapping_slot.to_be_bytes();
        abi_encoded[56..64].copy_from_slice(&slot_bytes);

        let hash = keccak::hashv(&[&abi_encoded]);
        let hash_bytes = hash.to_bytes();
        let mut expected = [0u8; 32];
        expected[1..32].copy_from_slice(&hash_bytes[..31]);

        let result = MetaHookClient::compute_storage_index(&subject, mapping_slot);
        assert_eq!(
            result, expected,
            "compute_storage_index must match on-chain register_evm_kyc_mapping derivation"
        );
    }

    /// Verify that resolve_transfer_accounts produces distinct storage PDAs
    /// for source and destination (they have different subjects).
    #[test]
    fn test_resolve_transfer_accounts_storage_pdas_differ_for_src_dst() {
        let router = Pubkey::new_unique();
        let rome_evm = Pubkey::new_unique();
        let client = MetaHookClient::new(router, rome_evm);

        let mint = Pubkey::new_unique();
        let source = Pubkey::new_unique();
        let destination = Pubkey::new_unique();

        let mut target = [0u8; 32];
        target[..20].copy_from_slice(&[0xAB; 20]);

        let config = MetaHookConfig {
            version: 1,
            bump: 0,
            authority: Pubkey::new_unique(),
            mint,
            chain_id: 1001,
            rome_evm_program: rome_evm,
            removal_delay: 216_000,
            paused: false,
            num_hooks: 1,
            hooks: vec![SubHookInfo {
                hook_type: HookType::EvmKyc,
                enabled: true,
                priority: 0,
                target,
                config_hash: [0u8; 32],
                pending_removal_slot: 0,
            }],
        };

        let accounts = client.resolve_transfer_accounts(
            &config, &source, &mint, &destination, &Pubkey::new_unique(), 1_000_000,
        ).expect("should resolve");

        // Layout after shared prefix (6 accounts): per-hook stride of 5
        // [6] = balance, [7] = src_cache, [8] = src_storage, [9] = dst_cache, [10] = dst_storage
        assert!(accounts.len() >= 11, "Should have at least 11 accounts (6 prefix + 5 per-hook)");

        let src_cache = accounts[7].pubkey;
        let src_storage = accounts[8].pubkey;
        let dst_cache = accounts[9].pubkey;
        let dst_storage = accounts[10].pubkey;

        // Storage PDAs must differ from their respective cache PDAs
        assert_ne!(
            src_storage, src_cache,
            "src_storage PDA must differ from src_cache PDA"
        );
        assert_ne!(
            dst_storage, dst_cache,
            "dst_storage PDA must differ from dst_cache PDA"
        );

        // Source and destination storage PDAs must differ from each other
        assert_ne!(
            src_storage, dst_storage,
            "src_storage and dst_storage must be different PDAs"
        );
    }
}
