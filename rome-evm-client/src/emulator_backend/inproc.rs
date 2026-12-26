//! In-process `EmulatorBackend` — wraps the `emulator::*` free functions
//! rome-sdk already calls directly today (see `client.rs`, `tx/iterative.rs`).
//! No call site is migrated onto this impl yet; it exists so later
//! migrations have somewhere to migrate *to*.
//!
//! Every `emulator::*` call is synchronous (blocking `AccountStorage`
//! reads), so each trait method runs its call inside
//! `tokio::task::spawn_blocking` via the [`run_blocking`] helper.

use {
    super::{
        EmulationLike, EmulatorBackend, EmulatorBackendError, ExitReasonLike, FlowLike, ItemLike,
        RollupInfoLocal, RomeAccountLike, VmLike,
    },
    crate::read_watch::ReadWatch,
    async_trait::async_trait,
    emulator::{account_storage::AccountStorage, Emulation},
    ethers::types::{H160, H256, U256},
    rome_evm::{error::Result as RomeResult, tx::legacy::Legacy},
    solana_sdk::{account::Account, instruction::Instruction, pubkey::Pubkey},
    std::{collections::HashMap, sync::Arc},
};

/// Layers caller-supplied account overrides over a base [`AccountStorage`].
/// Same shape as the reference `OverrideStorage` in the standalone
/// emulator RPC service,
/// adapted to wrap an `Arc<dyn AccountStorage>` base (rome-sdk's
/// `InprocEmulator` already has one) instead of a raw RPC client.
struct OverrideStorage {
    overrides: HashMap<Pubkey, Account>,
    base: Arc<dyn AccountStorage>,
}

impl OverrideStorage {
    fn new(overrides: Vec<(Pubkey, Account)>, base: Arc<dyn AccountStorage>) -> Self {
        Self {
            overrides: overrides.into_iter().collect(),
            base,
        }
    }
}

impl AccountStorage for OverrideStorage {
    fn get_account(&self, pubkey: &Pubkey) -> RomeResult<Option<Account>> {
        if let Some(a) = self.overrides.get(pubkey) {
            return Ok(Some(a.clone()));
        }
        self.base.get_account(pubkey)
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> RomeResult<Vec<Option<Account>>> {
        let (from_ov, need_fetch): (Vec<_>, Vec<_>) = pubkeys
            .iter()
            .enumerate()
            .partition(|(_, k)| self.overrides.contains_key(k));

        let fetched = if need_fetch.is_empty() {
            vec![]
        } else {
            let keys: Vec<Pubkey> = need_fetch.iter().map(|(_, k)| **k).collect();
            self.base.get_multiple_accounts(&keys)?
        };

        let mut out = vec![None; pubkeys.len()];
        for (idx, k) in from_ov {
            out[idx] = self.overrides.get(k).cloned();
        }
        for ((idx, _), acc) in need_fetch.into_iter().zip(fetched.into_iter()) {
            out[idx] = acc;
        }
        Ok(out)
    }
}

pub struct InprocEmulator {
    account_storage: Arc<dyn AccountStorage>,
}

impl InprocEmulator {
    pub fn new(account_storage: Arc<dyn AccountStorage>) -> Self {
        Self { account_storage }
    }

    /// Base storage, or base storage layered with `overrides` when non-empty.
    fn storage(&self, overrides: Vec<(Pubkey, Account)>) -> Arc<dyn AccountStorage> {
        if overrides.is_empty() {
            self.account_storage.clone()
        } else {
            Arc::new(OverrideStorage::new(
                overrides,
                self.account_storage.clone(),
            ))
        }
    }
}

/// Runs a blocking `emulator::*` call on the blocking pool and folds both
/// the `JoinError` and the inner `RomeProgramError` into one
/// `EmulatorBackendError`.
async fn run_blocking<F, T>(f: F) -> Result<T, EmulatorBackendError>
where
    F: FnOnce() -> RomeResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| EmulatorBackendError::Inproc(format!("spawn_blocking join error: {e}")))?
        .map_err(EmulatorBackendError::from)
}

fn build_legacy(
    from: H160,
    to: H160,
    data: Vec<u8>,
    value: U256,
    gas_limit: u64,
    chain_id: u64,
) -> Legacy {
    let mut value_buf = [0u8; 32];
    value.to_big_endian(&mut value_buf);

    Legacy {
        nonce: 0,
        gas_price: rome_evm::U256::zero(),
        gas_limit: rome_evm::U256::from(gas_limit),
        to: Some(rome_evm::H160::from(to.0)),
        value: rome_evm::U256::from_big_endian(&value_buf),
        data: Some(data),
        v: rome_evm::U256::zero(),
        r: rome_evm::U256::zero(),
        s: rome_evm::U256::zero(),
        chain_id: rome_evm::U256::from(chain_id),
        from: rome_evm::H160::from(from.0),
    }
}

fn cast_u256_from_rome(value: rome_evm::U256) -> U256 {
    let mut buf = [0u8; 32];
    value.to_big_endian(&mut buf);
    U256::from_big_endian(&buf)
}

#[async_trait]
impl EmulatorBackend for InprocEmulator {
    async fn emulate(
        &self,
        program_id: Pubkey,
        data: Vec<u8>,
        payer: Pubkey,
        account_overrides: Vec<(Pubkey, Account)>,
        ed25519_ix: Option<Instruction>,
    ) -> Result<EmulationLike, EmulatorBackendError> {
        let storage = self.storage(account_overrides);
        let report = run_blocking(move || {
            emulator::emulate(&program_id, &data, &payer, storage, ed25519_ix)
        })
        .await?;

        Ok(report.into())
    }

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
    ) -> Result<Vec<u8>, EmulatorBackendError> {
        let storage = self.storage(account_overrides);
        let legacy = build_legacy(from, to, data, value, gas_limit, chain_id);

        // A precompile turns a failed read into a revert: the reads tell a node
        // failure apart.
        let watch = ReadWatch::new(storage);
        let storage: Arc<dyn AccountStorage> = watch.clone();
        let result = async move {
            let emulation =
                run_blocking(move || emulator::eth_call(&program_id, legacy, storage, &signer))
                    .await?;

            if let Err(e) = crate::util::check_exit_reason(&emulation) {
                return Err(match e {
                    crate::error::RomeEvmError::EmulationRevert(mes, hex) => {
                        EmulatorBackendError::Revert(mes, hex)
                    }
                    other => EmulatorBackendError::Inproc(other.to_string()),
                });
            }

            let vm = emulation
                .vm
                .as_ref()
                .ok_or_else(|| EmulatorBackendError::Inproc("vm expected".to_string()))?;

            Ok::<Vec<u8>, EmulatorBackendError>(vm.return_value.clone().unwrap_or_default())
        }
        .await;

        result.map_err(|e| {
            if watch.unanswered() {
                EmulatorBackendError::ReadUnanswered(Box::new(e))
            } else {
                e
            }
        })
    }

    async fn eth_get_balance(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let addr = rome_evm::H160::from(address.0);

        let value =
            run_blocking(move || emulator::eth_get_balance(&program_id, &addr, storage, chain_id))
                .await?;

        Ok(cast_u256_from_rome(value))
    }

    async fn eth_get_code(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<Vec<u8>, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let addr = rome_evm::H160::from(address.0);

        run_blocking(move || emulator::eth_get_code(&program_id, &addr, storage, chain_id)).await
    }

    async fn eth_get_storage_at(
        &self,
        program_id: Pubkey,
        address: H160,
        slot: U256,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let addr = rome_evm::H160::from(address.0);
        let mut slot_buf = [0u8; 32];
        slot.to_big_endian(&mut slot_buf);
        let slot = rome_evm::U256::from_big_endian(&slot_buf);

        let value = run_blocking(move || {
            emulator::eth_get_storage_at(&program_id, &addr, &slot, storage, chain_id)
        })
        .await?;

        Ok(cast_u256_from_rome(value))
    }

    async fn eth_get_tx_count(
        &self,
        program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<u64, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let addr = rome_evm::H160::from(address.0);

        run_blocking(move || emulator::eth_get_tx_count(&program_id, &addr, storage, chain_id))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative(
        &self,
        program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<bool, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let hash = rome_evm::H256::from_slice(hash.as_bytes());

        run_blocking(move || {
            emulator::confirm_tx_iterative(
                &program_id,
                holder,
                hash,
                &signer,
                storage,
                chain_id,
                session,
            )
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative_opt(
        &self,
        program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<Option<bool>, EmulatorBackendError> {
        let storage = self.storage(vec![]);
        let hash = rome_evm::H256::from_slice(hash.as_bytes());

        run_blocking(move || {
            emulator::confirm_tx_iterative_opt(
                &program_id,
                holder,
                hash,
                &signer,
                storage,
                chain_id,
                session,
            )
        })
        .await
    }

    async fn get_rollups(
        &self,
        program_id: Pubkey,
    ) -> Result<Vec<RollupInfoLocal>, EmulatorBackendError> {
        let storage = self.storage(vec![]);

        let rollups = run_blocking(move || emulator::get_rollups(&program_id, storage)).await?;

        Ok(rollups.into_iter().map(RollupInfoLocal::from).collect())
    }

    async fn upgrade_auth_key(&self, program_id: Pubkey) -> Result<Pubkey, EmulatorBackendError> {
        let storage = self.storage(vec![]);

        run_blocking(move || emulator::upgrade_auth_key(&program_id, storage)).await
    }

    async fn rent_exempt(&self, data_len: usize) -> Result<u64, EmulatorBackendError> {
        let storage = self.account_storage.clone();

        let rent = tokio::task::spawn_blocking(
            move || -> Result<solana_sdk::rent::Rent, EmulatorBackendError> {
                let acc = storage
                    .get_account(&solana_sdk_ids::sysvar::rent::ID)
                    .map_err(EmulatorBackendError::from)?
                    .ok_or_else(|| {
                        EmulatorBackendError::Inproc("rent sysvar account missing".to_string())
                    })?;

                bincode::deserialize::<solana_sdk::rent::Rent>(&acc.data)
                    .map_err(|e| EmulatorBackendError::Inproc(format!("rent sysvar decode: {e}")))
            },
        )
        .await
        .map_err(|e| EmulatorBackendError::Inproc(format!("spawn_blocking join error: {e}")))??;

        Ok(rent.minimum_balance(data_len))
    }

    async fn version(&self) -> Result<String, EmulatorBackendError> {
        Ok(emulator::CARGO_PKG_VERSION.to_string())
    }
}

impl From<rome_evm::state::aux::Account> for RomeAccountLike {
    fn from(a: rome_evm::state::aux::Account) -> Self {
        Self {
            lamports: a.lamports,
            data: a.data,
            owner: a.owner,
            executable: a.executable,
            writable: a.writable,
            signer: a.signer,
        }
    }
}

impl From<emulator::Item> for ItemLike {
    fn from(i: emulator::Item) -> Self {
        Self {
            account: i.account.into(),
            address: i.address.map(|h| H160::from(h.0)),
        }
    }
}

impl From<rome_evm::ExitReason> for ExitReasonLike {
    fn from(r: rome_evm::ExitReason) -> Self {
        match r {
            rome_evm::ExitReason::StepLimitReached => ExitReasonLike::StepLimitReached,
            rome_evm::ExitReason::Succeed(x) => ExitReasonLike::Succeed(format!("{x:?}")),
            rome_evm::ExitReason::Error(x) => ExitReasonLike::Error(format!("{x:?}")),
            rome_evm::ExitReason::Revert(x) => ExitReasonLike::Revert(format!("{x:?}")),
            rome_evm::ExitReason::Fatal(x) => ExitReasonLike::Fatal(format!("{x:?}")),
        }
    }
}

impl From<emulator::api::Vm> for VmLike {
    fn from(v: emulator::api::Vm) -> Self {
        Self {
            exit_reason: v.exit_reason.into(),
            return_value: v.return_value,
            steps_executed: v.steps_executed,
            iteration_count: v.iteration_count,
            exec_iteration_count: v.exec_iteration_count,
        }
    }
}

impl From<emulator::Flow> for FlowLike {
    fn from(f: emulator::Flow) -> Self {
        match f {
            emulator::Flow::Atomic => FlowLike::Atomic,
            emulator::Flow::Iterative => FlowLike::Iterative,
            emulator::Flow::Unknown => FlowLike::Unknown,
        }
    }
}

impl From<Emulation> for EmulationLike {
    fn from(e: Emulation) -> Self {
        Self {
            accounts: e.accounts.into_iter().map(|(k, v)| (k, v.into())).collect(),
            original: e.original.into_iter().collect(),
            upgradeable_elf: e.upgradeable_elf.into_iter().collect(),
            storage: e
                .storage
                .into_iter()
                .map(|(h, slots)| {
                    (
                        H160::from(h.0),
                        slots
                            .into_iter()
                            .map(|(u, is_original)| (cast_u256_from_rome(u), is_original))
                            .collect(),
                    )
                })
                .collect(),
            vm: e.vm.map(Into::into),
            alloc: e.alloc as u64,
            dealloc: e.dealloc as u64,
            alloc_payed: e.alloc_payed as u64,
            dealloc_payed: e.dealloc_payed as u64,
            gas: e.gas,
            syscalls: e.syscalls,
            flow: e.flow.into(),
        }
    }
}

impl From<rome_evm::OwnerInfo> for RollupInfoLocal {
    fn from(o: rome_evm::OwnerInfo) -> Self {
        Self {
            chain: o.chain,
            mint: o.mint,
            slot: o.slot,
            single_state: o.single_state,
        }
    }
}
