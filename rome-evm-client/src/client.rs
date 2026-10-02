use {
    crate::{
        emulator_backend::EmulatorBackend,
        error::{ProgramResult, RomeEvmError},
        indexer::{BlockType, EthereumBlockStorage},
        price_manager::{
            PriceManager, PriorityFeeMgr,
        },
        tx::TxBuilder,
        util::{check_accounts_len, check_exit_reason, rlp_to_tx_typed,},
        Emulation, Payer, Resource, ResourceFactory,
    },
    ethers::{
        types::{
            Address, BlockId, BlockNumber, Bytes, FeeHistory, Log, NameOrAddress,
            Transaction as EthTransaction, TransactionReceipt, TransactionRequest, TxHash, H256,
            U256, U64,
        },
        utils::keccak256,
    },
    rome_evm::{state::pda::Pda, OwnerInfo},
    rome_solana::{solana_rpc_client::SolanaRpcClient, tower::SolanaTower},
    solana_sdk::{
        pubkey::Pubkey, instruction::Instruction,
    },
    std::sync::Arc,
};
#[cfg(feature = "emulator-inproc")]
use crate::{emulator_backend::InprocEmulator, AccountStorage};

const MAX_FEE_HISTORY_BLOCKS: u64 = 1000;

/// Client component interacting with the instance of Rome-EVM smart-contract on Solana blockchain
///
/// Interface of RomeEVMClient is designed to be closely compatible with standard Ethereum JSON RPC
/// and mostly repeats its functionality.
pub struct RomeEVMClient {
    ethereum_block_storage: Option<Arc<dyn EthereumBlockStorage>>,

    pub(crate) tx_builder: TxBuilder,

    pub(crate) solana: SolanaTower,

    genesis_timestamp: U256,
    /// Resource factory to get Solana payer, fee_recipient, holder index
    pub(crate) resource_factory: ResourceFactory,
    /// Fake resource factory to use for emulation without transaction execution
    resource_factory_fake: ResourceFactory,
    /// track the gas consumption for each transaction
    pub(crate) track_gas: bool,
    /// Emulator backend for the read-side `eth_*` calls (`get_balance`,
    /// `call`, `transaction_count`, `get_code`, `eth_get_storage_at`) —
    /// in-process (`InprocEmulator`) or over RPC (`RpcEmulator`). The
    /// `emulate`/`emulate_with_storage`/`get_rollups` static helpers are
    /// unmigrated and still call `emulator::*` directly.
    backend: Arc<dyn EmulatorBackend>,
}

impl RomeEVMClient {
    /// Constructor
    ///
    /// * `chain_id` - Chain ID of a Rollup
    /// * `program_id` - Address of a Rollup Solana smart-contract
    /// * `solana` - Solana RPC Client
    /// * `ethereum_block_storage` - Ethereum block storage
    /// * `payers` - Solana keypairs used to sign transactions to Rollup smart-contract
    /// * `gas_price_mul` - gas_price multiplier
    ///
    /// Returns tuple (<Client_instance, Run_future>)
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: u64,
        program_id: Pubkey,
        solana: SolanaTower,
        ethereum_block_storage: Option<Arc<dyn EthereumBlockStorage>>,
        payers: Vec<Payer>,
        gas_price_mul: f64,
        price_mgr: Option<Arc<dyn PriceManager>>,
        priority_mgr: Option<Arc<dyn PriorityFeeMgr>>
    ) -> ProgramResult<Self> {
        let tx_builder = TxBuilder::new(
            chain_id,
            program_id,
            solana.client(),
            gas_price_mul,
            price_mgr,
            priority_mgr,
        )?;
        let genesis_timestamp = U256::from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        );

        let resource_factory = ResourceFactory::from_payers(payers.clone());
        let resource_factory_fake = ResourceFactory::from_payers(payers);

        // Backend selection is runtime, not compile-time, so a binary compiled
        // with both features can flip between them per-deployment: set
        // EMULATOR_RPC_URL to route reads through the emulator RPC service;
        // leave it unset to keep the in-process backend.
        //
        // TODO(config): EMULATOR_RPC_URL is a stopgap — the endpoint isn't a
        // Client::new parameter or a registry-resolved value yet.
        // chain_id/solana_url come from this
        // constructor's own args, so only the endpoint needs an out-of-band
        // source.
        let backend: Arc<dyn EmulatorBackend> = build_backend(
            chain_id,
            &tx_builder,
            &solana,
        )?;

        Ok(Self {
            ethereum_block_storage,
            tx_builder,
            solana,
            genesis_timestamp,
            resource_factory,
            resource_factory_fake,
            track_gas: false,
            backend,
        })
    }

    pub fn with_priority_mgr(mut self, mgr: Option<Arc<dyn PriorityFeeMgr>>) -> Self {
        self.tx_builder = self.tx_builder.clone().with_priority_mgr(mgr);
        self
    }

    /// checking compatibility with the rome-evm program and the emulator
    #[allow(clippy::too_many_arguments)]
    pub async fn new_checked_version(
        chain_id: u64,
        program_id: Pubkey,
        solana: SolanaTower,
        ethereum_block_storage: Option<Arc<dyn EthereumBlockStorage>>,
        payers: Vec<Payer>,
        gas_price_mul: f64,
        price_mgr: Option<Arc<dyn PriceManager>>,
        priority_mgr: Option<Arc<dyn PriorityFeeMgr>>,
    ) -> ProgramResult<Self> {
        if let Err(e) = RomeEVMClient::is_compatible(&program_id, solana.client()).await {
            println!("check version error: {}", e.to_string())
        }

        RomeEVMClient::new(
            chain_id,
            program_id,
            solana,
            ethereum_block_storage.clone(),
            payers,
            gas_price_mul,
            price_mgr,
            priority_mgr,
        )
    }
    /// the gas consumption tracking is enabled
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_track_gas(
        chain_id: u64,
        program_id: Pubkey,
        tower: SolanaTower,
        pg_storage: Option<Arc<dyn EthereumBlockStorage>>,
        payers: Vec<Payer>,
        gas_price_mul: f64,
        track_gas: bool,
        price_mgr: Option<Arc<dyn PriceManager>>,
        priority_mgr: Option<Arc<dyn PriorityFeeMgr>>,
    ) -> ProgramResult<Self> {
        let mut cli = Self::new_checked_version(
            chain_id,
            program_id,
            tower,
            pg_storage,
            payers,
            gas_price_mul,
            price_mgr,
            priority_mgr,
        )
        .await?;

        if track_gas {
            cli.enable_track_gas();
        }

        Ok(cli)
    }

    pub fn enable_track_gas(&mut self) {
        self.track_gas = true;
    }

    /// Emulates a full workflow of transaction build using fake resources
    ///
    /// * `rlp` - signed rlp bytes for the transaction to be emulated
    ///
    /// TODO(emulator-rpc): `TxBuilder::build_tx` constructs `AtomicTx`/
    /// `IterativeTx`, which drive `emulator::emulate` + Mollusk directly and
    /// are gated `emulator-inproc`-only (see `tx/atomic.rs`, `tx/iterative.rs`).
    /// Porting the whole tx-build call graph onto `EmulatorBackend` is a
    /// follow-up chunk.
    #[cfg(feature = "emulator-inproc")]
    pub async fn try_build_tx(&self, rlp: Bytes) -> ProgramResult<()> {
        let hash: TxHash = keccak256(rlp.as_ref()).into();
        let tx_typed = rlp_to_tx_typed(&rlp, false)?;
        let resource = Arc::new(self.resource_factory_fake.get().await?);
        let _ = self.tx_builder.build_tx(rlp, hash, resource, None, &tx_typed).await?;
        Ok(())
    }

    /// Returns balance of requested account on current block
    ///
    /// * `address` - address on an account
    pub async fn get_balance(&self, address: Address) -> ProgramResult<U256> {
        let value = self
            .backend
            .eth_get_balance(*self.program_id(), address, self.tx_builder.chain_id)
            .await?;

        Ok(value)
    }

    /// Returns Chain ID of the Rollup
    pub fn chain_id(&self) -> u64 {
        self.tx_builder.chain_id
    }

    /// Returns latest block number
    pub async fn block_number(&self) -> ProgramResult<U64> {
        if let Some(block_number) = self
            .ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .latest_block()
            .await?
        {
            Ok(block_number)
        } else {
            Ok(U64::zero())
        }
    }

    /// Returns current gas price
    pub async fn gas_price(&self) -> ProgramResult<U256> {
        self.tx_builder.gas_price().await
    }

    /// Executes given transaction request on a current block
    ///
    /// * `call` - Transaction request object
    ///
    /// Returns result of execution
    pub async fn call(&self, call: &TransactionRequest) -> ProgramResult<Bytes> {
        self.call_blocking(call).await
    }

    /// `eth_call` emulation, routed through the `EmulatorBackend`. Was a
    /// synchronous fn (for running on a dedicated blocking pool off the
    /// async workers); now async since the backend call is. Callers that
    /// previously invoked this from a blocking-pool closure need `.await`
    /// (there is one known external call site).
    pub async fn call_blocking(&self, call: &TransactionRequest) -> ProgramResult<Bytes> {
        let signer = self.resource_factory_fake.read_signer()?;

        let from = call.from.unwrap_or_default();
        let to = match call.to.clone() {
            Some(NameOrAddress::Address(addr)) => addr,
            _ => Address::default(),
        };
        let data = call.data.clone().unwrap_or_default().to_vec();
        let value = call.value.unwrap_or_default();
        let gas_limit = call.gas.map(|g| g.as_u64()).unwrap_or_default();

        let ret = self
            .backend
            .eth_call(
                *self.program_id(),
                signer,
                from,
                to,
                data,
                value,
                gas_limit,
                self.tx_builder.chain_id,
                vec![],
            )
            .await?;

        Ok(ret.into())
    }

    /// Returns transaction count (nonce) of a requested account in the latest block
    ///
    /// * `address` - address of account
    pub async fn transaction_count(&self, address: Address) -> ProgramResult<U64> {
        let value = self
            .backend
            .eth_get_tx_count(*self.program_id(), address, self.tx_builder.chain_id)
            .await?;

        Ok(value.into())
    }

    /// Estimate gas amount for a given transaction
    ///
    /// * `call` - transaction request to estimate gas
    ///
    /// TODO(emulator-rpc): `TxBuilder::estimate_gas` is gated `emulator-inproc`-only
    /// (see `tx/estimate_call.rs`) for the same reason as `try_build_tx` above.
    #[cfg(feature = "emulator-inproc")]
    pub async fn estimate_gas(&self, call_: &TransactionRequest) -> ProgramResult<U256> {
        let mut call = call_.clone();
        let _ = call.from.ok_or(RomeEvmError::InvalidRequest)?;

        if let Some(chain) = call.chain_id {
            if chain.as_u64() != self.chain_id() {
                return Err(RomeEvmError::UnknownChainId(chain.as_u64(), self.chain_id()));
            }
        } else {
            call.chain_id = Some(self.chain_id().into())
        }

        let gas = self.tx_builder.estimate_gas(&call).await?;

        Ok(gas.into())
    }

    async fn get_block_number(&self, block_number: BlockId) -> ProgramResult<Option<U64>> {
        match block_number {
            BlockId::Number(number) => match number {
                BlockNumber::Latest => {
                    if let Some(latest) = self
                        .ethereum_block_storage
                        .as_ref()
                        .expect("ethereum_block_storage expected")
                        .latest_block()
                        .await?
                    {
                        Ok(Some(latest))
                    } else {
                        Ok(Some(U64::zero()))
                    }
                }
                BlockNumber::Number(number) => Ok(Some(number)),
                other => Err(RomeEvmError::Custom(format!(
                    "Block tag {:?} not supported",
                    other
                ))),
            },
            BlockId::Hash(hash) => {
                self.ethereum_block_storage
                    .as_ref()
                    .expect("ethereum_block_storage expected")
                    .get_block_number(&hash)
                    .await
            }
        }
    }

    /// Returns a collection of historical gas information for a specified number of blocks
    ///
    /// * `count` - Number of blocks to retrieve fee history for.
    /// * `block_number` - Starting block number for fee history retrieval.
    /// * `reward_percentiles` - Percentiles (0 to 100) for fee distribution.
    pub async fn fee_history(
        &self,
        count: u64,
        block_number: BlockId,
        reward_percentiles: Vec<f64>,
    ) -> ProgramResult<FeeHistory> {
        let count = count.min(MAX_FEE_HISTORY_BLOCKS);
        if let Some(block_number) = self.get_block_number(block_number).await? {
            let gas_price = self.gas_price().await?;
            Ok(build_fee_history(count, block_number.as_u64(), gas_price, &reward_percentiles))
        } else {
            Err(RomeEvmError::Custom("Indexer is not started".to_string()))
        }
    }

    /// Returns bytecode of a requested smart-contract in the latest block
    ///
    /// * `address` - Address of a smart-contract
    pub async fn get_code(&self, address: Address) -> ProgramResult<Bytes> {
        let value = self
            .backend
            .eth_get_code(*self.program_id(), address, self.tx_builder.chain_id)
            .await?;

        Ok(value.into())
    }

    /// Returns requested block of a Rollup smart-contract.
    ///
    /// * `block_id`- identifier of a block given by block number/eth-commitment-level/block-hash
    /// * `full_transactions` - whether to return transaction list in a block as a full form
    ///                         (list of transaction request structures) or only list of
    ///                         transaction hashes
    ///
    /// Returns Eth-compatible representation of Rollup block
    pub async fn get_block(
        &self,
        block_id: BlockId,
        full_transactions: bool,
    ) -> ProgramResult<Option<BlockType>> {
        if let Some(block_number) = self.get_block_number(block_id).await? {
            if block_number == U64::zero() {
                Ok(Some(BlockType::genesis(
                    self.genesis_timestamp,
                    full_transactions,
                )))
            } else {
                self.ethereum_block_storage
                    .as_ref()
                    .expect("ethereum_block_storage expected")
                    .get_block_by_number(block_number, full_transactions)
                    .await
            }
        } else {
            Ok(None)
        }
    }

    /// Runs emulation of a given rome-evm instruction
    ///
    /// * `data` - Instruction data
    ///
    /// Returns result of emulation
    ///
    /// NOT migrated onto `EmulatorBackend`: this is a
    /// `&self`-free associated fn called from ~11 `tx::*` builder sites in
    /// this crate plus `rome-sdk/src/rome.rs` (a different crate). The
    /// backend trait returns `EmulationLike`, not `rome_evm::Emulation` —
    /// reconstructing the latter from the former would fabricate the inner
    /// `ExitReason`/`SucceedReason`/`ExitError` payloads (only their Debug
    /// strings survive the trait boundary), so propagating `EmulationLike`
    /// to every caller is the only non-lossy option, and that cascades
    /// outside `rome-evm-client/src/`. Deferred to a follow-up.
    ///
    /// TODO(emulator-rpc): gated inproc-only per the analysis above — every
    /// caller (`tx::atomic`, `tx::atomic_call`, ...)
    /// is itself gated `emulator-inproc`-only.
    #[cfg(feature = "emulator-inproc")]
    pub fn emulate(
        program_id: &Pubkey,
        data: &[u8],
        payer: &Pubkey,
        rpc_client: Arc<dyn SolanaRpcClient>,
        ed25519_ix: Option<Instruction>,
    ) -> ProgramResult<Emulation> {
        Self::emulate_with_storage(
            program_id,
            &data,
            payer,
            rpc_client.get_account_storage(),
            ed25519_ix,
        )
    }
    #[cfg(feature = "emulator-inproc")]
    pub fn emulate_with_storage(
        program_id: &Pubkey,
        data: &[u8],
        payer: &Pubkey,
        acc_storage: Arc<dyn AccountStorage>,
        ed25519_ix: Option<Instruction>,
    ) -> ProgramResult<Emulation> {
        let report = emulator::emulate(
            program_id,
            &data,
            payer,
            acc_storage,
            ed25519_ix
        )?;
        check_exit_reason(&report)?;
        check_accounts_len(&report)?;

        Ok(report)
    }

    /// Get the solana tower
    pub fn solana(&self) -> &SolanaTower {
        &self.solana
    }

    /// Get [AsyncAtomicRpcClient]
    pub fn rpc_client(&self) -> Arc<dyn SolanaRpcClient> {
        self.solana.client()
    }

    /// Get [SyncAtomicRpcClient]
    ///
    /// TODO(emulator-rpc): `AccountStorage` has no `emulator-rpc` counterpart
    /// (see the `crate::AccountStorage` alias doc in `lib.rs`) — this accessor
    /// stays inproc-only until callers move to `Vec<(Pubkey, Account)>`
    /// overrides.
    #[cfg(feature = "emulator-inproc")]
    pub fn account_storage(&self) -> Arc<dyn AccountStorage> {
        self.tx_builder.rpc_client.get_account_storage()
    }

    /// Get program id
    pub fn program_id(&self) -> &Pubkey {
        self.tx_builder.program_id()
    }

    /// Get reference to TxBuilder
    pub fn tx_builder(&self) -> &TxBuilder {
        &self.tx_builder
    }

    /// Retrieves the value stored at a specific storage slot for a given address.
    ///
    /// * `address` - The Ethereum address to retrieve the storage value from.
    /// * `slot` - The storage slot index to retrieve the value from.
    ///
    /// The corresponding storage value.
    pub async fn eth_get_storage_at(&self, address: Address, slot: U256) -> ProgramResult<U256> {
        let value = self
            .backend
            .eth_get_storage_at(*self.program_id(), address, slot, self.chain_id())
            .await?;

        Ok(value)
    }

    /// NOT migrated onto `EmulatorBackend`: same `&self`-free,
    /// wide-fan-out shape as `emulate` above (called from `tx::gas_price`,
    /// both `price_manager::*` implementations, all in this crate — the
    /// `RollupInfoLocal -> OwnerInfo` conversion itself is lossless, but
    /// there's no `Client` instance / `self.backend` available at these call
    /// sites to route through). Deferred to a follow-up chunk alongside
    /// `emulate`.
    #[cfg(feature = "emulator-inproc")]
    pub fn get_rollups(
        program_id: &Pubkey,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<Vec<OwnerInfo>> {
        let rollups = emulator::get_rollups(program_id, rpc_client.get_account_storage())?;

        Ok(rollups)
    }
    #[cfg(feature = "emulator-inproc")]
    pub fn get_rollup_info(
        program_id: &Pubkey,
        rpc_client: Arc<dyn SolanaRpcClient>,
        chain_id: u64,
    ) -> ProgramResult<OwnerInfo> {
        let rollups = Self::get_rollups(program_id, rpc_client)?;
        let rollup = rollups
            .iter()
            .filter(|x| x.chain == chain_id)
            .next()
            .ok_or(RomeEvmError::RollupNotRegistered(chain_id))?
            .clone();

        Ok(rollup)
    }

    pub async fn get_transaction_receipt(
        &self,
        tx_hash: &TxHash,
    ) -> ProgramResult<Option<TransactionReceipt>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_transaction_receipt(tx_hash)
            .await
    }

    pub async fn get_transaction(&self, tx_hash: &TxHash) -> ProgramResult<Option<EthTransaction>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_transaction(tx_hash)
            .await
    }

    /// Solana signatures that executed a given EVM tx. Backed by
    /// Hercules's `evm_tx_sol_tx` mapping. Returns sigs ordered by slot
    /// (iterative EVM txs span multiple Solana txs); empty Vec means
    /// the tx hasn't been indexed yet — callers should treat that as
    /// "retry in a moment" rather than a terminal failure.
    pub async fn get_sol_sigs_for_evm_tx(
        &self,
        tx_hash: &TxHash,
    ) -> ProgramResult<Vec<String>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_sol_sigs_for_evm_tx(tx_hash)
            .await
    }

    pub async fn get_logs(
        &self,
        from_block: U64,
        to_block: U64,
        addresses: &[Address],
        topics: &[Option<Vec<H256>>],
    ) -> ProgramResult<Vec<Log>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_logs(from_block, to_block, addresses, topics)
            .await
    }

    /// Resolves a `BlockId` to a concrete block number, or `None` if it does not exist.
    pub async fn resolve_block_number(&self, block_id: BlockId) -> ProgramResult<Option<U64>> {
        self.get_block_number(block_id).await
    }

    pub async fn get_block_tx_count_by_number(
        &self,
        number: U64,
    ) -> ProgramResult<Option<U64>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_block_tx_count_by_number(number)
            .await
    }

    pub async fn get_block_tx_count_by_hash(
        &self,
        hash: &H256,
    ) -> ProgramResult<Option<U64>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_block_tx_count_by_hash(hash)
            .await
    }

    pub async fn get_tx_by_block_number_and_index(
        &self,
        number: U64,
        index: U64,
    ) -> ProgramResult<Option<EthTransaction>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_tx_by_block_number_and_index(number, index)
            .await
    }

    pub async fn get_tx_by_block_hash_and_index(
        &self,
        hash: &H256,
        index: U64,
    ) -> ProgramResult<Option<EthTransaction>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_tx_by_block_hash_and_index(hash, index)
            .await
    }

    pub async fn get_block_receipts(
        &self,
        number: U64,
    ) -> ProgramResult<Option<Vec<TransactionReceipt>>> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_block_receipts(number)
            .await
    }

    /// Returns the number of transactions sent from `address` in all blocks up to and including `block`.
    pub async fn transaction_count_at_block(
        &self,
        address: Address,
        block: U64,
    ) -> ProgramResult<U64> {
        self.ethereum_block_storage
            .as_ref()
            .expect("ethereum_block_storage expected")
            .get_tx_count_at_block(&address, block)
            .await
    }

    pub fn tx_holder_key(&self, base: &Pubkey, index: u64) -> Pubkey {
        let pda = Pda::new_(self.program_id(), self.chain_id());
        let (key, _) = pda.tx_holder_key(base, index);

        key
    }

    pub fn state_holder_key(&self, base: &Pubkey, index: u64) -> Pubkey {
        let pda = Pda::new_(self.program_id(), self.chain_id());
        let (key, _) = pda.state_holder_key(base, index);

        key
    }

    pub fn sol_wallet(&self) -> Pubkey {
        let pda = Pda::new_(self.program_id(), self.chain_id());
        let (key, _) = pda.sol_wallet();

        key
    }

    pub fn treasure_wallet(&self, index: u64) -> Pubkey {
        let pda = Pda::new_(self.program_id(), self.chain_id());
        let (key, _) = pda.treasure_wallet(index);

        key
    }

    pub fn fee_recipients(&self) -> ProgramResult<Vec<Address>> {
        self.resource_factory.fee_recipients()
    }

    pub fn get_resources(&self) -> ProgramResult<Vec<(Pubkey, Vec<Address>)>> {
        self.resource_factory.get_resources()
    }

    pub async fn lock_resource(&self) -> ProgramResult<Arc<Resource>> {
        Ok(Arc::new(self.resource_factory.get().await?))
    }
}

// EMULATOR_RPC_URL set + `emulator-rpc` compiled → RpcEmulator.
// Otherwise → InprocEmulator. Neither-feature-enabled is caught by the
// compile_error! in lib.rs, so at least one branch always resolves.
#[allow(unused_variables)]
fn build_backend(
    chain_id: u64,
    tx_builder: &TxBuilder,
    solana: &SolanaTower,
) -> ProgramResult<Arc<dyn EmulatorBackend>> {
    #[cfg(feature = "emulator-rpc")]
    if let Ok(endpoint) = std::env::var("EMULATOR_RPC_URL") {
        let solana_url = solana.client().url();
        return Ok(Arc::new(crate::emulator_backend::RpcEmulator::new(
            endpoint,
            *tx_builder.program_id(),
            chain_id,
            solana_url,
        )?));
    }

    #[cfg(feature = "emulator-inproc")]
    return Ok(Arc::new(InprocEmulator::new(
        tx_builder.rpc_client.get_account_storage(),
    )));

    #[cfg(not(feature = "emulator-inproc"))]
    Err(RomeEvmError::Custom(
        "EMULATOR_RPC_URL required (built without emulator-inproc fallback)".to_string(),
    ))
}

/// Shapes the `eth_feeHistory` answer. Rome has no base-fee auction and no
/// priority fee: every block's base fee is the current gas price, so
/// EIP-1559 clients (hardhat, cast, viem) that derive `maxFeePerGas` from the
/// last base-fee entry land at or above the price the proxy enforces.
fn build_fee_history(
    count: u64,
    latest_block: u64,
    gas_price: U256,
    reward_percentiles: &[f64],
) -> FeeHistory {
    let count = count as usize;
    FeeHistory {
        // `count` requested blocks plus the next block (EIP-1559 shape).
        base_fee_per_gas: vec![gas_price; count + 1],
        gas_used_ratio: vec![0.5; count],
        oldest_block: U256::from(latest_block.saturating_sub(count as u64)),
        reward: vec![vec![U256::zero(); reward_percentiles.len()]; count],
    }
}

#[cfg(test)]
mod fee_history_tests {
    use super::*;

    /// A hardhat/viem/cast client reads the LAST base-fee entry and the reward
    /// percentiles to build maxFeePerGas. With the 1000-wei stub they sent
    /// ~1265 wei against a ~10.4 gwei floor and were refused at submit.
    #[test]
    fn base_fee_is_the_real_gas_price_and_reward_is_zero() {
        let price = U256::from(10_403_793_960u64);
        let fh = build_fee_history(3, 500, price, &[50.0, 90.0]);

        assert_eq!(fh.oldest_block, U256::from(497));
        assert_eq!(
            fh.base_fee_per_gas.len(),
            4,
            "count blocks plus the next block, per EIP-1559"
        );
        assert!(
            fh.base_fee_per_gas.iter().all(|b| *b == price),
            "every base fee must be the real gas price"
        );
        assert_eq!(fh.gas_used_ratio.len(), 3);
        assert_eq!(fh.reward.len(), 3);
        assert!(
            fh.reward
                .iter()
                .all(|r| r.len() == 2 && r.iter().all(|x| x.is_zero())),
            "no priority fee on Rome: every percentile reward is zero"
        );
    }

    #[test]
    fn count_is_honoured_at_the_edges() {
        let price = U256::from(7u64);
        let one = build_fee_history(1, 10, price, &[]);
        assert_eq!(one.base_fee_per_gas.len(), 2);
        assert_eq!(one.reward, vec![Vec::<U256>::new()]);
        let deep = build_fee_history(50, 10, price, &[25.0]);
        assert_eq!(
            deep.oldest_block,
            U256::zero(),
            "saturates instead of underflowing"
        );
    }
}
