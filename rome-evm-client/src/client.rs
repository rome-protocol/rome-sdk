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
use crate::{emulator_backend::InprocEmulator, read_watch::ReadWatch, AccountStorage};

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
    /// Serve the `safe` and `finalized` block tags (`finalized_safe_tags`; off by default).
    finalized_safe_tags: bool,
    /// `solana_v1_sender_bound_id` (off by default): which EVM tx id the Solana-wallet sends
    /// and composes return. See `client_state_advance::SenderBoundId`.
    pub(crate) sender_bound_id: crate::client_state_advance::SenderBoundId,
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
            finalized_safe_tags: false,
            sender_bound_id: Default::default(),
        })
    }

    /// The storage reads and the indexer's progress come from, when the client has one.
    pub(crate) fn ethereum_block_storage(&self) -> Option<&Arc<dyn EthereumBlockStorage>> {
        self.ethereum_block_storage.as_ref()
    }

    pub fn with_priority_mgr(mut self, mgr: Option<Arc<dyn PriorityFeeMgr>>) -> Self {
        self.tx_builder = self.tx_builder.clone().with_priority_mgr(mgr);
        self
    }

    /// Measure CU and heap with a log collector that has no byte limit, so the closing `Heap`
    /// line is never dropped (`measure_unlimited_log`; off by default).
    pub fn with_measure_unlimited_log(mut self, on: bool) -> Self {
        self.tx_builder = self.tx_builder.clone().with_measure_unlimited_log(on);
        self
    }

    /// Iterative plans also consolidate legs above the heap headroom line
    /// (`iterative_consolidate_high_heap`; off by default).
    pub fn with_iterative_consolidate_high_heap(mut self, on: bool) -> Self {
        self.tx_builder = self.tx_builder.clone().with_iterative_consolidate_high_heap(on);
        self
    }

    /// Return the sender-bound EVM tx id for Solana-wallet txs (`solana_v1_sender_bound_id`,
    /// with the slot `solana_v1_sender_bound_id_slot` of the chain's indexer; off by default).
    /// It takes effect only with `on` AND `slot` set AND the latest indexed slot at or past it:
    /// before that the indexer still stores the old id, and the client returns the old id
    /// too. Off, or no slot, every send and compose returns `keccak256(0x02 || body)` exactly
    /// as before.
    pub fn with_solana_v1_sender_bound_id(mut self, on: bool, slot: Option<u64>) -> Self {
        self.sender_bound_id = crate::client_state_advance::SenderBoundId::new(on, slot);
        self
    }

    /// Serve the `safe` and `finalized` block tags (`finalized_safe_tags`; off by default).
    /// `safe` is the block `latest` returns; `finalized` is the newest block whose Solana
    /// slot is finalized, never above `latest`. Off, both tags are refused as before.
    pub fn with_finalized_safe_tags(mut self, on: bool) -> Self {
        self.finalized_safe_tags = on;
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
            BlockId::Number(number) => {
                let storage = self.ethereum_block_storage.as_deref();
                resolve_block_tag(storage, number, self.finalized_safe_tags).await
            }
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
        // A precompile turns a failed read into a revert: the reads tell a node
        // failure apart.
        let watch = ReadWatch::new(acc_storage);
        let storage: Arc<dyn AccountStorage> = watch.clone();
        let report = emulator::emulate(program_id, &data, payer, storage, ed25519_ix)
            .map_err(RomeEvmError::from)
            .and_then(|report| {
                check_exit_reason(&report)?;
                check_accounts_len(&report)?;
                Ok(report)
            });

        report.map_err(|e| e.after_reads(watch.unanswered()))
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

/// The one place a block tag becomes a block number. `safe` and `finalized` are served only
/// when `finalized_safe_tags` is on; otherwise they, `earliest` and `pending` are refused.
pub(crate) async fn resolve_block_tag(
    storage: Option<&dyn EthereumBlockStorage>,
    tag: BlockNumber,
    finalized_safe_tags: bool,
) -> ProgramResult<Option<U64>> {
    let storage = || storage.expect("ethereum_block_storage expected");
    match tag {
        BlockNumber::Number(number) => Ok(Some(number)),
        BlockNumber::Latest => Ok(Some(storage().latest_block().await?.unwrap_or_default())),
        BlockNumber::Safe if finalized_safe_tags => {
            Ok(Some(storage().latest_block().await?.unwrap_or_default()))
        }
        BlockNumber::Finalized if finalized_safe_tags => {
            let latest = storage().latest_block().await?.unwrap_or_default();
            let finalized = storage().finalized_block().await?.unwrap_or_default();
            Ok(Some(finalized.min(latest)))
        }
        other => Err(RomeEvmError::Custom(format!(
            "Block tag {:?} not supported",
            other
        ))),
    }
}

#[cfg(test)]
mod block_tag_tests {
    use {super::*, crate::indexer::inmemory::EthereumBlockStorage as Inmemory};

    async fn resolve(tag: BlockNumber, on: bool) -> ProgramResult<Option<U64>> {
        resolve_block_tag(Some(&Inmemory), tag, on).await
    }

    /// Setting off: every answer and error text is what it was before the setting existed.
    #[tokio::test]
    async fn off_refuses_safe_and_finalized_with_todays_text() {
        for (tag, name) in [(BlockNumber::Safe, "Safe"), (BlockNumber::Finalized, "Finalized")] {
            let err = resolve(tag, false).await.unwrap_err();
            assert_eq!(err.to_string(), RomeEvmError::Custom(format!("Block tag {name} not supported")).to_string());
        }
        assert!(resolve(BlockNumber::Earliest, false).await.is_err());
        assert!(resolve(BlockNumber::Pending, false).await.is_err());
        assert_eq!(resolve(BlockNumber::Number(U64::from(7u64)), false).await.unwrap(), Some(U64::from(7u64)));
    }

    /// On, an empty indexer answers block 0 for `latest`, `safe` and `finalized`;
    /// `earliest` and `pending` stay refused; a number is passed through.
    #[tokio::test]
    async fn on_serves_safe_and_finalized_and_keeps_the_rest() {
        let latest = resolve(BlockNumber::Latest, true).await.unwrap();
        assert_eq!(resolve(BlockNumber::Safe, true).await.unwrap(), latest);
        let finalized = resolve(BlockNumber::Finalized, true).await.unwrap().unwrap();
        assert!(finalized <= latest.unwrap());
        assert!(resolve(BlockNumber::Earliest, true).await.is_err());
        assert!(resolve(BlockNumber::Pending, true).await.is_err());
        assert_eq!(resolve(BlockNumber::Number(U64::from(7u64)), true).await.unwrap(), Some(U64::from(7u64)));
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

/// The id a Solana-wallet send or compose returns, through a real `RomeEVMClient`: the signing
/// hash with the setting off, the slot unset or the slot not reached, the sender-bound id once
/// the storage's latest produced slot is at or past the slot. `send_transaction_ed25519`,
/// `compose_external_v1` and `compose_external_atomic_v1_with_id` all take their id from
/// `RomeEVMClient::external_v1_tx_id`, which these tests drive. The crate has no harness that
/// runs a whole compose or send (they emulate against a Rome program on a Solana RPC), so the
/// last test pins that the three call sites use that one function.
#[cfg(test)]
mod sender_bound_id_client_tests {
    use {
        super::*,
        crate::indexer::{
            BlockParseResult, BlockType, ProducedBlocks, ProducerParams, ReproduceParams,
        },
        async_trait::async_trait,
        ethers::types::{Log, Transaction},
        rome_solana::indexers::clock::SolanaClock,
        solana_client::nonblocking::rpc_client::RpcClient as AsyncRpcClient,
        solana_sdk::{clock::Slot, hash::Hash},
        std::{
            collections::{BTreeMap, HashMap, HashSet},
            sync::atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        tokio::sync::RwLock,
    };

    /// A storage that only knows the latest produced slot, and counts how often it is asked.
    struct SlotStorage {
        max_slot: Option<u64>,
        asked: AtomicUsize,
    }

    impl SlotStorage {
        fn new(max_slot: Option<u64>) -> Arc<Self> {
            Arc::new(Self {
                max_slot,
                asked: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl EthereumBlockStorage for SlotStorage {
        async fn get_max_slot_produced(&self) -> ProgramResult<Option<Slot>> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            Ok(self.max_slot)
        }
        async fn get_pending_blocks(&self) -> ProgramResult<Option<ProducerParams>> {
            Ok(None)
        }
        async fn reproduce_blocks(&self, _: Slot, _: Slot, _: U64) -> ProgramResult<Option<ReproduceParams>> {
            Ok(None)
        }
        async fn register_parse_results(&self, _: BTreeMap<Slot, BlockParseResult>) -> ProgramResult<()> {
            Ok(())
        }
        async fn latest_block(&self) -> ProgramResult<Option<U64>> {
            Ok(None)
        }
        async fn finalized_block(&self) -> ProgramResult<Option<U64>> {
            Ok(None)
        }
        async fn get_block_number(&self, _: &H256) -> ProgramResult<Option<U64>> {
            Ok(None)
        }
        async fn get_block_by_number(&self, _: U64, _: bool) -> ProgramResult<Option<BlockType>> {
            Ok(None)
        }
        async fn blocks_produced(&self, _: &ProducerParams, _: ProducedBlocks) -> ProgramResult<()> {
            Ok(())
        }
        async fn retain_from_slot(&self, _: Slot) -> ProgramResult<()> {
            Ok(())
        }
        async fn get_transaction_receipt(&self, _: &H256) -> ProgramResult<Option<TransactionReceipt>> {
            Ok(None)
        }
        async fn get_transaction(&self, _: &H256) -> ProgramResult<Option<Transaction>> {
            Ok(None)
        }
        async fn get_sol_sigs_for_evm_tx(&self, _: &H256) -> ProgramResult<Vec<String>> {
            Ok(vec![])
        }
        async fn get_slot_for_eth_block(&self, _: U64) -> ProgramResult<Option<Slot>> {
            Ok(None)
        }
        async fn clean_from_slot(&self, _: Slot) -> ProgramResult<()> {
            Ok(())
        }
        async fn get_logs(&self, _: U64, _: U64, _: &[Address], _: &[Option<Vec<H256>>]) -> ProgramResult<Vec<Log>> {
            Ok(vec![])
        }
        async fn get_block_tx_count_by_number(&self, _: U64) -> ProgramResult<Option<U64>> {
            Ok(None)
        }
        async fn get_block_tx_count_by_hash(&self, _: &H256) -> ProgramResult<Option<U64>> {
            Ok(None)
        }
        async fn get_tx_by_block_number_and_index(&self, _: U64, _: U64) -> ProgramResult<Option<Transaction>> {
            Ok(None)
        }
        async fn get_tx_by_block_hash_and_index(&self, _: &H256, _: U64) -> ProgramResult<Option<Transaction>> {
            Ok(None)
        }
        async fn get_block_receipts(&self, _: U64) -> ProgramResult<Option<Vec<TransactionReceipt>>> {
            Ok(None)
        }
        async fn get_tx_count_at_block(&self, _: &Address, _: U64) -> ProgramResult<U64> {
            Ok(U64::zero())
        }
    }

    /// A client over a mock Solana RPC and the given storage; nothing is sent or emulated.
    fn client(storage: Option<Arc<SlotStorage>>) -> RomeEVMClient {
        let rpc: Arc<dyn SolanaRpcClient> = Arc::new(AsyncRpcClient::new_mock("succeeds".to_string()));
        let program_id = Pubkey::new_unique();
        let tx_builder = TxBuilder {
            chain_id: 1001,
            program_id,
            rpc_client: rpc.clone(),
            token: Arc::new(RwLock::new(None)),
            gas_price_mul: 1.0,
            price_mgr: None,
            priority_mgr: None,
            rome_wallets: HashSet::new(),
            store: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            consolidate_high_heap: false,
            measure_unlimited_log: false,
        };
        let clock = SolanaClock {
            slot: Arc::new(AtomicU64::new(0)),
            blockhash: Arc::new(RwLock::new(Hash::default())),
        };
        let solana = SolanaTower::new(rpc.clone(), clock);
        let backend = build_backend(1001, &tx_builder, &solana).expect("backend");
        RomeEVMClient {
            ethereum_block_storage: storage.map(|s| s as Arc<dyn EthereumBlockStorage>),
            tx_builder,
            solana,
            genesis_timestamp: U256::zero(),
            resource_factory: ResourceFactory::from_payers(vec![]),
            resource_factory_fake: ResourceFactory::from_payers(vec![]),
            track_gas: false,
            backend,
            finalized_safe_tags: false,
            sender_bound_id: Default::default(),
        }
    }

    fn vector() -> (TxHash, Pubkey) {
        (TxHash::from([0x11; 32]), Pubkey::new_from_array([0x22; 32]))
    }

    fn bound() -> TxHash {
        let (hash, wallet) = vector();
        crate::indexer::parsers::unsigned_tx::solana_v1_tx_id(&hash, &wallet)
    }

    async fn id(client: &RomeEVMClient) -> TxHash {
        let (hash, wallet) = vector();
        client.external_v1_tx_id(hash, &wallet).await
    }

    /// Off by default, and with the setting off or the slot unset the storage is never asked.
    #[tokio::test]
    async fn off_or_no_slot_returns_the_signing_hash_and_asks_nothing() {
        let (hash, _) = vector();
        let storage = SlotStorage::new(Some(1_000_000));
        assert_eq!(id(&client(Some(storage.clone()))).await, hash, "default");
        assert_eq!(
            id(&client(Some(storage.clone())).with_solana_v1_sender_bound_id(false, Some(100))).await,
            hash,
            "off, slot set"
        );
        assert_eq!(
            id(&client(Some(storage.clone())).with_solana_v1_sender_bound_id(true, None)).await,
            hash,
            "on, N not set"
        );
        assert_eq!(storage.asked.load(Ordering::Relaxed), 0);
    }

    /// On with N set: the signing hash until the latest produced slot reaches N (nothing
    /// produced, one short), the bound id at N and above.
    #[tokio::test]
    async fn on_returns_the_bound_id_only_once_n_is_reached() {
        let (hash, _) = vector();
        for (latest, expected) in [
            (None, hash),
            (Some(99), hash),
            (Some(100), bound()),
            (Some(5_000), bound()),
        ] {
            let c = client(Some(SlotStorage::new(latest))).with_solana_v1_sender_bound_id(true, Some(100));
            assert_eq!(id(&c).await, expected, "latest produced slot {latest:?}");
        }
        assert_ne!(bound(), hash);
    }

    /// A client without a storage cannot tell whether N is reached: the signing hash.
    #[tokio::test]
    async fn on_without_a_storage_returns_the_signing_hash() {
        let (hash, _) = vector();
        let c = client(None).with_solana_v1_sender_bound_id(true, Some(100));
        assert_eq!(id(&c).await, hash);
    }

    /// The signing hash is what the wallet signs; the bound id includes the wallet.
    #[tokio::test]
    async fn two_wallets_with_one_body_get_two_ids_once_on() {
        let (hash, wallet_a) = vector();
        let wallet_b = Pubkey::new_from_array([0x33; 32]);
        let c = client(Some(SlotStorage::new(Some(100)))).with_solana_v1_sender_bound_id(true, Some(100));
        let (a, b) = (c.external_v1_tx_id(hash, &wallet_a).await, c.external_v1_tx_id(hash, &wallet_b).await);
        assert_ne!(a, b);
        assert_ne!(a, hash);
        assert_ne!(b, hash);
    }

    /// Wiring guard: a whole compose or send needs a Rome program and a Solana RPC to emulate
    /// against, which this crate has no harness for, so pin the source: each of the three entry
    /// points takes the id it returns from `external_v1_tx_id`, and the Solana-wallet send keeps
    /// the plain signing hash for the non-wallet path.
    #[test]
    fn the_three_entry_points_take_their_id_from_external_v1_tx_id() {
        let src = include_str!("client_state_advance.rs");
        let body = |signature: &str| -> &str {
            let start = src.find(signature).unwrap_or_else(|| panic!("{signature} not found"));
            let rest = &src[start + signature.len()..];
            // The next method of the impl block starts at four spaces of indent.
            let end = ["\n    pub fn ", "\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            &rest[..end]
        };

        let compose = body("pub async fn compose_external_v1(");
        assert!(compose.contains("self.external_v1_tx_id(signing_hash, &payer).await"));
        assert!(compose.contains("Ok((hash, vec![transaction]))"));
        assert!(compose.contains("Ok((hash, transactions))"));

        let atomic = body("pub async fn compose_external_atomic_v1_with_id(");
        assert!(atomic.contains("self.external_v1_tx_id(signing_hash, &payer).await"));
        assert!(atomic.contains("Ok((id, transaction))"));

        let send = body("pub async fn send_transaction_ed25519(");
        assert!(send.contains("Some((wallet, _)) => self.external_v1_tx_id(hash, wallet).await"));
        assert!(send.contains("None => hash"));
        assert!(send.contains("Ok(()) => Ok(id)"));
        assert!(send.contains(".map(|()| id)"));
    }
}
