use {
    super::{
        TxBuilder, atomic::AtomicTx, estimate_call::call_to_eip1559_typed,
        estimate_store::EstimateAS, atomic::{EXTRA_CU, EXTRA_HEAP,}, cu_pad::CuPad,
    },
    crate::{
        error::ProgramResult, AccountStorage, Emulation, Flow, RomeEVMClient,
    },
    rome_evm::state::pda::Pda,
    ethers::{
        types::{
            TransactionRequest, transaction::eip2718::TypedTransaction,
        }
    },
    rome_solana::{
        batch::OwnedAtomicIxBatch,
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{
        pubkey::Pubkey, account::Account,
    },
    std::{
        sync::Arc, collections::HashMap,
    },
};

/// Extra CU the estimate/eth_call path adds on top of `EXTRA_CU`.
// Estimate pad = 50K + 50K = 100K flat; measured estimate/send gaps reach about 44K.
pub const EXTRA_CU_CALL: u32 = 50_000;

pub struct AtomicCall {
    pub program_id: Pubkey,
    pub storage: Arc<dyn AccountStorage>,
    pub typed_1559: TypedTransaction,
    pub ix: Option<OwnedAtomicIxBatch>,
    pub emulation: Option<Emulation>,
    pub cu: Option<u32>,
    pub heap: Option<u32>,
    pub payer: Pubkey,
    store: HashMap<Pubkey, Account>,
    upgradeable_elf: HashMap<Pubkey, Account>,
    pub cu_price: Option<u64>,
    measure_unlimited_log: bool,
}

impl AtomicCall {
    pub fn new(
        program_id: Pubkey,
        call: TransactionRequest,
        cli: Arc<dyn SolanaRpcClient>,
        store: HashMap<Pubkey, Account>,
        upgradeable_elf: HashMap<Pubkey, Account>,
        cu_price: Option<u64>,
    ) -> Self {

        let chain = call.chain_id.unwrap().as_u64();
        let typed_1559 = call_to_eip1559_typed(call);

        let pda = Pda::new_(&program_id, chain);
        let payer = pda.gas_estimate_key();

        let storage: Arc<dyn AccountStorage> = EstimateAS::new(
            cli.get_account_storage(),
            payer,
        );

        Self {
            program_id,
            storage,
            typed_1559,
            ix: None,
            emulation: None,
            cu: None,
            heap: None,
            payer,
            store,
            upgradeable_elf,
            cu_price,
            measure_unlimited_log: false,
        }
    }

    /// Measure CU and heap with a log collector that has no byte limit
    /// (`measure_unlimited_log`; off by default).
    pub fn with_measure_unlimited_log(mut self, on: bool) -> Self {
        self.measure_unlimited_log = on;
        self
    }
    pub fn tx_data(&self) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::DoCall as u8];
        let from = self.typed_1559.from().unwrap();
        data.extend_from_slice(from.as_bytes());
        data.extend_from_slice(self.typed_1559.rlp().as_ref());

        data
    }
    pub fn ix(&mut self) -> ProgramResult<()> {
        let data = self.tx_data();

        let mut emu = RomeEVMClient::emulate_with_storage(
            &self.program_id,
            &data,
            &self.payer,
            self.storage.clone(),
            None,
        )?;
        emu.original.extend(self.store.clone());
        emu.upgradeable_elf.extend(self.upgradeable_elf.clone());

        if !matches!(emu.flow, Flow::Iterative) {
            let ix = TxBuilder::build_ix(&self.program_id, &emu, data);
            // Estimate/eth_call path keeps the FLAT pad — it must stay
            // measured-independent so `estimate >= charge` always holds.
            // Estimate/eth_call lane keeps the REAL (current-block) clock — the
            // quote must stay measured-independent so tooling gas ceilings hold.
            // Only SENT legs size at next-block.
            (self.cu, self.heap) = AtomicTx::estimate_cu_heap(
                &emu,
                &ix,
                CuPad::Flat(EXTRA_CU + EXTRA_CU_CALL),
                EXTRA_HEAP,
                None,
                self.measure_unlimited_log,
            )?;
            self.ix = Some(OwnedAtomicIxBatch::new_composible_owned(
                ix,
                None,
                self.cu,
                self.heap,
                self.cu_price,
            ));
        }
        self.emulation = Some(emu);

        Ok(())
    }
    pub fn is_atomic(&self) -> ProgramResult<bool> {
        let top_level_ixs = self.ix.as_ref().map_or(0, |batch| batch.len());
        AtomicTx::is_atomic(self.emulation.as_ref().unwrap(), self.cu, self.heap, top_level_ixs)
    }
}
