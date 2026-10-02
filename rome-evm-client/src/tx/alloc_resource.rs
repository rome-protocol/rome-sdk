use {
    super::builder::TxBuilder,
    crate::{
        error::{ProgramResult, RomeEvmError},
        RomeEVMClient,
    },
    async_trait::async_trait,
    rome_evm::STATE_HOLDER_ALLOC_LEN,
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{
        account_info::MAX_PERMITTED_DATA_INCREASE,
        pubkey::Pubkey,
        signer::{keypair::Keypair, Signer},
    },
    std::sync::Arc,
};

const PREFIX: &str = "alloc_resource";

pub struct AllocResource {
    program_id: Pubkey,
    chain_id: u64,
    keypair: Arc<Keypair>,
    holder: u64,
    rpc_client: Arc<dyn SolanaRpcClient>,
    step: Steps,
}

#[derive(Clone)]
enum Steps {
    Execute,
    End,
}

impl AllocResource {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        holder: u64,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<Self> {
        Ok(Self {
            program_id,
            chain_id,
            keypair,
            holder,
            rpc_client,
            step: Steps::Execute,
        })
    }

    pub fn tx_data(&self) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::AllocResource as u8];
        data.extend(self.chain_id.to_le_bytes());
        data.extend(self.holder.to_le_bytes());

        data
    }

    fn ix(&self) -> ProgramResult<OwnedAtomicIxBatch> {
        let data = self.tx_data();
        let emu = RomeEVMClient::emulate(
            &self.program_id,
            &data,
            &self.keypair.pubkey(),
            self.rpc_client.clone(),
            None,
        )?;
        let ix = TxBuilder::build_ix(&self.program_id, &emu, data);
        let cnt = STATE_HOLDER_ALLOC_LEN / MAX_PERMITTED_DATA_INCREASE;

        Ok(OwnedAtomicIxBatch::new_owned(vec![ix; cnt]))
    }
}

#[async_trait]
impl AdvanceTx<'_> for AllocResource {
    type Error = RomeEvmError;

    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Execute => {
                let ix = self.ix()?;
                self.step = Steps::End;
                Ok(IxExecStepBatch::Single(ix, TxVersion::V1))
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.keypair.clone()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}
