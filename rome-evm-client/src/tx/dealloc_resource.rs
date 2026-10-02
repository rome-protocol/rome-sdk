use {
    super::builder::TxBuilder,
    crate::{
        error::{ProgramResult, RomeEvmError},
        resources::Resource,
        RomeEVMClient,
    },
    async_trait::async_trait,
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{pubkey::Pubkey, signer::keypair::Keypair},
    std::sync::Arc,
};

const PREFIX: &str = "dealloc_resource";

pub struct DeallocResource {
    program_id: Pubkey,
    chain_id: u64,
    holder: u64,
    rpc_client: Arc<dyn SolanaRpcClient>,
    step: Steps,
    resource: Arc<Resource>,
}

#[derive(Clone)]
enum Steps {
    Execute,
    End,
}

impl DeallocResource {
    pub async fn new(
        program_id: Pubkey,
        chain_id: u64,
        resource: Arc<Resource>,
        holder: u64,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<Self> {
        Ok(Self {
            program_id,
            chain_id,
            holder,
            rpc_client,
            step: Steps::Execute,
            resource,
        })
    }

    pub fn tx_data(&self) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::DeallocResource as u8];
        data.extend(self.chain_id.to_le_bytes());
        data.extend(self.holder.to_le_bytes());

        data
    }

    fn ixs(&self) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        let data = self.tx_data();
        let emu = RomeEVMClient::emulate(
            &self.program_id,
            &data,
            &self.resource.payer_key(),
            self.rpc_client.clone(),
            None,
        )?;
        let ix_ = TxBuilder::build_ix(&self.program_id, &emu, data);
        let ix = OwnedAtomicIxBatch::new_owned(vec![ix_]);

        Ok(vec![ix])
    }
}

#[async_trait]
impl AdvanceTx<'_> for DeallocResource {
    type Error = RomeEvmError;

    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Execute => {
                let ixs = self.ixs()?;
                self.step = Steps::End;
                Ok(IxExecStepBatch::Parallel(ixs, TxVersion::V1))
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.resource.payer()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}
