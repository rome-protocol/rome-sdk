use {
    super::builder::TxBuilder,
    crate::{
        error::{
            ProgramResult,
            RomeEvmError::{self, Custom},
        },
        RomeEVMClient,
    },
    async_trait::async_trait,
    rome_evm::TREASURE_NUMBER,
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    solana_sdk::{
        pubkey::Pubkey,
        signer::{keypair::Keypair, Signer},
    },
    std::sync::Arc,
};

const PREFIX: &str = "treasure";
const TREASURE_PER_TX: u64 = 20;

#[derive(Clone)]
pub struct Treasure {
    program_id: Pubkey,
    chain_id: u64,
    keypair: Arc<Keypair>,
    ix: crate::instruction::Instruction,
    rpc_client: Arc<dyn SolanaRpcClient>,
    step: Steps,
}

#[derive(Clone)]
enum Steps {
    Execute,
    End,
}

impl Treasure {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        ix: crate::instruction::Instruction,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<Self> {
        match ix {
            crate::instruction::Instruction::CreateTreasure
            | crate::instruction::Instruction::JoinTreasure => {}
            _ => {
                return Err(Custom(format!(
                    "incorrect instruction to create/join treasure accounts: {}",
                    ix as u8
                )))
            }
        }

        Ok(Self {
            program_id,
            chain_id,
            keypair,
            ix,
            rpc_client,
            step: Steps::Execute,
        })
    }

    pub fn tx_data(&self, from: u64, to: u64) -> Vec<u8> {
        let mut data = vec![self.ix.clone() as u8];
        data.extend(self.chain_id.to_le_bytes());
        data.extend(from.to_le_bytes());
        data.extend(to.to_le_bytes());

        data
    }

    fn ixs(&self) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        let ixs = (0..TREASURE_NUMBER)
            .step_by(TREASURE_PER_TX as usize)
            .into_iter()
            .map(|x| (x, (x + TREASURE_PER_TX).min(TREASURE_NUMBER)))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|(from, to)| {
                let data = self.tx_data(from, to);
                RomeEVMClient::emulate(
                    &self.program_id,
                    &data,
                    &self.keypair.pubkey(),
                    self.rpc_client.clone(),
                    None,
                )
                .map(|x| (x, data))
            })
            .collect::<ProgramResult<Vec<_>>>()?
            .into_iter()
            .map(|(emu, data)| {
                let ix = TxBuilder::build_ix(&self.program_id, &emu, data);
                // TODO: fix cu resources
                OwnedAtomicIxBatch::new_composible_owned_max_budget(ix)
            })
            .collect::<Vec<_>>();

        Ok(ixs)
    }
}

#[async_trait]
impl AdvanceTx<'_> for Treasure {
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
        self.keypair.clone()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}
