use {
    super::{
        atomic, iterative, TransmitTx, TxBuilder, IterativeTx,
    },
    crate::{
        error::{ProgramResult, RomeEvmError},
    },
    async_trait::async_trait,
    rome_solana::batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
    solana_sdk::{
        signature::Keypair, signer::Signer,
    },
    std::sync::Arc,
};
use crate::tx::Request;

pub struct IterativeTxHolder {
    iterative_tx: IterativeTx,
    pub transmit_tx: TransmitTx,
    step: Steps,
    session: u64,
}

enum Steps {
    Transmit,
    Execute,
    Confirm,
    End,
}
impl IterativeTxHolder {
    pub fn new(tx: IterativeTx) -> Self {
        let rlp = match &tx.request {
            Request::Tx(rlp) => rlp.clone(),
            Request::Call(_) => unreachable!(),
        };

        let transmit_tx = TransmitTx::new(
            tx.program_id,
            tx.chain_id,
            tx.cli.clone(),
            tx.resource().clone(),
            rlp,
            tx.hash,
        );

        Self {
            iterative_tx: tx,
            transmit_tx,
            step: Steps::Transmit,
            session: rand::random(),
        }
    }

    fn tx_data(&self, unique: u64, limit: u64) -> Vec<u8> {
        // Stamped 0 here — `IterativeTx::compose_with_cu_override` (shared
        // with the non-holder path) re-stamps every leg with the final,
        // holder-surcharged priority once cu/cu_price settle.
        let mut data = vec![crate::instruction::Instruction::DoTxHolderIterative as u8];
        data.extend(unique.to_le_bytes());
        data.extend(self.session.to_le_bytes());
        data.extend(self.transmit_tx.resource.holder());
        data.extend(limit.to_le_bytes());
        data.extend(self.transmit_tx.hash.as_bytes());
        data.extend(self.transmit_tx.chain_id.to_le_bytes());
        data.append(&mut self.transmit_tx.resource.fee_block(0));

        data
    }

    fn ixs(&self) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        let mut emu = self.iterative_tx.emulation.clone().expect("emulation expected");

        emu.add_tx_holder(
            &self.transmit_tx.program_id,
            self.transmit_tx.chain_id,
            self.iterative_tx.resource().holder_index(),
            &self.payer().pubkey(),
        );
        let count = self.iterative_tx.ixs.as_ref().expect("ixs expected").len() as u64;

        let ixs = (0..count)
            .map(|unique| {
                let data = self.tx_data(unique, self.iterative_tx.limit.unwrap_or(iterative::OPCODE_START));
                TxBuilder::build_ix(&self.transmit_tx.program_id, &emu, data)
            })
            .collect();

        // Holder-routed leg (`DoTxHolderIterative`) runs an on-chain keccak256
        // over the full RLP that the inline-shape Mollusk measurement
        // (`iterative_tx.cu`) never saw — add the holder surcharge on top,
        // every leg pays it every iteration (follow-up fix).
        let cu = atomic::holder_cu(self.iterative_tx.cu, self.transmit_tx.rlp.len());
        // `terminal=true` — DoTxHolderIterative ix data carries no rlp (read
        // on-chain from the holder account), unlike `self.iterative_tx.request`'s
        // rlp (the full signed tx, used for hashing) — the shape must be
        // declared explicitly, not inferred.
        self.iterative_tx.compose_with_cu_override(ixs, cu, true)
    }
}

#[async_trait]
impl AdvanceTx<'_> for IterativeTxHolder {
    type Error = RomeEvmError;
    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Transmit => {
                let ix = self.transmit_tx.advance();

                if let Ok(IxExecStepBatch::End) = ix {
                    self.step = Steps::Execute;
                    self.advance()
                } else {
                    ix
                }
            }
            Steps::Execute => {
                self.step = Steps::Confirm;
                let ixs = self.ixs()?;

                Ok(IxExecStepBatch::ParallelUnchecked(ixs, TxVersion::V1))
            }
            Steps::Confirm => {
                self.step = Steps::End;

                let hash = rome_evm::H256::from_slice(self.transmit_tx.hash.as_bytes());
                let confirm = emulator::confirm_tx_iterative(
                    &self.transmit_tx.program_id,
                    self.transmit_tx.resource.holder_index(),
                    hash,
                    &self.transmit_tx.resource.payer_key(),
                    self.transmit_tx.cli.get_account_storage(),
                    self.transmit_tx.chain_id,
                    self.session,
                );

                match confirm {
                    Ok(confirm_) => Ok(IxExecStepBatch::ConfirmationIterativeTx(confirm_)),
                    Err(e) => {
                        tracing::error!(
                            "Failed to get status of iterative tx, tx_hash: {}, error: {}",
                            self.transmit_tx.hash,
                            e
                        );
                        Ok(IxExecStepBatch::ConfirmationIterativeTx(false))
                    }
                }
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.transmit_tx.payer()
    }
    fn prefix(&self) -> String {
        [self.transmit_tx.prefix(), iterative::PREFIX.to_owned()].join(".")
    }
}
