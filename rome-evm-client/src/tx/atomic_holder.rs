use {
    super::{atomic, TransmitTx, TxBuilder, AtomicTx,},
    crate::{
        error::{ProgramResult, RomeEvmError},
    },
    async_trait::async_trait,
    ethers::types::TxHash,
    rome_solana::batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
    solana_sdk::signature::{Keypair, Signer,},
    std::sync::Arc,
};

enum Steps {
    Transmit,
    Execute,
    End,
}
pub struct AtomicTxHolder {
    atomic_tx: AtomicTx,
    pub transmit_tx: TransmitTx,
    step: Steps,
}

impl AtomicTxHolder {
    pub fn new(atomic_tx: AtomicTx, chain_id: u64, hash: TxHash) -> Self {
        let transmit_tx = TransmitTx::new(
            atomic_tx.program_id,
            chain_id,
            atomic_tx.cli.clone(),
            atomic_tx.resource.clone(),
            atomic_tx.rlp.clone(),
            hash,
        );

        Self { atomic_tx, transmit_tx, step: Steps::Transmit, }
    }

    fn tx_data(transmit_tx: &TransmitTx) -> Vec<u8> {
        // Stamped 0 here — restamped in `execute_batch()` once the holder-surcharged
        // cu is final.
        let mut data = vec![crate::instruction::Instruction::DoTxHolder as u8];
        data.extend(transmit_tx.resource.holder());
        data.extend(transmit_tx.hash.as_bytes());
        data.extend(transmit_tx.chain_id.to_le_bytes());
        data.append(&mut transmit_tx.resource.fee_block(0));

        data
    }
    /// The execute leg of a holder-routed atomic tx, a pure function of the tx and its
    /// transmit plan so the route can be composed before anything is sent.
    fn execute_batch(atomic_tx: &AtomicTx, transmit_tx: &TransmitTx) -> ProgramResult<OwnedAtomicIxBatch> {
        let data = Self::tx_data(transmit_tx);
        let mut emu = atomic_tx.emulation.clone().unwrap();
        emu.add_tx_holder(
            &transmit_tx.program_id,
            transmit_tx.chain_id,
            atomic_tx.resource.holder_index(),
            &transmit_tx.payer().pubkey(),
        );

        let mut ix = TxBuilder::build_ix(&transmit_tx.program_id, &emu, data);

        // Holder-routed leg (`DoTxHolder`) runs an on-chain keccak256 over the
        // full RLP that the inline-shape Mollusk measurement (`atomic_tx.cu`)
        // never saw — add the holder surcharge on top.
        let cu = atomic::holder_cu(atomic_tx.cu, transmit_tx.rlp.len());

        // Re-stamp with the holder-surcharged cu — single-sourced with the
        // v1 config the batch composes below. DoTxHolder carries NO
        // rlp in ix data (read on-chain from the holder account) — the fee
        // block is TERMINAL, so the field is simply the last 8 bytes.
        let pri_fee = crate::resources::pri_fee_for(cu, atomic_tx.cu_price)?;
        let offset = crate::resources::pri_fee_offset_terminal(ix.data.len());
        crate::resources::restamp_pri_fee_at(&mut ix.data, offset, pri_fee);

        Ok(OwnedAtomicIxBatch::new_composible_owned(
            ix,
            atomic_tx.ed25519_ix.clone(),
            cu,
            atomic_tx.heap,
            atomic_tx.cu_price,
        ))
    }

    /// Whether the holder route of `atomic_tx` composes: the execute leg (with the holder
    /// account added) is within the v1 account bound and fits one packet. Nothing is sent.
    pub(crate) fn composes(atomic_tx: &AtomicTx, chain_id: u64, hash: TxHash) -> bool {
        let transmit_tx = TransmitTx::new(
            atomic_tx.program_id,
            chain_id,
            atomic_tx.cli.clone(),
            atomic_tx.resource.clone(),
            atomic_tx.rlp.clone(),
            hash,
        );
        Self::execute_batch(atomic_tx, &transmit_tx)
            .and_then(|batch| super::builder::composes_in_one_packet(&batch, &transmit_tx.payer()))
            .is_ok()
    }
}

#[async_trait]
impl AdvanceTx<'_> for AtomicTxHolder {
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
                self.step = Steps::End;
                let ix = Self::execute_batch(&self.atomic_tx, &self.transmit_tx)?;

                Ok(IxExecStepBatch::Single(ix, TxVersion::V1))
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.transmit_tx.payer()
    }
    fn prefix(&self) -> String {
        [self.transmit_tx.prefix(), atomic::PREFIX.to_string()].join(".")
    }
}
