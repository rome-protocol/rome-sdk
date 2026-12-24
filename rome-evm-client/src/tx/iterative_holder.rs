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

    fn tx_data(transmit_tx: &TransmitTx, session: u64, unique: u64, limit: u64) -> Vec<u8> {
        // Stamped 0 here — `IterativeTx::compose_with_cu_override` (shared
        // with the non-holder path) re-stamps every leg with the final,
        // holder-surcharged priority once cu/cu_price settle.
        let mut data = vec![crate::instruction::Instruction::DoTxHolderIterative as u8];
        data.extend(unique.to_le_bytes());
        data.extend(session.to_le_bytes());
        data.extend(transmit_tx.resource.holder());
        data.extend(limit.to_le_bytes());
        data.extend(transmit_tx.hash.as_bytes());
        data.extend(transmit_tx.chain_id.to_le_bytes());
        data.append(&mut transmit_tx.resource.fee_block(0));

        data
    }

    /// The execute legs of a holder-routed iterative tx, a pure function of the tx and its
    /// transmit plan so the route can be composed before anything is sent.
    fn legs(iterative_tx: &IterativeTx, transmit_tx: &TransmitTx, session: u64) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        let mut emu = iterative_tx.emulation.clone().expect("emulation expected");

        emu.add_tx_holder(
            &transmit_tx.program_id,
            transmit_tx.chain_id,
            iterative_tx.resource().holder_index(),
            &transmit_tx.payer().pubkey(),
        );
        let count = iterative_tx.ixs.as_ref().expect("ixs expected").len() as u64;

        let ixs = (0..count)
            .map(|unique| {
                let data = Self::tx_data(transmit_tx, session, unique, iterative_tx.limit.unwrap_or(iterative::OPCODE_START));
                TxBuilder::build_ix(&transmit_tx.program_id, &emu, data)
            })
            .collect();

        // Holder-routed leg (`DoTxHolderIterative`) runs an on-chain keccak256
        // over the full RLP that the inline-shape Mollusk measurement
        // (`iterative_tx.cu`) never saw — add the holder surcharge on top,
        // every leg pays it every iteration.
        let cu = atomic::holder_cu(iterative_tx.cu, transmit_tx.rlp.len());
        // `terminal=true` — DoTxHolderIterative ix data carries no rlp (read
        // on-chain from the holder account), unlike `iterative_tx.request`'s
        // rlp (the full signed tx, used for hashing) — the shape must be
        // declared explicitly, not inferred.
        iterative_tx.compose_with_cu_override(ixs, cu, true)
    }

    /// Whether the holder route of `tx` composes: every execute leg (with the holder account
    /// added) is within the v1 account bound and fits one packet. Nothing is sent.
    pub(crate) fn composes(tx: &IterativeTx) -> bool {
        let Request::Tx(rlp) = &tx.request else { return false };
        let transmit_tx = TransmitTx::new(tx.program_id, tx.chain_id, tx.cli.clone(), tx.resource().clone(), rlp.clone(), tx.hash);
        Self::legs(tx, &transmit_tx, 0)
            .and_then(|legs| {
                legs.iter().try_for_each(|leg| super::builder::composes_in_one_packet(leg, &transmit_tx.payer()))
            })
            .is_ok()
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
                let ixs = Self::legs(&self.iterative_tx, &self.transmit_tx, self.session)?;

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
                            rome_solana::redact::redact_urls_in(&e.to_string())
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
