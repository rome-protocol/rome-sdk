use {
    crate::error::{ProgramResult, RomeEvmError},
    rome_solana::batch::{AdvanceTx, AtomicIxBatch, IxExecStepBatch, TxVersion},
    solana_sdk::signature::Keypair,
    std::sync::Arc,
};

pub struct CrossChainTx {
    instructions: AtomicIxBatch<'static>,
    complete: bool,
    payer: Arc<Keypair>,
    signers: Vec<Arc<Keypair>>,
}

impl CrossChainTx {
    pub fn new(
        instructions: AtomicIxBatch<'static>,
        payer: Arc<Keypair>,
        signers: Vec<Arc<Keypair>>,
    ) -> Self {
        Self {
            instructions,
            complete: false,
            payer,
            signers,
        }
    }
}

#[async_trait::async_trait]
impl<'a> AdvanceTx<'a> for CrossChainTx {
    type Error = RomeEvmError;

    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'a>> {
        if self.complete {
            return Ok(IxExecStepBatch::End);
        }

        self.complete = true;

        Ok(IxExecStepBatch::SingleWithSigners(
            self.instructions.clone(),
            self.signers.clone(),
            TxVersion::V1,
        ))
    }
    fn payer(&self) -> Arc<Keypair> {
        self.payer.clone()
    }
    fn prefix(&self) -> String {
        unimplemented!()
    }
    /// `CrossChainTx` carries an atomic EVM + native-Solana compose; route
    /// through the Jito bundle path when bundler is configured. See
    /// `Rome::send_and_confirm` dispatcher.
    fn is_cross_rollup_or_cross_chain(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_chain_tx_reports_true_for_bundle_dispatch() {
        let payer = Arc::new(Keypair::new());
        let tx = CrossChainTx::new(AtomicIxBatch::new_owned(vec![]), payer, vec![]);
        assert!(tx.is_cross_rollup_or_cross_chain());
    }
}
