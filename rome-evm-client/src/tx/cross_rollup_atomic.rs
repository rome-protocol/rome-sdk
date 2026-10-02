use {
    crate::error::{ProgramResult, RomeEvmError},
    rome_solana::batch::{AdvanceTx, AtomicIxBatch, IxExecStepBatch, TxVersion},
    solana_sdk::signature::Keypair,
    std::sync::Arc,
};

pub struct CrossRollupTx {
    instructions: AtomicIxBatch<'static>,
    complete: bool,
    payer: Arc<Keypair>,
}

impl CrossRollupTx {
    pub fn new(instructions: AtomicIxBatch<'static>, payer: Arc<Keypair>) -> Self {
        Self {
            instructions,
            complete: false,
            payer,
        }
    }
}

#[async_trait::async_trait]
impl<'a> AdvanceTx<'a> for CrossRollupTx {
    type Error = RomeEvmError;

    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'a>> {
        if self.complete {
            return Ok(IxExecStepBatch::End);
        }

        self.complete = true;

        Ok(IxExecStepBatch::Single(
            self.instructions.clone(),
            TxVersion::V1,
        ))
    }
    fn payer(&self) -> Arc<Keypair> {
        self.payer.clone()
    }
    fn prefix(&self) -> String {
        unimplemented!()
    }
    /// `CrossRollupTx` carries a multi-rollup atomic compose; route through the
    /// Jito bundle path when bundler is configured. See
    /// `Rome::send_and_confirm` dispatcher.
    fn is_cross_rollup_or_cross_chain(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_rollup_tx_reports_true_for_bundle_dispatch() {
        let payer = Arc::new(Keypair::new());
        let tx = CrossRollupTx::new(AtomicIxBatch::new_owned(vec![]), payer);
        assert!(tx.is_cross_rollup_or_cross_chain());
    }
}
