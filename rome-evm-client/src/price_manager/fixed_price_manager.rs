use {
    crate::{error::ProgramResult, price_manager::PriceManager},
    async_trait::async_trait,
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

/// Serves a constant gas-token price — no pool, no RPC, no polling.
///
/// `price` is a fixed rate in the same units as the pool managers'
/// `min_price`/`max_price` (gas-token per SOL). `TxBuilder::gas_price` scales it
/// by the reserve and `gas_price_mul` exactly like a pool reading, so `eth_gasPrice`
/// keeps its usual headroom over the submit-validation floor.
pub struct FixedPriceManager {
    price: f64,
    cancellation_token: CancellationToken,
}

impl FixedPriceManager {
    pub fn new(price: f64, cancellation_token: CancellationToken) -> Self {
        Self {
            price,
            cancellation_token,
        }
    }
}

#[async_trait]
impl PriceManager for FixedPriceManager {
    async fn rate(&self) -> ProgramResult<f64> {
        Ok(self.price)
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        // Nothing to refresh; stay alive until shutdown so the proxy's main
        // select! doesn't read the price manager as having exited.
        let cancellation_token = self.cancellation_token.clone();
        tokio::spawn(async move {
            cancellation_token.cancelled().await;
            Ok(())
        })
    }
}
