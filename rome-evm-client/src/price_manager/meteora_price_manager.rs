use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        price_manager::PriceManager,
        RomeEVMClient,
    },
    async_trait::async_trait,
    bigdecimal::{RoundingMode, ToPrimitive},
    rome_meteora::{clamp_price, MeteoraPool, PoolToken},
    rome_solana::types::AsyncAtomicRpcClient,
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_sdk::pubkey::Pubkey,
    std::sync::Arc,
    tokio::{sync::RwLock, task::JoinHandle},
    tokio_util::sync::CancellationToken,
};

const PRICE_UPDATE_INTERVAL_SEC: u64 = 15;

pub struct MeteoraPriceManager {
    meteora_pool: MeteoraPool,
    gas_token: PoolToken,
    min_price: Option<f64>,
    max_price: Option<f64>,
    current_price: Arc<RwLock<f64>>,
    cancellation_token: CancellationToken,
    solana_client: Arc<RpcClient>,
}

async fn get_price(
    meteora_pool: &MeteoraPool,
    gas_token: PoolToken,
    min_price: Option<f64>,
    max_price: Option<f64>,
    client: &RpcClient,
) -> ProgramResult<f64> {
    let r = meteora_pool
        .refresh_price(client, gas_token.opposite())
        .await
        .map_err(|e| Custom(format!("Failed to get price: {:?}", e)))?;
    let rounded = r.with_scale_round(6, RoundingMode::HalfUp);
    let price = rounded
        .to_f64()
        .ok_or(Custom("Unable to estimate gas token price".to_string()))?;
    Ok(clamp_price(price, min_price, max_price))
}

impl MeteoraPriceManager {
    /// `meteora_pool` is constructed by the caller (V1 or V2). `min_price`/`max_price`
    /// clamp the derived gas-token price — a single pool is manipulable, so bounds
    /// cap the blast radius of a bad read. Returns `None` if the chain has no gas mint.
    pub async fn new(
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        meteora_pool: MeteoraPool,
        min_price: Option<f64>,
        max_price: Option<f64>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Self>> {
        let rollup_info =
            RomeEVMClient::get_rollup_info(program_id, solana_client.clone(), chain_id)?;

        let Some(mint) = rollup_info.mint else {
            return Ok(None);
        };

        let gas_token = if meteora_pool.token_a() == mint {
            if meteora_pool.token_b() != spl_token_interface::native_mint::id() {
                return Err(Custom(
                    "Meteora pool must be using WSOL as price token".to_string(),
                ));
            }
            PoolToken::TokenA
        } else if meteora_pool.token_b() == mint {
            if meteora_pool.token_a() != spl_token_interface::native_mint::id() {
                return Err(Custom(
                    "Meteora pool must be using WSOL as price token".to_string(),
                ));
            }
            PoolToken::TokenB
        } else {
            return Err(Custom(format!(
                "Meteora pool does not contain gas token {:?}",
                mint
            )));
        };

        Ok(Some(Self {
            current_price: Arc::new(RwLock::new(
                get_price(&meteora_pool, gas_token, min_price, max_price, &solana_client).await?,
            )),
            meteora_pool,
            gas_token,
            min_price,
            max_price,
            cancellation_token,
            solana_client,
        }))
    }
}

#[async_trait]
impl PriceManager for MeteoraPriceManager {
    async fn rate(&self) -> ProgramResult<f64> {
        Ok(*self.current_price.read().await)
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        let meteora_pool = self.meteora_pool.clone();
        let current_price = self.current_price.clone();
        let gas_token = self.gas_token;
        let min_price = self.min_price;
        let max_price = self.max_price;
        let cancellation_token = self.cancellation_token.clone();
        let solana_client = self.solana_client.clone();
        tokio::spawn(async move {
            while !cancellation_token.is_cancelled() {
                match get_price(&meteora_pool, gas_token, min_price, max_price, &solana_client).await
                {
                    Ok(price) => {
                        tracing::info!("Current Gas SPL Token price: {:?}", price);
                        *current_price.write().await = price;
                    }
                    Err(e) => {
                        tracing::error!("Failed to get price: {:?}. Will retry without delay", e);
                        continue;
                    }
                };
                tokio::time::sleep(tokio::time::Duration::from_secs(PRICE_UPDATE_INTERVAL_SEC))
                    .await;
            }
            Ok(())
        })
    }
}
