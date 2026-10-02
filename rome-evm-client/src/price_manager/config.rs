use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        indexer::config::deserialize_pubkey_from_string,
        price_manager::{
            meteora_price_manager::MeteoraPriceManager, FixedPriceManager, PriceManager,
            PythPriceManager,
        },
    },
    rome_meteora::{DammV1Pool, DammV2Pool, MeteoraPool},
    rome_solana::types::AsyncAtomicRpcClient,
    solana_client::rpc_request::Address as Pubkey,
    std::sync::Arc,
    tokio_util::sync::CancellationToken,
};

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct HermesApiConfig {
    url: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct MeteoraDAMMv1PoolConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pool_address: Pubkey,
    /// Optional clamp on the derived gas-token price (manipulation guard).
    #[serde(default)]
    min_price: Option<f64>,
    #[serde(default)]
    max_price: Option<f64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct MeteoraDAMMv2PoolConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pool_address: Pubkey,
    /// Optional clamp on the derived gas-token price (manipulation guard).
    #[serde(default)]
    min_price: Option<f64>,
    #[serde(default)]
    max_price: Option<f64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PriceManagerConfig {
    HermesApi(HermesApiConfig),
    MeteoraDammV1Pool(MeteoraDAMMv1PoolConfig),
    MeteoraDammV2Pool(MeteoraDAMMv2PoolConfig),
    /// Constant gas-token price — no pool, no RPC. `price` is in the same units as
    /// the pool managers' `min_price`/`max_price` (gas-token per SOL).
    Fixed { price: f64 },
}

impl PriceManagerConfig {
    pub async fn init(
        self,
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Arc<dyn PriceManager>>> {
        match self {
            PriceManagerConfig::HermesApi(config) => Ok(Some(Arc::new(PythPriceManager::new(
                *program_id,
                chain_id,
                solana_client,
                config.url,
                cancellation_token,
            )))),
            PriceManagerConfig::MeteoraDammV1Pool(config) => {
                let pool = DammV1Pool::new(&solana_client, &config.pool_address, Default::default())
                    .await
                    .map_err(|e| Custom(format!("Failed to instantiate DAMMv1 pool: {:?}", e)))?;
                Self::build_meteora(
                    MeteoraPool::V1(Arc::new(pool)),
                    config.min_price,
                    config.max_price,
                    solana_client,
                    program_id,
                    chain_id,
                    cancellation_token,
                )
                .await
            }
            PriceManagerConfig::MeteoraDammV2Pool(config) => {
                let pool = DammV2Pool::new(&solana_client, &config.pool_address)
                    .await
                    .map_err(|e| Custom(format!("Failed to instantiate DAMMv2 pool: {:?}", e)))?;
                Self::build_meteora(
                    MeteoraPool::V2(Arc::new(pool)),
                    config.min_price,
                    config.max_price,
                    solana_client,
                    program_id,
                    chain_id,
                    cancellation_token,
                )
                .await
            }
            PriceManagerConfig::Fixed { price } => Ok(Some(Arc::new(FixedPriceManager::new(
                price,
                cancellation_token,
            )))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_meteora(
        pool: MeteoraPool,
        min_price: Option<f64>,
        max_price: Option<f64>,
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Arc<dyn PriceManager>>> {
        Ok(MeteoraPriceManager::new(
            solana_client,
            program_id,
            chain_id,
            pool,
            min_price,
            max_price,
            cancellation_token,
        )
        .await?
        .map(|pm| Arc::new(pm) as Arc<dyn PriceManager>))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::price_manager::FixedPriceManager;

    #[test]
    fn fixed_variant_deserializes_from_type_tag() {
        // Parse the way the proxy loads a .yml config (serde_yaml).
        let cfg: PriceManagerConfig =
            serde_yaml::from_str("type: fixed\nprice: 0.045\n").unwrap();
        match cfg {
            PriceManagerConfig::Fixed { price } => assert_eq!(price, 0.045),
            other => panic!("expected Fixed, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn fixed_price_manager_serves_configured_rate() {
        let pm = FixedPriceManager::new(0.045, CancellationToken::new());
        assert_eq!(pm.rate().await.unwrap(), 0.045);
    }
}
