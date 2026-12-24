use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        price_manager::{
            chain::{ChainSource, Reader, PRICE_UPDATE_INTERVAL_SEC},
            Fallback, PriceManager,
        },
        tx::spl_rate_usable,
        RomeEVMClient,
    },
    async_trait::async_trait,
    bigdecimal::{RoundingMode, ToPrimitive},
    futures::FutureExt,
    rome_meteora::{clamp_price, DammV1Pool, DammV2Pool, MeteoraPool, PoolToken},
    rome_solana::types::AsyncAtomicRpcClient,
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_sdk::pubkey::Pubkey,
    std::{panic::AssertUnwindSafe, sync::Arc},
    tokio::{sync::RwLock, task::JoinHandle},
    tokio_util::sync::CancellationToken,
};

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

/// The side of `meteora_pool` that is the gas token; the other must be WSOL.
fn gas_side(meteora_pool: &MeteoraPool, mint: Pubkey) -> ProgramResult<PoolToken> {
    if meteora_pool.token_a() == mint {
        if meteora_pool.token_b() != spl_token_interface::native_mint::id() {
            return Err(Custom(
                "Meteora pool must be using WSOL as price token".to_string(),
            ));
        }
        Ok(PoolToken::TokenA)
    } else if meteora_pool.token_b() == mint {
        if meteora_pool.token_a() != spl_token_interface::native_mint::id() {
            return Err(Custom(
                "Meteora pool must be using WSOL as price token".to_string(),
            ));
        }
        Ok(PoolToken::TokenB)
    } else {
        Err(Custom(format!(
            "Meteora pool does not contain gas token {:?}",
            mint
        )))
    }
}

/// Which Meteora pool flavour, and where it lives.
#[derive(Clone, Copy)]
pub(crate) enum PoolKind {
    V1(Pubkey),
    V2(Pubkey),
}

impl PoolKind {
    /// Builds the pool object from chain data.
    pub(crate) async fn build(self, client: &RpcClient) -> ProgramResult<MeteoraPool> {
        match self {
            PoolKind::V1(addr) => DammV1Pool::new(client, &addr, Default::default())
                .await
                .map(|p| MeteoraPool::V1(Arc::new(p)))
                .map_err(|e| Custom(format!("Failed to instantiate DAMMv1 pool: {:?}", e))),
            PoolKind::V2(addr) => DammV2Pool::new(client, &addr)
                .await
                .map(|p| MeteoraPool::V2(Arc::new(p)))
                .map_err(|e| Custom(format!("Failed to instantiate DAMMv2 pool: {:?}", e))),
        }
    }

    fn address(self) -> Pubkey {
        match self {
            PoolKind::V1(a) | PoolKind::V2(a) => a,
        }
    }
}

/// A Meteora source inside a fallback chain: builds the pool object on first use (and again
/// after a failed build), so an unreadable pool at boot is a failed read, not a failed start.
struct MeteoraReader {
    solana_client: AsyncAtomicRpcClient,
    kind: PoolKind,
    gas_mint: Pubkey,
    min_price: Option<f64>,
    max_price: Option<f64>,
    built: RwLock<Option<(MeteoraPool, PoolToken)>>,
}

#[async_trait]
impl Reader for MeteoraReader {
    async fn read(&self) -> ProgramResult<f64> {
        let built = self.built.read().await.clone();
        let (pool, gas_token) = match built {
            Some(b) => b,
            None => {
                let pool = self.kind.build(&self.solana_client).await?;
                let gas_token = gas_side(&pool, self.gas_mint)?;
                *self.built.write().await = Some((pool.clone(), gas_token));
                (pool, gas_token)
            }
        };
        // A pool the price math cannot handle (an empty side) may panic: that is a failed read.
        let price = AssertUnwindSafe(get_price(
            &pool,
            gas_token,
            self.min_price,
            self.max_price,
            &self.solana_client,
        ))
        .catch_unwind()
        .await
        .map_err(|_| {
            Custom(format!(
                "Meteora pool {} could not be priced",
                self.kind.address()
            ))
        })??;
        usable(price, self.kind.address())
    }
}

/// A price the gas price would refuse (zero, out of range) is a failed read, so the chain
/// falls through to the next source instead of serving it.
fn usable(price: f64, pool: Pubkey) -> ProgramResult<f64> {
    if spl_rate_usable(price) {
        Ok(price)
    } else {
        Err(Custom(format!(
            "Meteora pool {} price {} is not usable",
            pool, price
        )))
    }
}

/// The Meteora source for a config that has a fallback or is one (see `ChainSource`).
/// `None` if the chain has no gas mint.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_in_chain(
    solana_client: AsyncAtomicRpcClient,
    program_id: &Pubkey,
    chain_id: u64,
    kind: PoolKind,
    min_price: Option<f64>,
    max_price: Option<f64>,
    fallback: Option<Fallback>,
    cancellation_token: CancellationToken,
) -> ProgramResult<Option<ChainSource>> {
    let rollup_info = RomeEVMClient::get_rollup_info(program_id, solana_client.clone(), chain_id)?;
    let Some(gas_mint) = rollup_info.mint else {
        return Ok(None);
    };
    let label = format!("Meteora pool {}", kind.address());
    let reader = Arc::new(MeteoraReader {
        solana_client,
        kind,
        gas_mint,
        min_price,
        max_price,
        built: RwLock::new(None),
    });
    ChainSource::start(label, reader, fallback, cancellation_token)
        .await
        .map(Some)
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

        let gas_token = gas_side(&meteora_pool, mint)?;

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
                        tracing::error!(
                            "Failed to get price: {}. Will retry without delay",
                            rome_solana::redact::redact_urls_in(&format!("{e:?}"))
                        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unusable_price_is_a_failed_read() {
        let pool = Pubkey::new_unique();
        assert_eq!(usable(0.045, pool).unwrap(), 0.045);
        assert!(usable(0.0, pool)
            .unwrap_err()
            .to_string()
            .contains("not usable"));
        assert!(usable(1e9, pool).is_err());
        assert!(usable(f64::NAN, pool).is_err());
    }
}
