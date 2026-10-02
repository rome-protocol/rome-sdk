//! `MeteoraPool` — a gas-price pool that is either DAMM v1 (reserve-ratio) or
//! DAMM v2 / cp-amm (sqrt_price). Lets `MeteoraPriceManager` drive either flavor
//! through one interface, so the 15s poll loop isn't duplicated per pool type.

use {
    crate::{dammv1::MeteoraResult, DammV1Pool, DammV2Pool, PoolToken},
    bigdecimal::BigDecimal,
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_sdk::pubkey::Pubkey,
    std::sync::Arc,
};

#[derive(Clone)]
pub enum MeteoraPool {
    V1(Arc<DammV1Pool>),
    V2(Arc<DammV2Pool>),
}

impl MeteoraPool {
    pub fn token_a(&self) -> Pubkey {
        match self {
            MeteoraPool::V1(p) => p.token_a(),
            MeteoraPool::V2(p) => p.token_a(),
        }
    }

    pub fn token_b(&self) -> Pubkey {
        match self {
            MeteoraPool::V1(p) => p.token_b(),
            MeteoraPool::V2(p) => p.token_b(),
        }
    }

    /// Refresh pool state from chain, then return the price of `token` denominated
    /// in the opposite token (same contract as `DammV1Pool::get_price`).
    pub async fn refresh_price(
        &self,
        client: &RpcClient,
        token: PoolToken,
    ) -> MeteoraResult<BigDecimal> {
        match self {
            MeteoraPool::V1(p) => {
                p.update_reserves(client).await?;
                p.get_price(token).await
            }
            MeteoraPool::V2(p) => {
                p.update_price(client).await?;
                p.get_price(token).await
            }
        }
    }
}

/// Clamp a derived gas-token price into optional `[min, max]` bounds. A single
/// pool is manipulable (its marginal price can be pushed with one large swap);
/// bounds cap the blast radius of a bad or adversarial read before it reaches
/// `eth_gasPrice`. `None` bounds are no-ops.
pub fn clamp_price(price: f64, min: Option<f64>, max: Option<f64>) -> f64 {
    let mut p = price;
    if let Some(min) = min {
        p = p.max(min);
    }
    if let Some(max) = max {
        p = p.min(max);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::clamp_price;

    #[test]
    fn clamp_applies_bounds() {
        assert_eq!(clamp_price(5.0, Some(1.0), Some(10.0)), 5.0); // within
        assert_eq!(clamp_price(0.5, Some(1.0), Some(10.0)), 1.0); // below min
        assert_eq!(clamp_price(50.0, Some(1.0), Some(10.0)), 10.0); // above max
        assert_eq!(clamp_price(5.0, None, None), 5.0); // unbounded
        assert_eq!(clamp_price(0.5, Some(1.0), None), 1.0); // min only
        assert_eq!(clamp_price(50.0, None, Some(10.0)), 10.0); // max only
    }
}
