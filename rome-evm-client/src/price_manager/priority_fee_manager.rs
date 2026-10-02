//! Solana priority-fee (compute-unit price) manager.
//!
//! Background poller over `getRecentPrioritizationFees`, mirroring `PriceManager`
//! (gas price). It samples the recent prioritization-fee window, takes the
//! configured percentile band (default p90 — see [`PriorityFeeConfig`]), and
//! publishes the result as the current `cu_price` (microlamports/CU). The proxy
//! reads `cu_price()` synchronously at tx-build time for both the per-leg
//! `SetComputeUnitPrice` bid and the one-time priority charge.
//!
//! `cu_price` is the **Solana CU-price market** — it is NOT derived from the EVM
//! `maxPriorityFeePerGas` (a different unit/market: gas-token wei/gas). The
//! priority is computed in lamports (`cu_price × CU / 1e6`) and converted to the
//! chain's gas token at settlement via the per-chain `gas_price`, so it is correct
//! for any gas token a chain uses.
//!
//! No-manager fallback: with no `PriorityFeeManager` attached, callers read
//! `cu_price` as 0 → no bid, no `pay_fee == 2` charge (byte-identical to
//! pre-feature). The proxy attaches a manager by default (`enabled: true`); see
//! `rome-sdk/docs/PRIORITY_FEE.md`.

use {
    crate::error::ProgramResult,
    async_trait::async_trait,
    rome_solana::{priority_fee::PriorityFeeConfig, types::AsyncAtomicRpcClient},
    std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
        time::Duration,
    },
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

/// Current cu_price source. Sync reads on the (sync) tx-build + estimate paths.
///
/// The manager publishes the live percentile *distribution* — the bid ([`cu_price`],
/// p90), the hard floor ([`cu_price_floor`], p50), and the configured cap
/// ([`cu_price_cap`]) — so a consumer (the proxy) can both bid and clamp a
/// user-supplied tip into `[floor, cap]` from one source.
///
/// [`cu_price`]: Self::cu_price
/// [`cu_price_floor`]: Self::cu_price_floor
/// [`cu_price_cap`]: Self::cu_price_cap
#[async_trait]
pub trait PriorityFeeManager: Send + Sync {
    /// Current cu_price (µlamports/CU) = the cluster Solana CU-price market **bid**
    /// band (default p90), capped. Empty window / RPC down ⇒ the configured fallback.
    fn cu_price(&self) -> u64;
    /// Current **hard floor** cu_price (µlamports/CU) = the cluster p50 band, capped.
    /// The lower bound an iterative tx may bid (landing floor — a multi-leg tx
    /// bidding under the cluster median risks stalling mid-tx with locked state).
    fn cu_price_floor(&self) -> u64;
    /// Current **top-of-band** cu_price (µlamports/CU) = the cluster p95 band, capped.
    /// Informational (surfaced in `eth_feeHistory`); not an enforced bound.
    fn cu_price_top(&self) -> u64;
    /// The configured absolute cap (µlamports/CU). `0` ⇒ uncapped (today's behavior).
    /// Static from config (not market-derived), exposed here so the proxy can read
    /// the clamp bound without re-reading the proxy config.
    fn cu_price_cap(&self) -> u64;
    /// Spawn the background poller.
    fn execute(&self) -> JoinHandle<anyhow::Result<()>>;
}

pub struct RpcPriorityFeeManager {
    config: PriorityFeeConfig,
    poll_interval: Duration,
    /// Current cluster cu_price **bid** (p90 band, µlam/CU), refreshed by the poller.
    cu_price: Arc<AtomicU64>,
    /// Current cluster cu_price **floor** (p50 band, µlam/CU), refreshed by the poller.
    cu_price_floor: Arc<AtomicU64>,
    /// Current cluster cu_price **top** (p95 band, µlam/CU), refreshed by the poller.
    cu_price_top: Arc<AtomicU64>,
    solana_client: AsyncAtomicRpcClient,
    cancellation_token: CancellationToken,
}

/// The live percentile points published each poll: the p90 bid, the p50 floor, and
/// the p95 top (all capped). The cap is config-static so it is read straight off
/// `config`.
struct PolledCuPrice {
    bid: u64,
    floor: u64,
    top: u64,
}

async fn poll_cu_price(
    client: &AsyncAtomicRpcClient,
    config: &PriorityFeeConfig,
) -> ProgramResult<PolledCuPrice> {
    // Empty account list = cluster-wide recent prioritization fees.
    let fees = client
        .get_recent_prioritization_fees(&[])
        .await
        .map_err(|e| crate::error::RomeEvmError::Custom(format!("getRecentPrioritizationFees: {e:?}")))?;
    let samples: Vec<u64> = fees.iter().map(|f| f.prioritization_fee).collect();
    // All three fall back to min_floor on an empty window (never 0); an observed
    // window governs (incl. a genuine 0). All capped when a cap is configured.
    Ok(PolledCuPrice {
        bid: config.cu_price(&samples),
        floor: config.cu_price_floor(&samples),
        top: config.cu_price_top(&samples),
    })
}

impl RpcPriorityFeeManager {
    pub async fn new(
        solana_client: AsyncAtomicRpcClient,
        config: PriorityFeeConfig,
        poll_interval: Duration,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Self> {
        // Seed synchronously so the first tx after startup has a real cu_price
        // (fall back to the capped min floor if the RPC is briefly unavailable).
        let fallback = config.cap(config.min_floor_microlamports);
        let seed = poll_cu_price(&solana_client, &config)
            .await
            .unwrap_or(PolledCuPrice { bid: fallback, floor: fallback, top: fallback });
        Ok(Self {
            config,
            poll_interval,
            cu_price: Arc::new(AtomicU64::new(seed.bid)),
            cu_price_floor: Arc::new(AtomicU64::new(seed.floor)),
            cu_price_top: Arc::new(AtomicU64::new(seed.top)),
            solana_client,
            cancellation_token,
        })
    }
}

#[async_trait]
impl PriorityFeeManager for RpcPriorityFeeManager {
    fn cu_price(&self) -> u64 {
        self.cu_price.load(Ordering::Relaxed)
    }

    fn cu_price_floor(&self) -> u64 {
        self.cu_price_floor.load(Ordering::Relaxed)
    }

    fn cu_price_top(&self) -> u64 {
        self.cu_price_top.load(Ordering::Relaxed)
    }

    fn cu_price_cap(&self) -> u64 {
        // Config-static (operator-set circuit-breaker); 0 ⇒ uncapped.
        self.config.max_cap_microlamports
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        let config = self.config;
        let poll_interval = self.poll_interval;
        let cu_price = self.cu_price.clone();
        let cu_price_floor = self.cu_price_floor.clone();
        let cu_price_top = self.cu_price_top.clone();
        let solana_client = self.solana_client.clone();
        let cancellation_token = self.cancellation_token.clone();
        // Capped fallback used to re-seed if we never had a good poll.
        let fallback = config.cap(config.min_floor_microlamports);
        tokio::spawn(async move {
            while !cancellation_token.is_cancelled() {
                match poll_cu_price(&solana_client, &config).await {
                    Ok(v) => {
                        cu_price.store(v.bid, Ordering::Relaxed);
                        cu_price_floor.store(v.floor, Ordering::Relaxed);
                        cu_price_top.store(v.top, Ordering::Relaxed);
                    }
                    Err(e) => {
                        // Keep the last good values; seed the fallback if we never
                        // had one (all atomics, so none ever reads 0 on RPC-down).
                        tracing::warn!("priority-fee poll failed, keeping last cu_price: {e:?}");
                        for a in [&cu_price, &cu_price_floor, &cu_price_top] {
                            let _ = a.compare_exchange(
                                0, fallback, Ordering::Relaxed, Ordering::Relaxed,
                            );
                        }
                    }
                }
                tokio::time::sleep(poll_interval).await;
            }
            Ok(())
        })
    }
}
