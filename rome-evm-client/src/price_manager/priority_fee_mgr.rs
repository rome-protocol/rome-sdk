use {
    super::priority_fee_cfg::*,
    crate::error::ProgramResult,
    async_trait::async_trait,
    rome_solana::{types::AsyncAtomicRpcClient},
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

#[async_trait]
pub trait PriorityFeeMgr: Send + Sync {
    fn cu_price(&self) -> u64;
    fn execute(&self) -> JoinHandle<anyhow::Result<()>>;
}

pub struct RpcFeeMgr {
    cfg: PriFeeCfg,
    poll_interval: Duration,
    cu_price: Arc<AtomicU64>,
    cli: AsyncAtomicRpcClient,
    token: CancellationToken,
}

async fn poll_cu_price(cli: &AsyncAtomicRpcClient, cfg: &PriFeeCfg) -> ProgramResult<u64> {
    let fees = cli
        .get_recent_prioritization_fees(&[])
        .await
        .map_err(|e| crate::error::RomeEvmError::Custom(format!("getRecentPrioritizationFees: {e:?}")))?;

    let vec: Vec<u64> = fees.iter().map(|f| f.prioritization_fee).collect();

    Ok(cfg.cu_price(vec))
}

impl RpcFeeMgr {
    pub async fn new(
        cli: AsyncAtomicRpcClient,
        cfg: PriFeeCfg,
        poll_interval: Duration,
        token: CancellationToken,
    ) -> ProgramResult<Self> {

        let fallback = cfg.cap(cfg.min_microlamports);
        let fee = poll_cu_price(&cli, &cfg)
            .await
            .unwrap_or(fallback);

        Ok(Self {
            cfg,
            poll_interval,
            cu_price: Arc::new(AtomicU64::new(fee)),
            cli,
            token,
        })
    }
}

#[async_trait]
impl PriorityFeeMgr for RpcFeeMgr {
    fn cu_price(&self) -> u64 {
        self.cu_price.load(Ordering::Relaxed)
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        let cfg = self.cfg;
        let poll_interval = self.poll_interval;
        let cu_price = self.cu_price.clone();
        let cli = self.cli.clone();
        let token = self.token.clone();
        let fallback = cfg.cap(cfg.min_microlamports);

        tokio::spawn(async  move {
            {
                let mut interval = tokio::time::interval(poll_interval);

                loop {
                    tokio::select! {
                        _ = token.cancelled() => {
                            tracing::info!("priority_fee_mgr shutdown");
                            break;
                        },
                        _ = interval.tick() => {
                                match poll_cu_price(&cli, &cfg).await {
                                    Ok(x) => cu_price.store(x, Ordering::Relaxed),
                                    Err(e) => {
                                        tracing::warn!("priority-fee poll failed, keeping last cu_price: {e:?}");
                                        let _ = cu_price.compare_exchange(
                                            0, fallback, Ordering::Relaxed, Ordering::Relaxed,
                                        );
                                    }
                                }
                        }
                    }
                }

                Ok(())
            }
        })
    }
}
