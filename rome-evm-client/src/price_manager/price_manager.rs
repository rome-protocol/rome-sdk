use {crate::error::ProgramResult, async_trait::async_trait, tokio::task::JoinHandle};

#[async_trait]
pub trait PriceManager: Send + Sync {
    async fn rate(&self) -> ProgramResult<f64>;

    fn execute(&self) -> JoinHandle<anyhow::Result<()>>;
}
