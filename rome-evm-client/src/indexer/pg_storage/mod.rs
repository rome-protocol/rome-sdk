use {
    crate::error::{ProgramResult, RomeEvmError},
    diesel::{r2d2::ConnectionManager, PgConnection},
    r2d2::Pool,
};
pub mod config;
mod ethereum_block_storage;
mod solana_block_storage;
mod transaction_storage;
mod types;

pub type PgPool = Pool<ConnectionManager<PgConnection>>;
pub use {ethereum_block_storage::EthereumBlockStorage, solana_block_storage::SolanaBlockStorage};

/// Run pool work on a blocking thread instead of on a tokio worker.
///
/// Every query in this module is synchronous diesel over a blocking r2d2 pool.
/// Called straight from an `async fn`, both `pool.get()` and the query itself
/// block a tokio WORKER thread. On the proxy the pool size, the worker count and
/// the core count were all 16, so a handful of slow queries parked every worker:
/// the process stopped calling `accept()`, and a handler that returns a
/// hardcoded constant (`eth_chainId`) went from 0.0007s to 11.374s. Measured on
/// a devnet chain.
///
/// Resizing the pool does NOT fix this, which is worth stating because it is the
/// intuitive move: if the pool is larger than the worker count every worker can
/// still block inside a query, and if it is smaller they block waiting on
/// `get()`. The runtime dies either way. The fix is to not occupy workers at all.
///
/// `spawn_blocking` and not `block_in_place`: every storage test here is a bare
/// `#[tokio::test]`, i.e. a current-thread runtime, and `block_in_place` panics
/// on that flavour. `spawn_blocking` works on both.
///
/// Note this does not bound concurrency — the r2d2 pool still does that, and a
/// caller waiting on `get()` now waits on a blocking thread rather than a worker.
pub(crate) async fn with_conn<T, F>(pool: &PgPool, f: F) -> ProgramResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut PgConnection) -> ProgramResult<T> + Send + 'static,
{
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = pool.get()?;
        f(&mut conn)
    })
    .await
    .map_err(|e| RomeEvmError::Custom(format!("blocking storage task failed to join: {e}")))?
}
