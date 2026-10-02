mod commitment;

pub use commitment::*;
use std::sync::Arc;

/// Async Atomic RPC client
pub type AsyncAtomicRpcClient = Arc<solana_client::nonblocking::rpc_client::RpcClient>;

/// Sync Atomic RPC client
pub type SyncAtomicRpcClient = Arc<solana_client::rpc_client::RpcClient>;
