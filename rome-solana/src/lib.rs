// Backend features are additive; at least one must be enabled.
#[cfg(not(any(feature = "emulator-inproc", feature = "emulator-rpc")))]
compile_error!(
    "must enable at least one of `emulator-inproc` (default) or `emulator-rpc`"
);

/// Single-account reads that keep the transport error (opt-in).
#[cfg(feature = "emulator-inproc")]
pub mod account_reads;
/// Batch of instructions
pub mod batch;
/// Solana config
pub mod config;
/// Transaction confirmation strategies (batched poll / ws-subscribe / hybrid)
pub mod confirm;
/// Primary / fallback RPC failover (default off).
pub mod failover;
/// Boot-time v1 feature-gate detection — the pure-v1 binary's startup assert.
pub mod gate;
/// Geyser interface
pub mod geyser;
/// Indexing strategies for data from solana node.
pub mod indexers;
/// Submit-side load splitter across N Solana RPC nodes.
pub mod load_split_client;
/// Solana Payer
pub mod payer;
/// Scrub provider URLs (keys in path/query/userinfo) before logging.
pub mod redact;
pub mod solana_rpc_client;
/// Solana tower
pub mod tower;
pub mod tracker;
/// Types related to solana.
pub mod types;
