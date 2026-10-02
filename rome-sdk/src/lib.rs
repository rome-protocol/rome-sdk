// #![warn(missing_docs)]
// #![doc = include_str!("../../README.md")]

// Backend features are additive; at least one must be enabled.
#[cfg(not(any(feature = "emulator-inproc", feature = "emulator-rpc")))]
compile_error!(
    "must enable at least one of `emulator-inproc` (default) or `emulator-rpc`"
);

/// Rome evm client interface.
pub use rome_evm_client;
/// Generic Jito Block Engine bundle submission primitive. Re-exported so
/// builders integrating Rome (Cardo, Compound, MetaHook, etc.) only need
/// one Cargo dep (`rome-sdk`) rather than pulling `rome-jito-bundler`
/// independently. Public types: [`rome_jito_bundler::BundleBuilder`],
/// [`rome_jito_bundler::BundleHandle`], [`rome_jito_bundler::BundlerConfig`],
/// [`rome_jito_bundler::TipStrategy`], etc.
pub use rome_jito_bundler;
/// Adapters for Meteora DEX
pub use rome_meteora;
/// Interface to Solana functionalities
pub use rome_solana;
/// General utilities for the library.
pub use rome_utils;

mod config;
pub mod jito_bridge;
mod rome;
mod tx;

pub use jito_bridge::{evm_priority_fee_to_jito_tip, TipClamp};
pub use {config::*, rome::*, tx::*};
