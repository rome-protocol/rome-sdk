//! Module gating (emulator backend selection): every builder here that
//! drives `RomeEVMClient::emulate` / `TxBuilder::build_ix` (directly or via a
//! field of a type that does — `AtomicTx`, `IterativeTx`,
//! `TransmitTx`) is `emulator-inproc`-only. That is effectively every
//! concrete on-chain-instruction builder in this crate; the modules that stay
//! feature-agnostic are the ones that either take pre-built instructions as
//! input (`cross_chain_atomic`, `cross_rollup_atomic`), or are pure
//! decision/envelope logic with no `Emulation`-shaped state
//! (`gas_price`, `pack`'s planner). See the per-file
//! `TODO(emulator-rpc)` comments for the specific blocker.

#[cfg(feature = "emulator-inproc")]
mod alloc_resource;
#[cfg(feature = "emulator-inproc")]
mod atomic;
#[cfg(feature = "emulator-inproc")]
mod atomic_holder;
mod builder;
mod cross_chain_atomic;
mod cu_pad;
mod cross_rollup_atomic;
#[cfg(feature = "emulator-inproc")]
mod dealloc_resource;
mod gas_price;
pub(crate) use gas_price::spl_rate_usable;
#[cfg(feature = "emulator-inproc")]
mod iterative;
#[cfg(feature = "emulator-inproc")]
mod iterative_holder;
#[cfg(feature = "emulator-inproc")]
pub mod overlay;
pub mod pack;
#[cfg(feature = "emulator-inproc")]
pub mod pre_ix;
#[cfg(feature = "emulator-inproc")]
pub mod transmit_tx;
#[cfg(feature = "emulator-inproc")]
mod treasure;
#[cfg(feature = "emulator-inproc")]
mod estimate_call;
#[cfg(feature = "emulator-inproc")]
mod atomic_call;
#[cfg(feature = "emulator-inproc")]
mod estimate_store;

pub use {
    builder::*, cross_chain_atomic::*, cross_rollup_atomic::*,
    cu_pad::*,
    gas_price::PRICE_RESERVE,
    pack::*,
};
#[cfg(feature = "emulator-inproc")]
pub use {
    alloc_resource::*,
    atomic::{AtomicTx, EXTRA_HEAP, SENT_CU_PAD},
    atomic_holder::*, dealloc_resource::*, iterative::*, iterative_holder::*, overlay::*,
    transmit_tx::*, treasure::*, atomic_call::*, estimate_call::*, estimate_store::*,
};
