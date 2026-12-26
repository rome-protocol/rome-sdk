// Backend features are additive: enabling both compiles in InprocEmulator +
// RpcEmulator, and Client::new picks between them at runtime (EMULATOR_RPC_URL
// env var → RpcEmulator; else InprocEmulator). But at least one must be
// enabled so at least one backend exists.
#[cfg(not(any(feature = "emulator-inproc", feature = "emulator-rpc")))]
compile_error!(
    "must enable at least one of `emulator-inproc` (default) or `emulator-rpc`"
);

#[cfg(feature = "emulator-inproc")]
mod account_storage_async_adapter;
mod client;
mod client_state_advance;
mod elf;
pub mod emulation_api;
pub mod emulator_backend;
pub mod emulator_wire;
pub mod error;
pub mod indexer;
pub mod instruction;
pub mod price_manager;
#[cfg(feature = "emulator-inproc")]
pub mod read_watch;
pub mod resources;
#[cfg(feature = "emulator-inproc")]
pub mod solana_emulator;
pub mod tx;
pub mod util;

pub use {
    client::RomeEVMClient,
    elf::BuildInfo,
    emulation_api::{
        AccountView, EmulationApi, ExitReasonKind, FlowView, H160Bytes, ItemInput, ItemView,
        SlotsView, VmView,
    },
    emulator_backend::{EmulatorBackend, EmulatorBackendError},
    resources::*,
};

#[cfg(feature = "emulator-inproc")]
pub use {emulator, rome_evm};

// `crate::Emulation` / `crate::Flow` / `crate::AccountStorage` — feature
// aliases so callers write one type name regardless of backend
// (in-process vs. emulator-rpc). The two backends do NOT share a field-compatible
// shape: `emulator-inproc`'s `Emulation`/`Flow` are the real rome-evm
// types (`BTreeMap`/`HashMap`-keyed); `emulator-rpc`'s are the serde wire
// mirrors in `emulator_wire.rs` (`Vec<(Base58Pubkey, _)>`-keyed). Code that
// indexes into shape-specific fields (e.g. `emu.accounts.get(&k)`) needs a
// `#[cfg(feature = "...")]` branch per backend — see callers in `tx/*.rs`.
// There is no `emulator-rpc` counterpart for `AccountStorage`: the trait is
// defined in the `emulator` crate itself, which isn't a dependency under
// `emulator-rpc` — RPC-backend callers pass `Vec<(Pubkey, Account)>`
// overrides instead (see `EmulatorBackend::emulate`).
#[cfg(feature = "emulator-inproc")]
pub use emulator::account_storage::AccountStorage;
#[cfg(feature = "emulator-inproc")]
pub use emulator::{Emulation, Flow};
// `not(emulator-inproc)` here (rather than a plain `emulator-rpc` gate) so a
// build that enables both features (e.g. `--features emulator-rpc,ci`, since
// `ci` pulls in `emulator-inproc`) prefers the inproc alias instead of a
// duplicate-definition error — the mutual-exclusion `compile_error!` guard
// between the two backends is tracked as a follow-up.
#[cfg(all(feature = "emulator-rpc", not(feature = "emulator-inproc")))]
pub use emulator_wire::{EmulationWire as Emulation, FlowWire as Flow};

pub const CARGO_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
