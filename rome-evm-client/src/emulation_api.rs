//! Unified accessor API over `crate::Emulation`, hiding the shape difference
//! between the `emulator-inproc` type (`emulator::api::Emulation` — BTreeMap
//! / HashMap fields, `ExitReason` from the evm crate) and the `emulator-rpc`
//! type (`crate::emulator_wire::EmulationWire` — Vec-of-tuples + wire-shape
//! sub-types). Every downstream tx-building site should call these methods
//! rather than touching the underlying fields directly, so a single
//! implementation can serve both features.
//!
//! Downstream MIGRATION (phases C2-C5) is what actually retires the
//! `#[cfg(feature = "emulator-inproc")]` guards on the tx-building call
//! graph; this file is the foundation. No behavior changes here.
//!
//! Note on `ItemInput` (see below): the sketch this file was built from also
//! carried a `solana_sdk::account::Account` field alongside the six
//! rome-evm-shaped fields. That's dropped here — `solana_sdk::account::Account`
//! carries `rent_epoch` (meaningless to rome-evm's own per-account record)
//! and lacks `writable`/`signer` (which both concrete backends need). The six
//! explicit fields are exactly what `rome_evm::state::aux::Account` /
//! `emulator_wire::RomeAccountWire` require, and exactly what
//! `tx/builder.rs`'s `emulation.accounts.insert(pk, Item { .. })` call site
//! constructs today — see `tx/builder.rs`'s
//! `build_ix_surfaces_sysvar_when_emulation_lists_it` test.

use {
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::collections::HashMap,
};

/// Common view of an EVM address stored in an Emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H160Bytes(pub [u8; 20]);

// ---------------------------------------------------------------------
// AccountView
// ---------------------------------------------------------------------

/// Common view of a Rome EVM `Account` (rome-evm/program/src/state/aux.rs).
/// Fields match that struct — read-only accessors below.
pub struct AccountView<'a> {
    inner: AccountViewInner<'a>,
}

// Private enum — the whole point is that callers use accessors, not the inner
// type. Feature-gated variants stay hidden.
#[cfg(feature = "emulator-inproc")]
pub(crate) enum AccountViewInner<'a> {
    Inproc(&'a rome_evm::state::aux::Account),
    #[cfg(feature = "emulator-rpc")]
    Rpc(&'a crate::emulator_wire::RomeAccountWire),
}

#[cfg(all(not(feature = "emulator-inproc"), feature = "emulator-rpc"))]
pub(crate) enum AccountViewInner<'a> {
    Rpc(&'a crate::emulator_wire::RomeAccountWire),
}

impl<'a> AccountView<'a> {
    pub fn lamports(&self) -> u64 {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => a.lamports,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => a.lamports,
        }
    }

    pub fn data(&self) -> &[u8] {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => &a.data,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => &a.data,
        }
    }

    pub fn owner(&self) -> Pubkey {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => a.owner,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => Pubkey::try_from(&a.owner)
                .expect("emulator-rpc: server-produced base58 pubkey must decode"),
        }
    }

    pub fn executable(&self) -> bool {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => a.executable,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => a.executable,
        }
    }

    pub fn writable(&self) -> bool {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => a.writable,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => a.writable,
        }
    }

    pub fn signer(&self) -> bool {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            AccountViewInner::Inproc(a) => a.signer,
            #[cfg(feature = "emulator-rpc")]
            AccountViewInner::Rpc(a) => a.signer,
        }
    }
}

// ---------------------------------------------------------------------
// ItemView
// ---------------------------------------------------------------------

/// Common view of an Item stored in `emulation.accounts`.
pub struct ItemView<'a> {
    inner: ItemViewInner<'a>,
}

#[cfg(feature = "emulator-inproc")]
pub(crate) enum ItemViewInner<'a> {
    Inproc(&'a emulator::Item),
    #[cfg(feature = "emulator-rpc")]
    Rpc(&'a crate::emulator_wire::ItemWire),
}

#[cfg(all(not(feature = "emulator-inproc"), feature = "emulator-rpc"))]
pub(crate) enum ItemViewInner<'a> {
    Rpc(&'a crate::emulator_wire::ItemWire),
}

impl<'a> ItemView<'a> {
    pub fn account(&self) -> AccountView<'a> {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            ItemViewInner::Inproc(item) => AccountView {
                inner: AccountViewInner::Inproc(&item.account),
            },
            #[cfg(feature = "emulator-rpc")]
            ItemViewInner::Rpc(item) => AccountView {
                inner: AccountViewInner::Rpc(&item.account),
            },
        }
    }

    pub fn address(&self) -> Option<H160Bytes> {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            ItemViewInner::Inproc(item) => item.address.map(|h| H160Bytes(h.0)),
            #[cfg(feature = "emulator-rpc")]
            ItemViewInner::Rpc(item) => item.address.map(H160Bytes),
        }
    }
}

// ---------------------------------------------------------------------
// VmView
// ---------------------------------------------------------------------

/// Top-level tag of the VM's exit reason. Under `emulator-rpc` this is all
/// that's exposed — `ExitReasonWire`'s inner variant string (revert reason,
/// error debug string, ...) is not surfaced here. Tx-building only needs the
/// tag; callers that need the message go through `util::check_exit_reason`
/// (inproc-only today) or a future RPC-shaped equivalent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReasonKind {
    StepLimitReached,
    Succeed,
    Error,
    Revert,
    Fatal,
}

/// Common view of the VM state.
pub struct VmView<'a> {
    inner: VmViewInner<'a>,
}

#[cfg(feature = "emulator-inproc")]
pub(crate) enum VmViewInner<'a> {
    Inproc(&'a emulator::api::Vm),
    #[cfg(feature = "emulator-rpc")]
    Rpc(&'a crate::emulator_wire::VmWire),
}

#[cfg(all(not(feature = "emulator-inproc"), feature = "emulator-rpc"))]
pub(crate) enum VmViewInner<'a> {
    Rpc(&'a crate::emulator_wire::VmWire),
}

impl<'a> VmView<'a> {
    pub fn exit_reason_kind(&self) -> ExitReasonKind {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            VmViewInner::Inproc(vm) => match &vm.exit_reason {
                rome_evm::ExitReason::StepLimitReached => ExitReasonKind::StepLimitReached,
                rome_evm::ExitReason::Succeed(_) => ExitReasonKind::Succeed,
                rome_evm::ExitReason::Error(_) => ExitReasonKind::Error,
                rome_evm::ExitReason::Revert(_) => ExitReasonKind::Revert,
                rome_evm::ExitReason::Fatal(_) => ExitReasonKind::Fatal,
            },
            #[cfg(feature = "emulator-rpc")]
            VmViewInner::Rpc(vm) => match &vm.exit_reason {
                crate::emulator_wire::ExitReasonWire::StepLimitReached => {
                    ExitReasonKind::StepLimitReached
                }
                crate::emulator_wire::ExitReasonWire::Succeed(_) => ExitReasonKind::Succeed,
                crate::emulator_wire::ExitReasonWire::Error(_) => ExitReasonKind::Error,
                crate::emulator_wire::ExitReasonWire::Revert(_) => ExitReasonKind::Revert,
                crate::emulator_wire::ExitReasonWire::Fatal(_) => ExitReasonKind::Fatal,
            },
        }
    }

    pub fn return_value(&self) -> Option<&[u8]> {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            VmViewInner::Inproc(vm) => vm.return_value.as_deref(),
            #[cfg(feature = "emulator-rpc")]
            VmViewInner::Rpc(vm) => vm.return_value.as_ref().map(|r| r.0.as_slice()),
        }
    }

    pub fn steps_executed(&self) -> u64 {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            VmViewInner::Inproc(vm) => vm.steps_executed,
            #[cfg(feature = "emulator-rpc")]
            VmViewInner::Rpc(vm) => vm.steps_executed,
        }
    }

    pub fn iteration_count(&self) -> u64 {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            VmViewInner::Inproc(vm) => vm.iteration_count,
            #[cfg(feature = "emulator-rpc")]
            VmViewInner::Rpc(vm) => vm.iteration_count,
        }
    }

    pub fn exec_iteration_count(&self) -> Option<u64> {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            VmViewInner::Inproc(vm) => vm.exec_iteration_count,
            #[cfg(feature = "emulator-rpc")]
            VmViewInner::Rpc(vm) => vm.exec_iteration_count,
        }
    }
}

// ---------------------------------------------------------------------
// Flow
// ---------------------------------------------------------------------

/// Common view of `Flow` — matches the tag of the underlying enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowView {
    Atomic,
    Iterative,
    Unknown,
}

// ---------------------------------------------------------------------
// SlotsView
// ---------------------------------------------------------------------

/// Iterator adapter over the storage BTreeMap / Vec.
pub struct SlotsView<'a> {
    inner: SlotsViewInner<'a>,
}

// `emulator::state` is a private module (only `Bind`/`Item`/`ix_store` are
// re-exported at the crate root) — `Slots` (`BTreeMap<U256, bool>`) has no
// public alias, so the concrete type is spelled out here instead.
#[cfg(feature = "emulator-inproc")]
pub(crate) enum SlotsViewInner<'a> {
    Inproc(&'a std::collections::BTreeMap<rome_evm::U256, bool>),
    #[cfg(feature = "emulator-rpc")]
    Rpc(&'a Vec<crate::emulator_wire::StorageSlot>),
}

#[cfg(all(not(feature = "emulator-inproc"), feature = "emulator-rpc"))]
pub(crate) enum SlotsViewInner<'a> {
    Rpc(&'a Vec<crate::emulator_wire::StorageSlot>),
}

impl<'a> SlotsView<'a> {
    /// Yields (slot_value, is_original) pairs, converted to `ethers::U256`
    /// for cross-feature parity.
    ///
    /// Deviates from the sketch's `impl Iterator<..> + '_` return type:
    /// under a build with BOTH `emulator-inproc` and `emulator-rpc` enabled
    /// (a required verification combo — `--features "ci emulator-rpc"`),
    /// `SlotsViewInner` has both variants live in the same binary, so the
    /// two match arms below produce different concrete iterator types.
    /// `impl Trait` return position requires one concrete type; `Box<dyn
    /// Iterator<..>>` is the minimal fix.
    pub fn iter(&self) -> Box<dyn Iterator<Item = (ethers::types::U256, bool)> + 'a> {
        match &self.inner {
            #[cfg(feature = "emulator-inproc")]
            SlotsViewInner::Inproc(slots) => Box::new(
                slots
                    .iter()
                    .map(|(u, is_original)| (cast_u256_from_rome(*u), *is_original)),
            ),
            #[cfg(feature = "emulator-rpc")]
            SlotsViewInner::Rpc(slots) => Box::new(
                slots
                    .iter()
                    .map(|s| (u256_from_wire_le(&s.slot), s.is_original)),
            ),
        }
    }
}

#[cfg(feature = "emulator-inproc")]
fn cast_u256_from_rome(v: rome_evm::U256) -> ethers::types::U256 {
    let mut buf = [0u8; 32];
    v.to_big_endian(&mut buf);
    ethers::types::U256::from_big_endian(&buf)
}

#[cfg(feature = "emulator-rpc")]
fn u256_from_wire_le(w: &crate::emulator_wire::U256Wire) -> ethers::types::U256 {
    ethers::types::U256::from_little_endian(&w.0)
}

// ---------------------------------------------------------------------
// ItemInput
// ---------------------------------------------------------------------

/// Owned input for inserting an account into an Emulation (feature-agnostic).
/// Field shape mirrors `rome-evm/program/src/state/aux.rs::Account`
/// one-for-one (also `emulator_wire::RomeAccountWire`'s shape) — this is
/// exactly what `tx/builder.rs`'s `emulation.accounts.insert(pk, Item { .. })`
/// call site constructs today.
#[derive(Debug, Clone, Default)]
pub struct ItemInput {
    pub lamports: u64,
    pub data: Vec<u8>,
    pub owner: Pubkey,
    pub executable: bool,
    pub writable: bool,
    pub signer: bool,
    pub address: Option<H160Bytes>,
}

impl ItemInput {
    pub fn new(owner: Pubkey) -> Self {
        Self {
            owner,
            ..Default::default()
        }
    }

    pub fn with_lamports(mut self, lamports: u64) -> Self {
        self.lamports = lamports;
        self
    }

    pub fn with_data(mut self, data: Vec<u8>) -> Self {
        self.data = data;
        self
    }

    pub fn with_executable(mut self, executable: bool) -> Self {
        self.executable = executable;
        self
    }

    pub fn with_writable(mut self, writable: bool) -> Self {
        self.writable = writable;
        self
    }

    pub fn with_signer(mut self, signer: bool) -> Self {
        self.signer = signer;
        self
    }

    pub fn with_address(mut self, address: H160Bytes) -> Self {
        self.address = Some(address);
        self
    }
}

// ---------------------------------------------------------------------
// EmulationApi
// ---------------------------------------------------------------------

/// Unified accessor API over `crate::Emulation`. Downstream tx-building
/// code (phases C2-C5) migrates its direct field accesses onto these
/// methods instead.
pub trait EmulationApi {
    fn accounts_len(&self) -> usize;
    fn accounts_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, ItemView<'_>)> + '_>;
    /// Look up an Item by pubkey — returns None if absent.
    fn account(&self, pk: &Pubkey) -> Option<ItemView<'_>>;

    fn original_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_>;
    fn upgradeable_elf_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_>;

    /// Convenience for consumers that need an owned HashMap (e.g. Mollusk::new).
    fn original_accounts(&self) -> HashMap<Pubkey, Account> {
        self.original_iter().collect()
    }
    fn upgradeable_elf_accounts(&self) -> HashMap<Pubkey, Account> {
        self.upgradeable_elf_iter().collect()
    }

    fn storage_iter(&self) -> Box<dyn Iterator<Item = (H160Bytes, SlotsView<'_>)> + '_>;

    fn vm(&self) -> Option<VmView<'_>>;
    fn flow(&self) -> FlowView;

    // numeric getters — same shape both features
    fn alloc(&self) -> u64;
    fn dealloc(&self) -> u64;
    fn alloc_payed(&self) -> u64;
    fn dealloc_payed(&self) -> u64;
    fn gas(&self) -> u64;
    fn syscalls(&self) -> u64;

    // Mutation — Phase C3+ needs these too. Add now, keep API surface stable.
    fn insert_account(&mut self, pk: Pubkey, item: ItemInput);
    fn extend_original(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>);
    fn extend_upgradeable_elf(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>);
}

// ---------------------------------------------------------------------
// emulator-inproc impl
// ---------------------------------------------------------------------

#[cfg(feature = "emulator-inproc")]
impl EmulationApi for emulator::api::Emulation {
    fn accounts_len(&self) -> usize {
        self.accounts.len()
    }

    fn accounts_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, ItemView<'_>)> + '_> {
        Box::new(self.accounts.iter().map(|(pk, item)| {
            (
                *pk,
                ItemView {
                    inner: ItemViewInner::Inproc(item),
                },
            )
        }))
    }

    fn account(&self, pk: &Pubkey) -> Option<ItemView<'_>> {
        self.accounts.get(pk).map(|item| ItemView {
            inner: ItemViewInner::Inproc(item),
        })
    }

    fn original_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_> {
        Box::new(self.original.iter().map(|(pk, acc)| (*pk, acc.clone())))
    }

    fn upgradeable_elf_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_> {
        Box::new(
            self.upgradeable_elf
                .iter()
                .map(|(pk, acc)| (*pk, acc.clone())),
        )
    }

    fn storage_iter(&self) -> Box<dyn Iterator<Item = (H160Bytes, SlotsView<'_>)> + '_> {
        Box::new(self.storage.iter().map(|(h, slots)| {
            (
                H160Bytes(h.0),
                SlotsView {
                    inner: SlotsViewInner::Inproc(slots),
                },
            )
        }))
    }

    fn vm(&self) -> Option<VmView<'_>> {
        self.vm.as_ref().map(|vm| VmView {
            inner: VmViewInner::Inproc(vm),
        })
    }

    fn flow(&self) -> FlowView {
        match &self.flow {
            emulator::Flow::Atomic => FlowView::Atomic,
            emulator::Flow::Iterative => FlowView::Iterative,
            emulator::Flow::Unknown => FlowView::Unknown,
        }
    }

    fn alloc(&self) -> u64 {
        self.alloc as u64
    }
    fn dealloc(&self) -> u64 {
        self.dealloc as u64
    }
    fn alloc_payed(&self) -> u64 {
        self.alloc_payed as u64
    }
    fn dealloc_payed(&self) -> u64 {
        self.dealloc_payed as u64
    }
    fn gas(&self) -> u64 {
        self.gas
    }
    fn syscalls(&self) -> u64 {
        self.syscalls
    }

    fn insert_account(&mut self, pk: Pubkey, item: ItemInput) {
        let account = rome_evm::state::aux::Account {
            lamports: item.lamports,
            data: item.data,
            owner: item.owner,
            executable: item.executable,
            writable: item.writable,
            signer: item.signer,
        };
        let address = item.address.map(|h| rome_evm::H160::from(h.0));
        self.accounts
            .insert(pk, emulator::Item { account, address });
    }

    fn extend_original(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>) {
        self.original.extend(src);
    }

    fn extend_upgradeable_elf(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>) {
        self.upgradeable_elf.extend(src);
    }
}

// ---------------------------------------------------------------------
// emulator-rpc impl
// ---------------------------------------------------------------------

#[cfg(feature = "emulator-rpc")]
impl EmulationApi for crate::emulator_wire::EmulationWire {
    fn accounts_len(&self) -> usize {
        self.accounts.len()
    }

    fn accounts_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, ItemView<'_>)> + '_> {
        Box::new(self.accounts.iter().map(|(b58, item)| {
            let pk = Pubkey::try_from(b58)
                .expect("emulator-rpc: server-produced base58 pubkey must decode");
            (
                pk,
                ItemView {
                    inner: ItemViewInner::Rpc(item),
                },
            )
        }))
    }

    fn account(&self, pk: &Pubkey) -> Option<ItemView<'_>> {
        self.accounts.iter().find_map(|(b58, item)| {
            let decoded = Pubkey::try_from(b58)
                .expect("emulator-rpc: server-produced base58 pubkey must decode");
            (decoded == *pk).then(|| ItemView {
                inner: ItemViewInner::Rpc(item),
            })
        })
    }

    fn original_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_> {
        Box::new(self.original.iter().map(|(b58, acc)| {
            let pk = Pubkey::try_from(b58)
                .expect("emulator-rpc: server-produced base58 pubkey must decode");
            let account = Account::try_from(acc.clone())
                .expect("emulator-rpc: server-produced wire account must decode");
            (pk, account)
        }))
    }

    fn upgradeable_elf_iter(&self) -> Box<dyn Iterator<Item = (Pubkey, Account)> + '_> {
        Box::new(self.upgradeable_elf.iter().map(|(b58, acc)| {
            let pk = Pubkey::try_from(b58)
                .expect("emulator-rpc: server-produced base58 pubkey must decode");
            let account = Account::try_from(acc.clone())
                .expect("emulator-rpc: server-produced wire account must decode");
            (pk, account)
        }))
    }

    fn storage_iter(&self) -> Box<dyn Iterator<Item = (H160Bytes, SlotsView<'_>)> + '_> {
        Box::new(self.storage.iter().map(|(h, slots)| {
            (
                H160Bytes(*h),
                SlotsView {
                    inner: SlotsViewInner::Rpc(slots),
                },
            )
        }))
    }

    fn vm(&self) -> Option<VmView<'_>> {
        self.vm.as_ref().map(|vm| VmView {
            inner: VmViewInner::Rpc(vm),
        })
    }

    fn flow(&self) -> FlowView {
        match &self.flow {
            crate::emulator_wire::FlowWire::Atomic => FlowView::Atomic,
            crate::emulator_wire::FlowWire::Iterative => FlowView::Iterative,
            crate::emulator_wire::FlowWire::Unknown => FlowView::Unknown,
        }
    }

    fn alloc(&self) -> u64 {
        self.alloc
    }
    fn dealloc(&self) -> u64 {
        self.dealloc
    }
    fn alloc_payed(&self) -> u64 {
        self.alloc_payed
    }
    fn dealloc_payed(&self) -> u64 {
        self.dealloc_payed
    }
    fn gas(&self) -> u64 {
        self.gas
    }
    fn syscalls(&self) -> u64 {
        self.syscalls
    }

    fn insert_account(&mut self, pk: Pubkey, item: ItemInput) {
        let account = crate::emulator_wire::RomeAccountWire {
            lamports: item.lamports,
            data: item.data,
            owner: item.owner.into(),
            executable: item.executable,
            writable: item.writable,
            signer: item.signer,
        };
        let address = item.address.map(|h| h.0);
        let wire_item = crate::emulator_wire::ItemWire { account, address };
        let key: crate::emulator_wire::Base58Pubkey = pk.into();

        if let Some(slot) = self.accounts.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = wire_item;
        } else {
            self.accounts.push((key, wire_item));
        }
    }

    fn extend_original(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>) {
        self.original
            .extend(src.into_iter().map(|(pk, acc)| (pk.into(), acc.into())));
    }

    fn extend_upgradeable_elf(&mut self, src: impl IntoIterator<Item = (Pubkey, Account)>) {
        self.upgradeable_elf
            .extend(src.into_iter().map(|(pk, acc)| (pk.into(), acc.into())));
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(all(test, feature = "emulator-inproc"))]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap as StdHashMap};

    fn empty_emulation() -> emulator::api::Emulation {
        emulator::api::Emulation {
            accounts: BTreeMap::new(),
            original: StdHashMap::new(),
            upgradeable_elf: StdHashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 7,
            syscalls: 3,
            flow: emulator::Flow::Unknown,
        }
    }

    /// Pins the trait's compile-shape: construct an inproc `Emulation`,
    /// exercise numeric getters, `flow()`, `vm()`, `original_accounts()`,
    /// then round-trip `insert_account` + `account()` + `AccountView`.
    #[test]
    fn emulation_api_compile_shape_smoke() {
        let mut emu = empty_emulation();

        assert_eq!(emu.accounts_len(), 0);
        assert_eq!(emu.gas(), 7);
        assert_eq!(emu.syscalls(), 3);
        assert_eq!(emu.alloc(), 0);
        assert_eq!(emu.dealloc(), 0);
        assert_eq!(emu.alloc_payed(), 0);
        assert_eq!(emu.dealloc_payed(), 0);
        assert_eq!(emu.flow(), FlowView::Unknown);
        assert!(emu.vm().is_none());
        assert!(emu.original_accounts().is_empty());
        assert!(emu.upgradeable_elf_accounts().is_empty());
        assert_eq!(emu.accounts_iter().count(), 0);
        assert_eq!(emu.storage_iter().count(), 0);

        let pk = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        emu.insert_account(
            pk,
            ItemInput::new(owner)
                .with_lamports(5)
                .with_writable(true)
                .with_signer(false)
                .with_address(H160Bytes([7u8; 20])),
        );

        assert_eq!(emu.accounts_len(), 1);
        let item = emu.account(&pk).expect("just-inserted account present");
        let account = item.account();
        assert_eq!(account.lamports(), 5);
        assert_eq!(account.owner(), owner);
        assert!(account.writable());
        assert!(!account.signer());
        assert_eq!(item.address(), Some(H160Bytes([7u8; 20])));
    }
}
