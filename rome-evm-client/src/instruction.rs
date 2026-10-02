//! rome-sdk's own copy of the rome-evm `Instruction` discriminants.
//!
//! Under `emulator-inproc`, a `#[test]` (below) locks these against
//! `emulator::Instruction` so drift breaks CI. Under `emulator-rpc` no
//! rome-evm crate dep exists; drift is caught by integration
//! tests hitting the on-chain program (a wrong tag byte → tx reject).

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    DoTx = 0,
    Deposit = 1,
    TransmitTx = 2,
    DoTxHolder = 3,
    DoTxIterative = 4,
    DoTxHolderIterative = 5,
    RegOwner = 6,
    /// Vestigial — the program rejects these as `unsupported` (wire numbering
    /// preserved; the client-side ALT subsystem that emitted them is gone).
    AltAlloc = 7,
    /// Vestigial — see `AltAlloc`.
    AltDealloc = 8,
    CreateTreasure = 9,
    JoinTreasure = 10,
    AllocResource = 11,
    DeallocResource = 12,
    MetaHook = 13,
    _RetiredSettleInbound = 14,
    SettleInboundBridge = 15,
    DoTxBatch = 16,
    DoTxUnsigned = 17,
    ActivateAta = 18,
    DoCall = 19,
    DoCallIterative = 20,
    SettleInboundBridgeV2 = 21,
}

#[cfg(all(test, feature = "emulator-inproc"))]
mod drift_check {
    use super::Instruction as Wire;
    use emulator::Instruction as Onchain;

    macro_rules! assert_slot {
        ($v:ident) => {
            assert_eq!(
                Wire::$v as u8,
                Onchain::$v as u8,
                concat!("drift on ", stringify!($v))
            );
        };
    }

    #[test]
    fn instruction_discriminants_match_onchain() {
        assert_slot!(DoTx);
        assert_slot!(Deposit);
        assert_slot!(TransmitTx);
        assert_slot!(DoTxHolder);
        assert_slot!(DoTxIterative);
        assert_slot!(DoTxHolderIterative);
        assert_slot!(RegOwner);
        assert_slot!(AltAlloc);
        assert_slot!(AltDealloc);
        assert_slot!(CreateTreasure);
        assert_slot!(JoinTreasure);
        assert_slot!(AllocResource);
        assert_slot!(DeallocResource);
        assert_slot!(MetaHook);
        assert_slot!(_RetiredSettleInbound);
        assert_slot!(SettleInboundBridge);
        assert_slot!(DoTxBatch);
        assert_slot!(DoTxUnsigned);
        assert_slot!(ActivateAta);
        assert_slot!(DoCall);
        assert_slot!(DoCallIterative);
        assert_slot!(SettleInboundBridgeV2);
    }
}
