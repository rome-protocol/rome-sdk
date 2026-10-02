//! Error-path check for `RpcEmulator`: a dead/unreachable endpoint must
//! return `Err(EmulatorBackendError::Rpc(_))` cleanly (no panic, no hang),
//! with the RPC method name propagated into the error message. Happy-path
//! (real emulator-rpc service) coverage is out of scope here.
#![cfg(feature = "emulator-rpc")]

use {
    ethers::types::H160,
    rome_evm_client::{emulator_backend::RpcEmulator, EmulatorBackend, EmulatorBackendError},
    solana_sdk::pubkey::Pubkey,
};

#[tokio::test]
async fn eth_get_balance_against_unreachable_endpoint_returns_rpc_error() {
    let emulator =
        RpcEmulator::new("http://127.0.0.1:1", Pubkey::new_unique(), 200010, "http://127.0.0.1:2")
            .expect("client construction must not fail for a well-formed, merely-unreachable URL");

    let result = emulator
        .eth_get_balance(Pubkey::new_unique(), H160::from([0u8; 20]), 200010)
        .await;

    match result {
        Err(EmulatorBackendError::Rpc(msg)) => {
            assert!(
                msg.contains("emulator_eth_get_balance"),
                "expected method name in error message, got: {msg}"
            );
        }
        other => panic!("expected Err(EmulatorBackendError::Rpc(_)), got: {other:?}"),
    }
}
