//! Boot-time feature-gate detection — the pure-v1 binary refuses to start
//! unless the gate is active. See `batch::v1` for the v1 composer this
//! guards.

use {
    crate::solana_rpc_client::SolanaRpcClient,
    solana_client::client_error::Result as ClientResult,
    solana_sdk::pubkey::Pubkey,
    std::str::FromStr,
};

/// SIMD-0385 "Transaction V1" feature-gate account
/// (`agave-feature-set-4.2.1/src/lib.rs:1515,2613`).
pub const TX_V1_FEATURE_GATE: &str = "txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL";

/// Whether the v1-transaction feature gate is active on the cluster `client`
/// talks to. Active iff the feature account exists AND its data parses as
/// `activated_at: Some(_)` — an absent account, or one with `activated_at: None`
/// (queued but not yet activated), both mean "not active yet". An RPC error
/// is propagated (NOT defaulted to `false`) so a transient RPC failure can't
/// silently report the gate as inactive — the caller (`require_v1_gate`)
/// decides the fail-closed startup policy.
pub async fn tx_v1_gate_active(client: &dyn SolanaRpcClient) -> ClientResult<bool> {
    let gate = Pubkey::from_str(TX_V1_FEATURE_GATE).expect("valid pubkey literal");
    let commitment = client.commitment();
    let account = client.get_account_with_commitment(&gate, commitment).await?.value;

    Ok(match account {
        None => false,
        Some(account) => parse_feature_activated(&account.data),
    })
}

/// Boot assert for the pure-v1 binary: `Err` (refuse startup) unless the
/// SIMD-0385 gate is active on the cluster. `active` is the caller's
/// already-resolved `tx_v1_gate_active` result — this fn is pure so the
/// gate-inactive startup path is unit-testable without an RPC client.
pub fn require_v1_gate(active: bool) -> Result<(), V1GateError> {
    if active {
        Ok(())
    } else {
        Err(V1GateError)
    }
}

/// The SIMD-0385 v1-transaction gate is not active on this cluster — this
/// build composes only v1 transactions and refuses to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V1GateError;

impl std::fmt::Display for V1GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "v1 gate ({TX_V1_FEATURE_GATE}) not active on this cluster — this build composes \
             only v1 transactions — refusing startup"
        )
    }
}

impl std::error::Error for V1GateError {}

/// Feature-gate account wire layout: a 1-byte `Option` discriminant followed by
/// an 8-byte little-endian `u64` slot when `Some` — i.e. Borsh-encoded
/// `Option<u64>` (`solana-feature-gate-interface`'s `Feature { activated_at:
/// Option<u64> }`). `data[0] == 1` means `activated_at: Some(_)`; `0` (or a
/// too-short/malformed account) means `None` / not active.
fn parse_feature_activated(data: &[u8]) -> bool {
    matches!(data.first(), Some(1)) && data.len() >= 9
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::solana_rpc_client::SolanaRpcClient,
        async_trait::async_trait,
        solana_client::{
            client_error::{ClientError, ClientErrorKind, Result as ClientResult},
            rpc_client::GetConfirmedSignaturesForAddress2Config,
            rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
            rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResponseContext, RpcResult},
        },
        solana_commitment_config::CommitmentConfig,
        solana_sdk::{
            account::Account, clock::Slot, hash::Hash, signature::Signature,
            transaction::VersionedTransaction,
        },
        solana_transaction_status::{
            EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
        },
    };

    enum Reply {
        Account(Option<Account>),
        Err,
    }

    /// A `SolanaRpcClient` that answers `get_account_with_commitment` with one
    /// canned reply; every other method is unreachable for this gate-only test.
    struct MockClient(Reply);

    #[async_trait]
    impl SolanaRpcClient for MockClient {
        #[cfg(feature = "emulator-inproc")]
        fn get_account_storage(&self) -> std::sync::Arc<dyn emulator::account_storage::AccountStorage> {
            unimplemented!()
        }
        async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
            unimplemented!()
        }
        async fn get_slot(&self) -> ClientResult<Slot> {
            unimplemented!()
        }
        async fn send_and_confirm_transaction(
            &self,
            _tx: &VersionedTransaction,
        ) -> ClientResult<Signature> {
            unimplemented!()
        }
        async fn send_and_confirm_transaction_with_spinner_and_config(
            &self,
            _transaction: &VersionedTransaction,
            _commitment: CommitmentConfig,
            _config: RpcSendTransactionConfig,
        ) -> ClientResult<Signature> {
            unimplemented!()
        }
        fn commitment(&self) -> CommitmentConfig {
            CommitmentConfig::confirmed()
        }
        async fn get_first_available_block(&self) -> ClientResult<Slot> {
            unimplemented!()
        }
        async fn get_block_with_config(
            &self,
            _slot: Slot,
            _config: RpcBlockConfig,
        ) -> ClientResult<UiConfirmedBlock> {
            unimplemented!()
        }
        async fn get_signatures_for_address_with_config(
            &self,
            _address: &Pubkey,
            _config: GetConfirmedSignaturesForAddress2Config,
        ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
            unimplemented!()
        }
        async fn get_transaction_with_config(
            &self,
            _signature: &Signature,
            _config: RpcTransactionConfig,
        ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
            unimplemented!()
        }
        fn url(&self) -> String {
            "mock://gate".to_string()
        }
        async fn get_slot_with_commitment(
            &self,
            _commitment_config: CommitmentConfig,
        ) -> ClientResult<Slot> {
            unimplemented!()
        }
        async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> {
            unimplemented!()
        }
        async fn get_account_with_commitment(
            &self,
            _pubkey: &Pubkey,
            _commitment_config: CommitmentConfig,
        ) -> RpcResult<Option<Account>> {
            match &self.0 {
                Reply::Account(acc) => Ok(solana_client::rpc_response::Response {
                    context: RpcResponseContext {
                        slot: 0,
                        api_version: None,
                    },
                    value: acc.clone(),
                }),
                Reply::Err => Err(ClientError::from(ClientErrorKind::Custom("rpc down".to_string()))),
            }
        }
        async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
            unimplemented!()
        }
        async fn get_signature_statuses(
            &self,
            _sigs: &[Signature],
        ) -> ClientResult<Vec<Option<TransactionStatus>>> {
            unimplemented!()
        }
        async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> {
            unimplemented!()
        }
    }

    fn feature_account(activated: bool) -> Account {
        let mut data = vec![0u8; 9];
        if activated {
            data[0] = 1;
            data[1..9].copy_from_slice(&42u64.to_le_bytes());
        }
        Account {
            lamports: 1,
            data,
            owner: Pubkey::default(),
            executable: false,
            rent_epoch: 0,
        }
    }

    // test 9: version_select_boot_gate — activated feature account → true.
    #[tokio::test]
    async fn gate_active_when_activated_at_is_some() {
        let client = MockClient(Reply::Account(Some(feature_account(true))));
        assert!(tx_v1_gate_active(&client).await.unwrap());
    }

    // account with activated_at: None → false.
    #[tokio::test]
    async fn gate_inactive_when_activated_at_is_none() {
        let client = MockClient(Reply::Account(Some(feature_account(false))));
        assert!(!tx_v1_gate_active(&client).await.unwrap());
    }

    // absent account → false.
    #[tokio::test]
    async fn gate_inactive_when_account_absent() {
        let client = MockClient(Reply::Account(None));
        assert!(!tx_v1_gate_active(&client).await.unwrap());
    }

    // RPC error → Err (NOT false) — the caller must see the failure, not a
    // silently-downgraded "inactive".
    #[tokio::test]
    async fn gate_propagates_rpc_error() {
        let client = MockClient(Reply::Err);
        assert!(tx_v1_gate_active(&client).await.is_err());
    }

    // B4: `require_v1_gate` is the pure-v1 binary's boot assert — active =
    // Ok, inactive = a named Err (refuse startup), never a silent downgrade.
    #[test]
    fn require_v1_gate_active_is_ok() {
        assert!(require_v1_gate(true).is_ok());
    }

    #[test]
    fn require_v1_gate_inactive_is_err() {
        let err = require_v1_gate(false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(TX_V1_FEATURE_GATE), "error must name the feature pubkey: {msg}");
        assert!(msg.contains("refusing startup"), "error must say it refuses startup: {msg}");
    }
}
