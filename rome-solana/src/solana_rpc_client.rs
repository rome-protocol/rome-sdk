#[cfg(feature = "emulator-inproc")]
use emulator::account_storage::AccountStorage;
use {
    async_trait::async_trait,
    solana_client::{
        client_error::{ClientErrorKind, Result as ClientResult},
        nonblocking::rpc_client::RpcClient as AsyncRpcClient,
        rpc_client::{GetConfirmedSignaturesForAddress2Config, RpcClient},
        rpc_config::{
            RpcAccountInfoConfig, RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig,
            UiAccountEncoding, UiDataSliceConfig,
        },
        rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResult},
    },
    solana_commitment_config::CommitmentConfig,
    solana_sdk::{
        account::Account, clock::Slot, hash::Hash, pubkey::Pubkey, signature::Signature,
        transaction::VersionedTransaction,
    },
    solana_transaction_status::{
        EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
    },
    std::sync::Arc,
};

#[async_trait]
pub trait SolanaRpcClient: Send + Sync {
    /// TODO(emulator-rpc): `AccountStorage` has no RPC-backend counterpart
    /// (the trait lives in the `emulator` crate itself, which isn't a
    /// dependency under `emulator-rpc`) — this accessor stays inproc-only
    /// until callers move to a `Vec<(Pubkey, Account)>`-style override.
    #[cfg(feature = "emulator-inproc")]
    fn get_account_storage(&self) -> Arc<dyn AccountStorage>;

    /// One concrete read node for a whole request. A client that spreads reads
    /// over several nodes (`LoadSplitClient`) returns the node it chose, so the
    /// caller can take its account storage AND its bounded reads from that one
    /// node (one RPC view); every other client has a single read node and returns
    /// `None`, meaning "use me". The pre-instruction path is the only caller.
    fn pinned_read_client(&self) -> Option<Arc<dyn SolanaRpcClient>> {
        None
    }

    async fn get_latest_blockhash(&self) -> ClientResult<Hash>;

    async fn get_slot(&self) -> ClientResult<Slot>;

    async fn send_and_confirm_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> ClientResult<Signature>;

    async fn send_and_confirm_transaction_with_spinner_and_config(
        &self,
        transaction: &VersionedTransaction,
        commitment: CommitmentConfig,
        config: RpcSendTransactionConfig,
    ) -> ClientResult<Signature>;

    fn commitment(&self) -> CommitmentConfig;

    async fn get_first_available_block(&self) -> ClientResult<Slot>;

    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
    ) -> ClientResult<UiConfirmedBlock>;

    async fn get_signatures_for_address_with_config(
        &self,
        address: &Pubkey,
        config: GetConfirmedSignaturesForAddress2Config,
    ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>>;

    async fn get_transaction_with_config(
        &self,
        signature: &Signature,
        config: RpcTransactionConfig,
    ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta>;

    fn url(&self) -> String;

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot>;

    async fn get_minimum_balance_for_rent_exemption(&self, data_len: usize) -> ClientResult<u64>;

    async fn get_account_with_commitment(
        &self,
        pubkey: &Pubkey,
        commitment_config: CommitmentConfig,
    ) -> RpcResult<Option<Account>>;

    async fn get_account_data(&self, pubkey: &Pubkey) -> ClientResult<Vec<u8>>;

    /// `getMultipleAccounts` with `dataSlice { offset: 0, length: slice_len }`:
    /// the result has one entry per key, in order, and each account's `data` holds
    /// at most the first `slice_len` bytes (an account longer than that is cut, so
    /// a caller that asks for `cap + 1` can tell "longer than cap" without ever
    /// downloading the rest). Lamports, owner and the executable flag are the
    /// account's own. At most 100 keys per call (the RPC limit).
    ///
    /// The default refuses: a client that does not implement the bounded read must
    /// never fall back to an unbounded one.
    async fn get_multiple_accounts_sliced(
        &self,
        pubkeys: &[Pubkey],
        slice_len: usize,
    ) -> ClientResult<Vec<Option<Account>>> {
        let _ = (pubkeys, slice_len);
        Err(ClientErrorKind::Custom(
            "bounded account read is not supported by this client".to_string(),
        )
        .into())
    }

    /// Batched signature statuses, used by the confirmation poll backend.
    async fn get_signature_statuses(
        &self,
        sigs: &[Signature],
    ) -> ClientResult<Vec<Option<TransactionStatus>>>;

    /// Submit a transaction without waiting for confirmation (skip_preflight).
    async fn send_transaction(&self, tx: &VersionedTransaction) -> ClientResult<Signature>;
}

#[async_trait]
impl SolanaRpcClient for AsyncRpcClient {
    #[cfg(feature = "emulator-inproc")]
    fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
        // Reuse one shared AccountStorage client per (url, commitment) instead of opening a
        // fresh TCP+TLS connection on every account fetch (the per-call churn: ~4.7 conns/tx,
        // ~20k TIME-WAIT, TLS-handshake CPU). A bounded request timeout makes a stale/dropped
        // connection fail fast (the SDK then re-fetches on a healthy one) rather than hang —
        // the dead-socket cure, without discarding the connection every call.
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use std::time::Duration;
        static CACHE: OnceLock<Mutex<HashMap<String, Arc<dyn AccountStorage>>>> = OnceLock::new();
        // Opt-in: a URL registered from `SolanaConfig` reads a single account
        // through `getMultipleAccounts`, so a node 503 stays a transport error. Not
        // registered (the default): the exact storage and cache key it always had.
        let via_multiple = crate::account_reads::is_enabled_for_url(&self.url());
        let key = if via_multiple {
            format!("{}#{:?}#via-multiple", self.url(), self.commitment().commitment)
        } else {
            format!("{}#{:?}", self.url(), self.commitment().commitment)
        };
        let mut cache = CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .expect("account-storage cache mutex poisoned");
        cache
            .entry(key)
            .or_insert_with(|| {
                let client = RpcClient::new_with_timeout_and_commitment(
                    self.url(),
                    Duration::from_secs(30),
                    self.commitment(),
                );
                let storage: Arc<dyn AccountStorage> = if via_multiple {
                    Arc::new(crate::account_reads::MultiReadStorage::new(
                        client,
                        self.commitment(),
                    ))
                } else {
                    Arc::new(client)
                };
                storage
            })
            .clone()
    }

    async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
        AsyncRpcClient::get_latest_blockhash(self).await
    }

    async fn get_slot(&self) -> ClientResult<Slot> {
        AsyncRpcClient::get_slot(self).await
    }

    async fn send_and_confirm_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> ClientResult<Signature> {
        AsyncRpcClient::send_and_confirm_transaction(self, tx).await
    }

    async fn send_and_confirm_transaction_with_spinner_and_config(
        &self,
        transaction: &VersionedTransaction,
        commitment: CommitmentConfig,
        config: RpcSendTransactionConfig,
    ) -> ClientResult<Signature> {
        AsyncRpcClient::send_and_confirm_transaction_with_spinner_and_config(
            self,
            transaction,
            commitment,
            config,
        )
        .await
    }

    fn commitment(&self) -> CommitmentConfig {
        AsyncRpcClient::commitment(self)
    }

    async fn get_first_available_block(&self) -> ClientResult<Slot> {
        AsyncRpcClient::get_first_available_block(self).await
    }

    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
    ) -> ClientResult<UiConfirmedBlock> {
        AsyncRpcClient::get_block_with_config(self, slot, config).await
    }

    async fn get_signatures_for_address_with_config(
        &self,
        address: &Pubkey,
        config: GetConfirmedSignaturesForAddress2Config,
    ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
        AsyncRpcClient::get_signatures_for_address_with_config(self, address, config).await
    }

    async fn get_transaction_with_config(
        &self,
        signature: &Signature,
        config: RpcTransactionConfig,
    ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
        AsyncRpcClient::get_transaction_with_config(self, signature, config).await
    }

    fn url(&self) -> String {
        AsyncRpcClient::url(self)
    }

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot> {
        AsyncRpcClient::get_slot_with_commitment(self, commitment_config).await
    }

    async fn get_minimum_balance_for_rent_exemption(&self, data_len: usize) -> ClientResult<u64> {
        AsyncRpcClient::get_minimum_balance_for_rent_exemption(self, data_len).await
    }

    async fn get_account_with_commitment(
        &self,
        pubkey: &Pubkey,
        commitment_config: CommitmentConfig,
    ) -> RpcResult<Option<Account>> {
        AsyncRpcClient::get_account_with_commitment(self, pubkey, commitment_config).await
    }

    async fn get_account_data(&self, pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
        self.get_account_data(pubkey).await
    }

    async fn get_multiple_accounts_sliced(
        &self,
        pubkeys: &[Pubkey],
        slice_len: usize,
    ) -> ClientResult<Vec<Option<Account>>> {
        let config = RpcAccountInfoConfig {
            encoding: Some(UiAccountEncoding::Base64),
            data_slice: Some(UiDataSliceConfig {
                offset: 0,
                length: slice_len,
            }),
            commitment: Some(AsyncRpcClient::commitment(self)),
            min_context_slot: None,
        };
        let response = self
            .get_multiple_ui_accounts_with_config(pubkeys, config)
            .await?;
        response
            .value
            .into_iter()
            .map(|ui_account| match ui_account {
                None => Ok(None),
                Some(ui_account) => ui_account.to_account().map(Some).ok_or_else(|| {
                    ClientErrorKind::Custom("account data could not be decoded".to_string())
                        .into()
                }),
            })
            .collect()
    }

    async fn get_signature_statuses(
        &self,
        sigs: &[Signature],
    ) -> ClientResult<Vec<Option<TransactionStatus>>> {
        AsyncRpcClient::get_signature_statuses(self, sigs)
            .await
            .map(|response| response.value)
    }

    async fn send_transaction(&self, tx: &VersionedTransaction) -> ClientResult<Signature> {
        AsyncRpcClient::send_transaction_with_config(
            self,
            tx,
            RpcSendTransactionConfig {
                skip_preflight: true,
                ..Default::default()
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The async RPC client must REUSE one shared AccountStorage across calls. Building a
    // fresh RpcClient (a new TCP+TLS connection) per call churns ~4.7 connections/tx and
    // burns CPU on TLS handshakes (measured on a devnet chain: 500 fresh conns vs 1 reused for 500
    // reads => 3.4x throughput). The dead-socket hang that originally motivated
    // fresh-per-call is now handled by the shared client's bounded request timeout
    // (fail-fast, not hang) — not by discarding the connection every call. Lock reuse here
    // so it can't regress to per-call connection churn.
    #[test]
    #[cfg(feature = "emulator-inproc")]
    fn get_account_storage_is_reused() {
        let client = AsyncRpcClient::new_with_commitment(
            "http://localhost:8899".to_string(),
            CommitmentConfig::confirmed(),
        );
        let a = client.get_account_storage();
        let b = client.get_account_storage();
        assert!(
            Arc::ptr_eq(&a, &b),
            "get_account_storage must return the SAME reused client across calls (no per-call connection churn)"
        );
    }
}
