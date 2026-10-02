//! Submit-side load splitter across N Solana RPC nodes.
//!
//! Wraps a primary client plus zero or more additional node clients and
//! implements [`SolanaRpcClient`]. **Submissions** (`send_transaction`,
//! `send_and_confirm_transaction`, `send_and_confirm_transaction_with_spinner_and_config`)
//! round-robin across all nodes so one beefy proxy can spread ingest over
//! several Solana RPC nodes, lifting the single-node ingest floor.
//! **Emulation account-fetches** (`get_account_storage`) also round-robin, on
//! their own cursor — each emulation is pinned to one node so its reads stay
//! consistent on a single slot, while load spreads across nodes between
//! emulations (the dominant proxy read load). **Confirmation status polls and
//! all other reads** stay on the primary (index 0).
//!
//! Drops into the existing [`crate::tower::SolanaTower`] as its `client` with no
//! tower change: the tower's confirmer is built from this same client, so it
//! reads signature statuses from the primary while submits + emulation reads
//! fan out.

#[cfg(feature = "emulator-inproc")]
use emulator::account_storage::AccountStorage;
use {
    crate::solana_rpc_client::SolanaRpcClient,
    async_trait::async_trait,
    solana_client::{
        client_error::Result as ClientResult,
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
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
    std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

/// Round-robins transaction submission across N Solana RPC node clients while
/// serving reads from the primary (index 0). See module docs.
pub struct LoadSplitClient {
    /// Node clients; index 0 is the primary. All nodes serve submissions and
    /// emulation account-fetches; the primary also serves confirmation + other
    /// reads.
    clients: Vec<Arc<dyn SolanaRpcClient>>,
    /// Round-robin cursor for submissions.
    next: AtomicUsize,
    /// Round-robin cursor for emulation account-storage reads, independent of
    /// `next` so a submit never skews the per-emulation read distribution.
    read_next: AtomicUsize,
}

impl LoadSplitClient {
    /// Build a splitter over the primary plus any additional submit nodes.
    /// `extra` empty ⇒ behaves as a single-client passthrough (today's behavior).
    pub fn new(primary: Arc<dyn SolanaRpcClient>, extra: Vec<Arc<dyn SolanaRpcClient>>) -> Self {
        let mut clients = Vec::with_capacity(1 + extra.len());
        clients.push(primary);
        clients.extend(extra);
        Self {
            clients,
            next: AtomicUsize::new(0),
            read_next: AtomicUsize::new(0),
        }
    }

    /// Number of submit targets (primary + extras).
    pub fn node_count(&self) -> usize {
        self.clients.len()
    }

    /// The primary client (index 0) — serves all reads.
    fn primary(&self) -> &Arc<dyn SolanaRpcClient> {
        &self.clients[0]
    }

    /// The next submit target, advancing the round-robin cursor. With a single
    /// node this always returns the primary (passthrough).
    fn next_submit(&self) -> &Arc<dyn SolanaRpcClient> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        &self.clients[i]
    }

    /// The next account-storage (emulation read) target, advancing the read
    /// cursor. With a single node this always returns the primary (passthrough).
    fn next_read(&self) -> &Arc<dyn SolanaRpcClient> {
        let i = self.read_next.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        &self.clients[i]
    }
}

#[async_trait]
impl SolanaRpcClient for LoadSplitClient {
    #[cfg(feature = "emulator-inproc")]
    fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
        self.next_read().get_account_storage()
    }

    async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
        self.primary().get_latest_blockhash().await
    }

    async fn get_slot(&self) -> ClientResult<Slot> {
        self.primary().get_slot().await
    }

    async fn send_and_confirm_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> ClientResult<Signature> {
        self.next_submit().send_and_confirm_transaction(tx).await
    }

    async fn send_and_confirm_transaction_with_spinner_and_config(
        &self,
        transaction: &VersionedTransaction,
        commitment: CommitmentConfig,
        config: RpcSendTransactionConfig,
    ) -> ClientResult<Signature> {
        self.next_submit()
            .send_and_confirm_transaction_with_spinner_and_config(transaction, commitment, config)
            .await
    }

    fn commitment(&self) -> CommitmentConfig {
        self.primary().commitment()
    }

    async fn get_first_available_block(&self) -> ClientResult<Slot> {
        self.primary().get_first_available_block().await
    }

    async fn get_block_with_config(
        &self,
        slot: Slot,
        config: RpcBlockConfig,
    ) -> ClientResult<UiConfirmedBlock> {
        self.primary().get_block_with_config(slot, config).await
    }

    async fn get_signatures_for_address_with_config(
        &self,
        address: &Pubkey,
        config: GetConfirmedSignaturesForAddress2Config,
    ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
        self.primary()
            .get_signatures_for_address_with_config(address, config)
            .await
    }

    async fn get_transaction_with_config(
        &self,
        signature: &Signature,
        config: RpcTransactionConfig,
    ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
        self.primary()
            .get_transaction_with_config(signature, config)
            .await
    }

    fn url(&self) -> String {
        self.primary().url()
    }

    async fn get_slot_with_commitment(
        &self,
        commitment_config: CommitmentConfig,
    ) -> ClientResult<Slot> {
        self.primary()
            .get_slot_with_commitment(commitment_config)
            .await
    }

    async fn get_minimum_balance_for_rent_exemption(&self, data_len: usize) -> ClientResult<u64> {
        self.primary()
            .get_minimum_balance_for_rent_exemption(data_len)
            .await
    }

    async fn get_account_with_commitment(
        &self,
        pubkey: &Pubkey,
        commitment_config: CommitmentConfig,
    ) -> RpcResult<Option<Account>> {
        self.primary()
            .get_account_with_commitment(pubkey, commitment_config)
            .await
    }

    async fn get_account_data(&self, pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
        self.primary().get_account_data(pubkey).await
    }

    async fn get_signature_statuses(
        &self,
        sigs: &[Signature],
    ) -> ClientResult<Vec<Option<TransactionStatus>>> {
        self.primary().get_signature_statuses(sigs).await
    }

    async fn send_transaction(&self, tx: &VersionedTransaction) -> ClientResult<Signature> {
        self.next_submit().send_transaction(tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records per-instance submit and read counts; ignores tx contents.
    struct MockClient {
        id: u64,
        submits: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
        storages: Arc<AtomicUsize>,
    }

    /// Minimal AccountStorage so a mock can hand one back; never read in tests.
    #[cfg(feature = "emulator-inproc")]
    struct DummyStore;
    #[cfg(feature = "emulator-inproc")]
    impl AccountStorage for DummyStore {
        fn get_account(
            &self,
            _: &Pubkey,
        ) -> rome_evm::error::Result<Option<Account>> {
            Ok(None)
        }
        fn get_multiple_accounts(
            &self,
            keys: &[Pubkey],
        ) -> rome_evm::error::Result<Vec<Option<Account>>> {
            Ok(vec![None; keys.len()])
        }
    }

    fn dummy_tx() -> VersionedTransaction {
        VersionedTransaction::from(solana_sdk::transaction::Transaction::default())
    }

    #[async_trait]
    impl SolanaRpcClient for MockClient {
        #[cfg(feature = "emulator-inproc")]
        fn get_account_storage(&self) -> Arc<dyn AccountStorage> {
            self.storages.fetch_add(1, Ordering::SeqCst);
            Arc::new(DummyStore)
        }
        async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
            unimplemented!()
        }
        async fn get_slot(&self) -> ClientResult<Slot> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(self.id)
        }
        async fn send_and_confirm_transaction(
            &self,
            _tx: &VersionedTransaction,
        ) -> ClientResult<Signature> {
            self.submits.fetch_add(1, Ordering::SeqCst);
            Ok(Signature::default())
        }
        async fn send_and_confirm_transaction_with_spinner_and_config(
            &self,
            _transaction: &VersionedTransaction,
            _commitment: CommitmentConfig,
            _config: RpcSendTransactionConfig,
        ) -> ClientResult<Signature> {
            self.submits.fetch_add(1, Ordering::SeqCst);
            Ok(Signature::default())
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
            format!("mock://{}", self.id)
        }
        async fn get_slot_with_commitment(
            &self,
            _commitment_config: CommitmentConfig,
        ) -> ClientResult<Slot> {
            unimplemented!()
        }
        async fn get_minimum_balance_for_rent_exemption(
            &self,
            _data_len: usize,
        ) -> ClientResult<u64> {
            unimplemented!()
        }
        async fn get_account_with_commitment(
            &self,
            _pubkey: &Pubkey,
            _commitment_config: CommitmentConfig,
        ) -> RpcResult<Option<Account>> {
            unimplemented!()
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
            self.submits.fetch_add(1, Ordering::SeqCst);
            Ok(Signature::default())
        }
    }

    fn mock(id: u64) -> (Arc<dyn SolanaRpcClient>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let submits = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(MockClient {
            id,
            submits: submits.clone(),
            reads: reads.clone(),
            storages: Arc::new(AtomicUsize::new(0)),
        }) as Arc<dyn SolanaRpcClient>;
        (client, submits, reads)
    }

    /// Like `mock` but exposes the per-node `get_account_storage` call counter.
    #[cfg(feature = "emulator-inproc")]
    fn mock_with_storage(id: u64) -> (Arc<dyn SolanaRpcClient>, Arc<AtomicUsize>) {
        let storages = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(MockClient {
            id,
            submits: Arc::new(AtomicUsize::new(0)),
            reads: Arc::new(AtomicUsize::new(0)),
            storages: storages.clone(),
        }) as Arc<dyn SolanaRpcClient>;
        (client, storages)
    }

    #[tokio::test]
    async fn round_robins_send_transaction_across_all_nodes() {
        let (c0, s0, _) = mock(0);
        let (c1, s1, _) = mock(1);
        let (c2, s2, _) = mock(2);
        let split = LoadSplitClient::new(c0, vec![c1, c2]);
        assert_eq!(split.node_count(), 3);

        let tx = dummy_tx();
        for _ in 0..6 {
            split.send_transaction(&tx).await.unwrap();
        }

        assert_eq!(s0.load(Ordering::SeqCst), 2, "node 0 should get 6/3 submits");
        assert_eq!(s1.load(Ordering::SeqCst), 2, "node 1 should get 6/3 submits");
        assert_eq!(s2.load(Ordering::SeqCst), 2, "node 2 should get 6/3 submits");
    }

    #[tokio::test]
    async fn round_robins_send_and_confirm_across_all_nodes() {
        let (c0, s0, _) = mock(0);
        let (c1, s1, _) = mock(1);
        let split = LoadSplitClient::new(c0, vec![c1]);

        let tx = dummy_tx();
        for _ in 0..4 {
            split.send_and_confirm_transaction(&tx).await.unwrap();
        }

        assert_eq!(s0.load(Ordering::SeqCst), 2, "node 0 should get 4/2 submits");
        assert_eq!(s1.load(Ordering::SeqCst), 2, "node 1 should get 4/2 submits");
    }

    #[tokio::test]
    async fn non_storage_reads_stay_on_primary() {
        let (c0, _, r0) = mock(0);
        let (c1, _, r1) = mock(1);
        let (c2, _, r2) = mock(2);
        let split = LoadSplitClient::new(c0, vec![c1, c2]);

        for _ in 0..5 {
            let slot = split.get_slot().await.unwrap();
            assert_eq!(slot, 0, "non-storage reads must resolve to the primary (id 0)");
        }

        assert_eq!(r0.load(Ordering::SeqCst), 5, "all slot reads hit the primary");
        assert_eq!(r1.load(Ordering::SeqCst), 0, "no slot reads on extra node 1");
        assert_eq!(r2.load(Ordering::SeqCst), 0, "no slot reads on extra node 2");
    }

    #[tokio::test]
    #[cfg(feature = "emulator-inproc")]
    async fn account_storage_round_robins_across_nodes() {
        // Emulation account-fetch is the dominant read load; spread it over all
        // nodes. Each get_account_storage() == one emulation, pinned to one node.
        let (c0, st0) = mock_with_storage(0);
        let (c1, st1) = mock_with_storage(1);
        let (c2, st2) = mock_with_storage(2);
        let split = LoadSplitClient::new(c0, vec![c1, c2]);

        for _ in 0..6 {
            let _ = split.get_account_storage();
        }

        assert_eq!(st0.load(Ordering::SeqCst), 2, "node 0 serves 6/3 emulations");
        assert_eq!(st1.load(Ordering::SeqCst), 2, "node 1 serves 6/3 emulations");
        assert_eq!(st2.load(Ordering::SeqCst), 2, "node 2 serves 6/3 emulations");
    }

    #[tokio::test]
    #[cfg(feature = "emulator-inproc")]
    async fn account_storage_cursor_independent_of_submit() {
        // A submit must not skew the per-emulation read distribution.
        let (c0, st0) = mock_with_storage(0);
        let (c1, st1) = mock_with_storage(1);
        let split = LoadSplitClient::new(c0, vec![c1]);

        let tx = dummy_tx();
        split.send_transaction(&tx).await.unwrap(); // advances submit cursor only
        for _ in 0..4 {
            let _ = split.get_account_storage();
        }

        assert_eq!(st0.load(Ordering::SeqCst), 2, "reads split evenly regardless of submits");
        assert_eq!(st1.load(Ordering::SeqCst), 2, "reads split evenly regardless of submits");
    }

    #[tokio::test]
    #[cfg(feature = "emulator-inproc")]
    async fn account_storage_single_node_uses_primary() {
        let (c0, st0) = mock_with_storage(0);
        let split = LoadSplitClient::new(c0, vec![]);
        for _ in 0..3 {
            let _ = split.get_account_storage();
        }
        assert_eq!(st0.load(Ordering::SeqCst), 3, "single node serves all emulations");
    }

    #[tokio::test]
    async fn single_node_passthrough_when_no_extra() {
        let (c0, s0, r0) = mock(0);
        let split = LoadSplitClient::new(c0, vec![]);
        assert_eq!(split.node_count(), 1);

        let tx = dummy_tx();
        split.send_transaction(&tx).await.unwrap();
        split.get_slot().await.unwrap();

        assert_eq!(s0.load(Ordering::SeqCst), 1);
        assert_eq!(r0.load(Ordering::SeqCst), 1);
    }
}
