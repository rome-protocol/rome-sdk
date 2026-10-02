use {
    std::time::Duration,
    crate::{
        error::RomeEvmError::Custom,
        indexer::{ProgramResult, RollupIndexer, SolanaBlockLoader},
    },
    solana_sdk::clock::Slot,
    tokio::{
        sync::{oneshot, watch},
        task::JoinHandle,
    },
    tokio_util::sync::CancellationToken,
};

// Implementation of indexer which includes SolanaBlockLoader and rollup indexer
// No additional services needed (e. g. no rome-solana-relayer)
pub struct StandaloneIndexer {
    pub solana_block_loader: Option<SolanaBlockLoader>,
    pub rollup_indexer: Option<RollupIndexer>,
}

impl StandaloneIndexer {
    pub fn start_indexing(
        self,
        start_slot: Option<Slot>,
        idx_started_oneshot: Option<oneshot::Sender<()>>,
        indexing_interval_ms: u64,
        progress_reporter: Option<watch::Sender<Slot>>,
        cancellation_token: CancellationToken,
    ) -> Vec<JoinHandle<ProgramResult<()>>> {
        let (reorg_event_tx, reorg_event_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut futures = vec![];

        // Spawn the block-loader (and its multiplexed Solana RPC client polling
        // tasks) BEFORE the rollup indexer. The rollup indexer's first iteration
        // can re-process tens of thousands of cached Solana blocks from local
        // storage in a tight DB-bound loop; on a multi-thread Tokio runtime this
        // can starve other tasks long enough that the multiplexed client's
        // `first_available_slot` polling never completes its initial cycle —
        // and `MultiplexedSolanaClient::get_providers` then returns
        // `No providers for slot N` the moment the rollup indexer asks for the
        // next un-cached slot, killing the whole service. Spawning the block
        // loader first (paired with the existing 10s warm-up sleep inside
        // `SolanaBlockLoader::start_loading`) gives the polling tasks time to
        // observe a healthy provider before the indexer goes hot.
        if let Some(block_loader) = self.solana_block_loader {
            futures.extend(block_loader.start_loading(
                idx_started_oneshot,
                reorg_event_tx,
                Duration::from_millis(indexing_interval_ms),
                cancellation_token.clone(),
            ));
        } else {
            futures.push(tokio::spawn(async move {
                reorg_event_tx.closed().await;
                Ok(())
            }));

            if let Some(idx_started_oneshot) = idx_started_oneshot {
                idx_started_oneshot
                    .send(())
                    .expect("Failed to send SolanaBlockLoader started signal");
            }
        }

        if let Some(rollup_indexer) = self.rollup_indexer {
            futures.push(rollup_indexer.start(
                start_slot,
                indexing_interval_ms,
                reorg_event_rx,
                progress_reporter,
                cancellation_token,
            ));
        }

        futures
    }

    pub fn start_recovery(
        self,
        start_slot: Slot,
        end_slot: Option<Slot>,
        cancellation_token: CancellationToken,
    ) -> Vec<JoinHandle<ProgramResult<()>>> {
        if let Some(rollup_indexer) = self.rollup_indexer {
            let (reorg_event_tx, mut reorg_event_rx) = tokio::sync::mpsc::unbounded_channel();

            let ethereum_block_storage = rollup_indexer.ethereum_block_storage().clone();
            let mut futures = self
                .solana_block_loader
                .expect("SolanaBlockLoader must be configured for recovery")
                .start_checking(start_slot, end_slot, reorg_event_tx, cancellation_token);

            futures.push(tokio::spawn(async move {
                while let Some(updated_slot) = reorg_event_rx.recv().await {
                    if let Err(err) = ethereum_block_storage.clean_from_slot(updated_slot).await {
                        return Err(Custom(format!("clean_from_slot error: {:?}", err)));
                    } else {
                        tracing::info!(
                            "EthereumBlockStorage cleaned from slot: {:?}",
                            updated_slot
                        );
                    }
                }

                Ok(())
            }));

            futures
        } else {
            panic!("No rollup indexer configured")
        }
    }
}
