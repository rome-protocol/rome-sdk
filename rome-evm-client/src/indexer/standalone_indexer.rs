use {
    std::{sync::Arc, time::Duration},
    crate::{
        error::RomeEvmError::Custom,
        indexer::{ProgramResult, RollupIndexer, SolanaBlockLoader},
    },
    solana_sdk::clock::Slot,
    tokio::{
        sync::{oneshot, watch, RwLock},
        task::JoinHandle,
    },
    tokio_util::sync::CancellationToken,
};

/// Panics when the loader's and the parser's `index_cpi_rome_calls` differ.
fn check_cpi_settings_agree(loader: bool, parser: bool) {
    if loader != parser {
        panic!(
            "block_loader.index_cpi_rome_calls ({loader}) must equal \
             block_parser.index_cpi_rome_calls ({parser}): set both or neither"
        );
    }
}

/// The loader keeps a CPI-only transaction only when told to, and the parser indexes CPI'd
/// calls only when told to. One without the other either stores transactions nobody parses
/// or silently misses the main case, so refuse to start. Skipped (with an error logged by
/// the indexer) when the parser's setting cannot be read.
fn check_loader_and_parser_agree(
    loader: &Option<SolanaBlockLoader>,
    rollup_indexer: &Option<RollupIndexer>,
) {
    if let (Some(loader), Some(rollup_indexer)) = (loader, rollup_indexer) {
        if let Some(parser) = rollup_indexer.index_cpi_rome_calls() {
            check_cpi_settings_agree(loader.index_cpi_rome_calls, parser);
        }
    }
}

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
        check_loader_and_parser_agree(&self.solana_block_loader, &self.rollup_indexer);

        let (reorg_event_tx, reorg_event_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut futures = vec![];

        // `finalize_after_recheck` replaces changed finalized blocks and deletes the Rome blocks
        // built from the old ones. The loader holds this lock while it does and sends the reorg
        // event; the rollup indexer publishes under the read side and not while the event waits.
        let replace_lock = self
            .solana_block_loader
            .as_ref()
            .filter(|loader| loader.finalize_after_recheck)
            .map(|_| Arc::new(RwLock::new(())));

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
        if let Some(mut block_loader) = self.solana_block_loader {
            block_loader.replace_lock = replace_lock.clone();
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
            let rollup_indexer = match replace_lock {
                Some(lock) => rollup_indexer.with_replace_guard(lock),
                None => rollup_indexer,
            };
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
        // Recovery re-checks stored blocks with the loader's setting; a loader that keeps
        // different transactions than the indexer's parser would compare against the wrong set.
        check_loader_and_parser_agree(&self.solana_block_loader, &self.rollup_indexer);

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

#[cfg(test)]
mod tests {
    use super::check_cpi_settings_agree;

    #[test]
    fn cpi_settings_that_agree_start() {
        check_cpi_settings_agree(false, false);
        check_cpi_settings_agree(true, true);
    }

    #[test]
    #[should_panic(expected = "set both or neither")]
    fn loader_on_parser_off_is_refused() {
        check_cpi_settings_agree(true, false);
    }

    #[test]
    #[should_panic(expected = "set both or neither")]
    fn loader_off_parser_on_is_refused() {
        check_cpi_settings_agree(false, true);
    }
}
