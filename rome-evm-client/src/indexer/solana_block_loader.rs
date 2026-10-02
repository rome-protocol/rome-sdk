use {
    crate::{
        error::{
            ProgramResult,
            RomeEvmError::{BlocksGap, Custom},
        },
        indexer::{
            multiplexed_solana_client::indexer_block_config, solana_client::SolanaClient,
            SolanaBlockStorage,
        },
    },
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    solana_sdk::{clock::Slot, pubkey::Pubkey},
    solana_transaction_status::UiConfirmedBlock,
    std::{collections::BTreeMap, sync::Arc, time::Duration},
    tokio::{
        sync::{mpsc::UnboundedSender, oneshot},
        task::JoinHandle,
    },
    tokio_util::sync::CancellationToken,
};

type ArcSolanaClient = Arc<dyn SolanaClient>;

pub struct SolanaBlockLoader {
    pub start_slot: Slot,
    pub solana_block_storage: Arc<dyn SolanaBlockStorage>,
    pub client: ArcSolanaClient,
    pub commitment: CommitmentLevel,
    pub program_id: Pubkey,
    pub batch_size: Slot,
    pub block_retries: usize,
    pub tx_retries: usize,
    pub retry_int: Duration,
}

impl SolanaBlockLoader {
    // `skipped_cursor` carries ranges the cluster skipped entirely. Storage can only
    // report the last slot it actually holds a block for, so a fully-skipped range
    // leaves it frozen — see `preload_blocks`.
    async fn get_latest_storage_slot(&self, skipped_cursor: Slot) -> ProgramResult<Slot> {
        let stored = self
            .solana_block_storage
            .get_last_slot()
            .await?
            .map(|slot| slot + 1)
            .unwrap_or(self.start_slot);

        Ok(std::cmp::max(stored, skipped_cursor))
    }

    async fn preload_blocks(
        &self,
        cancellation_token: CancellationToken,
        reorg_event_tx: &UnboundedSender<Slot>,
        skipped_cursor: &mut Slot,
        poll_interval: Duration,
    ) -> ProgramResult<()> {
        let (confirmed_slot, finalized_slot) = self.get_latest_onchain_slots().await?;

        let from_slot = self.get_latest_storage_slot(*skipped_cursor).await?;
        // saturating: `confirmed_slot` may come from a different (lagging) provider than
        // the one that served the blocks we already stored.
        let to_slot =
            from_slot + std::cmp::min(confirmed_slot.saturating_sub(from_slot), self.batch_size);
        if to_slot == from_slot {
            // confirmed slot reached, recheck finalized blocks and wait for a while before the next iteration
            self.update_finalized_slot(finalized_slot, reorg_event_tx)
                .await?;
            tokio::time::sleep(poll_interval).await;
            return Ok(());
        }

        loop {
            let load_jh = self.client.load_blocks(
                (from_slot..to_slot).collect(),
                self.commitment,
                &self.program_id,
                self.block_retries,
                self.tx_retries,
                self.retry_int,
            );

            let loaded = tokio::select! {
                res = load_jh => res,
                _ = cancellation_token.cancelled() => Err(Custom("SolanaBlockLoader aborted at preload_blocks".to_string())),
            }?;

            // Slots the RPC has not made available yet are not waited for: `load_blocks`
            // stops before the first one, whatever landed below it is stored now, and the
            // rest is requested again on the next pass. Waiting here held every landed
            // block in the window hostage to the slowest slot at the head — with a high
            // cluster skip rate that was ~6 s per window, the time an RPC takes to turn
            // "not available" into "skipped".
            let landed_to = loaded.not_yet_available_from.unwrap_or(to_slot);
            let blocks = loaded.blocks;

            if blocks.is_empty() {
                if landed_to == from_slot {
                    // The head has not landed yet; there is nothing to store and nothing
                    // was skipped. Come back shortly.
                    tokio::time::sleep(poll_interval).await;
                    return Ok(());
                }
                // Every slot below `landed_to` was skipped cluster-wide. `load_blocks`
                // returns Ok only when each slot either loaded or was authoritatively
                // reported skipped, so this is not a fetch failure — there is nothing to
                // store, and `get_last_slot()` therefore cannot advance. Carry the cursor
                // ourselves or any contiguous skip >= batch_size recomputes this window
                // forever.
                *skipped_cursor = landed_to;
                return Ok(());
            }

            if let Err(err) = self
                .solana_block_storage
                .store_blocks(blocks, finalized_slot)
                .await
            {
                match err {
                    BlocksGap(slot_number, parent_slot) => {
                        tracing::error!(
                            "Slot {slot_number} is referencing to non-existing parent slot {parent_slot}. \
                            Will try to load blocks {from_slot} ... {to_slot} again"
                        );
                        continue;
                    }
                    _ => return Err(err),
                }
            }

            return Ok(());
        }
    }

    async fn get_latest_onchain_slots(&self) -> ProgramResult<(Slot, Slot)> {
        if let (Ok(confirmed_slot), Ok(finalized_slot)) = (
            self.client
                .get_slot_with_commitment(CommitmentConfig {
                    commitment: CommitmentLevel::Confirmed,
                })
                .await,
            self.client
                .get_slot_with_commitment(CommitmentConfig {
                    commitment: CommitmentLevel::Finalized,
                })
                .await,
        ) {
            Ok((confirmed_slot, finalized_slot))
        } else {
            Err(Custom("Failed to get latest slots from Solana".to_string()))
        }
    }

    /// `poll_interval` is how long the loader idles when the confirmed head has been
    /// reached or the next slot has not landed yet; hercules passes its indexing interval.
    pub fn start_loading(
        self,
        idx_started_tx: Option<oneshot::Sender<()>>,
        reorg_event_tx: UnboundedSender<Slot>,
        poll_interval: Duration,
        cancellation_token: CancellationToken,
    ) -> Vec<JoinHandle<ProgramResult<()>>> {
        let client_jh = self.client.start(cancellation_token.clone());
        let loading_jh = tokio::spawn(async move {
            // @todo remove this artificial sleep. Made to make sure client properly started
            tokio::time::sleep(Duration::from_secs(10)).await;
            if let Some(idx_started_tx) = idx_started_tx {
                idx_started_tx
                    .send(())
                    .expect("Failed to send SolanaBlockLoader started signal");
            }

            // Advances only over ranges the cluster skipped wholesale; storage stays the
            // cursor for everything else, so a restart re-walks skipped ranges harmlessly.
            let mut skipped_cursor: Slot = 0;

            while !cancellation_token.is_cancelled() {
                self.preload_blocks(
                    cancellation_token.clone(),
                    &reorg_event_tx,
                    &mut skipped_cursor,
                    poll_interval,
                )
                .await?;
            }

            tracing::info!("SolanaBlockLoader exited");
            Ok(())
        });

        vec![client_jh, loading_jh]
    }

    // Reads solana blocks from SolanaBlockStorage from the highest one down to the lowest
    // and checks consistency of corresponding block's data with actual data on-chain.
    // Reloads blocks which were missed in DB or changed on-chain,
    // Submits numbers of slots where reload happens over the reorg_event_tx channel.
    pub fn start_checking(
        self,
        start_slot: Slot,
        end_slot: Option<Slot>,
        reorg_event_tx: UnboundedSender<Slot>,
        cancellation_token: CancellationToken,
    ) -> Vec<JoinHandle<ProgramResult<()>>> {
        let client_jh = self.client.start(cancellation_token);
        let checking_jh = tokio::spawn(async move {
            // @todo remove this artificial sleep. Made to make sure client properly started
            tokio::time::sleep(Duration::from_secs(10)).await;

            let mut end_slot = if let Some(value) = end_slot {
                value
            } else {
                match self.solana_block_storage.get_last_slot().await {
                    Ok(Some(value)) => value,
                    Ok(None) => {
                        tracing::info!("SolanaBlockStorage is empty");
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(Custom(format!(
                            "Failed to get last slot from SolanaBlockStorage {:?}",
                            err
                        )))
                    }
                }
            };

            if end_slot < start_slot {
                tracing::warn!(
                    "start_slot {:?} is greater than the last slot in SolanaBlockStorage: {:?}",
                    start_slot,
                    end_slot
                );
                return Ok(());
            }

            if self
                .solana_block_storage
                .get_block(start_slot)
                .await?
                .is_none()
            {
                tracing::warn!("start_slot {:?} is not in SolanaBlockStorage", start_slot);
                return Ok(());
            }

            tracing::info!(
                "SolanaBlockLoader start checking from slot {:?} to slot {:?}...",
                start_slot,
                end_slot
            );

            while end_slot >= start_slot {
                end_slot = self
                    .check_batch(start_slot, end_slot, &reorg_event_tx)
                    .await?;
            }

            tracing::info!("Check completed");
            Ok(())
        });

        vec![client_jh, checking_jh]
    }

    async fn check_batch(
        &self,
        start_slot: Slot,
        end_slot: Slot,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<Slot> {
        let mut num_checked = 0;
        let mut current_slot = end_slot;
        let mut blocks = BTreeMap::new();

        while num_checked < self.batch_size && current_slot >= start_slot {
            let block =
                if let Some(block) = self.solana_block_storage.get_block(current_slot).await? {
                    (*block).clone()
                } else if let Some(block) = self
                    .client
                    .load_block(
                        current_slot,
                        self.commitment,
                        &self.program_id,
                        self.block_retries,
                        self.tx_retries,
                        self.retry_int,
                    )
                    .await?
                {
                    tracing::info!(
                        "Block on slot {:?} missed in DB and reloaded.",
                        current_slot
                    );
                    (*block).clone()
                } else {
                    return Err(Custom(format!(
                        "Failed to load block on slot {:?}",
                        current_slot
                    )));
                };

            let new_current_slot = block.parent_slot as Slot;
            blocks.insert(current_slot, block);
            current_slot = new_current_slot;
            num_checked += 1;
        }

        self.recheck_finalized_blocks(blocks, reorg_event_tx)
            .await?;

        Ok(current_slot)
    }

    // - Updates the latest finalized slot on the Solana network.
    //
    // - Reloads any Solana blocks whose block hashes have changed since their initial loading.
    //
    // - Clears associated Ethereum block parameters for all Ethereum blocks that were derived
    //   from the reloaded Solana blocks.
    //
    // - Forces the rollup process to regenerate Ethereum blocks from the updated Solana blocks.
    async fn update_finalized_slot(
        &self,
        finalized_slot: Slot,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<()> {
        self.recheck_finalized_blocks(
            self.solana_block_storage
                .set_finalized_slot(finalized_slot)
                .await?,
            reorg_event_tx,
        )
        .await
    }

    async fn recheck_finalized_blocks(
        &self,
        blocks: BTreeMap<Slot, UiConfirmedBlock>,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<()> {
        let futures = blocks
            .iter()
            .map(|(slot_number, block)| self.recheck_finalized_block(*slot_number, block));

        let mut updated_blocks = BTreeMap::new();
        for (res, slot_number) in futures_util::future::join_all(futures)
            .await
            .into_iter()
            .zip(blocks.keys())
        {
            match res {
                Ok(Some(block)) => {
                    tracing::info!(
                        "Block on slot {:?} has been changed on-chain and refreshed in DB",
                        slot_number
                    );
                    updated_blocks.insert(*slot_number, block);
                }
                Err(err) => {
                    tracing::warn!("Failed to recheck block: {:?}", err);
                    return Err(err);
                }
                _ => {}
            }
        }

        let reset_from_slot = updated_blocks
            .first_key_value()
            .map(|(slot_number, _)| *slot_number);
        self.solana_block_storage
            .update_finalized_blocks(updated_blocks)
            .await?;

        if let Some(slot_number) = reset_from_slot {
            if let Err(err) = reorg_event_tx.send(slot_number) {
                tracing::warn!(
                    "Failed to send reorg event for slot {:?}: {:?}",
                    slot_number,
                    err
                );
            };
        }

        Ok(())
    }

    // Reloads block header on a given slot.
    // Compares its blockhash with a value got on initial loading.
    // If blockhash changed, reloads all EVM transactions and returns new version of a block
    async fn recheck_finalized_block(
        &self,
        slot_number: Slot,
        block: &UiConfirmedBlock,
    ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
        let commitment = CommitmentLevel::Finalized;

        match self
            .client
            .get_block_with_config(
                slot_number,
                indexer_block_config(None, commitment),
                self.block_retries,
                self.retry_int,
            )
            .await
        {
            Ok(Some(finalized_block)) => {
                if finalized_block.blockhash != block.blockhash {
                    self.client
                        .load_block(
                            slot_number,
                            commitment,
                            &self.program_id,
                            self.block_retries,
                            self.tx_retries,
                            self.retry_int,
                        )
                        .await
                } else {
                    Ok(None)
                }
            }
            Ok(None) => Ok(None),
            Err(err) => Err(Custom(format!(
                "Failed to recheck block {:?}: {:?}",
                slot_number, err
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::indexer::solana_client::LoadedBlocks,
        solana_client::{client_error::Result as ClientResult, rpc_config::RpcBlockConfig},
        std::sync::Mutex,
        tokio::sync::mpsc::unbounded_channel,
    };

    const CONFIRMED: Slot = 1000;
    const FINALIZED: Slot = 990;
    const LAST_STORED: Slot = 100;
    const BATCH: Slot = 64;

    struct StubStorage;

    #[async_trait::async_trait]
    impl SolanaBlockStorage for StubStorage {
        async fn store_blocks(
            &self,
            _blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
            _finalized_slot: Slot,
        ) -> ProgramResult<()> {
            Ok(())
        }

        async fn update_finalized_blocks(
            &self,
            _blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        ) -> ProgramResult<()> {
            Ok(())
        }

        async fn get_block(&self, _slot: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            Ok(None)
        }

        async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
            Ok(())
        }

        // The cursor the loader re-derives every iteration. Fixed here: the range
        // under test is entirely skipped, so nothing is ever stored and this never moves.
        async fn get_last_slot(&self) -> ProgramResult<Option<Slot>> {
            Ok(Some(LAST_STORED))
        }

        async fn set_finalized_slot(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            Ok(BTreeMap::new())
        }
    }

    /// Reports every requested slot as skipped, recording the windows it was asked for.
    struct AllSkippedClient {
        requested: Mutex<Vec<(Slot, Slot)>>,
    }

    #[async_trait::async_trait]
    impl SolanaClient for AllSkippedClient {
        async fn get_block_with_config(
            &self,
            _slot: Slot,
            _config: RpcBlockConfig,
            _num_retries: usize,
            _retry_delay: Duration,
        ) -> ProgramResult<Option<UiConfirmedBlock>> {
            Ok(None)
        }

        async fn get_slot_with_commitment(
            &self,
            commitment_config: CommitmentConfig,
        ) -> ClientResult<Slot> {
            Ok(if commitment_config.commitment == CommitmentLevel::Finalized {
                FINALIZED
            } else {
                CONFIRMED
            })
        }

        async fn load_block(
            &self,
            _slot_number: Slot,
            _commitment: CommitmentLevel,
            _program_id: &Pubkey,
            _block_retries: usize,
            _tx_retries: usize,
            _retry_int: Duration,
        ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            Ok(None)
        }

        // Mirrors MultiplexedSolanaClient: slots the RPC authoritatively reports as
        // skipped are dropped, and Ok() is only returned when NO slot failed to fetch.
        async fn load_blocks(
            &self,
            slots: Vec<Slot>,
            _commitment: CommitmentLevel,
            _program_id: &Pubkey,
            _block_retries: usize,
            _tx_retries: usize,
            _retry_int: Duration,
        ) -> ProgramResult<LoadedBlocks> {
            self.requested
                .lock()
                .unwrap()
                .push((*slots.first().unwrap(), *slots.last().unwrap()));
            Ok(LoadedBlocks::default())
        }

        fn start(&self, _cancellation_token: CancellationToken) -> JoinHandle<ProgramResult<()>> {
            tokio::spawn(async { Ok(()) })
        }
    }

    fn loader(client: Arc<AllSkippedClient>) -> SolanaBlockLoader {
        SolanaBlockLoader {
            start_slot: 0,
            solana_block_storage: Arc::new(StubStorage),
            client,
            commitment: CommitmentLevel::Confirmed,
            program_id: Pubkey::new_unique(),
            batch_size: BATCH,
            block_retries: 1,
            tx_retries: 1,
            retry_int: Duration::from_millis(0),
        }
    }

    /// A contiguous skipped range wider than `batch_size` must not pin the loader.
    ///
    /// Regression: devnet skipped 72 consecutive slots (2026-08-12). With batch_size 64
    /// the window never reached a surviving block, nothing was stored, `get_last_slot()`
    /// never moved, and the identical window was recomputed forever — every chain on the
    /// substrate froze until the batch size was raised by hand.
    #[tokio::test]
    async fn preload_blocks_advances_past_fully_skipped_range() {
        let client = Arc::new(AllSkippedClient {
            requested: Mutex::new(Vec::new()),
        });
        let loader = loader(client.clone());
        let (reorg_tx, _reorg_rx) = unbounded_channel();

        let mut cursor: Slot = 0;
        for _ in 0..4 {
            loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .expect("preload_blocks should not error on a fully skipped range");
        }

        let requested = client.requested.lock().unwrap().clone();
        assert_eq!(
            requested,
            vec![
                (LAST_STORED + 1, LAST_STORED + BATCH),
                (LAST_STORED + 1 + BATCH, LAST_STORED + 2 * BATCH),
                (LAST_STORED + 1 + 2 * BATCH, LAST_STORED + 3 * BATCH),
                (LAST_STORED + 1 + 3 * BATCH, LAST_STORED + 4 * BATCH),
            ],
            "each iteration must request the NEXT window; repeating one window is the livelock"
        );
    }

    /// The cursor must never advance past what the cluster has confirmed.
    #[tokio::test]
    async fn preload_blocks_never_advances_past_confirmed() {
        let client = Arc::new(AllSkippedClient {
            requested: Mutex::new(Vec::new()),
        });
        let loader = loader(client.clone());
        let (reorg_tx, _reorg_rx) = unbounded_channel();

        // Far more iterations than the CONFIRMED - LAST_STORED distance needs.
        let mut cursor: Slot = 0;
        for _ in 0..40 {
            loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .expect("preload_blocks should not error");
        }

        let highest = client
            .requested
            .lock()
            .unwrap()
            .iter()
            .map(|(_, last)| *last)
            .max()
            .unwrap();
        assert!(
            highest < CONFIRMED,
            "requested slot {highest} is at or past confirmed {CONFIRMED}"
        );
    }

    fn block(slot: Slot) -> Arc<UiConfirmedBlock> {
        Arc::new(UiConfirmedBlock {
            previous_blockhash: format!("prev-{}", slot),
            blockhash: format!("hash-{}", slot),
            parent_slot: slot.saturating_sub(1),
            transactions: None,
            signatures: None,
            rewards: None,
            num_reward_partitions: None,
            block_time: Some(0),
            block_height: None,
        })
    }

    /// Records every `store_blocks` call as the slot range it carried.
    struct RecordingStorage {
        stored: Mutex<Vec<(Slot, Slot)>>,
    }

    #[async_trait::async_trait]
    impl SolanaBlockStorage for RecordingStorage {
        async fn store_blocks(
            &self,
            blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
            _finalized_slot: Slot,
        ) -> ProgramResult<()> {
            let first = *blocks.keys().next().unwrap();
            let last = *blocks.keys().next_back().unwrap();
            self.stored.lock().unwrap().push((first, last));
            Ok(())
        }
        async fn update_finalized_blocks(
            &self,
            _blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        ) -> ProgramResult<()> {
            Ok(())
        }
        async fn get_block(&self, _slot: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            Ok(None)
        }
        async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
            Ok(())
        }
        async fn get_last_slot(&self) -> ProgramResult<Option<Slot>> {
            Ok(Some(LAST_STORED))
        }
        async fn set_finalized_slot(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            Ok(BTreeMap::new())
        }
    }

    /// Mirrors the multiplexed client on a chain whose newest slots have not landed on
    /// the RPC yet: slots below `available_below` load, everything from it on is reported
    /// not-yet-available and nothing past that point is returned.
    struct HeadNotAvailableClient {
        available_below: Slot,
        requested: Mutex<Vec<(Slot, Slot)>>,
    }

    #[async_trait::async_trait]
    impl SolanaClient for HeadNotAvailableClient {
        async fn get_block_with_config(
            &self,
            _slot: Slot,
            _config: RpcBlockConfig,
            _num_retries: usize,
            _retry_delay: Duration,
        ) -> ProgramResult<Option<UiConfirmedBlock>> {
            Ok(None)
        }
        async fn get_slot_with_commitment(
            &self,
            commitment_config: CommitmentConfig,
        ) -> ClientResult<Slot> {
            Ok(if commitment_config.commitment == CommitmentLevel::Finalized {
                FINALIZED
            } else {
                CONFIRMED
            })
        }
        async fn load_block(
            &self,
            _slot_number: Slot,
            _commitment: CommitmentLevel,
            _program_id: &Pubkey,
            _block_retries: usize,
            _tx_retries: usize,
            _retry_int: Duration,
        ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            Ok(None)
        }
        async fn load_blocks(
            &self,
            slots: Vec<Slot>,
            _commitment: CommitmentLevel,
            _program_id: &Pubkey,
            _block_retries: usize,
            _tx_retries: usize,
            _retry_int: Duration,
        ) -> ProgramResult<LoadedBlocks> {
            self.requested
                .lock()
                .unwrap()
                .push((*slots.first().unwrap(), *slots.last().unwrap()));
            let blocks = slots
                .iter()
                .filter(|s| **s < self.available_below)
                .map(|s| (*s, block(*s)))
                .collect();
            let not_yet_available_from = slots.iter().find(|s| **s >= self.available_below).copied();
            Ok(LoadedBlocks { blocks, not_yet_available_from })
        }
        fn start(&self, _cancellation_token: CancellationToken) -> JoinHandle<ProgramResult<()>> {
            tokio::spawn(async { Ok(()) })
        }
    }

    fn head_loader(client: Arc<HeadNotAvailableClient>, storage: Arc<RecordingStorage>) -> SolanaBlockLoader {
        SolanaBlockLoader {
            start_slot: 0,
            solana_block_storage: storage,
            client,
            commitment: CommitmentLevel::Confirmed,
            program_id: Pubkey::new_unique(),
            batch_size: BATCH,
            block_retries: 1,
            tx_retries: 1,
            retry_int: Duration::from_millis(0),
        }
    }

    /// Slots that have landed must be stored as soon as they load, even when newer slots
    /// in the same window have not been made available by the RPC yet.
    #[tokio::test]
    async fn preload_blocks_stores_the_landed_prefix_without_waiting_for_the_head() {
        let available_below = LAST_STORED + 20;
        let client = Arc::new(HeadNotAvailableClient { available_below, requested: Mutex::new(Vec::new()) });
        let storage = Arc::new(RecordingStorage { stored: Mutex::new(Vec::new()) });
        let loader = head_loader(client.clone(), storage.clone());
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;

        loader.preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO).await.unwrap();

        assert_eq!(*storage.stored.lock().unwrap(), vec![(LAST_STORED + 1, available_below - 1)]);
        assert_eq!(cursor, 0, "a not-yet-available slot is not a skipped range");
    }

    /// When the very first requested slot has not landed yet, the loader must wait for it:
    /// it must not treat the window as skipped and move the cursor past unindexed blocks.
    #[tokio::test]
    async fn preload_blocks_does_not_skip_past_a_not_yet_available_head() {
        let client = Arc::new(HeadNotAvailableClient { available_below: LAST_STORED + 1, requested: Mutex::new(Vec::new()) });
        let storage = Arc::new(RecordingStorage { stored: Mutex::new(Vec::new()) });
        let loader = head_loader(client.clone(), storage.clone());
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;

        for _ in 0..2 {
            loader.preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO).await.unwrap();
        }

        assert!(storage.stored.lock().unwrap().is_empty());
        assert_eq!(cursor, 0, "cursor moved past blocks that were never loaded");
        let requested = client.requested.lock().unwrap().clone();
        assert_eq!(requested, vec![(LAST_STORED + 1, LAST_STORED + BATCH), (LAST_STORED + 1, LAST_STORED + BATCH)],
            "the same window must be requested again until the head lands");
    }

    /// Storage that is already at the confirmed head: every preload pass is an idle pass.
    struct CaughtUpStorage;

    #[async_trait::async_trait]
    impl SolanaBlockStorage for CaughtUpStorage {
        async fn store_blocks(&self, _b: BTreeMap<Slot, Arc<UiConfirmedBlock>>, _f: Slot) -> ProgramResult<()> { Ok(()) }
        async fn update_finalized_blocks(&self, _b: BTreeMap<Slot, Arc<UiConfirmedBlock>>) -> ProgramResult<()> { Ok(()) }
        async fn get_block(&self, _slot: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> { Ok(None) }
        async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> { Ok(()) }
        async fn get_last_slot(&self) -> ProgramResult<Option<Slot>> { Ok(Some(CONFIRMED - 1)) }
        async fn set_finalized_slot(&self, _slot: Slot) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> { Ok(BTreeMap::new()) }
    }

    /// The idle pause is the configured poll interval, not a hardcoded 400 ms: at
    /// devnet's ~6 slots/s a fixed 400 ms parked the loader for two to three slots
    /// every time it caught up.
    #[tokio::test]
    async fn idle_pass_waits_the_configured_poll_interval() {
        let client = Arc::new(AllSkippedClient { requested: Mutex::new(Vec::new()) });
        let loader = SolanaBlockLoader {
            start_slot: 0,
            solana_block_storage: Arc::new(CaughtUpStorage),
            client,
            commitment: CommitmentLevel::Confirmed,
            program_id: Pubkey::new_unique(),
            batch_size: BATCH,
            block_retries: 1,
            tx_retries: 1,
            retry_int: Duration::from_millis(0),
        };
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;

        let started = std::time::Instant::now();
        loader
            .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::from_millis(20))
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert!(elapsed >= Duration::from_millis(20), "must still pause: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(200), "idle pass took {elapsed:?}; the pause must follow poll_interval, not a fixed 400 ms");
    }
}
