use {
    crate::{
        error::{
            ProgramResult,
            RomeEvmError::{BlocksGap, Custom},
        },
        indexer::{
            multiplexed_solana_client::indexer_block_config,
            solana_client::{FinalizedBlockFetch, SolanaClient},
            SolanaBlockStorage,
        },
    },
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    solana_sdk::{clock::Slot, pubkey::Pubkey},
    solana_transaction_status::{TransactionDetails, UiConfirmedBlock},
    std::{
        collections::{BTreeMap, BTreeSet},
        sync::Arc,
        time::Duration,
    },
    tokio::{
        sync::{mpsc::UnboundedSender, oneshot},
        task::JoinHandle,
        time::Instant,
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
    /// Off by default. Recheck the stored blocks of a finalizing slot first and mark their slots
    /// Finalized only after that: see `update_finalized_slot`.
    pub finalize_after_recheck: bool,
    /// Off by default. Load through the confirmed slot itself, not up to it: see `preload_blocks`.
    pub index_head_slot: bool,
    /// Only with `finalize_after_recheck`, and only when a rollup indexer in the same process
    /// takes part (`StandaloneIndexer` sets it): held for writing while a replaced block is
    /// stored and the reorg event is sent, so the rollup indexer, which publishes under the
    /// read side, never publishes between the replacement and its event. See
    /// `RollupIndexer::with_replace_guard`.
    pub replace_lock: Option<Arc<tokio::sync::RwLock<()>>>,
    /// Off by default (`None`). Run the finalized update at least this often, also in a pass that
    /// stored blocks or found the head not yet available, not only in the caught-up pass
    /// (`finalize_if_due`). Meant to be set together with `index_head_slot`.
    pub finalize_interval: Option<Duration>,
    /// When the finalized update last ran. Only kept with `finalize_interval`.
    pub last_finalize: std::sync::Mutex<Option<Instant>>,
    /// `index_cpi_rome_calls` (off by default): the client keeps the transactions whose only
    /// Rome instruction is a CPI (see `MultiplexedSolanaClient::keep_cpi_rome_calls`).
    /// Kept here to be checked against the block parser's setting: `StandaloneIndexer` refuses
    /// to start when the two differ.
    pub index_cpi_rome_calls: bool,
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
        // The window is `[from_slot, to_slot)`. `index_head_slot` moves its end one past the
        // confirmed slot so the confirmed slot is loaded in this pass instead of the next. A
        // confirmed slot the RPC node has not made available yet is not waited for: see
        // `not_yet_available_from` below.
        let window_end = confirmed_slot + Slot::from(self.index_head_slot);
        // saturating: `confirmed_slot` may come from a different (lagging) provider than
        // the one that served the blocks we already stored.
        let to_slot =
            from_slot + std::cmp::min(window_end.saturating_sub(from_slot), self.batch_size);
        if to_slot == from_slot {
            // confirmed slot reached, recheck finalized blocks and wait for a while before the next iteration
            self.update_finalized_slot(finalized_slot, reorg_event_tx)
                .await?;
            self.note_finalize_ran();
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
                    self.finalize_if_due(finalized_slot, reorg_event_tx).await?;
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
                self.finalize_if_due(finalized_slot, reorg_event_tx).await?;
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

            self.finalize_if_due(finalized_slot, reorg_event_tx).await?;
            return Ok(());
        }
    }

    fn note_finalize_ran(&self) {
        if self.finalize_interval.is_some() {
            *self.last_finalize.lock().unwrap() = Some(Instant::now());
        }
    }

    /// With `finalize_interval`: runs the finalized update when it has not run for that long,
    /// whichever way the pass went. Off (`None`): does nothing, so finalization stays in the
    /// caught-up pass as before.
    async fn finalize_if_due(
        &self,
        finalized_slot: Slot,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<()> {
        let Some(interval) = self.finalize_interval else {
            return Ok(());
        };
        let due = self
            .last_finalize
            .lock()
            .unwrap()
            .map_or(true, |last| last.elapsed() >= interval);
        if due {
            self.update_finalized_slot(finalized_slot, reorg_event_tx)
                .await?;
            self.note_finalize_ran();
        }
        Ok(())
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
    //
    // Order: by default the slots are marked Finalized first and rechecked after. With
    // `finalize_after_recheck` the blocks are read without marking, rechecked (a changed block
    // is replaced, a block of a slot the cluster skipped is removed), and only then marked: see
    // `recheck_and_mark`.
    // This covers the slots stored above the finalized slot (Confirmed). A block stored at or
    // below it is stored Finalized by `store_blocks`, in both modes: it was fetched after
    // `getSlot(finalized)` reported that slot, so it is the finalized block.
    async fn update_finalized_slot(
        &self,
        finalized_slot: Slot,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<()> {
        if self.finalize_after_recheck {
            return self.recheck_and_mark(finalized_slot, reorg_event_tx).await;
        }

        self.recheck_finalized_blocks(
            self.solana_block_storage
                .set_finalized_slot(finalized_slot)
                .await?,
            reorg_event_tx,
        )
        .await
    }

    /// The `finalize_after_recheck` pass. Every slot is rechecked on its own, and only the slots
    /// that passed are marked Finalized: a slot that failed (an RPC error, a block that cannot
    /// be reloaded, a replacement that could not be written) is logged and stays unmarked, and
    /// the next pass reads it again. Nothing here ends the loader task, so a provider that is
    /// down or a slot it does not have costs a retry on the next pass, not a restart of
    /// hercules. Only a failure of the storage reads and of `mark_finalized` is returned.
    async fn recheck_and_mark(
        &self,
        finalized_slot: Slot,
        reorg_event_tx: &UnboundedSender<Slot>,
    ) -> ProgramResult<()> {
        let blocks = self
            .solana_block_storage
            .get_unfinalized_blocks(finalized_slot)
            .await?;
        if blocks.is_empty() {
            // Everything on this fork is marked already (the usual idle pass).
            return Ok(());
        }

        let checks = futures_util::future::join_all(
            blocks
                .iter()
                .map(|(slot, block)| self.check_slot_strict(*slot, block)),
        )
        .await;

        let mut checks: Vec<(Slot, SlotCheck)> = blocks.keys().copied().zip(checks).collect();

        // A stored child that passed contradicts a skip when its block names the "skipped" slot
        // as its parent: that slot is then on the finalized chain and the answer cannot be
        // trusted. Retried, not removed.
        let parents_of_unchanged: BTreeSet<Slot> = checks
            .iter()
            .filter(|(_, check)| matches!(check, SlotCheck::Unchanged))
            .map(|(slot, _)| blocks[slot].parent_slot)
            .collect();
        for (slot, check) in checks.iter_mut() {
            if matches!(check, SlotCheck::Skipped) && parents_of_unchanged.contains(&*slot) {
                *check = SlotCheck::Failed(
                    "reported skipped, but a stored block that passed its recheck has it as parent"
                        .to_string(),
                );
            }
        }

        // Nothing at or above the lowest failed slot is written or reported this pass: a block
        // must not be finalized (or removed, or announced in a reorg event) on top of an
        // ancestor whose own recheck is still open, as that ancestor may yet change. Those slots
        // stay unmarked and the next pass rechecks them. A slot whose block is unchanged can be
        // marked anywhere: the same blockhash pins its stored ancestors.
        let lowest_failed = checks
            .iter()
            .filter(|(_, check)| matches!(check, SlotCheck::Failed(_)))
            .map(|(slot, _)| *slot)
            .min();

        let mut passed: Vec<Slot> = Vec::new();
        let mut replaced = BTreeMap::new();
        let mut removed: Vec<Slot> = Vec::new();
        for (slot, check) in checks {
            let deferred = lowest_failed.is_some_and(|failed| slot >= failed);
            match check {
                SlotCheck::Unchanged => passed.push(slot),
                SlotCheck::Changed(_) | SlotCheck::Skipped if deferred => tracing::warn!(
                    "Slot {slot} changed on-chain, but the recheck of slot {} below it is still \
                     open: nothing is written for it this pass",
                    lowest_failed.unwrap_or_default()
                ),
                SlotCheck::Changed(block) => {
                    replaced.insert(slot, block);
                }
                SlotCheck::Skipped => removed.push(slot),
                SlotCheck::Failed(reason) => tracing::error!(
                    "Finalized recheck of slot {slot} failed, it stays unmarked and is retried on \
                     the next pass: {reason}"
                ),
            }
        }

        // The replacements and removals are written together with the removal of the Rome data
        // of the old blocks (one transaction), so a replacement is never Finalized next to stale
        // Rome data; the reorg event then makes the rollup indexer parse again from the first
        // changed slot. The write lock (when there is one) is held until after the event is
        // sent, so the rollup indexer publishes nothing in between.
        let reset_from_slot = replaced.keys().chain(removed.iter()).copied().min();
        if let Some(reset_from_slot) = reset_from_slot {
            let _writing = match &self.replace_lock {
                Some(lock) => Some(lock.write().await),
                None => None,
            };
            let replaced_slots: Vec<Slot> = replaced.keys().copied().collect();
            match self
                .solana_block_storage
                .replace_finalized_blocks_removing(replaced, &removed)
                .await
            {
                Ok(()) => {
                    for slot in &replaced_slots {
                        tracing::info!(
                            "Block on slot {slot} has been changed on-chain and refreshed in DB"
                        );
                    }
                    for slot in &removed {
                        tracing::warn!(
                            "Slot {slot} was skipped on-chain: its stored block is removed from DB"
                        );
                    }
                    // A removed slot has no row left to mark.
                    passed.extend(replaced_slots);
                    if let Err(err) = reorg_event_tx.send(reset_from_slot) {
                        tracing::warn!(
                            "Failed to send reorg event for slot {:?}: {:?}",
                            reset_from_slot,
                            err
                        );
                    }
                }
                Err(err) => tracing::error!(
                    "Writing the changed finalized blocks (replaced {replaced_slots:?}, removed \
                     {removed:?}) failed, they stay unmarked and are retried on the next pass: \
                     {err:?}"
                ),
            }
        }

        if passed.is_empty() {
            return Ok(());
        }
        passed.sort_unstable();
        self.solana_block_storage.mark_finalized(&passed).await
    }

    /// One slot of the strict recheck. The fetch asks for no transactions: only the blockhash
    /// is compared. A changed block is reloaded in full.
    async fn check_slot_strict(&self, slot_number: Slot, block: &UiConfirmedBlock) -> SlotCheck {
        let commitment = CommitmentLevel::Finalized;
        match self
            .client
            .get_finalized_block_strict(
                slot_number,
                indexer_block_config(Some(TransactionDetails::None), commitment),
                self.block_retries,
                self.retry_int,
            )
            .await
        {
            Err(err) => SlotCheck::Failed(format!("{err:?}")),
            Ok(FinalizedBlockFetch::Skipped) => SlotCheck::Skipped,
            Ok(FinalizedBlockFetch::Block(finalized_block)) => {
                if finalized_block.blockhash == block.blockhash {
                    return SlotCheck::Unchanged;
                }
                match self
                    .client
                    .load_block(
                        slot_number,
                        commitment,
                        &self.program_id,
                        self.block_retries,
                        self.tx_retries,
                        self.retry_int,
                    )
                    .await
                {
                    Ok(Some(reloaded)) => SlotCheck::Changed(reloaded),
                    Ok(None) => SlotCheck::Failed(
                        "the changed finalized block could not be reloaded".to_string(),
                    ),
                    Err(err) => SlotCheck::Failed(format!("{err:?}")),
                }
            }
        }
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
        // With `finalize_after_recheck` (here only from `start_checking`) the replacement is
        // written together with the removal of the Rome data of the old blocks
        // (`replace_finalized_blocks`, one transaction), so it is never Finalized next to stale
        // Rome data; the reorg event below then makes the rollup indexer parse again from the
        // first replaced slot. The write lock (when there is one) is held until after the event
        // is sent, so the rollup indexer publishes nothing in between. Off:
        // `update_finalized_blocks` exactly as before.
        let _writing = match (
            &self.replace_lock,
            self.finalize_after_recheck,
            reset_from_slot,
        ) {
            (Some(lock), true, Some(_)) => Some(lock.write().await),
            _ => None,
        };
        if self.finalize_after_recheck {
            self.solana_block_storage
                .replace_finalized_blocks(updated_blocks)
                .await?;
        } else {
            self.solana_block_storage
                .update_finalized_blocks(updated_blocks)
                .await?;
        }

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

/// The result of the strict recheck of one stored slot (`finalize_after_recheck`).
enum SlotCheck {
    /// The finalized block is the stored one.
    Unchanged,
    /// The finalized block differs; this is the reloaded replacement.
    Changed(Arc<UiConfirmedBlock>),
    /// Every provider says the slot was skipped: the stored block is taken as not on the
    /// finalized chain. The database is the guard against a wrong answer (a provider that has
    /// lost the slot to a ledger jump says the same): the removal fails, and is retried, for any
    /// slot a stored block still names as its parent.
    Skipped,
    /// The check could not be made or finished; the slot is retried on the next pass.
    Failed(String),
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
        async fn get_unfinalized_blocks(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            Ok(BTreeMap::new())
        }
        async fn mark_finalized(&self, _slots: &[Slot]) -> ProgramResult<()> {
            Ok(())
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
            finalize_after_recheck: false,
            index_head_slot: false,
            replace_lock: None,
            finalize_interval: None,
            last_finalize: Default::default(),
            index_cpi_rome_calls: false,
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
        async fn get_unfinalized_blocks(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            Ok(BTreeMap::new())
        }
        async fn mark_finalized(&self, _slots: &[Slot]) -> ProgramResult<()> {
            Ok(())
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
            finalize_after_recheck: false,
            index_head_slot: false,
            replace_lock: None,
            finalize_interval: None,
            last_finalize: Default::default(),
            index_cpi_rome_calls: false,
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
        async fn get_unfinalized_blocks(&self, _slot: Slot) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> { Ok(BTreeMap::new()) }
        async fn mark_finalized(&self, _slots: &[Slot]) -> ProgramResult<()> { Ok(()) }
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
            finalize_after_recheck: false,
            index_head_slot: false,
            replace_lock: None,
            finalize_interval: None,
            last_finalize: Default::default(),
            index_cpi_rome_calls: false,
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

    // ---- finalize_after_recheck and index_head_slot ------------------------------------------

    use {crate::indexer::test::ScriptedStorage, std::sync::atomic::{AtomicBool, Ordering}};

    type Events = Arc<Mutex<Vec<String>>>;

    /// Rechecks log into the same `events` list as the storage, so the tests see the order of
    /// storage writes and recheck calls. `changed_slots` are slots whose finalized block differs
    /// from the stored one; `fail_recheck` makes every recheck fetch fail; `missing_finalized`
    /// makes every recheck fetch return no block; `reload_none` makes a reload return no block.
    struct ScriptedClient {
        events: Events,
        changed_slots: Vec<Slot>,
        fail_recheck: AtomicBool,
        missing_finalized: AtomicBool,
        reload_none: AtomicBool,
        /// Slots whose reload returns no block (the others reload).
        reload_none_for: Mutex<Vec<Slot>>,
        requested: Mutex<Vec<(Slot, Slot)>>,
        /// Slots every provider reports as skipped (strict recheck only).
        skipped_slots: Vec<Slot>,
        /// Makes `load_blocks` report the first requested slot as not yet available.
        head_unavailable: AtomicBool,
        /// The `transaction_details` of every recheck fetch.
        recheck_details: Mutex<Vec<Option<TransactionDetails>>>,
    }

    fn changed_block(slot: Slot) -> UiConfirmedBlock {
        let mut changed = (*block(slot)).clone();
        changed.blockhash = format!("changed-{slot}");
        changed
    }

    #[async_trait::async_trait]
    impl SolanaClient for ScriptedClient {
        async fn get_block_with_config(
            &self,
            slot: Slot,
            config: RpcBlockConfig,
            _num_retries: usize,
            _retry_delay: Duration,
        ) -> ProgramResult<Option<UiConfirmedBlock>> {
            self.events.lock().unwrap().push(format!("recheck:{slot}"));
            self.recheck_details.lock().unwrap().push(config.transaction_details);
            if self.fail_recheck.load(Ordering::SeqCst) {
                return Err(Custom("rpc down".to_string()));
            }
            if self.missing_finalized.load(Ordering::SeqCst) {
                return Ok(None);
            }
            Ok(Some(if self.changed_slots.contains(&slot) {
                changed_block(slot)
            } else {
                (*block(slot)).clone()
            }))
        }
        async fn get_finalized_block_strict(
            &self,
            slot: Slot,
            config: RpcBlockConfig,
            num_retries: usize,
            retry_delay: Duration,
        ) -> ProgramResult<FinalizedBlockFetch> {
            if self.skipped_slots.contains(&slot) {
                self.events.lock().unwrap().push(format!("skipped:{slot}"));
                return Ok(FinalizedBlockFetch::Skipped);
            }
            match self
                .get_block_with_config(slot, config, num_retries, retry_delay)
                .await?
            {
                Some(block) => Ok(FinalizedBlockFetch::Block(block)),
                None => Err(Custom("the finalized block is not available".to_string())),
            }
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
            slot_number: Slot,
            _commitment: CommitmentLevel,
            _program_id: &Pubkey,
            _block_retries: usize,
            _tx_retries: usize,
            _retry_int: Duration,
        ) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            self.events.lock().unwrap().push(format!("reload:{slot_number}"));
            if self.reload_none.load(Ordering::SeqCst)
                || self.reload_none_for.lock().unwrap().contains(&slot_number)
            {
                return Ok(None);
            }
            Ok(Some(Arc::new(changed_block(slot_number))))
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
            if self.head_unavailable.load(Ordering::SeqCst) {
                return Ok(LoadedBlocks {
                    blocks: BTreeMap::new(),
                    not_yet_available_from: slots.first().copied(),
                });
            }
            Ok(LoadedBlocks {
                blocks: slots.iter().map(|s| (*s, block(*s))).collect(),
                not_yet_available_from: None,
            })
        }
        fn start(&self, _cancellation_token: CancellationToken) -> JoinHandle<ProgramResult<()>> {
            tokio::spawn(async { Ok(()) })
        }
    }

    struct Rig {
        loader: SolanaBlockLoader,
        storage: Arc<ScriptedStorage>,
        client: Arc<ScriptedClient>,
        events: Events,
    }

    /// `unfinalized` slots are stored, not yet Finalized, and on the fork the finalized slot ends.
    fn rig(
        finalize_after_recheck: bool,
        index_head_slot: bool,
        last_slot: Slot,
        unfinalized: &[Slot],
        changed_slots: &[Slot],
    ) -> Rig {
        rig_skipping(
            finalize_after_recheck,
            index_head_slot,
            last_slot,
            unfinalized,
            changed_slots,
            &[],
        )
    }

    fn rig_skipping(
        finalize_after_recheck: bool,
        index_head_slot: bool,
        last_slot: Slot,
        unfinalized: &[Slot],
        changed_slots: &[Slot],
        skipped_slots: &[Slot],
    ) -> Rig {
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let storage = Arc::new(ScriptedStorage {
            events: events.clone(),
            unfinalized: Mutex::new(
                unfinalized.iter().map(|s| (*s, (*block(*s)).clone())).collect(),
            ),
            last_slot: Some(last_slot),
            queried: Mutex::new(Vec::new()),
            fail_replace: AtomicBool::new(false),
        });
        let client = Arc::new(ScriptedClient {
            events: events.clone(),
            changed_slots: changed_slots.to_vec(),
            fail_recheck: AtomicBool::new(false),
            missing_finalized: AtomicBool::new(false),
            reload_none: AtomicBool::new(false),
            reload_none_for: Mutex::new(Vec::new()),
            requested: Mutex::new(Vec::new()),
            skipped_slots: skipped_slots.to_vec(),
            head_unavailable: AtomicBool::new(false),
            recheck_details: Mutex::new(Vec::new()),
        });
        let loader = SolanaBlockLoader {
            start_slot: 0,
            solana_block_storage: storage.clone(),
            client: client.clone(),
            commitment: CommitmentLevel::Confirmed,
            program_id: Pubkey::new_unique(),
            batch_size: BATCH,
            block_retries: 1,
            tx_retries: 1,
            retry_int: Duration::from_millis(0),
            finalize_after_recheck,
            index_head_slot,
            replace_lock: None,
            finalize_interval: None,
            last_finalize: Default::default(),
            index_cpi_rome_calls: false,
        };
        Rig { loader, storage, client, events }
    }

    fn events(rig: &Rig) -> Vec<String> {
        rig.events.lock().unwrap().clone()
    }

    fn strs(events: &[&str]) -> Vec<String> {
        events.iter().map(|e| e.to_string()).collect()
    }

    /// On: the blocks are read without marking, rechecked, and only then marked.
    #[tokio::test]
    async fn finalize_after_recheck_marks_after_the_recheck() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();

        assert_eq!(events(&rig), strs(&["read", "recheck:101", "recheck:102", "mark:[101, 102]"]));
        assert!(reorg_rx.try_recv().is_err(), "no block changed, so no reorg event");
    }

    /// On: a failed recheck is not an error of the pass. The slots stay unmarked and the next
    /// pass rechecks them.
    #[tokio::test]
    async fn finalize_after_recheck_failed_recheck_is_retried_on_the_next_pass() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[]);
        let (reorg_tx, _reorg_rx) = unbounded_channel();

        rig.client.fail_recheck.store(true, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.expect("a failed recheck is retried, not fatal");
        assert_eq!(events(&rig), strs(&["read", "recheck:101", "recheck:102"]), "no mark after a failed recheck");
        assert_eq!(rig.storage.unfinalized.lock().unwrap().len(), 2, "the slots are still unmarked");

        rig.client.fail_recheck.store(false, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(
            events(&rig),
            strs(&[
                "read", "recheck:101", "recheck:102",
                "read", "recheck:101", "recheck:102", "mark:[101, 102]",
            ]),
            "the next pass rechecks the same slots, then marks them"
        );
    }

    /// On, through `preload_blocks` (the caller of the finalized update in production): a failed
    /// recheck leaves the pass `Ok`, so nothing ends the loader. The pass after it rechecks the
    /// same slots and marks them. Before this, the error left `preload_blocks` and ended hercules.
    #[tokio::test]
    async fn finalize_after_recheck_failed_recheck_does_not_leave_preload_blocks() {
        // Stored through the confirmed slot: every pass is a caught-up pass.
        let rig = rig(true, false, CONFIRMED - 1, &[101, 102], &[]);
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;

        rig.client.fail_recheck.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            rig.loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .expect("a failed recheck must not end the pass");
        }
        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "recheck:102", "read", "recheck:101", "recheck:102"]),
            "each pass reads and rechecks the unmarked slots again"
        );

        rig.client.fail_recheck.store(false, Ordering::SeqCst);
        rig.loader
            .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(events(&rig).last().unwrap(), "mark:[101, 102]");
    }

    /// On, through `start_loading`: with every recheck failing, the loader task is still
    /// running and keeps retrying; once the RPC answers, the slots are marked. The task ends only
    /// when it is cancelled.
    #[tokio::test(start_paused = true)]
    async fn finalize_after_recheck_failed_recheck_keeps_the_loader_task_running() {
        let rig = rig(true, false, CONFIRMED - 1, &[101, 102], &[]);
        let (client, events_log, storage) = (rig.client.clone(), rig.events.clone(), rig.storage.clone());
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let token = CancellationToken::new();

        client.fail_recheck.store(true, Ordering::SeqCst);
        let mut handles = rig
            .loader
            .start_loading(None, reorg_tx, Duration::from_millis(100), token.clone());
        let loading = handles.pop().unwrap();

        tokio::time::sleep(Duration::from_secs(12)).await;
        assert!(!loading.is_finished(), "the loader task must survive a failed recheck");
        let reads = events_log.lock().unwrap().iter().filter(|e| *e == "read").count();
        assert!(reads >= 3, "the slots are read and rechecked on every pass, saw {reads}");
        assert_eq!(storage.unfinalized.lock().unwrap().len(), 2, "still unmarked");

        client.fail_recheck.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!loading.is_finished());
        assert!(events_log.lock().unwrap().contains(&"mark:[101, 102]".to_string()));
        assert!(storage.unfinalized.lock().unwrap().is_empty());

        token.cancel();
        loading.await.unwrap().unwrap();
    }

    /// On: a changed block is replaced before its slot is marked, and the rollup indexer is told.
    #[tokio::test]
    async fn finalize_after_recheck_replaces_a_changed_block_before_marking() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();

        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "recheck:102", "reload:102", "replace_finalized:[102]", "mark:[101, 102]"])
        );
        assert_eq!(reorg_rx.try_recv().unwrap(), 102);
    }

    /// On: a finalized block that is missing (the recheck read returns nothing) is a failed
    /// recheck: nothing is marked and the pass is `Ok`; the next pass rechecks the slots.
    #[tokio::test]
    async fn finalize_after_recheck_missing_finalized_block_is_not_marked() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[]);
        let (reorg_tx, _reorg_rx) = unbounded_channel();

        rig.client.missing_finalized.store(true, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(events(&rig), strs(&["read", "recheck:101", "recheck:102"]), "no mark");
        assert_eq!(rig.storage.unfinalized.lock().unwrap().len(), 2, "the slots are still unmarked");

        rig.client.missing_finalized.store(false, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(events(&rig).last().unwrap(), "mark:[101, 102]");
    }

    /// On: a changed block whose reload returns nothing is a failed recheck of that slot only:
    /// it is not replaced and not marked, the slot that passed is marked, and nothing ends the
    /// pass. No reorg event, as nothing was replaced.
    #[tokio::test]
    async fn finalize_after_recheck_reload_returning_none_marks_only_the_slots_that_passed() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.client.reload_none.store(true, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "recheck:102", "reload:102", "mark:[101]"]),
            "no replace, and only slot 101 is marked"
        );
        assert!(reorg_rx.try_recv().is_err(), "nothing was replaced, so no reorg event");
        assert_eq!(rig.storage.unfinalized.lock().unwrap().keys().copied().collect::<Vec<_>>(), vec![102]);
    }

    /// On: a slot every provider reports as skipped has a stored block that is not on the
    /// finalized chain: it is removed (with the Rome data from that slot up, in storage) with no
    /// replacement, the reorg event names the slot, and the slot passed.
    #[tokio::test]
    async fn finalize_after_recheck_removes_the_block_of_a_skipped_slot() {
        let rig = rig_skipping(true, false, LAST_STORED, &[101, 102], &[], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();

        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "skipped:102", "replace_finalized:[] remove:[102]", "mark:[101]"])
        );
        assert_eq!(reorg_rx.try_recv().unwrap(), 102);
        assert!(rig.storage.unfinalized.lock().unwrap().is_empty());
    }

    /// On: a replacement and a removal in one pass are written together, and the reorg event
    /// names the lowest of the changed slots.
    #[tokio::test]
    async fn finalize_after_recheck_replaces_and_removes_in_one_write() {
        let rig = rig_skipping(true, false, LAST_STORED, &[101, 102, 103], &[103], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(103, &reorg_tx).await.unwrap();

        assert!(events(&rig).contains(&"replace_finalized:[103] remove:[102]".to_string()));
        assert_eq!(events(&rig).last().unwrap(), "mark:[101, 103]");
        assert_eq!(reorg_rx.try_recv().unwrap(), 102, "the lowest changed slot");
        assert!(reorg_rx.try_recv().is_err(), "one event");
    }

    /// On: nothing is written above a slot whose own recheck failed. Slots 101 and 102 both
    /// changed, the reload of 101 fails: 102 is not replaced, not announced and not marked (101
    /// may still change under it). The next pass replaces both in one write, one event for 101.
    #[tokio::test]
    async fn finalize_after_recheck_writes_nothing_above_a_failed_slot() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[101, 102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.client.reload_none_for.lock().unwrap().push(101);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "reload:101", "recheck:102", "reload:102"]),
            "no replace, no mark"
        );
        assert!(reorg_rx.try_recv().is_err(), "no event for a write that did not happen");
        assert_eq!(rig.storage.unfinalized.lock().unwrap().len(), 2);

        rig.client.reload_none_for.lock().unwrap().clear();
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        let events = events(&rig);
        assert!(events.contains(&"replace_finalized:[101, 102]".to_string()), "{events:?}");
        assert_eq!(events.last().unwrap(), "mark:[101, 102]");
        assert_eq!(reorg_rx.try_recv().unwrap(), 101);
        assert!(reorg_rx.try_recv().is_err());
    }

    /// On: a skipped slot above a failed slot is not removed this pass either.
    #[tokio::test]
    async fn finalize_after_recheck_removes_nothing_above_a_failed_slot() {
        let rig = rig_skipping(true, false, LAST_STORED, &[101, 102], &[101], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.client.reload_none_for.lock().unwrap().push(101);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();

        assert_eq!(events(&rig), strs(&["read", "recheck:101", "reload:101", "skipped:102"]));
        assert!(reorg_rx.try_recv().is_err());
    }

    /// On: a slot reported skipped while a stored child that passed its recheck names it as
    /// parent is not removed (the answer contradicts the chain); the passing slots are marked.
    #[tokio::test]
    async fn finalize_after_recheck_does_not_remove_a_skipped_parent_of_a_passing_block() {
        // block(103).parent_slot is 102.
        let rig = rig_skipping(true, false, LAST_STORED, &[101, 102, 103], &[], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(103, &reorg_tx).await.unwrap();

        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "skipped:102", "recheck:103", "mark:[101, 103]"]),
            "no removal; 102 stays unmarked for the next pass"
        );
        assert!(reorg_rx.try_recv().is_err());
    }

    /// On: when the changed blocks cannot be written (the database is down, the procedure is
    /// missing), the pass is `Ok` and retries: the changed slots stay unmarked, the slot that
    /// passed is marked, and no reorg event is sent for a write that did not happen.
    #[tokio::test]
    async fn finalize_after_recheck_failed_replacement_write_is_retried() {
        let rig = rig(true, false, LAST_STORED, &[101, 102], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.storage.fail_replace.store(true, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(
            events(&rig),
            strs(&["read", "recheck:101", "recheck:102", "reload:102", "replace_failed", "mark:[101]"])
        );
        assert!(reorg_rx.try_recv().is_err());

        rig.storage.fail_replace.store(false, Ordering::SeqCst);
        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(events(&rig).last().unwrap(), "mark:[102]");
        assert_eq!(reorg_rx.try_recv().unwrap(), 102);
    }

    /// On: the recheck fetch asks for no transactions (only the blockhash is compared). Off: the
    /// request is the one it always was, with the server's default details.
    #[tokio::test]
    async fn finalize_after_recheck_fetches_the_finalized_block_without_transactions() {
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        for (on, expected) in [(true, Some(TransactionDetails::None)), (false, None)] {
            let rig = rig(on, false, LAST_STORED, &[101], &[]);
            rig.loader.update_finalized_slot(101, &reorg_tx).await.unwrap();
            assert_eq!(*rig.client.recheck_details.lock().unwrap(), vec![expected], "on: {on}");
        }
    }

    /// Off: today's order. The slots are marked first, then rechecked.
    #[tokio::test]
    async fn without_finalize_after_recheck_the_slots_are_marked_first() {
        let rig = rig(false, false, LAST_STORED, &[101, 102], &[]);
        let (reorg_tx, _reorg_rx) = unbounded_channel();

        rig.client.fail_recheck.store(true, Ordering::SeqCst);
        assert!(rig.loader.update_finalized_slot(102, &reorg_tx).await.is_err());
        assert_eq!(events(&rig), strs(&["set_finalized", "recheck:101", "recheck:102"]));

        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();
        assert_eq!(
            events(&rig),
            strs(&["set_finalized", "recheck:101", "recheck:102", "set_finalized"]),
            "already marked, so nothing is rechecked on the next pass"
        );
    }

    /// On, with a replace lock: the replacement and its reorg event wait for a publish that
    /// holds the read side, and the event is sent after the replacement.
    #[tokio::test]
    async fn finalize_after_recheck_replacement_waits_for_a_publish_in_progress() {
        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let mut rig = rig(true, false, LAST_STORED, &[101, 102], &[102]);
        rig.loader.replace_lock = Some(lock.clone());
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        let publishing = lock.read().await;
        let pass = rig.loader.update_finalized_slot(102, &reorg_tx);
        tokio::pin!(pass);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut pass)
                .await
                .is_err(),
            "the replacement must wait for the publish"
        );
        assert!(!events(&rig).iter().any(|e| e.starts_with("replace_finalized")));
        assert!(reorg_rx.try_recv().is_err());

        drop(publishing);
        pass.await.unwrap();
        assert!(events(&rig).contains(&"replace_finalized:[102]".to_string()));
        assert_eq!(reorg_rx.try_recv().unwrap(), 102);
    }

    /// Off: a changed block goes through `update_finalized_blocks`, without the replace path:
    /// never through `replace_finalized_blocks`.
    #[tokio::test]
    async fn without_finalize_after_recheck_a_changed_block_uses_the_old_update_path() {
        let rig = rig(false, false, LAST_STORED, &[101, 102], &[102]);
        let (reorg_tx, mut reorg_rx) = unbounded_channel();

        rig.loader.update_finalized_slot(102, &reorg_tx).await.unwrap();

        assert_eq!(
            events(&rig),
            strs(&["set_finalized", "recheck:101", "recheck:102", "reload:102", "replace:[102]"])
        );
        assert_eq!(reorg_rx.try_recv().unwrap(), 102);
    }

    /// Both modes hand `store_blocks` the finalized slot, so blocks at or below it are stored
    /// Finalized with no recheck: they were fetched after that slot was reported finalized.
    #[tokio::test]
    async fn finalize_after_recheck_stores_blocks_with_the_finalized_slot() {
        for on in [true, false] {
            let rig = rig(on, false, LAST_STORED, &[], &[]);
            let (reorg_tx, _reorg_rx) = unbounded_channel();
            let mut cursor: Slot = 0;

            rig.loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .unwrap();

            assert_eq!(events(&rig), strs(&["store:101..164 finalized=990"]));
        }
    }

    /// On: the confirmed slot is stored in the pass that sees it, and nothing past it is asked
    /// for. Off: today's window, which stops one short of the confirmed slot.
    #[tokio::test]
    async fn index_head_slot_loads_the_confirmed_slot_in_the_same_pass() {
        // Stored through CONFIRMED - 1: only the confirmed slot itself is missing.
        let off = rig(false, false, CONFIRMED - 1, &[], &[]);
        let on = rig(false, true, CONFIRMED - 1, &[], &[]);
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        for rig in [&off, &on] {
            let mut cursor: Slot = 0;
            rig.loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .unwrap();
        }
        assert!(off.client.requested.lock().unwrap().is_empty(), "off: the confirmed slot waits");
        assert_eq!(*on.client.requested.lock().unwrap(), vec![(CONFIRMED, CONFIRMED)]);
        assert_eq!(events(&on), strs(&["store:1000..1000 finalized=990"]));

        // Stored through the confirmed slot: on is idle too and never asks past it.
        let caught_up = rig(false, true, CONFIRMED, &[], &[]);
        let mut cursor: Slot = 0;
        caught_up
            .loader
            .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
            .await
            .unwrap();
        assert!(caught_up.client.requested.lock().unwrap().is_empty());
    }

    /// Four passes over a head the RPC has not served yet (with `index_head_slot`), the fourth
    /// after the clock moved 6 s; returns what the storage and the rechecks saw.
    async fn passes_over_an_unavailable_head(interval: Option<Duration>) -> Vec<String> {
        let mut rig = rig(false, true, CONFIRMED - 1, &[101], &[]);
        rig.loader.finalize_interval = interval;
        rig.client.head_unavailable.store(true, Ordering::SeqCst);
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;
        for pass in 0..4 {
            if pass == 3 {
                tokio::time::advance(Duration::from_secs(6)).await;
            }
            rig.loader
                .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
                .await
                .unwrap();
        }
        events(&rig)
    }

    /// With `index_head_slot` and a head the RPC has not served yet, every pass takes the
    /// "head not landed" return. Off (no `finalize_interval`): the finalized update runs in the
    /// caught-up pass only. On: it runs on the cadence, in those passes too, and not more often
    /// than that.
    #[tokio::test(start_paused = true)]
    async fn finalize_interval_finalizes_while_the_head_is_unavailable() {
        assert!(
            passes_over_an_unavailable_head(None).await.is_empty(),
            "off: the unavailable head starves finalization"
        );
        assert_eq!(
            passes_over_an_unavailable_head(Some(Duration::from_secs(5))).await,
            strs(&["set_finalized", "recheck:101", "set_finalized"]),
            "on: at the first pass (which rechecks the one stored block) and again after the \
             interval, not in the passes between"
        );
    }

    /// With `finalize_interval`, a pass that stores blocks runs the finalized update after the
    /// store, so the newly stored blocks above the finalized slot are rechecked and marked.
    #[tokio::test(start_paused = true)]
    async fn finalize_interval_finalizes_after_a_pass_that_stored_blocks() {
        let mut rig = rig(false, true, CONFIRMED - 1, &[], &[]);
        rig.loader.finalize_interval = Some(Duration::from_secs(5));
        let (reorg_tx, _reorg_rx) = unbounded_channel();
        let mut cursor: Slot = 0;

        rig.loader
            .preload_blocks(CancellationToken::new(), &reorg_tx, &mut cursor, Duration::ZERO)
            .await
            .unwrap();

        assert_eq!(events(&rig), strs(&["store:1000..1000 finalized=990", "set_finalized"]));
    }
}
