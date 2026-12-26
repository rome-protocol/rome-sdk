use {
    crate::{
        batch::{AdvanceTx, AtomicIxBatch, IxExecStepBatch, TxVersion},
        confirm::{build_confirmer, ConfirmConfig, ConfirmContext, Confirmer},
        indexers::clock::SolanaClock,
        solana_rpc_client::SolanaRpcClient,
        tracker::Tracker,
    },
    solana_client::client_error::{ClientError, ClientErrorKind, Result as ClientResult},
    solana_sdk::{
        pubkey::Pubkey,
        signature::{Keypair, Signature},
        transaction::VersionedTransaction,
    },
    std::{sync::Arc, time::Duration},
    tokio::{sync::OnceCell, time::Instant},
};

/// A tower that manages functionalities of the Solana network
#[derive(Clone)]
pub struct SolanaTower {
    client: Arc<dyn SolanaRpcClient>,
    /// Solana Clock
    clock: SolanaClock,
    confirm_config: ConfirmConfig,
    /// rome-evm program id — the `mentions` filter for the ws log-sub backend.
    program_id: Pubkey,
    /// Built once on first submit (so reads-only callers never spawn one).
    confirmer: Arc<OnceCell<Arc<dyn Confirmer>>>,
}

impl SolanaTower {
    /// Create a [SolanaTower] with the default confirmation backend (poll @ 200ms).
    pub fn new(client: Arc<dyn SolanaRpcClient>, clock: SolanaClock) -> Self {
        Self::new_with_confirm(client, clock, ConfirmConfig::default(), Pubkey::default())
    }

    /// Create a [SolanaTower] with an explicit confirmation config (proxy path).
    pub fn new_with_confirm(
        client: Arc<dyn SolanaRpcClient>,
        clock: SolanaClock,
        confirm_config: ConfirmConfig,
        program_id: Pubkey,
    ) -> Self {
        Self {
            client,
            clock,
            confirm_config,
            program_id,
            confirmer: Arc::new(OnceCell::new()),
        }
    }

    async fn confirmer(&self) -> Arc<dyn Confirmer> {
        self.confirmer
            .get_or_init(|| async {
                build_confirmer(&self.confirm_config, self.client.clone(), self.program_id)
            })
            .await
            .clone()
    }

    /// Get the RPC client
    pub fn client(&self) -> Arc<dyn SolanaRpcClient> {
        self.client.clone()
    }

    /// Get the Solana clock
    pub fn clock(&self) -> &SolanaClock {
        &self.clock
    }

    async fn to_tx<'a>(
        &self,
        ixs: &'a AtomicIxBatch<'a>,
        payer: &Keypair,
        _ver: &TxVersion,
    ) -> ClientResult<VersionedTransaction> {
        let blockhash = self.client.get_latest_blockhash().await?;

        let tx = ixs
            .compose_v1_solana_tx(payer, blockhash)
            .map_err(|e| ClientError::from(ClientErrorKind::Custom(e.to_string())))?;

        Ok(tx)
    }

    /// Compose (but do not send) a single-transaction `VersionedTransaction`
    /// from the first batch step that an `AdvanceTx` produces. Used by the
    /// Jito bundle dispatch path: the `BundleBuilder` wraps the resulting tx
    /// inside a bundle alongside a tip transaction. Caller is responsible for
    /// any subsequent submission semantics.
    ///
    /// Pure-v1 binary: `ver` is threaded through `advance_with_version` for
    /// call-site symmetry with the rest of the tower API, but with `TxVersion`
    /// a 1-variant enum there is nothing left to select between.
    ///
    /// Supports the two `IxExecStepBatch` variants that `CrossRollupTx` and
    /// `CrossChainTx` produce:
    /// - `IxExecStepBatch::Single(batch, ver)` -> v1 compose.
    /// - `IxExecStepBatch::SingleWithSigners(batch, signers, ver)` ->
    ///   v1 compose with signers (used by `RomulusTx` for native Solana
    ///   co-signers).
    ///
    /// Other batch variants (`Parallel`, iterative, `End`, `WaitNextSlot`)
    /// are not bundle-eligible and produce an `Other` client error so the
    /// dispatcher can fall back to the standard tower path cleanly.
    pub async fn to_tx_for_bundle<Error: std::fmt::Debug>(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = Error>,
        payer: &Keypair,
        ver: &TxVersion,
    ) -> anyhow::Result<VersionedTransaction> {
        let step = tx
            .advance_with_version(ver.clone())
            .map_err(|e| anyhow::anyhow!("advance for bundle: {:?}", e))?;
        let blockhash = self.client.get_latest_blockhash().await?;
        match step {
            IxExecStepBatch::Single(ixs, _ver) => Ok(ixs.compose_v1_solana_tx(payer, blockhash)?),
            IxExecStepBatch::SingleWithSigners(ixs, signers, _ver) => {
                let signers_slice: Vec<&Keypair> = signers.iter().map(|arc| arc.as_ref()).collect();
                Ok(ixs.compose_v1_solana_tx_with_signers(payer, &signers_slice, blockhash)?)
            }
            _ => Err(anyhow::anyhow!(
                "to_tx_for_bundle: only Single / SingleWithSigners are bundle-eligible"
            )),
        }
    }

    /// Send and confirm a transaction composed of [AtomicIxBatch]
    #[tracing::instrument(skip(self, ixs, payer, ver))]
    pub async fn send_and_confirm<'a>(
        &self,
        ixs: &'a AtomicIxBatch<'a>,
        payer: &Keypair,
        ver: &TxVersion,
    ) -> ClientResult<Signature> {
        let tx = self.to_tx(ixs, payer, ver).await?;
        self.send_and_confirm_tx(&tx).await
    }

    /// Submit a pre-composed transaction and confirm it through the configured
    /// confirmation backend (ws / poll / hybrid). Every sender of a pre-built
    /// `VersionedTransaction` — packed multi-`DoTx` batches, co-signed txs — MUST
    /// confirm here so it rides the ws confirm path rather than the RPC client's
    /// blocking `send_and_confirm_transaction` poll.
    pub async fn send_and_confirm_tx(&self, tx: &VersionedTransaction) -> ClientResult<Signature> {
        let sig = tx.signatures[0];
        tracing::info!("Sending tx: {:?}", sig);

        self.client.send_transaction(tx).await?;

        let deadline = Instant::now() + Duration::from_millis(self.confirm_config.timeout_ms);
        self.confirmer()
            .await
            .await_confirmed(sig, ConfirmContext::Single, deadline)
            .await
            .map(|()| sig)
            .map_err(|e| ClientError::from(ClientErrorKind::Custom(format!("confirm {sig}: {e}"))))
    }

    /// Broadcast a pre-signed user plan before awaiting any confirmation.
    ///
    /// Iterative external plans share a recent blockhash and can contain many
    /// account-locking legs. Sending the whole plan first avoids consuming its
    /// blockhash lifetime one confirmation at a time; the transaction's first
    /// signer remains its caller-selected fee payer.
    pub async fn send_and_confirm_signed_plan(
        &self,
        txs: &[VersionedTransaction],
    ) -> ClientResult<Vec<Signature>> {
        let mut signatures = Vec::with_capacity(txs.len());
        for tx in txs {
            let sig = tx.signatures[0];
            self.client.send_transaction(tx).await?;
            signatures.push(sig);
        }

        let deadline = Instant::now() + Duration::from_millis(self.confirm_config.timeout_ms);
        for sig in &signatures {
            self.confirmer()
                .await
                .await_confirmed(*sig, ConfirmContext::Single, deadline)
                .await
                .map_err(|e| {
                    ClientError::from(ClientErrorKind::Custom(format!("confirm {sig}: {e}")))
                })?;
        }
        Ok(signatures)
    }

    /// parallelize send and confirm transactions composed from multiple [AtomicIxBatch]
    pub async fn send_and_confirm_parallel<'a>(
        &self,
        batch: &'a [AtomicIxBatch<'a>],
        payer: &Keypair,
        ver: &TxVersion,
    ) -> ClientResult<Vec<Signature>> {
        // create a batch of futures
        let futs = batch
            .iter()
            .map(|batch| self.send_and_confirm(batch, payer, ver));

        futures_util::future::join_all(futs)
            .await
            .into_iter()
            .collect::<ClientResult<Vec<_>>>()
    }

    /// parallelize send and confirm transactions without checking result
    pub async fn send_and_confirm_parallel_unchecked<'a>(
        &self,
        batch: &'a [AtomicIxBatch<'a>],
        payer: &Keypair,
        ver: &TxVersion,
    ) -> Vec<ClientResult<Signature>> {
        // create a batch of futures
        let futs = batch
            .iter()
            .map(|batch| self.send_and_confirm(batch, payer, ver));

        futures_util::future::join_all(futs).await
    }

    /// Send and confirm a transaction composed of [AtomicIxBatch] with signers
    pub async fn send_and_confirm_with_signers<'a>(
        &self,
        ixs: &'a AtomicIxBatch<'a>,
        payer: &Keypair,
        signers: Vec<Arc<Keypair>>,
        _ver: &TxVersion,
    ) -> ClientResult<Signature> {
        let blockhash = self.client.get_latest_blockhash().await?;
        let signers_slice: Vec<&Keypair> = signers.iter().map(|arc| arc.as_ref()).collect();
        let tx = ixs
            .compose_v1_solana_tx_with_signers(payer, &signers_slice, blockhash)
            .map_err(|e| ClientError::from(ClientErrorKind::Custom(e.to_string())))?;
        self.send_and_confirm_tx(&tx).await
    }

    /// Pure-v1 binary: `ver` is threaded to every `advance()` call via
    /// `advance_with_version` for call-site symmetry, but with `TxVersion` a
    /// 1-variant enum the default trait impl (`self.advance()`) covers every
    /// family — there is nothing left to retag (see `batch::v1` doc).
    #[tracing::instrument(skip(self, tx, tracker, ver))]
    pub async fn send_and_confirm_tx_iterable<Error: std::fmt::Debug>(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = Error>,
        mut tracker: Option<Tracker>,
        ver: &TxVersion,
    ) -> anyhow::Result<Vec<Signature>> {
        let payer = tx.payer();
        let mut sigs = Vec::new();
        let mut unchecked_sigs = Vec::new();

        loop {
            let tx = match tx.advance_with_version(ver.clone()) {
                Ok(tx) => tx,
                Err(e) => return Err(anyhow::anyhow!("Failed to advance tx: {:?}", e)),
            };

            if let Some(tracker) = tracker.as_mut() {
                if let Err(e) = tracker.advance(&tx).await {
                    let msg = crate::redact::redact_urls_in(&e.to_string());
                    tracker.count_err(msg.clone());
                    tracing::warn!("tracker error: {}", msg)
                }
            }

            match tx {
                IxExecStepBatch::Single(tx, ver) => {
                    let sig = self
                        .send_and_confirm(&tx, &payer, &ver)
                        .await
                        .map_err(|e| {
                            tracing::warn!(
                                "Failed to send and confirm single tx: {}",
                                crate::redact::redact_urls_in(&e.to_string())
                            );
                            crate::redact::sanitize_client_error(e)
                        })?;

                    tracing::info!("Single tx sig: {:?}", sig);

                    sigs.push(sig);
                }
                IxExecStepBatch::SingleWithSigners(tx, signers, ver) => {
                    println!("SingleWithSigners");
                    let sig = self
                        .send_and_confirm_with_signers(&tx, &payer, signers, &ver)
                        .await
                        .map_err(|e| {
                            tracing::warn!(
                                "Failed to send and confirm single tx: {}",
                                crate::redact::redact_urls_in(&e.to_string())
                            );
                            crate::redact::sanitize_client_error(e)
                        })?;

                    tracing::info!("Single tx sig: {:?}", sig);

                    sigs.push(sig);
                }
                IxExecStepBatch::Parallel(batch, ver) => {
                    let batch_sigs = self
                        .send_and_confirm_parallel(&batch, &payer, &ver)
                        .await
                        .map_err(|e| {
                            tracing::warn!(
                                "Failed to send and confirm txs in parallel: {}",
                                crate::redact::redact_urls_in(&e.to_string())
                            );
                            crate::redact::sanitize_client_error(e)
                        })?;

                    tracing::info!("Parallel sigs: {:#?}", batch_sigs);

                    sigs.extend(batch_sigs);
                }
                IxExecStepBatch::ParallelUnchecked(batch, ver) => {
                    unchecked_sigs = self
                        .send_and_confirm_parallel_unchecked(&batch, &payer, &ver)
                        .await;
                }
                IxExecStepBatch::ConfirmationIterativeTx(confirm) => {
                    if confirm {
                        let batch = unchecked_sigs
                            .iter()
                            .filter(|res| res.is_ok())
                            .map(|a| *a.as_ref().unwrap())
                            .collect::<Vec<Signature>>();

                        tracing::info!("Parallel sigs: {:#?}", batch);
                        sigs.extend(batch);
                    } else {
                        let errs = unchecked_sigs
                            .iter()
                            .filter(|res| res.is_err())
                            .map(|a| a.as_ref().unwrap_err())
                            .collect::<Vec<_>>();

                        for e in &errs {
                            tracing::info!(
                                "Failed to send iterative tx: {}",
                                crate::redact::redact_urls_in(&format!("{e:?}"))
                            );
                        }

                        let error = if errs.is_empty() {
                            let mes = "tx execution is not completed or tx status unknown";
                            tracing::info!(mes);
                            mes.to_string()
                        } else {
                            crate::redact::redact_urls_in(&errs.last().unwrap().to_string())
                        };
                        let message = format!("Failed to send iterative tx: {}", error);
                        // The last leg's `ClientError` stays in the chain (the text is
                        // unchanged), so a caller can tell a node that gave no answer
                        // from a transaction that failed.
                        let last = std::mem::take(&mut unchecked_sigs)
                            .into_iter()
                            .filter_map(Result::err)
                            .last();
                        return Err(match last {
                            Some(e) => anyhow::Error::new(crate::redact::sanitize_client_error(e))
                                .context(message),
                            None => anyhow::anyhow!(message),
                        });
                    }
                }
                IxExecStepBatch::WaitNextSlot(slot) => loop {
                    if self.client.get_slot().await? > slot {
                        break;
                    } else {
                        let ms = Duration::from_millis(100);
                        tokio::time::sleep(ms).await;
                    }
                },
                IxExecStepBatch::End => break,
            }
        }

        Ok(sigs)
    }
}
