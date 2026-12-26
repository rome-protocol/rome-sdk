use {
    crate::{
        emulation_api::EmulationApi,
        error::{ProgramResult, RomeEvmError},
        instruction::Instruction as RomeInstruction,
        indexer::parsers::unsigned_tx::{decode_unsigned_eip1559, derive_synthetic_sender},
        read_watch::ReadWatch,
        tx::{
            pre_ix::{
                apply_pre_instructions_measured, compose_with_prefix, sized_cu, tx_prefix,
                PreIxAllowlist, PreIxOutcome, RpcBoundedReader,
            },
            build_pack_on_blocking_pool, contain_panic, AllocResource, AtomicTx, DeallocResource, EXTRA_HEAP, Iterable, IterativeTx, OverlayStore,
            PackLimits, RetryStorage, Treasure, TxBuilder, SENT_CU_PAD,
        },
        util::{metric_count, metric_err, rlp_to_tx_typed},
        AccountStorage, Emulation, ResourceFactory, ResourceItem, RomeEVMClient,
    },
    ed25519_dalek::ed25519::Signature as EdSignature,
    ethers::{
        types::{
            transaction::{eip2718::TypedTransaction, optimism::DepositTransaction},
            Address, Bytes, Signature, TransactionRequest, TxHash, H256, U256,
        },
        utils::keccak256,
    },
    rome_jito_bundler::{
        BundleBuilder, BundleOutcome, BundlerConfig, JitoBundleClient, SequentialFallback,
        SolanaTowerFallback,
    },
    rome_solana::{
        batch::{Context, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        failover::{no_answer_from_node, no_answer_text},
        indexers::clock::SolanaClockIndexer,
        redact::redact_urls_in,
        solana_rpc_client::SolanaRpcClient,
        tower::SolanaTower,
        tracker::Tracker,
    },
    solana_client::client_error::ClientError,
    solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT,
    solana_ed25519_program::new_ed25519_instruction_with_signature,
    solana_sdk::{
        hash::Hash,
        instruction::Instruction,
        message::VersionedMessage,
        pubkey::Pubkey,
        signer::{keypair::Keypair, Signer},
        transaction::{Transaction, VersionedTransaction},
    },
    std::{collections::HashMap, sync::Arc},
};

/// The `solana_v1_sender_bound_id` setting of the client: when on, with the indexer's slot
/// `solana_v1_sender_bound_id_slot` known and reached, the id a Solana-wallet send or compose
/// returns is `solana_v1_tx_id(signing_hash, wallet)`, the id the indexer stores the tx under
/// from that slot on. Before that it is the signing hash, `keccak256(0x02 || body)`, which is what
/// the indexer stores until then. Off (the default), or the slot unknown: always the signing hash.
#[derive(Debug, Default)]
pub struct SenderBoundId {
    on: bool,
    slot: Option<u64>,
    /// The latest indexed slot only grows, so once it has reached `slot` it stays reached
    /// and the storage is not asked again.
    reached: std::sync::atomic::AtomicBool,
}

impl SenderBoundId {
    pub fn new(on: bool, slot: Option<u64>) -> Self {
        Self {
            on,
            slot,
            reached: Default::default(),
        }
    }

    /// Is the bound id in force? `latest` is asked only when the setting is on, the slot is
    /// set and it was not reached before, so the off path does no work at all.
    pub async fn in_force<F, Fut>(&self, latest: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Option<u64>>,
    {
        let (true, Some(from)) = (self.on, self.slot) else {
            return false;
        };
        if self.reached.load(std::sync::atomic::Ordering::Relaxed) {
            return true;
        }
        if matches!(latest().await, Some(latest) if latest >= from) {
            self.reached.store(true, std::sync::atomic::Ordering::Relaxed);
            return true;
        }
        false
    }

    /// The id to return for `signing_hash` and the Ed25519 `wallet` that signed it.
    pub async fn id<F, Fut>(&self, signing_hash: TxHash, wallet: &Pubkey, latest: F) -> TxHash
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Option<u64>>,
    {
        if self.in_force(latest).await {
            crate::indexer::parsers::unsigned_tx::solana_v1_tx_id(&signing_hash, wallet)
        } else {
            signing_hash
        }
    }
}

/// Internal compose-phase output. Captures the built [`Iterable`] AdvanceTx
/// plus the auxiliary state ([`send_transaction`] needs for `Tracker`,
/// [`send_transaction_via_bundle`] for the bundle dispatch). Lifted out of
/// the two entry points so the decode + chain-id-check + resource-acquire +
/// `tx_builder.build_tx` sequence is written once.
struct Composed {
    tx: Iterable<'static>,
    hash: TxHash,
    eth_tx_gas_price: Option<U256>,
    holder: u64,
    fee_recipient: Option<Address>,
}

/// The emulator records workload accounts, while `TxBuilder` owns the Rome
/// program account and its upgradeable ELF. Any client-side Mollusk sizing run
/// must combine both sets before executing a Rome-program instruction.
fn extend_emulation_with_program_cache(
    emulation: &mut Emulation,
    program_store: &HashMap<Pubkey, solana_sdk::account::Account>,
    program_elf: &HashMap<Pubkey, solana_sdk::account::Account>,
) {
    emulation.extend_original(program_store.clone());
    emulation.extend_upgradeable_elf(program_elf.clone());
}

/// True when a confirmed-FAILED send error is a CU-budget exhaustion — the one
/// class the recompose-on-exceed retry acts on. The atomic leg landed on-chain
/// but its execution blew the requested CU limit; the confirmer surfaces the
/// `TransactionError` debug (`ProgramFailedToComplete`) and/or the `exceeded
/// CUs meter` program-log phrase. A boundary-crossing time-gated branch (see
/// `next_block_clock`) is the cause we can fix by re-sizing; other reverts are
/// deterministic and must NOT trigger a recompose.
fn is_cu_exceeded(err: &str) -> bool {
    err.contains("ProgramFailedToComplete") || err.contains("exceeded CUs meter")
}

const EXTERNAL_ATOMIC_REQUIRES_ITERATION: &str =
    "external atomic plan requires iterative composition";

fn should_fallback_to_external_iterative(error: &RomeEvmError) -> bool {
    matches!(error, RomeEvmError::Custom(message) if message == EXTERNAL_ATOMIC_REQUIRES_ITERATION)
}

/// The Ed25519 verifier instruction for an external-V1 body. The wallet signed
/// either the readable envelope (`ed25519_envelope`) or the raw 32-byte hash;
/// whichever the signature verifies against becomes the instruction's message,
/// so the Ed25519 program checks exactly what the wallet signed and the program
/// / indexer accept it. Neither verifying is refused
/// here, before any emulation. `verify_strict` mirrors the runtime precompile.
fn ed25519_verifier_ix(
    hash: &TxHash,
    payer: &Pubkey,
    signature: &EdSignature,
) -> ProgramResult<Instruction> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(payer.as_array())
        .map_err(|_| RomeEvmError::Custom("Ed25519 public key is not valid".into()))?;
    let envelope = crate::indexer::parsers::unsigned_tx::ed25519_envelope(hash);
    let message: &[u8] = if key.verify_strict(&envelope, signature).is_ok() {
        &envelope
    } else if key.verify_strict(hash.as_bytes(), signature).is_ok() {
        hash.as_bytes()
    } else {
        return Err(RomeEvmError::Custom(
            "Ed25519 signature is not valid for keccak256(0x02 || rlp) or its readable envelope"
                .into(),
        ));
    };
    Ok(new_ed25519_instruction_with_signature(
        message,
        &signature.to_bytes(),
        payer.as_array(),
    ))
}

impl RomeEVMClient {
    /// The EVM tx id of a Solana-wallet external-V1 tx whose signing hash is `signing_hash`
    /// (`keccak256(0x02 || body)`) and whose Ed25519 wallet is `wallet`: the sender-bound id
    /// when the client setting `solana_v1_sender_bound_id` is on and in force (see
    /// `with_solana_v1_sender_bound_id`), else `signing_hash`. The signing hash itself is what
    /// the wallet signs and what the program checks, and keeps flowing everywhere unchanged.
    pub async fn external_v1_tx_id(&self, signing_hash: TxHash, wallet: &Pubkey) -> TxHash {
        self.sender_bound_id
            .id(signing_hash, wallet, || async {
                match self.ethereum_block_storage() {
                    Some(storage) => storage.get_max_slot_produced().await.ok().flatten(),
                    None => None,
                }
            })
            .await
    }

    /// Compose a wallet-signable V1 plan using the execution flow the RLP
    /// actually supports. Immediate CPI remains atomic; a non-atomic RLP
    /// falls through only when the emulator has classified it as iterative.
    /// Cached CPI is eligible for that iterative path because its native
    /// instruction is persisted in StateHolder and invoked during Commit.
    pub async fn compose_external_v1(
        &self,
        rlp: Bytes,
        payer: Pubkey,
        signature: EdSignature,
        recent_blockhash: Hash,
    ) -> ProgramResult<(TxHash, Vec<VersionedTransaction>)> {
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&rlp);
        let signing_hash: TxHash = keccak256(&typed_rlp).into();
        // The id the plan is polled by: the signing hash, or the sender-bound id (setting
        // `solana_v1_sender_bound_id`). The signing hash is what the verifier instruction carries.
        let hash = self.external_v1_tx_id(signing_hash, &payer).await;
        if hash != signing_hash {
            tracing::info!(?signing_hash, id = ?hash, "external V1 compose: sender-bound id");
        }

        match self.compose_external_atomic_v1(
            rlp.clone(),
            payer,
            signature,
            recent_blockhash,
        ) {
            Ok(transaction) => Ok((hash, vec![transaction])),
            Err(error) if should_fallback_to_external_iterative(&error) => {
                let transactions = self
                    .compose_external_iterative_v1(rlp, payer, signature, recent_blockhash)
                    .await?;
                Ok((hash, transactions))
            }
            Err(error) => Err(error),
        }
    }

    /// `compose_external_atomic_v1` and the EVM tx id of the plan (see `external_v1_tx_id`):
    /// the signing hash, or the sender-bound id when `solana_v1_sender_bound_id` is in force.
    pub async fn compose_external_atomic_v1_with_id(
        &self,
        rlp: Bytes,
        payer: Pubkey,
        signature: EdSignature,
        recent_blockhash: Hash,
    ) -> ProgramResult<(TxHash, VersionedTransaction)> {
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&rlp);
        let signing_hash: TxHash = keccak256(&typed_rlp).into();
        let id = self.external_v1_tx_id(signing_hash, &payer).await;
        let transaction =
            self.compose_external_atomic_v1(rlp, payer, signature, recent_blockhash)?;
        Ok((id, transaction))
    }

    /// Compose the generic `DoTx` atomic transaction for a Solana wallet.
    /// The proxy resolves the complete emulated account set; the wallet receives
    /// an unsigned V1 transaction with its Ed25519 verifier prefix and remains
    /// its sole Solana transaction signer.
    pub fn compose_external_atomic_v1(
        &self,
        rlp: Bytes,
        payer: Pubkey,
        signature: EdSignature,
        recent_blockhash: Hash,
    ) -> ProgramResult<VersionedTransaction> {
        let typed = decode_unsigned_eip1559(&rlp)?;
        let chain = typed.chain_id.ok_or(RomeEvmError::NoChainId)?;
        if chain.as_u64() != self.chain_id() {
            return Err(RomeEvmError::UnknownChainId(chain.as_u64(), self.chain_id()));
        }
        // Use the generic `DoTx` path used by iterative execution: a typed
        // unsigned EIP-1559 transaction authorized by its preceding Ed25519
        // verification instruction. This is directly supported by the
        // emulator and has no tag-17-only account augmentation.
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&rlp);
        let hash: TxHash = keccak256(&typed_rlp).into();
        let ed25519_ix = ed25519_verifier_ix(&hash, &payer, &signature)?;
        let data = external_atomic_do_tx_data(&rlp);
        let mut emulation = Self::emulate(
            self.program_id(),
            &data,
            &payer,
            self.rpc_client(),
            Some(ed25519_ix.clone()),
        )?;
        extend_emulation_with_program_cache(
            &mut emulation,
            &self.tx_builder.store,
            &self.tx_builder.upgradeable_elf,
        );
        let ix = TxBuilder::build_ix(self.program_id(), &emulation, data);
        let (cu, heap) = AtomicTx::estimate_cu_heap(
            &emulation,
            &ix,
            SENT_CU_PAD,
            EXTRA_HEAP,
            None,
            self.tx_builder.measure_unlimited_log,
        )?;
        if !AtomicTx::is_atomic(&emulation, cu, heap, 2)? {
            return Err(RomeEvmError::Custom(
                EXTERNAL_ATOMIC_REQUIRES_ITERATION.to_string(),
            ));
        }
        OwnedAtomicIxBatch::new_composible_owned(
            ix,
            Some(ed25519_ix),
            cu,
            heap,
            None,
        )
        .compose_v1_solana_unsigned_tx_with_blockhash(&payer, recent_blockhash)
        .map_err(|error| RomeEvmError::Custom(format!("external atomic V1 compose failed: {error}")))
    }

    /// Compose the one wallet-signed V1 deposit that funds this wallet's own
    /// synthetic EVM balance for a subsequent proxy-relayed transaction.
    pub async fn compose_external_deposit_v1(
        &self,
        payer: Pubkey,
        amount: U256,
        recent_blockhash: Hash,
    ) -> ProgramResult<VersionedTransaction> {
        let data = external_deposit_data(self.chain_id(), &payer, amount);
        let mut emulation = Self::emulate(
            self.program_id(),
            &data,
            &payer,
            self.rpc_client(),
            None,
        )?;
        extend_emulation_with_program_cache(
            &mut emulation,
            &self.tx_builder.store,
            &self.tx_builder.upgradeable_elf,
        );
        let ix = TxBuilder::build_ix(self.program_id(), &emulation, data);
        let (cu, heap) = AtomicTx::estimate_cu_heap(
            &emulation,
            &ix,
            SENT_CU_PAD,
            EXTRA_HEAP,
            None,
            self.tx_builder.measure_unlimited_log,
        )?;
        if !AtomicTx::is_atomic(&emulation, cu, heap, 1)? {
            return Err(RomeEvmError::Custom(
                "external deposit must compose atomically".to_string(),
            ));
        }
        OwnedAtomicIxBatch::new_composible_owned(ix, None, cu, heap, None)
            .compose_v1_solana_unsigned_tx_with_blockhash(&payer, recent_blockhash)
            .map_err(|error| RomeEvmError::Custom(format!(
                "external deposit V1 compose failed: {error}"
            )))
    }

    /// [`Self::compose_external_deposit_v1`] with the instructions that run
    /// before the deposit in the same Solana tx. The deposit is emulated
    /// over the state after them ([`crate::tx::pre_ix`]) and the returned tx
    /// carries them: the pre-instructions in order (ComputeBudget ones dropped,
    /// the v1 tx has its own compute limit), then the deposit. Its compute limit
    /// is the deposit's padded estimate plus the pre-instructions' Mollusk-measured
    /// CU padded the same way, at most 1.4M. With no instructions it IS
    /// `compose_external_deposit_v1` (same function, nothing else runs).
    pub async fn compose_external_deposit_v1_after(
        &self,
        payer: Pubkey,
        amount: U256,
        recent_blockhash: Hash,
        pre_ixs: Vec<Instruction>,
        allow: PreIxAllowlist,
    ) -> ProgramResult<VersionedTransaction> {
        if pre_ixs.is_empty() {
            return self
                .compose_external_deposit_v1(payer, amount, recent_blockhash)
                .await;
        }
        // The storage and the one bounded read of the listed data accounts
        // (`dataSlice`) come from ONE read node (one RPC view for the whole
        // request); built here, on the runtime, and used on the blocking pool.
        let (base, reader) = RpcBoundedReader::pinned(self.rpc_client())?;
        // A read with no answer marks the error, whichever form it ends in.
        let watch = ReadWatch::new(base);
        let base: Arc<dyn AccountStorage> = watch.clone();
        let unanswered = reader.unanswered_reads();
        let marked = |e: RomeEvmError| {
            let sliced = unanswered.load(std::sync::atomic::Ordering::SeqCst);
            e.after_reads(watch.unanswered() || sliced)
        };
        let prefix = tx_prefix(&pre_ixs);
        // Mollusk runs are CPU-bound: the blocking pool, panics come back as Err.
        let PreIxOutcome { overlay, cu: pre_cu } = tokio::task::spawn_blocking(move || {
            apply_pre_instructions_measured(base, &reader, &pre_ixs, &allow)
        })
        .await
        .map_err(|e| marked(e.into()))?
        .map_err(&marked)?;
        let storage: Arc<dyn AccountStorage> = Arc::new(overlay);

        let data = external_deposit_data(self.chain_id(), &payer, amount);
        let mut emulation =
            Self::emulate_with_storage(self.program_id(), &data, &payer, storage, None)
                .map_err(&marked)?;
        extend_emulation_with_program_cache(
            &mut emulation,
            &self.tx_builder.store,
            &self.tx_builder.upgradeable_elf,
        );
        let ix = TxBuilder::build_ix(self.program_id(), &emulation, data);
        let (cu, heap) = AtomicTx::estimate_cu_heap(
            &emulation,
            &ix,
            SENT_CU_PAD,
            EXTRA_HEAP,
            None,
            self.tx_builder.measure_unlimited_log,
        )?;
        let cu = sized_cu(cu, pre_cu)?;
        if !AtomicTx::is_atomic(&emulation, cu, heap, prefix.len() + 1)? {
            return Err(RomeEvmError::Custom(
                "external deposit must compose atomically".to_string(),
            ));
        }
        compose_with_prefix(prefix, ix, cu, heap, &payer, recent_blockhash)
    }

    /// Relay a wallet-authorized V1 transaction through a proxy payer. The
    /// public input is the same bare EIP-1559 body as the compose RPCs; the
    /// generic Rome path receives its typed envelope internally.
    pub async fn relay_external_v1(
        &self,
        rlp: Bytes,
        payer: Pubkey,
        signature: EdSignature,
    ) -> ProgramResult<TxHash> {
        let decoded = decode_unsigned_eip1559(&rlp)?;
        let chain = decoded.chain_id.ok_or(RomeEvmError::NoChainId)?;
        if chain.as_u64() != self.chain_id() {
            return Err(RomeEvmError::UnknownChainId(chain.as_u64(), self.chain_id()));
        }
        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&rlp);
        self.send_transaction_ed25519(Bytes::from(typed_rlp), Some((payer, signature)))
            .await
    }

    /// Compose every inline iterative leg for a Solana-native wallet without a
    /// proxy payer or a server-side signature. Returned transactions are V1
    /// wire messages with an empty wallet signature slot.
    pub async fn compose_external_iterative_v1(
        &self,
        rlp: Bytes,
        payer: Pubkey,
        signature: EdSignature,
        recent_blockhash: Hash,
    ) -> ProgramResult<Vec<VersionedTransaction>> {
        // The public contract is the same bare nine-field body accepted by
        // DoTxUnsigned. Generic iterative dispatch needs its typed envelope,
        // which is created here rather than exposed as a second API shape.
        let decoded = decode_unsigned_eip1559(&rlp)?;
        let chain = decoded.chain_id.ok_or(RomeEvmError::NoChainId)?;
        if chain.as_u64() != self.chain_id() {
            return Err(RomeEvmError::UnknownChainId(
                chain.as_u64(),
                self.chain_id(),
            ));
        }

        let mut typed_rlp = vec![0x02];
        typed_rlp.extend_from_slice(&rlp);
        let hash: TxHash = keccak256(&typed_rlp).into();
        let ed25519_ix = ed25519_verifier_ix(&hash, &payer, &signature)?;
        let mut tx = IterativeTx::new_external(
            *self.program_id(),
            self.chain_id(),
            self.rpc_client(),
            payer,
            0,
            typed_rlp,
            hash,
            self.tx_builder.store.clone(),
            self.tx_builder.upgradeable_elf.clone(),
            ed25519_ix,
        )?
        .with_consolidate_high_heap(self.tx_builder.consolidate_high_heap)
        .with_measure_unlimited_log(self.tx_builder.measure_unlimited_log);
        tx.ixs()?;
        let legs = tx
            .ixs
            .take()
            .expect("iterative composer always produces legs")
            .into_iter()
            .map(|leg| {
                leg.compose_v1_solana_unsigned_tx_with_blockhash(&payer, recent_blockhash)
                    .map_err(|error| {
                        RomeEvmError::Custom(format!(
                            "external iterative V1 compose failed: {error}"
                        ))
                    })
            })
            .collect::<ProgramResult<Vec<_>>>()?;
        Ok(legs)
    }

    /// Executes transaction in a Rollup smart-contract
    ///
    /// * `rlp` - rlp of transaction
    ///
    /// Returns transaction hash or error if transaction can not be executed
    pub async fn send_transaction(&self, rlp: Bytes) -> ProgramResult<TxHash> {
        self.send_transaction_ed25519(rlp, None).await
    }
    pub async fn send_transaction_ed25519(
        &self,
        rlp: Bytes,
        ed25519: Option<(Pubkey, EdSignature)>,
    ) -> ProgramResult<TxHash> {
        // Attempt 1 — current-block sizing (common case; lands same-slot).
        let composed = self.compose_for_send(rlp.clone(), ed25519, false).await?;
        let hash = composed.hash;
        // What is returned for a Solana-wallet send is its id (the signing hash, or the
        // sender-bound id with `solana_v1_sender_bound_id` in force); `hash`, the signing hash,
        // keeps going to the builder, the tracker and the metrics unchanged.
        let id = match &ed25519 {
            Some((wallet, _)) => self.external_v1_tx_id(hash, wallet).await,
            None => hash,
        };
        if id != hash {
            tracing::info!(signing_hash = ?hash, ?id, "external V1 send: sender-bound id");
        }

        match self.send_composed(composed).await {
            Ok(()) => Ok(id),
            // The leg LANDED but blew its CU budget: a boundary-crossing
            // time-gated branch fired one block later than the current-block
            // sizing assumed (see `next_block_clock`). Recompose ONCE at the
            // next-block clock — fresh emulate + fresh state + the branch priced
            // in — and resend. A second failure is surfaced, never looped. This
            // replaces the old identical-resend (the ×3-identical-death shape).
            Err(RomeEvmError::Custom(err)) if is_cu_exceeded(&err) => {
                tracing::warn!(
                    ?hash,
                    ?id,
                    "atomic leg exceeded CU; recomposing at next-block clock (retry once)"
                );
                metric_count("cu_exceeded_recompose");
                let composed = self.compose_for_send(rlp, ed25519, true).await?;
                self.send_composed(composed).await.map(|()| id)
            }
            Err(err) => Err(err),
        }
    }

    /// Send one composed leg through the tower and record metrics. Takes
    /// ownership so the leg's `Resource` (payer + holder) is released on drop
    /// before any recompose acquires a fresh one. On failure the error holds the
    /// confirmer's text, so the caller can classify it (`is_cu_exceeded`):
    /// `SolanaTransport` when the node gave no answer, else `Custom`.
    async fn send_composed(&self, composed: Composed) -> ProgramResult<()> {
        let Composed {
            mut tx,
            hash,
            eth_tx_gas_price,
            holder,
            fee_recipient,
        } = composed;
        let prefix = tx.prefix();

        let tracker = if self.track_gas {
            let context = Context::new(
                *self.tx_builder.program_id(),
                self.tx_builder.chain_id,
                tx.payer().pubkey(),
                fee_recipient,
                holder,
                eth_tx_gas_price,
                hash,
                prefix.clone(),
            );
            Some(Tracker::new(self.solana.client(), context))
        } else {
            None
        };

        match self
            .solana
            .send_and_confirm_tx_iterable(&mut *tx, tracker, &TxVersion::V1)
            .await
        {
            Ok(_) => {
                metric_count("send_raw_transaction");
                metric_count(&prefix);
                Ok(())
            }
            Err(err) => {
                let err_typed = format!("error_{}", prefix);
                metric_count("error");
                metric_count(&err_typed);
                // The error text goes to the metric, the proxy log and the JSON-RPC caller:
                // strip provider URLs (API keys ride in the path/query) before any of them.
                let s = redact_urls_in(&err.to_string());
                // Read the typed cause before only the text is left.
                let no_answer = err
                    .chain()
                    .any(|c| c.downcast_ref::<ClientError>().is_some_and(no_answer_from_node))
                    || no_answer_text(&s);
                metric_err(s.clone(), hash, prefix);
                Err(if no_answer {
                    RomeEvmError::SolanaTransport(s)
                } else {
                    RomeEvmError::Custom(s)
                })
            }
        }
    }

    /// Submit N independent EVM txs (`rlps`) coalesced into as few Solana txs as
    /// possible: overlay-emulate them in FIFO order, pack the prefix that fits
    /// one atomic Solana tx (`build_pack`), submit that pack, and individually
    /// submit (`send_transaction`) the remainder plus any tx the pack couldn't
    /// include. Returns one result per input, in order.
    ///
    /// Confirmation invariant preserved: every result is produced only
    /// after its tx is confirmed (the pack via `send_and_confirm_transaction`,
    /// each other leg via `send_transaction`). Reuses `send_transaction` for
    /// every non-packed leg — the pack submit is the only added path.
    pub async fn send_pack(
        &self,
        rlps: Vec<Bytes>,
        limits: PackLimits,
    ) -> Vec<ProgramResult<TxHash>> {
        if rlps.len() <= 1 {
            let mut out = Vec::with_capacity(rlps.len());
            for rlp in rlps {
                // Contained: `send_transaction` emulates synchronously
                // and a program-crate storage `expect` must not unwind the
                // caller's worker.
                out.push(contain_panic(self.send_transaction(rlp)).await);
            }
            return out;
        }

        // Overlay-emulate the group + submit the packable prefix as one Solana
        // tx. The Resource (payer) is held across build + submit. Any setup or
        // submit failure ⇒ the prefix falls back to individual submit below.
        let (take, pack_ok) = match self.resource_factory.get().await {
            Ok(resource) => {
                let payer = resource.payer();
                let emulator = self
                    .tx_builder
                    // Pack is always unpriced — no per-tx priority stamping
                    // in the coalesced overlay flow.
                    .overlay_emulator(resource.payer_key(), resource.fee_block(0));
                // Bounded retry of transient RPC read errors on the pack
                // path only; `account_read_retries == 0` leaves the
                // base storage untouched.
                let overlay = OverlayStore::new(RetryStorage::wrap(
                    self.rpc_client().get_account_storage(),
                    limits.account_read_retries,
                ));

                // Fit-check BOUND stays the flat 1.4M protocol ceiling — never
                // right-sized. `SetComputeUnitLimit`'s ix data is a fixed
                // 5-byte discriminator+u32 regardless of the value it carries,
                // so composing the fit-check with 1.4M vs. a smaller value
                // never perturbs the measured byte count `build_pack` gates
                // on (byte-invariance, proven by
                // `composed_pack_tx_len_is_invariant_to_requested_cu`).
                let cu = limits.max_cu;
                let measure_payer = payer.clone();
                let measure = move |ixs: &[Instruction]| -> usize {
                    if ixs.is_empty() {
                        return 0;
                    }
                    let mut v = ixs.to_vec();
                    let last = v.pop().expect("non-empty");
                    let batch = OwnedAtomicIxBatch::new_composible_with_prefix_owned(
                        v,
                        last,
                        Some(cu),
                        None,
                        None,
                    );
                    packed_tx_len(&batch, &measure_payer)
                };

                let txs: Vec<Vec<u8>> = rlps.iter().map(|b| b.to_vec()).collect();
                // Emulation runs on the blocking pool: the program
                // crate's storage handler `expect`s on a failed account read
                // (e.g. RPC 503), and a panic on this tokio worker would kill
                // the caller's packer task for good. On the blocking pool it
                // becomes an Err for every tx in the group instead.
                let plan = match build_pack_on_blocking_pool(emulator, overlay, txs, measure, limits)
                    .await
                {
                    Ok(plan) => plan,
                    Err(failure) => {
                        let no_answer = failure.is_no_answer_from_node();
                        return rlps
                            .iter()
                            .map(|_| {
                                let msg = crate::tx::PACK_PANIC_USER_MSG.to_string();
                                Err(if no_answer {
                                    RomeEvmError::SolanaTransport(msg)
                                } else {
                                    RomeEvmError::Custom(msg)
                                })
                            })
                            .collect();
                    }
                };

                if plan.take >= 2 {
                    // Right-size the REQUESTED cu on the composed tx from the
                    // summed measured cu of the accepted prefix —
                    // per-ix Mollusk sum vs. one-tx execution can drift a few
                    // hundred CU, which the bounded pad absorbs. The fit
                    // BOUND above stays 1.4M; only the request changes.
                    let request_cu = pack_request_cu(plan.cu);
                    (
                        plan.take,
                        self.submit_pack(plan.ixs, &payer, request_cu).await,
                    )
                } else {
                    (0, false)
                }
            }
            Err(_) => (0, false),
        };

        let mut out = Vec::with_capacity(rlps.len());
        for (i, rlp) in rlps.into_iter().enumerate() {
            if i < take && pack_ok {
                out.push(Ok(keccak256(rlp.as_ref()).into()));
            } else {
                // Contained, same as the singleton path above.
                out.push(contain_panic(self.send_transaction(rlp)).await);
            }
        }
        out
    }

    /// Compose `ixs` into one Solana tx with a `cu` compute-budget, submit it, and
    /// confirm it through the tower's configured backend (ws / poll / hybrid) —
    /// the SAME confirm path the individual-send path uses, so packed txs ride
    /// the ws confirm stream instead of the RPC client's blocking poll.
    async fn submit_pack(&self, mut ixs: Vec<Instruction>, payer: &Keypair, cu: u32) -> bool {
        let last = match ixs.pop() {
            Some(ix) => ix,
            None => return false,
        };
        let batch =
            OwnedAtomicIxBatch::new_composible_with_prefix_owned(ixs, last, Some(cu), None, None);
        let blockhash = match self.rpc_client().get_latest_blockhash().await {
            Ok(bh) => bh,
            Err(_) => return false,
        };
        let tx = match batch.compose_v1_solana_tx(payer, blockhash) {
            Ok(tx) => tx,
            Err(_) => return false,
        };
        self.solana.send_and_confirm_tx(&tx).await.is_ok()
    }

    /// Compose phase for [`send_transaction`] / [`send_transaction_via_bundle`].
    /// Decodes the RLP, validates chain id, acquires a [`Resource`] from the
    /// pool, and builds the [`Iterable`] AdvanceTx. The auxiliary metadata
    /// (`holder`, `fee_recipient`, `eth_tx_gas_price`) is captured here
    /// because `Resource` is moved into `build_tx` (so callers cannot read
    /// it post-build) and the decoded `eth_tx` is needed only for these
    /// fields (so callers do not need to re-decode).
    ///
    /// Returning [`Composed`] keeps the callee free from the multi-tuple
    /// pattern that the duplicated compose blocks would otherwise require.
    async fn compose_for_send(
        &self,
        rlp: Bytes,
        ed25519: Option<(Pubkey, EdSignature)>,
        next_block: bool,
    ) -> ProgramResult<Composed> {
        let hash: TxHash = keccak256(rlp.as_ref()).into();
        let tx_typed = rlp_to_tx_typed(&rlp, ed25519.is_some())?;

        let ed25519_ix = match ed25519 {
            Some((key, sig)) => Some(ed25519_verifier_ix(&hash, &key, &sig)?),
            None => None,
        };

        if let Some(chain) = tx_typed.chain_id() {
            if chain.as_u64() != self.chain_id() {
                return Err(RomeEvmError::UnknownChainId(
                    chain.as_u64(),
                    self.chain_id(),
                ));
            }
        } else {
            return Err(RomeEvmError::NoChainId);
        }

        let resource = Arc::new(self.resource_factory.get().await?);
        let holder = resource.holder_index();
        let fee_recipient = resource.fee_recipient_address();
        let tx = self
            .tx_builder
            .build_tx_next_block(rlp, hash, resource, ed25519_ix, &tx_typed, next_block)
            .await?;

        Ok(Composed {
            tx,
            hash,
            eth_tx_gas_price: tx_typed.gas_price(),
            holder,
            fee_recipient,
        })
    }

    /// Dispatches an EVM transaction via the Jito Block Engine bundle path
    /// when the composed Solana transaction fits into a single slot, falling
    /// back to the standard [`SolanaTower`] iterable path otherwise.
    ///
    /// Bundle eligibility check: the bundle path requires a single Solana
    /// transaction. Concretely, the [`Iterable`] AdvanceTx must
    /// (a) emit `IxExecStepBatch::Single` / `SingleWithSigners` on the first
    /// `advance()`, AND (b) emit `IxExecStepBatch::End` on the second.
    /// AtomicTx leaves (without a `TxHolder` and without an ALT) satisfy
    /// both. Iterative txs, holder-staged txs, and ALT-composed txs do not
    /// — they fan out to multiple Solana txs and would either fail the
    /// initial `to_tx_for_bundle` (not `Single`) or pass it but underspecify
    /// the bundle (only the first of N steps would land).
    ///
    /// Iterative-fallback (option a per spec): on bundle-unfit, log a metric
    /// and silently re-dispatch via [`Self::send_transaction`]. The fallback
    /// re-composes from RLP: the original [`Iterable`] is dropped (releasing
    /// its [`Resource`] back to the pool) before the second compose so the
    /// resource pool stays consistent.
    ///
    /// Tip strategy (option 2 per spec): the bundle's tip is sourced from
    /// `bundler_config.default_tip_strategy` — operator-tuned per chain.
    /// The EVM-side `maxPriorityFeePerGas` is consulted only by the proxy's
    /// `should_auto_promote` predicate, which decides whether to call this
    /// method at all; per-tx tip override from EVM priority fee is deferred
    /// to a follow-up (see `rome-sdk/rome-sdk/src/jito_bridge.rs`).
    ///
    /// Default-off invariant: the proxy's `eth_sendRawTransaction` handler
    /// only reaches this method when the operator has explicitly configured
    /// a `JitoBundleClient` AND set `evm_priority_fee_threshold_wei` AND the
    /// inbound tx clears the threshold. With the default config, this method
    /// is unreachable.
    pub async fn send_transaction_via_bundle(
        &self,
        rlp: Bytes,
        bundler_client: &Arc<JitoBundleClient>,
        bundler_config: &BundlerConfig,
    ) -> ProgramResult<TxHash> {
        let Composed { mut tx, hash, .. } = self.compose_for_send(rlp.clone(), None, false).await?;

        let payer_arc = tx.payer();
        let bundle_attempt = self
            .solana
            .to_tx_for_bundle(&mut *tx, &payer_arc, &TxVersion::V1)
            .await;

        // Confirm single-step total: bundle path is correct only when the
        // AdvanceTx emits exactly one Solana tx. If a second `advance()` does
        // not return `End`, the AdvanceTx fans out to multiple txs (e.g.,
        // ALT-composed or holder-staged); the bundle would underspecify the
        // EVM tx and we MUST fall back to the tower path.
        let single_step_total =
            bundle_attempt.is_ok() && matches!(tx.advance(), Ok(IxExecStepBatch::End));

        match (bundle_attempt, single_step_total) {
            (Ok(versioned), true) => {
                tracing::info!(
                    tx_hash = ?hash,
                    "dispatching EVM tx via Jito bundle path"
                );
                metric_count("send_raw_transaction.bundle");

                let payer = payer_arc.insecure_clone();
                let recent_blockhash =
                    self.solana
                        .client()
                        .get_latest_blockhash()
                        .await
                        .map_err(|e| {
                            let message = format!(
                                "bundle dispatch: get_latest_blockhash: {}",
                                redact_urls_in(&e.to_string())
                            );
                            if no_answer_from_node(&e) {
                                RomeEvmError::SolanaTransport(message)
                            } else {
                                RomeEvmError::Custom(message)
                            }
                        })?;

                let fallback: Option<Arc<dyn SequentialFallback>> =
                    Some(Arc::new(SolanaTowerFallback::new(self.solana.clone())));
                let builder = BundleBuilder::from_single_tx(
                    bundler_client.clone(),
                    bundler_config.clone(),
                    payer,
                    versioned,
                    bundler_config.default_tip_strategy.clone(),
                    bundler_config.default_landing_target.clone(),
                    bundler_config.default_fallback_policy,
                    fallback,
                    recent_blockhash,
                );
                let handle = builder.submit().await.map_err(|e| {
                    metric_count("send_raw_transaction.bundle.submit_error");
                    let msg = redact_urls_in(&e.to_string());
                    metric_err(msg.clone(), hash, tx.prefix());
                    RomeEvmError::Custom(format!("BundleBuilder::submit: {}", msg))
                })?;
                let outcome = handle.await_outcome().await.map_err(|e| {
                    metric_count("send_raw_transaction.bundle.await_error");
                    let msg = redact_urls_in(&e.to_string());
                    metric_err(msg.clone(), hash, tx.prefix());
                    RomeEvmError::Custom(format!("BundleHandle::await_outcome: {}", msg))
                })?;
                match outcome {
                    BundleOutcome::Landed { .. } => {
                        metric_count("send_raw_transaction.bundle.landed");
                        Ok(hash)
                    }
                    BundleOutcome::FellBackToSequential { .. } => {
                        metric_count("send_raw_transaction.bundle.fell_back");
                        Ok(hash)
                    }
                    BundleOutcome::Failed { reason } => {
                        metric_count("send_raw_transaction.bundle.failed");
                        let reason_str = redact_urls_in(&reason.to_string());
                        metric_err(reason_str.clone(), hash, tx.prefix());
                        Err(RomeEvmError::Custom(reason_str))
                    }
                }
            }
            _ => {
                // Bundle-unfit (iterative, holder-staged, or ALT-composed multi-step).
                // Drop the AdvanceTx + its Arc<Resource> so the resource is
                // released back into the pool BEFORE re-composing for tower.
                tracing::info!(
                    tx_hash = ?hash,
                    "Jito bundle path unfit (iterative or multi-tx); falling back to tower"
                );
                metric_count("send_raw_transaction.bundle_unfit_fallback");
                drop(tx);
                drop(payer_arc);
                self.send_transaction(rlp).await
            }
        }
    }

    /// The instruction is used to deposit funds to the rome-evm balance account.
    /// The instruction data consists of: chain_id | rlp
    ///
    /// Special type 0x7E of rlp is used.
    /// Rome-evm mints the funds on the user account.
    /// Depending on the rollup's native token, SOLs or SPL tokens are transferred from the solana user's wallet to rome-evm wallet.
    ///
    /// The amount in Wei is used as rlp.mint.
    /// rlp.mint requirements:
    ///     - must be multiple of 10^9 in case of SOL is used as native token
    ///     - must be multiple of 10^(18-decimals) in case of SPL-token is used as native token
    ///
    /// This solana transaction must be signed by user's solana wallet private key.
    pub async fn deposit(
        &self,
        address: Address,
        amount: U256,
        keypair: &Keypair,
    ) -> ProgramResult<()> {
        let tx = DepositTransaction {
            tx: TransactionRequest {
                from: Some(address),
                to: Some(address.into()),
                gas: Some(21000.into()),
                gas_price: None,
                value: Some(amount),
                data: None,
                nonce: None,
                chain_id: None,
            },
            source_hash: H256::zero(),
            mint: Some(amount),
            is_system_tx: false,
        };

        let sig = Signature {
            r: U256::default(),
            s: U256::default(),
            v: 0,
        };

        let typed_tx: TypedTransaction = tx.clone().into();
        let rlp = typed_tx.rlp_signed(&sig);

        let mut data = vec![crate::instruction::Instruction::Deposit as u8];
        data.extend(self.chain_id().to_le_bytes());
        data.extend(rlp);

        let emu = Self::emulate(
            self.program_id(),
            &data,
            &keypair.pubkey(),
            self.rpc_client(),
            None,
        )?;

        let ix = TxBuilder::build_ix(self.program_id(), &emu, data);
        let blockhash = self.rpc_client().get_latest_blockhash().await?;
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&keypair.pubkey()),
            &[keypair],
            blockhash,
        );
        let _ = self
            .rpc_client()
            .send_and_confirm_transaction(&tx.into())
            .await?;

        Ok(())
    }

    /// Instruction is used to registry rollup.
    /// This private instruction must be signed with the registry-authority keypair
    pub async fn reg_rollup(
        program_id: &Pubkey,
        chain_id: u64,
        registry_authority: &Keypair,
        mint: Option<Pubkey>,
        single_state: bool,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<()> {
        let mut data = vec![crate::instruction::Instruction::RegOwner as u8];
        data.extend(chain_id.to_le_bytes());
        data.push(single_state as u8);
        if let Some(key) = mint {
            data.extend(key.as_ref())
        }

        let emulation = Self::emulate(
            program_id,
            &data,
            &registry_authority.pubkey(),
            rpc_client.clone(),
            None,
        )?;

        let ix = TxBuilder::build_ix(program_id, &emulation, data);
        let blockhash = rpc_client.get_latest_blockhash().await?;

        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&registry_authority.pubkey()),
            &[registry_authority],
            blockhash,
        );
        let _ = rpc_client.send_and_confirm_transaction(&tx.into()).await?;

        Ok(())
    }

    /// The instruction to create list of treasure accounts
    pub async fn create_treasure(
        program_id: &Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<()> {
        Self::create_join_treasure(
            program_id,
            chain_id,
            keypair,
            rpc_client,
            crate::instruction::Instruction::CreateTreasure,
        )
        .await
    }

    /// The transferring of the treasure account balances
    /// to the upgrade_authority spl_associated_account
    pub async fn join_treasure(
        program_id: &Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        rpc_client: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<()> {
        Self::create_join_treasure(
            program_id,
            chain_id,
            keypair,
            rpc_client,
            crate::instruction::Instruction::JoinTreasure,
        )
        .await
    }

    async fn create_join_treasure(
        program_id: &Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        rpc_client: Arc<dyn SolanaRpcClient>,
        ix: crate::instruction::Instruction,
    ) -> ProgramResult<()> {
        let mut treasure = Box::new(Treasure::new(
            program_id.clone(),
            chain_id,
            keypair,
            ix,
            rpc_client.clone(),
        )?);

        let solana_clock_indexer = SolanaClockIndexer::new(rpc_client.clone())
            .await
            .expect("create solana clock indexer error");

        let clock = solana_clock_indexer.get_current_clock();
        let tower = SolanaTower::new(rpc_client.clone(), clock);

        // Pure-v1 binary: no `TxBuilder` in scope (standalone admin flow),
        // but there is only one Solana tx format left to compose into.
        tower
            .send_and_confirm_tx_iterable(&mut *treasure, None, &TxVersion::V1)
            .await
            .map_err(|err| RomeEvmError::Custom(redact_urls_in(&err.to_string())))?;

        Ok(())
    }
    pub async fn alloc_resource(
        program_id: &Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        rpc_client: Arc<dyn SolanaRpcClient>,
        holder: u64,
    ) -> ProgramResult<()> {
        let mut tx = Box::new(AllocResource::new(
            program_id.clone(),
            chain_id,
            keypair,
            holder,
            rpc_client.clone(),
        )?);

        let solana_clock_indexer = SolanaClockIndexer::new(rpc_client.clone())
            .await
            .expect("create solana clock indexer error");
        let clock = solana_clock_indexer.get_current_clock();
        let tower = SolanaTower::new(rpc_client.clone(), clock);

        // Pure-v1 binary: no `TxBuilder` in scope (standalone admin flow),
        // but there is only one Solana tx format left to compose into.
        tower
            .send_and_confirm_tx_iterable(&mut *tx, None, &TxVersion::V1)
            .await
            .map_err(|err| RomeEvmError::Custom(redact_urls_in(&err.to_string())))?;

        Ok(())
    }
    pub async fn dealloc_resource(
        program_id: &Pubkey,
        chain_id: u64,
        keypair: Arc<Keypair>,
        rpc_client: Arc<dyn SolanaRpcClient>,
        holder: u64,
    ) -> ProgramResult<()> {
        let item = ResourceItem {
            payer_keypair: Arc::clone(&keypair),
            holder,
            fee_recipient: None,
        };
        let factory = ResourceFactory::from_item(item);
        let resource = Arc::new(factory.get().await?);

        let mut tx = Box::new(
            DeallocResource::new(
                program_id.clone(),
                chain_id,
                resource,
                holder,
                rpc_client.clone(),
            )
            .await?,
        );

        let solana_clock_indexer = SolanaClockIndexer::new(rpc_client.clone())
            .await
            .expect("create solana clock indexer error");
        let clock = solana_clock_indexer.get_current_clock();
        let tower = SolanaTower::new(rpc_client.clone(), clock);

        // Pure-v1 binary: no `TxBuilder` in scope (standalone admin flow),
        // but there is only one Solana tx format left to compose into.
        tower
            .send_and_confirm_tx_iterable(&mut *tx, None, &TxVersion::V1)
            .await
            .map_err(|err| RomeEvmError::Custom(redact_urls_in(&err.to_string())))?;

        Ok(())
    }
}

/// Right-sized CU request for a packed Solana tx: the SUMMED measured
/// cu of the accepted prefix (`BuiltPack::cu`), bounded-padded by the
/// `SENT_CU_PAD` (10%, capped at 50K) and clamped to `MAX_COMPUTE_UNIT_LIMIT`.
/// Replaces composing the SENT tx's request with the flat 1.4M fit-check
/// bound — per-ix Mollusk sum vs. one-tx execution can drift a few hundred
/// CU, which the bounded pad absorbs.
fn pack_request_cu(cu_acc: u32) -> u32 {
    SENT_CU_PAD.apply(cu_acc).min(MAX_COMPUTE_UNIT_LIMIT)
}

/// Serialized Solana-tx byte length of a packed batch. `send_pack` uses this
/// for the pack-fit `measure`. Sums the real v1 wire components: 1-byte
/// `V1_PREFIX` + `num_required_signatures × 64` (the fixed-length v1
/// signature array) + `v1::Message::size()` (the exact SIMD-0385 byte
/// count — config mask + values included). A compose failure (e.g. the
/// account-bound backstop) can't safely report a byte count, so it reports
/// `usize::MAX` — the same "exclude this candidate" outcome an over-budget
/// byte count already produces in `build_pack`.
fn packed_tx_len(batch: &OwnedAtomicIxBatch, payer: &Keypair) -> usize {
    let Ok(tx) = batch.compose_v1_solana_unsigned_tx(&payer.pubkey()) else {
        return usize::MAX;
    };
    let VersionedMessage::V1(msg) = &tx.message else {
        return usize::MAX;
    };
    let sig_bytes = msg.header.num_required_signatures as usize * 64;
    1 + sig_bytes + msg.size()
}

/// `DoTx` layout for a wallet-authorized, unpriced atomic transaction:
/// instruction tag, explicit zero-fee block, then typed EIP-1559 unsigned RLP.
fn external_atomic_do_tx_data(bare_rlp: &[u8]) -> Vec<u8> {
    let mut data = vec![RomeInstruction::DoTx as u8, 0];
    data.extend_from_slice(&0_u64.to_le_bytes());
    data.push(0x02);
    data.extend_from_slice(bare_rlp);
    data
}

/// Deposit layout: tag, chain id, then a type-0x7e deposit transaction whose
/// source and destination are both the wallet-derived synthetic address.
fn external_deposit_data(chain_id: u64, payer: &Pubkey, amount: U256) -> Vec<u8> {
    let address = derive_synthetic_sender(payer);
    let tx = DepositTransaction {
        tx: TransactionRequest {
            from: Some(address),
            to: Some(address.into()),
            gas: Some(21_000u64.into()),
            gas_price: None,
            value: Some(amount),
            data: None,
            nonce: None,
            chain_id: None,
        },
        source_hash: H256::zero(),
        mint: Some(amount),
        is_system_tx: false,
    };
    let typed: TypedTransaction = tx.into();
    let signature = Signature {
        r: U256::zero(),
        s: U256::zero(),
        v: 0,
    };
    let mut data = vec![RomeInstruction::Deposit as u8];
    data.extend_from_slice(&chain_id.to_le_bytes());
    data.extend_from_slice(&typed.rlp_signed(&signature));
    data
}

#[cfg(test)]
mod pack_request_cu_tests {
    use super::*;

    // Pure fn: the pack's composed-tx requested cu is the SUMMED
    // measured cu of the accepted prefix (`BuiltPack.cu`), bounded-padded
    // (SENT_CU_PAD) and clamped to the protocol ceiling — not the flat
    // 1.4M fit-check bound.
    #[test]
    fn pack_request_cu_pads_bounded_and_clamps() {
        assert_eq!(pack_request_cu(600_000), 650_000);
        assert_eq!(pack_request_cu(50_000), 55_000);
        assert_eq!(
            pack_request_cu(1_399_000),
            1_400_000,
            "clamp at MAX_COMPUTE_UNIT_LIMIT"
        );
        assert_ne!(
            pack_request_cu(600_000),
            1_400_000,
            "right-sized request must differ from the flat 1.4M fit-check bound"
        );
    }

    // Byte-invariance guard: the composed pack tx's serialized length must be
    // IDENTICAL whether composed with the flat fit-check bound (1.4M) or the
    // right-sized request — `SetComputeUnitLimit`'s data is a fixed 5-byte
    // discriminator+u32 regardless of value, so swapping which cu value the
    // composed tx REQUESTS never perturbs the byte count the fit-check relies
    // on.
    #[test]
    fn composed_pack_tx_len_is_invariant_to_requested_cu() {
        let payer = Keypair::new();
        let ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(
                payer.pubkey(),
                true,
            )],
            data: vec![1, 2, 3, 4],
        };
        let batch_1_4m = OwnedAtomicIxBatch::new_composible_with_prefix_owned(
            vec![],
            ix.clone(),
            Some(1_400_000),
            None,
            None,
        );
        let batch_right_sized = OwnedAtomicIxBatch::new_composible_with_prefix_owned(
            vec![],
            ix,
            Some(310_000),
            None,
            None,
        );
        assert_eq!(
            packed_tx_len(&batch_1_4m, &payer),
            packed_tx_len(&batch_right_sized, &payer),
            "right-sizing the requested cu must never perturb the composed tx's serialized length"
        );
    }
}

#[cfg(test)]
mod external_atomic_do_tx_tests {
    use super::*;

    #[test]
    fn only_the_atomic_route_signal_falls_back_to_iterative() {
        assert!(should_fallback_to_external_iterative(
            &RomeEvmError::Custom(EXTERNAL_ATOMIC_REQUIRES_ITERATION.to_string())
        ));
        assert!(!should_fallback_to_external_iterative(
            &RomeEvmError::Custom("Cross-program invocation is prohibited in iterative tx".into())
        ));
    }

    #[test]
    fn uses_generic_do_tx_unpriced_layout_with_typed_unsigned_rlp() {
        let bare_rlp = vec![0xc0];
        let data = external_atomic_do_tx_data(&bare_rlp);

        assert_eq!(data[0], RomeInstruction::DoTx as u8);
        assert_eq!(&data[1..10], &[0; 9], "unpriced fee block");
        assert_eq!(data[10], 0x02, "EIP-1559 envelope");
        assert_eq!(&data[11..], bare_rlp.as_slice());
    }

    #[test]
    fn deposit_is_bound_to_the_wallet_synthetic_address() {
        let payer = Pubkey::new_unique();
        let amount = U256::from(1_000_000_000u64);
        let data = external_deposit_data(1002, &payer, amount);

        assert_eq!(data[0], RomeInstruction::Deposit as u8);
        assert_eq!(&data[1..9], &1002u64.to_le_bytes());
        assert_eq!(data[9], 0x7e, "deposit typed transaction envelope");
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn external_composer_estimate_includes_rome_program_cache() {
        use std::collections::{BTreeMap, HashMap};

        let program = Pubkey::new_unique();
        let program_data = Pubkey::new_unique();
        let program_account = solana_sdk::account::Account {
            executable: true,
            ..Default::default()
        };
        let program_data_account = solana_sdk::account::Account::default();
        let mut emulation = emulator::api::Emulation {
            accounts: BTreeMap::new(),
            original: HashMap::new(),
            upgradeable_elf: HashMap::new(),
            storage: BTreeMap::new(),
            vm: None,
            alloc: 0,
            dealloc: 0,
            alloc_payed: 0,
            dealloc_payed: 0,
            gas: 0,
            syscalls: 0,
            flow: emulator::Flow::Atomic,
        };

        extend_emulation_with_program_cache(
            &mut emulation,
            &HashMap::from([(program, program_account)]),
            &HashMap::from([(program_data, program_data_account)]),
        );

        assert!(emulation.original_accounts().contains_key(&program));
        assert!(emulation
            .upgradeable_elf_accounts()
            .contains_key(&program_data));
    }
}

#[cfg(test)]
mod packed_tx_len_tests {
    use super::*;
    use solana_sdk::instruction::AccountMeta;

    fn batch(payer: &Pubkey) -> OwnedAtomicIxBatch {
        let ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![AccountMeta::new(*payer, true)],
            data: vec![1, 2, 3, 4],
        };
        OwnedAtomicIxBatch::new_owned(vec![ix])
    }

    /// test 7 (client_state_advance half): the v1 formula measures through
    /// the real v1 wire shape (fixed-array sigs + config mask), not
    /// `usize::MAX` (the compose-failure sentinel) or 0.
    #[test]
    fn packed_tx_len_measures_the_real_v1_wire_shape() {
        let payer = Keypair::new();
        let b = batch(&payer.pubkey());

        let len = packed_tx_len(&b, &payer);

        assert_ne!(len, 0);
        assert_ne!(len, usize::MAX);
    }
}

#[cfg(test)]
mod cu_exceeded_classifier_tests {
    use super::*;

    // A landed-but-failed atomic leg that blew its CU budget surfaces (via the
    // confirmer's `SigOutcome::Failed(format!("{:?}", TransactionError))`) as a
    // string carrying `ProgramFailedToComplete` and/or the `exceeded CUs meter`
    // program-log phrase. That is the ONLY class the recompose-on-exceed retry
    // acts on — an unrelated revert must NOT trigger a recompose.
    #[test]
    fn matches_cu_exceeded_shapes() {
        assert!(is_cu_exceeded(
            "confirm abc: InstructionError(0, ProgramFailedToComplete)"
        ));
        assert!(is_cu_exceeded("Program failed: exceeded CUs meter"));
    }

    #[test]
    fn ignores_unrelated_failures() {
        assert!(!is_cu_exceeded(
            "confirm abc: InstructionError(0, Custom(1))"
        ));
        assert!(!is_cu_exceeded("execution reverted: insufficient balance"));
        assert!(!is_cu_exceeded("confirm abc: blockhash not found"));
    }
}

#[cfg(test)]
mod ed25519_verifier_ix_tests {
    use {
        super::*,
        crate::indexer::parsers::unsigned_tx::ed25519_envelope,
        ed25519_dalek::{Signer, SigningKey},
    };

    fn message_of(ix: &Instruction) -> &[u8] {
        // one offsets record: message offset at bytes 10..12, size at 12..14
        let off = u16::from_le_bytes([ix.data[10], ix.data[11]]) as usize;
        let len = u16::from_le_bytes([ix.data[12], ix.data[13]]) as usize;
        &ix.data[off..off + len]
    }

    fn wallet() -> (SigningKey, Pubkey) {
        let k = SigningKey::from_bytes(&[5u8; 32]);
        let p = Pubkey::from(k.verifying_key().to_bytes());
        (k, p)
    }

    #[test]
    fn carries_the_envelope_when_the_wallet_signed_it() {
        let (k, p) = wallet();
        let hash = TxHash::from([0x8fu8; 32]);
        let envelope = ed25519_envelope(&hash);
        let ix = ed25519_verifier_ix(&hash, &p, &k.sign(&envelope)).unwrap();
        assert_eq!(message_of(&ix), envelope.as_slice());
    }

    #[test]
    fn carries_the_raw_hash_when_the_wallet_signed_it() {
        let (k, p) = wallet();
        let hash = TxHash::from([0x8fu8; 32]);
        let ix = ed25519_verifier_ix(&hash, &p, &k.sign(hash.as_bytes())).unwrap();
        assert_eq!(message_of(&ix), hash.as_bytes());
    }

    #[test]
    fn refused_when_the_signature_matches_neither_form() {
        let (k, p) = wallet();
        let hash = TxHash::from([0x8fu8; 32]);
        // signature over another hash's envelope, over other bytes, and by another key
        let other = ed25519_envelope(&TxHash::from([0x11u8; 32]));
        assert!(ed25519_verifier_ix(&hash, &p, &k.sign(&other)).is_err());
        assert!(ed25519_verifier_ix(&hash, &p, &k.sign(b"Sign to continue")).is_err());
        let stranger = SigningKey::from_bytes(&[6u8; 32]);
        assert!(ed25519_verifier_ix(&hash, &p, &stranger.sign(hash.as_bytes())).is_err());
    }
}

#[cfg(test)]
mod sender_bound_id_tests {
    use {
        super::*,
        crate::indexer::parsers::unsigned_tx::solana_v1_tx_id,
        std::sync::atomic::{AtomicUsize, Ordering},
    };

    fn vector() -> (TxHash, Pubkey) {
        (TxHash::from([0x11; 32]), Pubkey::new_from_array([0x22; 32]))
    }

    /// Ask for the id with `latest` as the indexed slot, counting how often it is asked.
    async fn id_with(setting: &SenderBoundId, latest: Option<u64>, asked: &AtomicUsize) -> TxHash {
        let (hash, wallet) = vector();
        setting
            .id(hash, &wallet, || async {
                asked.fetch_add(1, Ordering::Relaxed);
                latest
            })
            .await
    }

    /// Off is the default: the signing hash, and the indexer's progress is never asked.
    #[tokio::test]
    async fn off_returns_the_signing_hash_without_asking_anything() {
        let (hash, _) = vector();
        let asked = AtomicUsize::new(0);
        for setting in [
            SenderBoundId::default(),
            SenderBoundId::new(false, Some(100)),
            // On, but the client does not know the slot: still the old id.
            SenderBoundId::new(true, None),
        ] {
            assert_eq!(id_with(&setting, Some(1_000), &asked).await, hash);
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0);
    }

    /// On with the slot known: the old id until the latest indexed slot reaches it, the
    /// bound id from then on (the shared vector), and no more asking once reached.
    #[tokio::test]
    async fn on_returns_the_bound_id_only_once_the_slot_is_reached() {
        let (hash, wallet) = vector();
        let bound = solana_v1_tx_id(&hash, &wallet);
        assert_eq!(
            format!("{bound:x}"),
            "058941a9f39cf113eb00c09c504e88080690a27d80243508e5c9227a257db3a7"
        );
        let setting = SenderBoundId::new(true, Some(100));
        let asked = AtomicUsize::new(0);

        assert_eq!(id_with(&setting, None, &asked).await, hash, "nothing indexed yet");
        assert_eq!(id_with(&setting, Some(99), &asked).await, hash, "one slot short");
        assert_eq!(asked.load(Ordering::Relaxed), 2);

        assert_eq!(id_with(&setting, Some(100), &asked).await, bound, "slot reached");
        assert_eq!(asked.load(Ordering::Relaxed), 3);
        // Reached stays reached: no further read, whatever the storage would say now.
        assert_eq!(id_with(&setting, None, &asked).await, bound);
        assert_eq!(asked.load(Ordering::Relaxed), 3);
        assert_ne!(bound, hash);
    }
}
