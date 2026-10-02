use {
    super::v1::{
        check_v1_account_bound, compose_v1_message, priority_lamports, v1_config_from_ixs,
        V1ComposeError, V1_MAX_SIGNATURES,
    },
    solana_compute_budget::compute_budget_limits::{
        MAX_COMPUTE_UNIT_LIMIT, MAX_HEAP_FRAME_BYTES, MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
        MIN_HEAP_FRAME_BYTES,
    },
    solana_message::{v1, VersionedMessage},
    solana_sdk::{
        hash::Hash,
        instruction::Instruction,
        pubkey::Pubkey,
        signature::{Keypair, Signature},
        signer::Signer,
        transaction::VersionedTransaction,
    },
    std::borrow::Cow,
};

/// Authored (cu, heap, price) for a batch composed via `new_composible*` —
/// single-sourced with the v1 `TransactionConfig` built at compose time.
/// Replaces pushing a literal `ComputeBudget` ix pair into the
/// instruction list, which the deleted on-chain sibling-walk used to read.
#[derive(Clone, Copy, Debug)]
struct AuthoredBudget {
    cu: u32,
    heap: u32,
    price: Option<u64>,
}

/// An atomic batch of instructions that can be composed into a single transaction
#[derive(Clone)]
pub struct AtomicIxBatch<'a> {
    ixs: Cow<'a, [Instruction]>,
    /// `None` for batches built via `new_owned`/`new_borrowed` (Remus/Romulus
    /// bare-transmit path) — these still carry literal `ComputeBudget` ixs in
    /// `ixs`, and `compose_v1_message_checked` falls back to
    /// `v1_config_from_ixs` for them.
    authored_budget: Option<AuthoredBudget>,
}

/// [AtomicIxBatch] which owns the instructions with a static lifetime
pub type OwnedAtomicIxBatch = AtomicIxBatch<'static>;

impl AtomicIxBatch<'static> {
    /// # Safety
    ///
    /// Create a new owned [IxBatch] from a list of [Instruction]s
    /// assuming batch size is less than or equal to the maximum transaction size
    pub fn new_owned(ixs: Vec<Instruction>) -> AtomicIxBatch<'static> {
        AtomicIxBatch {
            ixs: Cow::Owned(ixs),
            authored_budget: None,
        }
    }

    /// Add system instructions.
    ///
    /// Thin shim over `new_composible_with_prefix_owned` with an empty prefix.
    /// New call sites that need prefix ixs (e.g. the Ed25519SigVerify ix for
    /// IEd25519 / Pyth Lazer flows) should call the underlying constructor
    /// directly.
    pub fn new_composible_owned(
        ix: Instruction,
        ed25519_ix: Option<Instruction>,
        cu: Option<u32>,
        heap: Option<u32>,
        price: Option<u64>,
    ) -> AtomicIxBatch<'static> {
        let vec = ed25519_ix.map(|a| vec![a]).unwrap_or_default();
        Self::new_composible_with_prefix_owned(vec, ix, cu, heap, price)
    }
    pub fn new_composible_owned_max_budget(ix: Instruction) -> AtomicIxBatch<'static> {
        Self::new_composible_with_prefix_owned(vec![], ix, None, None, None)
    }

    /// Author (cu, heap, price) for the v1 `TransactionConfig` directly —
    /// no literal `ComputeBudget` ix pair is pushed into the instruction
    /// list (the on-chain sibling-walk that pair used to feed is
    /// deleted; priority now travels in DoTx-family ix data instead).
    pub fn new_composible_with_prefix_owned(
        prefix_ixs: Vec<Instruction>,
        rome_ix: Instruction,
        cu: Option<u32>,
        heap: Option<u32>,
        price: Option<u64>,
    ) -> AtomicIxBatch<'static> {
        let cu = cu.unwrap_or(MAX_COMPUTE_UNIT_LIMIT);
        let heap = heap.unwrap_or(MAX_HEAP_FRAME_BYTES);
        let price = price.filter(|&p| p > 0);

        let mut vec = prefix_ixs;
        vec.push(rome_ix);

        AtomicIxBatch {
            ixs: Cow::Owned(vec),
            authored_budget: Some(AuthoredBudget { cu, heap, price }),
        }
    }
    /// Add svm instructions
    pub fn push(&mut self, mut ix: Vec<Instruction>) {
        self.ixs.to_mut().append(&mut ix)
    }
}

impl AtomicIxBatch<'_> {
    /// # Safety
    ///
    /// Unsafely Create a new borrowed [IxBatch] from a list of [Instruction]s
    /// assuming batch size is less than or equal to the maximum transaction size
    pub unsafe fn new_borrowed(ixs: &[Instruction]) -> AtomicIxBatch<'_> {
        AtomicIxBatch {
            ixs: Cow::Borrowed(ixs),
            authored_budget: None,
        }
    }
    /// Compose a v1 (`VersionedMessage::V1`) [`VersionedTransaction`], signed.
    /// The v1 message config comes from this batch's authored (cu, heap,
    /// price) — or, for a batch with no authored budget (`new_owned`/
    /// `new_borrowed`, still carrying literal `ComputeBudget` ixs), falls
    /// back to [`v1_config_from_ixs`] (the mirror-carrier).
    pub fn compose_v1_solana_tx(
        &self,
        payer: &Keypair,
        blockhash: Hash,
    ) -> Result<VersionedTransaction, V1ComposeError> {
        let msg = self.compose_v1_message_checked(&payer.pubkey(), blockhash)?;
        VersionedTransaction::try_new(VersionedMessage::V1(msg), &[payer])
            .map_err(|e| V1ComposeError::Sign(e.to_string()))
    }

    /// Unsigned twin of [`Self::compose_v1_solana_tx`] — signature slots are a
    /// fixed-length array sized by the header (v1 sigs are NOT a short-vec), so
    /// this fills `num_required_signatures` default `Signature`s.
    pub fn compose_v1_solana_unsigned_tx(
        &self,
        payer: &Pubkey,
    ) -> Result<VersionedTransaction, V1ComposeError> {
        self.compose_v1_solana_unsigned_tx_with_blockhash(payer, Hash::default())
    }

    /// Unsigned v1 transaction with a caller-supplied recent blockhash.
    ///
    /// This is the wallet-facing counterpart to [`Self::compose_v1_solana_tx`]:
    /// a service can fully determine the V1 message, while the wallet owns the
    /// only signature and supplies no secret material to that service.
    pub fn compose_v1_solana_unsigned_tx_with_blockhash(
        &self,
        payer: &Pubkey,
        blockhash: Hash,
    ) -> Result<VersionedTransaction, V1ComposeError> {
        let msg = self.compose_v1_message_checked(payer, blockhash)?;
        let num_sigs = msg.header.num_required_signatures as usize;
        Ok(VersionedTransaction {
            signatures: vec![Signature::default(); num_sigs],
            message: VersionedMessage::V1(msg),
        })
    }

    /// Compose a v1 [`VersionedTransaction`] signed by `payer` plus `signers`.
    /// v1's hard signature cap is 12 (`solana_message::v1::MAX_SIGNATURES`) —
    /// checked up front with a named error rather than surfacing as an opaque
    /// sanitize/sign failure.
    pub fn compose_v1_solana_tx_with_signers(
        &self,
        payer: &Keypair,
        signers: &[&Keypair],
        blockhash: Hash,
    ) -> Result<VersionedTransaction, V1ComposeError> {
        let total_signers = 1 + signers.len();
        if total_signers > V1_MAX_SIGNATURES {
            return Err(V1ComposeError::SignerCapExceeded {
                signers: total_signers,
                cap: V1_MAX_SIGNATURES,
            });
        }

        let msg = self.compose_v1_message_checked(&payer.pubkey(), blockhash)?;

        let mut all_signers = vec![payer];
        all_signers.extend_from_slice(signers);
        VersionedTransaction::try_new(VersionedMessage::V1(msg), &all_signers)
            .map_err(|e| V1ComposeError::Sign(e.to_string()))
    }

    /// The v1 `TransactionConfig` this batch composes with — see
    /// [`Self::compose_v1_message_checked`]. Public so callers/tests can
    /// verify the config a batch will actually compose without inspecting
    /// the resulting message (whose `priority_fee` etc. aren't surfaced).
    /// Fails loud on the same `cu * price` overflow `compose_v1_*` would.
    pub fn v1_config(&self) -> Result<v1::TransactionConfig, V1ComposeError> {
        match self.authored_budget {
            Some(b) => Ok(v1::TransactionConfig {
                priority_fee: b.price.map(|p| priority_lamports(b.cu, p)).transpose()?,
                compute_unit_limit: Some(b.cu),
                loaded_accounts_data_size_limit: Some(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES.get()),
                heap_size: (b.heap > MIN_HEAP_FRAME_BYTES).then_some(b.heap),
            }),
            None => Ok(v1_config_from_ixs(&self.ixs)),
        }
    }

    /// Shared compose + fail-loud account-bound backstop for the three
    /// `compose_v1_*` entry points above.
    fn compose_v1_message_checked(
        &self,
        payer: &Pubkey,
        blockhash: Hash,
    ) -> Result<solana_message::v1::Message, V1ComposeError> {
        let config = self.v1_config()?;
        let msg = compose_v1_message(payer, &self.ixs, blockhash, config)?;
        check_v1_account_bound(&msg)?;
        Ok(msg)
    }
}

impl std::ops::Deref for AtomicIxBatch<'_> {
    type Target = [Instruction];

    fn deref(&self) -> &Self::Target {
        &self.ixs
    }
}

#[cfg(test)]
mod always_attach_limit_ix_tests {
    use super::*;

    fn dummy_ix(payer: &Pubkey) -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(*payer, true)],
            data: vec![9, 9, 9],
        }
    }

    // THE fix: a SENT tx with cu <= DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT
    // (200K) and no price used to be the exact case the old gate
    // (`cu > DEFAULT... || has_price`) OMITTED the SetComputeUnitLimit ix for —
    // falling through to Solana's implicit 200K/ix default instead of the
    // measured, explicit limit. 133_241 is below the old threshold and price is
    // None, so this is precisely that omitted case.
    //
    // the composer no longer pushes a literal ComputeBudget ix pair —
    // the v1 TransactionConfig carries the budget directly. This now reads
    // the stored authored budget instead of scanning the ix list.
    #[test]
    fn limit_ix_always_present_below_default_threshold() {
        let payer = Pubkey::new_unique();
        let ix = dummy_ix(&payer);

        let batch = AtomicIxBatch::new_composible_owned(ix, None, Some(133_241), None, None);

        assert_eq!(
            batch.v1_config().unwrap().compute_unit_limit,
            Some(133_241),
            "authored budget must carry the measured value even when cu is below \
             the old DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT gate"
        );
    }

    // cu=None falls back to MAX_COMPUTE_UNIT_LIMIT (1.4M) — the limit ix must
    // still be attached in that case too.
    #[test]
    fn limit_ix_always_present_with_max_budget_fallback() {
        let payer = Pubkey::new_unique();
        let ix = dummy_ix(&payer);

        let batch = AtomicIxBatch::new_composible_owned(ix, None, None, None, None);
        let limit = batch.v1_config().unwrap().compute_unit_limit;

        assert_eq!(limit, Some(MAX_COMPUTE_UNIT_LIMIT));
        assert_eq!(limit, Some(1_400_000));
    }
}

// the composer sets the v1 config from the authored (cu, heap, price)
// directly instead of pushing a literal ComputeBudget ix pair into the batch
// — the on-chain sibling-walk this used to feed is deleted.
#[cfg(test)]
mod v1_config_authoring_tests {
    use super::*;

    fn dummy_ix(payer: &Pubkey) -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(*payer, true)],
            data: vec![9, 9, 9],
        }
    }

    #[test]
    fn priced_batch_contains_no_compute_budget_ixs() {
        let payer = Pubkey::new_unique();
        let ix = dummy_ix(&payer);

        let batch =
            AtomicIxBatch::new_composible_owned(ix, None, Some(133_241), Some(64 * 1024), Some(5));

        let cb_count = batch
            .iter()
            .filter(|ix| ix.program_id == solana_compute_budget_interface::ID)
            .count();

        assert_eq!(
            cb_count, 0,
            "a priced batch must carry zero literal ComputeBudget ixs — the v1 \
             config carries cu/heap/price directly"
        );
    }

    #[test]
    fn config_built_from_authored_values() {
        let payer = Pubkey::new_unique();
        let ix = dummy_ix(&payer);
        let cu = 200_000u32;
        let heap = 128 * 1024u32;
        let price = 7u64;

        let batch =
            AtomicIxBatch::new_composible_owned(ix, None, Some(cu), Some(heap), Some(price));
        let config = batch.v1_config().unwrap();

        assert_eq!(config.compute_unit_limit, Some(cu));
        assert_eq!(config.heap_size, Some(heap));
        assert_eq!(
            config.priority_fee,
            Some(priority_lamports(cu, price).unwrap()),
        );
    }
}

#[cfg(test)]
mod v1_compose_tests {
    use super::*;

    fn simple_ix(payer: &Pubkey) -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(*payer, true)],
            data: vec![1, 2, 3],
        }
    }

    /// An ix that references `payer` plus every extra signer as a signer
    /// account — so `CompiledKeys::compile` actually places them in the
    /// signer region of `account_keys` and `num_required_signatures` reflects
    /// the full signer set (needed for the with-signers cap tests below).
    fn multi_signer_ix(payer: &Pubkey, extra: &[Keypair]) -> Instruction {
        let mut accounts = vec![solana_sdk::instruction::AccountMeta::new(*payer, true)];
        accounts.extend(
            extra
                .iter()
                .map(|k| solana_sdk::instruction::AccountMeta::new_readonly(k.pubkey(), true)),
        );
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts,
            data: vec![1, 2, 3],
        }
    }

    // test 8: compose_v1_with_signers_caps_at_12
    #[test]
    fn compose_v1_with_signers_caps_at_12() {
        let payer = Keypair::new();

        // 11 extra signers + payer = 12 — OK.
        let ok_signers: Vec<Keypair> = (0..11).map(|_| Keypair::new()).collect();
        let ok_batch =
            AtomicIxBatch::new_owned(vec![multi_signer_ix(&payer.pubkey(), &ok_signers)]);
        let ok_refs: Vec<&Keypair> = ok_signers.iter().collect();
        assert!(ok_batch
            .compose_v1_solana_tx_with_signers(&payer, &ok_refs, Hash::default())
            .is_ok());

        // 12 extra signers + payer = 13 — rejected before compose/sign.
        let over_signers: Vec<Keypair> = (0..12).map(|_| Keypair::new()).collect();
        let over_batch =
            AtomicIxBatch::new_owned(vec![multi_signer_ix(&payer.pubkey(), &over_signers)]);
        let over_refs: Vec<&Keypair> = over_signers.iter().collect();
        let err = over_batch
            .compose_v1_solana_tx_with_signers(&payer, &over_refs, Hash::default())
            .unwrap_err();
        assert!(matches!(
            err,
            V1ComposeError::SignerCapExceeded {
                signers: 13,
                cap: 12
            }
        ));
    }

    // test 10: unsigned_v1_signature_slots_match_header
    #[test]
    fn unsigned_v1_signature_slots_match_header_and_roundtrip() {
        let payer = Pubkey::new_unique();
        let batch = AtomicIxBatch::new_owned(vec![simple_ix(&payer)]);

        let tx = batch
            .compose_v1_solana_unsigned_tx(&payer)
            .expect("unsigned compose must succeed");

        let expected_sigs = match &tx.message {
            VersionedMessage::V1(msg) => msg.header.num_required_signatures as usize,
            _ => panic!("expected VersionedMessage::V1"),
        };
        assert_eq!(tx.signatures.len(), expected_sigs);
        assert!(tx.signatures.iter().all(|s| *s == Signature::default()));

        // Round-trip: bincode-serialize + deserialize preserves the fixed-length
        // V1 signature array.
        let bytes = bincode::serialize(&tx).expect("serialize");
        let round_tripped: VersionedTransaction =
            bincode::deserialize(&bytes).expect("deserialize");
        assert_eq!(round_tripped.signatures.len(), expected_sigs);
        assert_eq!(round_tripped.message, tx.message);
    }

    #[test]
    fn unsigned_v1_preserves_requested_recent_blockhash() {
        let payer = Pubkey::new_unique();
        let batch = AtomicIxBatch::new_owned(vec![simple_ix(&payer)]);
        let blockhash = Hash::new_unique();

        let tx = batch
            .compose_v1_solana_unsigned_tx_with_blockhash(&payer, blockhash)
            .expect("unsigned compose must succeed");

        let VersionedMessage::V1(message) = tx.message else {
            panic!("expected VersionedMessage::V1");
        };
        assert_eq!(message.lifetime_specifier, blockhash);
        assert_eq!(tx.signatures, vec![Signature::default()]);
    }

    #[test]
    fn compose_v1_solana_tx_signs_successfully() {
        let payer = Keypair::new();
        let batch = AtomicIxBatch::new_owned(vec![simple_ix(&payer.pubkey())]);
        let tx = batch
            .compose_v1_solana_tx(&payer, Hash::default())
            .expect("signed compose must succeed");
        assert!(matches!(tx.message, VersionedMessage::V1(_)));
        assert_eq!(tx.signatures.len(), 1);
        assert_ne!(tx.signatures[0], Signature::default());
    }

    /// Crate-pin proof (team-lead check, 2026-08-26): the full compose (our
    /// direct `solana-message =4.4.1` dep) -> sign (`solana_sdk::transaction::
    /// VersionedTransaction::try_new`, from `solana-transaction 4.1.6`) -> wire
    /// (bincode/serde) path resolves through ONE `solana-message` instance —
    /// 4.4.1, not the unrelated 2.4.0 instance that `solana-program 2.x`
    /// consumers pull in elsewhere in the graph (verified in Cargo.lock:
    /// `solana-transaction 4.1.6`, `solana-sdk 4.0.1`, `rome-solana`, and
    /// `rome-evm-client` all depend on `solana-message 4.4.1` — the 2.4.0
    /// instance's only consumers are `solana-program`/`solana-example-mocks`,
    /// nowhere near this path). If `try_new` ever received a `VersionedMessage`
    /// built from a DIFFERENT `solana-message` major, this would fail to
    /// compile (nominal typing, not just a byte-shape mismatch) — so a green
    /// compile of this test already proves the pin; the signature-verification
    /// + wire round-trip below additionally proves the SIGNED bytes are usable.
    #[test]
    fn compose_sign_wire_path_resolves_through_one_solana_message_instance() {
        let payer = Keypair::new();
        let batch = AtomicIxBatch::new_owned(vec![simple_ix(&payer.pubkey())]);
        let blockhash = Hash::new_unique();

        // compose (our direct solana-message 4.4.1 dep) + sign (solana-transaction
        // 4.1.6's VersionedTransaction::try_new).
        let tx = batch
            .compose_v1_solana_tx(&payer, blockhash)
            .expect("compose+sign must succeed");
        let VersionedMessage::V1(msg) = &tx.message else {
            panic!("expected VersionedMessage::V1");
        };
        assert_eq!(msg.lifetime_specifier, blockhash);

        // The signature must actually verify against the message bytes
        // try_new signed — proves compose and sign agree on the same wire
        // shape, not just that both sides happened to compile.
        assert!(
            tx.verify_with_results().into_iter().all(|ok| ok),
            "v1 tx signature must verify against its own signed message bytes"
        );

        // wire: bincode/serde round-trip (the shape `send_transaction` submits).
        let wire = bincode::serialize(&tx).expect("serialize");
        let from_wire: VersionedTransaction = bincode::deserialize(&wire).expect("deserialize");
        assert_eq!(from_wire, tx);
    }

    /// B4 spec H / B3a finding: the production RPC client serializes an
    /// outgoing tx via `wincode::serialize` (`solana-rpc-client`'s
    /// `serialize_and_encode`), NOT bincode — the bincode round-trips above
    /// guard serde only. This test pins the actual wire codec: compose +
    /// sign a v1 tx through the real chokepoint, round-trip it through
    /// `wincode`, and confirm the round-tripped tx still verifies.
    #[test]
    fn v1_tx_wire_codec_wincode_round_trip() {
        let payer = Keypair::new();
        let batch = AtomicIxBatch::new_owned(vec![simple_ix(&payer.pubkey())]);
        let blockhash = Hash::new_unique();

        let tx = batch
            .compose_v1_solana_tx(&payer, blockhash)
            .expect("compose+sign must succeed");

        let wire = wincode::serialize(&tx).expect("wincode serialize");
        let from_wire: VersionedTransaction =
            wincode::deserialize(&wire).expect("wincode deserialize");

        assert_eq!(from_wire, tx);
        assert!(
            from_wire.verify_with_results().into_iter().all(|ok| ok),
            "round-tripped v1 tx must still verify against its signed message bytes"
        );
    }
}

#[cfg(test)]
mod byte_savings_measurement {
    use super::*;
    use solana_compute_budget_interface::ComputeBudgetInstruction;

    // Measurement: composed-message byte savings from dropping the
    // in-body ComputeBudget ix pair (SetComputeUnitLimit=5B, SetComputeUnitPrice=9B,
    // plus each ix's account-key-count/data-len short-vec overhead in the
    // legacy compiled-instruction encoding) now that v1 carries cu/heap/price
    // directly in TransactionConfig instead of as instructions.
    #[test]
    fn measure_composed_message_byte_savings() {
        let payer = Pubkey::new_unique();
        let rome_ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(payer, true)],
            data: vec![9, 9, 9],
        };

        // NEW: authored budget, no literal CB ixs.
        let new_batch = AtomicIxBatch::new_composible_owned(
            rome_ix.clone(),
            None,
            Some(133_241),
            Some(64 * 1024),
            Some(5),
        );
        let new_msg = new_batch.compose_v1_solana_unsigned_tx(&payer).unwrap();
        let new_len = bincode::serialize(&new_msg).unwrap().len();

        // OLD equivalent: manually build the same batch WITH the literal CB
        // ix pair the earlier composer used to push, then run it through the
        // no-authored-budget fallback path (`v1_config_from_ixs`) so both
        // sides compose via the identical v1 message path.
        let mut old_ixs = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(133_241),
            ComputeBudgetInstruction::set_compute_unit_price(5),
            ComputeBudgetInstruction::request_heap_frame(64 * 1024),
            rome_ix,
        ];
        let old_batch = AtomicIxBatch::new_owned(std::mem::take(&mut old_ixs));
        let old_msg = old_batch.compose_v1_solana_unsigned_tx(&payer).unwrap();
        let old_len = bincode::serialize(&old_msg).unwrap().len();

        println!("old (with CB ix pair) composed len: {old_len} bytes");
        println!("new (authored budget, no CB ixs) composed len: {new_len} bytes");
        println!("savings: {} bytes", old_len as i64 - new_len as i64);

        assert!(
            new_len < old_len,
            "dropping the CB ix pair must shrink the composed message"
        );
    }
}
