use {
    super::builder::TxBuilder,
    crate::{
        error::{ProgramResult, RomeEvmError},
        Resource, RomeEVMClient,
    },
    async_trait::async_trait,
    ethers::types::TxHash,
    rome_evm::TRANSMIT_CHUNK_SIZE,
    rome_solana::{
        batch::{AdvanceTx, IxExecStepBatch, OwnedAtomicIxBatch, TxVersion},
        solana_rpc_client::SolanaRpcClient,
    },
    rome_utils::iter::into_chunks,
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_sdk::{entrypoint::MAX_PERMITTED_DATA_INCREASE, instruction::Instruction, pubkey::Pubkey, signature::Keypair},
    std::sync::Arc,
};

const PREFIX: &str = "holder";

/// Explicit CU budget for a transmit leg (`TransmitTx`). A transmit leg
/// does trivial on-chain work — memcpy the chunk into the holder + realloc,
/// occasionally a rent-transfer CPI — measured at ~10K CU on the live
/// capture. Without an explicit `SetComputeUnitLimit`, the leg fell through
/// to Solana's implicit 200K/ix default (5x this budget, and billed under
/// requested-CU billing). 5x headroom over the measured value since legs
/// aren't per-leg Mollusk-measured (unlike `AtomicTx`/`IterativeTx`); still
/// -75% vs the 200K default. Acceptance-tunable.
pub const TRANSMIT_LEG_CU: u32 = 50_000;

/// One transmit leg's ix batch: an explicit `SetComputeUnitLimit(TRANSMIT_LEG_CU)`
/// prefix ahead of the `TransmitTx` ix. No new composer variant needed —
/// `v1_config_from_ixs` scans the ix list for a `ComputeBudget` ix and derives
/// the v1 message config from it, so a plain prefix ix passed to `new_owned`
/// is fully wired through both consumers of `TransmitTx::ixs()`
/// (`atomic_holder` + `iterative_holder`).
fn transmit_leg_batch(ix: Instruction) -> OwnedAtomicIxBatch {
    OwnedAtomicIxBatch::new_owned(vec![
        ComputeBudgetInstruction::set_compute_unit_limit(TRANSMIT_LEG_CU),
        ix,
    ])
}
#[derive(Clone)]
pub struct TransmitTx {
    pub program_id: Pubkey,
    pub chain_id: u64,
    pub cli: Arc<dyn SolanaRpcClient>,
    pub rlp: Vec<u8>,
    pub hash: TxHash,
    pub resource: Arc<Resource>,
    step: Steps,
}

#[derive(Clone)]
enum Steps {
    Init,
    Execute(Vec<Vec<OwnedAtomicIxBatch>>),
    Complete,
}

impl TransmitTx {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        cli: Arc<dyn SolanaRpcClient>,
        resource: Arc<Resource>,
        rlp: Vec<u8>,
        hash: TxHash,
    ) -> Self {
        Self {
            program_id,
            chain_id,
            cli,
            rlp,
            hash,
            resource,
            step: Steps::Init,
        }
    }

    pub fn tx_data(&self, offset: u64, bin: Vec<u8>) -> Vec<u8> {
        let mut data = vec![crate::instruction::Instruction::TransmitTx as u8];
        data.extend(self.resource.holder());
        data.extend(offset.to_le_bytes());
        data.extend(self.hash.as_bytes());
        data.extend(self.chain_id.to_le_bytes());
        data.extend(bin);

        data
    }

    fn ixs(&self) -> ProgramResult<Vec<OwnedAtomicIxBatch>> {
        let chunks = into_chunks(self.rlp.clone(), TRANSMIT_CHUNK_SIZE as usize);
        let chunk = chunks.first().cloned().unwrap();
        let ix_data = self.tx_data(0, chunk);

        let emu = RomeEVMClient::emulate(
            &self.program_id,
            &ix_data,
            &self.resource.payer_key(),
            self.cli.clone(),
            None,
        )?;

        let mut offset = 0;

        let ixs = chunks
            .into_iter()
            .map(|chunk| {
                let new_offset = offset + chunk.len() as u64;
                let data = self.tx_data(offset, chunk);
                offset = new_offset;
                data
            })
            .map(|data| TxBuilder::build_ix(&self.program_id, &emu, data))
            .map(transmit_leg_batch)
            .collect();

        Ok(ixs)
    }
}

#[async_trait]
impl AdvanceTx<'_> for TransmitTx {
    type Error = RomeEvmError;
    fn advance(&mut self) -> ProgramResult<IxExecStepBatch<'static>> {
        match &mut self.step {
            Steps::Init => {
                let ixs = self.ixs()?;
                let limit = MAX_PERMITTED_DATA_INCREASE / TRANSMIT_CHUNK_SIZE as usize;
                let mut batches = into_chunks(ixs, limit);
                batches.reverse();

                self.step = Steps::Execute(batches);
                self.advance()
            }
            Steps::Execute(batches) => {
                if let Some(batch) = batches.pop() {
                    Ok(IxExecStepBatch::Parallel(batch, TxVersion::V1))
                } else {
                    self.step = Steps::Complete;
                    self.advance()
                }
            }
            _ => Ok(IxExecStepBatch::End),
        }
    }
    fn payer(&self) -> Arc<Keypair> {
        self.resource.payer()
    }
    fn prefix(&self) -> String {
        PREFIX.to_owned()
    }
}

#[cfg(test)]
mod v1_packet_tests {
    use super::*;
    use solana_client::{
        client_error::Result as ClientResult,
        rpc_client::GetConfirmedSignaturesForAddress2Config,
        rpc_config::{RpcBlockConfig, RpcSendTransactionConfig, RpcTransactionConfig},
        rpc_response::{RpcConfirmedTransactionStatusWithSignature, RpcResult},
    };
    use solana_commitment_config::CommitmentConfig;
    use solana_sdk::{
        account::Account,
        clock::Slot,
        hash::Hash,
        instruction::{AccountMeta, Instruction},
        signature::{Signature, Signer},
        transaction::VersionedTransaction,
    };
    use solana_transaction_status::{
        EncodedConfirmedTransactionWithStatusMeta, TransactionStatus, UiConfirmedBlock,
    };
    use rome_solana::batch::OwnedAtomicIxBatch;
    use std::sync::Mutex;

    /// `TransmitTx::new` requires a `SolanaRpcClient` field, but this test only
    /// calls the pure `tx_data()` builder — never `ixs()`/`advance()` (the only
    /// methods that touch `self.cli`). Every method here is unreachable.
    struct UnusedRpcClient;
    #[async_trait]
    impl SolanaRpcClient for UnusedRpcClient {
        #[cfg(feature = "emulator-inproc")]
        fn get_account_storage(&self) -> Arc<dyn crate::AccountStorage> {
            unreachable!()
        }
        async fn get_latest_blockhash(&self) -> ClientResult<Hash> {
            unreachable!()
        }
        async fn get_slot(&self) -> ClientResult<Slot> {
            unreachable!()
        }
        async fn send_and_confirm_transaction(
            &self,
            _tx: &VersionedTransaction,
        ) -> ClientResult<Signature> {
            unreachable!()
        }
        async fn send_and_confirm_transaction_with_spinner_and_config(
            &self,
            _tx: &VersionedTransaction,
            _commitment: CommitmentConfig,
            _config: RpcSendTransactionConfig,
        ) -> ClientResult<Signature> {
            unreachable!()
        }
        fn commitment(&self) -> CommitmentConfig {
            unreachable!()
        }
        async fn get_first_available_block(&self) -> ClientResult<Slot> {
            unreachable!()
        }
        async fn get_block_with_config(
            &self,
            _slot: Slot,
            _config: RpcBlockConfig,
        ) -> ClientResult<UiConfirmedBlock> {
            unreachable!()
        }
        async fn get_signatures_for_address_with_config(
            &self,
            _address: &Pubkey,
            _config: GetConfirmedSignaturesForAddress2Config,
        ) -> ClientResult<Vec<RpcConfirmedTransactionStatusWithSignature>> {
            unreachable!()
        }
        async fn get_transaction_with_config(
            &self,
            _signature: &Signature,
            _config: RpcTransactionConfig,
        ) -> ClientResult<EncodedConfirmedTransactionWithStatusMeta> {
            unreachable!()
        }
        fn url(&self) -> String {
            unreachable!()
        }
        async fn get_slot_with_commitment(&self, _commitment_config: CommitmentConfig) -> ClientResult<Slot> {
            unreachable!()
        }
        async fn get_minimum_balance_for_rent_exemption(&self, _data_len: usize) -> ClientResult<u64> {
            unreachable!()
        }
        async fn get_account_with_commitment(
            &self,
            _pubkey: &Pubkey,
            _commitment_config: CommitmentConfig,
        ) -> RpcResult<Option<Account>> {
            unreachable!()
        }
        async fn get_account_data(&self, _pubkey: &Pubkey) -> ClientResult<Vec<u8>> {
            unreachable!()
        }
        async fn get_signature_statuses(
            &self,
            _sigs: &[Signature],
        ) -> ClientResult<Vec<Option<TransactionStatus>>> {
            unreachable!()
        }
        async fn send_transaction(&self, _tx: &VersionedTransaction) -> ClientResult<Signature> {
            unreachable!()
        }
    }

    /// Serialized bytes of a real `chunk_bytes`-byte transmit leg, composed
    /// via the ACTUAL production path (`compose_leg_batch` -> `transmit_leg_batch`)
    /// — the explicit `SetComputeUnitLimit(TRANSMIT_LEG_CU)` prefix
    /// production always sends, not a stand-in price ix.
    fn compose_leg_len(chunk_bytes: usize) -> usize {
        let (batch, payer) = compose_leg_batch(chunk_bytes);
        let unsigned = batch
            .compose_v1_solana_unsigned_tx(&payer.pubkey())
            .expect("compose_v1_solana_unsigned_tx");
        bincode::serialize(&unsigned).expect("serialize").len()
    }

    /// the transmit leg must fill v1's 4096-byte packet (not the legacy
    /// 800/1232-byte shape) while never exceeding it.
    #[test]
    fn transmit_leg_fills_v1_packet_and_never_exceeds() {
        let chunk = TRANSMIT_CHUNK_SIZE as usize;
        let len = compose_leg_len(chunk);

        assert!(
            len <= 4096,
            "leg composed from a {chunk}-byte chunk must fit v1's 4096-byte packet, got {len}"
        );
        assert!(
            len >= 3000,
            "leg composed from a {chunk}-byte chunk should materially fill the packet \
             (>=3000), got {len} — under-filling is the regression"
        );
        assert!(
            10240 / TRANSMIT_CHUNK_SIZE >= 1,
            "MAX_PERMITTED_DATA_INCREASE(10240)/TRANSMIT_CHUNK_SIZE must stay >= 1 so a \
             single realloc covers at least one leg"
        );

        // Meaningful pre-merge (task requirement): the legacy 800-byte chunk
        // materially under-fills the same 4096-byte budget — proving this test
        // is not vacuously true regardless of TRANSMIT_CHUNK_SIZE's value.
        let legacy_len = compose_leg_len(800);
        assert!(
            legacy_len < 3000,
            "legacy 800B chunk should under-fill the v1 packet (len={legacy_len}); if this \
             fails the packet-fill assertion above is no longer discriminating"
        );
    }

    /// Builds the real production-shaped leg batch — via `transmit_leg_batch`,
    /// the actual fn `TransmitTx::ixs()` calls — for a `chunk_bytes`-byte
    /// chunk (3 accounts). `compose_leg_len` delegates to this for the
    /// serialized-byte-length checks; this fn also hands back the batch
    /// itself for CB-ix decode.
    fn compose_leg_batch(chunk_bytes: usize) -> (OwnedAtomicIxBatch, Keypair) {
        let program_id = Pubkey::new_unique();
        let payer = Arc::new(Keypair::new());
        let item = crate::resources::ResourceItem {
            payer_keypair: payer.clone(),
            holder: 3,
            fee_recipient: None,
        };
        let resource = Arc::new(Resource {
            item,
            collector: Arc::new(Mutex::new(Vec::<crate::resources::ResourceItem>::new())),
        });

        let rlp = vec![0xABu8; 2 * chunk_bytes];
        let hash = TxHash::from_low_u64_be(1);
        let tx = TransmitTx::new(
            program_id,
            1,
            Arc::new(UnusedRpcClient) as Arc<dyn SolanaRpcClient>,
            resource,
            rlp.clone(),
            hash,
        );

        let chunks = into_chunks(rlp, chunk_bytes);
        let first_chunk = chunks.first().cloned().unwrap();
        assert_eq!(
            first_chunk.len(),
            chunk_bytes,
            "fixture RLP (2x chunk) must produce a full-size leading chunk"
        );
        let data = tx.tx_data(0, first_chunk);

        let ix = Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new(Pubkey::new_unique(), false),
            ],
            data,
        };
        let batch = transmit_leg_batch(ix);
        (batch, (*payer).insecure_clone())
    }

    /// Mirrors `v1.rs`'s `decode_budget_ix` discriminator layout for
    /// `SetComputeUnitLimit`: `[2u8, u32 LE]`.
    fn decoded_compute_unit_limit(ixs: &[Instruction]) -> Option<u32> {
        ixs.iter().find_map(|ix| {
            if ix.program_id != solana_compute_budget_interface::ID {
                return None;
            }
            match (ix.data.first(), ix.data.len()) {
                (Some(2), len) if len >= 5 => {
                    Some(u32::from_le_bytes(ix.data[1..5].try_into().ok()?))
                }
                _ => None,
            }
        })
    }

    /// a transmit leg's on-chain work is trivial (memcpy the chunk into
    /// the holder + realloc; ~10K CU measured on a live capture) — it
    /// must carry an explicit `SetComputeUnitLimit(TRANSMIT_LEG_CU)` instead
    /// of falling through to Solana's implicit 200K/ix default, while still
    /// fitting v1's 4096-byte packet at the production `TRANSMIT_CHUNK_SIZE`.
    #[test]
    fn transmit_leg_carries_explicit_cu_limit_and_still_fits_v1_packet() {
        let chunk = TRANSMIT_CHUNK_SIZE as usize;
        let (batch, payer) = compose_leg_batch(chunk);

        let limit = decoded_compute_unit_limit(&batch);
        assert_eq!(
            limit,
            Some(TRANSMIT_LEG_CU),
            "transmit leg must carry an explicit SetComputeUnitLimit(TRANSMIT_LEG_CU), not \
             fall through to Solana's implicit 200K/ix default"
        );

        let unsigned = batch
            .compose_v1_solana_unsigned_tx(&payer.pubkey())
            .expect("compose_v1_solana_unsigned_tx");
        let len = bincode::serialize(&unsigned).expect("serialize").len();
        println!(
            "transmit leg: chunk={chunk}B, explicit-CU serialized len={len}B \
             (margin to 4096B packet: {}B)",
            4096usize.saturating_sub(len)
        );

        // THE make-or-break assert: the explicit-CU leg must still fit v1's
        // 4096B packet.
        assert!(
            len <= 4096,
            "leg composed from a {chunk}-byte chunk with an explicit CU limit must still fit \
             v1's 4096-byte packet, got {len}"
        );
        assert!(
            len >= 3000,
            "leg composed from a {chunk}-byte chunk should materially fill the packet \
             (>=3000), got {len} — under-filling is the regression"
        );

        // Legacy 800B chunk discriminating control (same shape, explicit CU
        // limit ix included) must still under-fill the same budget.
        let (legacy_batch, legacy_payer) = compose_leg_batch(800);
        let legacy_unsigned = legacy_batch
            .compose_v1_solana_unsigned_tx(&legacy_payer.pubkey())
            .expect("compose_v1_solana_unsigned_tx");
        let legacy_len = bincode::serialize(&legacy_unsigned).expect("serialize").len();
        assert!(
            legacy_len < 3000,
            "legacy 800B chunk should under-fill the v1 packet (len={legacy_len}); if this \
             fails the packet-fill assertion above is no longer discriminating"
        );
    }
}
