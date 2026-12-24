pub mod block_producers;
pub mod config;
mod ethereum_block_storage;
pub mod inmemory;
mod metrics_reporter;
mod multiplexed_solana_client;
pub mod origination;
pub mod parsers;
mod pending_blocks;
pub mod pg_storage;
mod produced_blocks;
pub mod rollup_indexer;
mod solana_block_loader;
mod solana_block_storage;
mod solana_client;
mod standalone_indexer;

pub use {
    crate::error::ProgramResult,
    block_producers::block_producer::{BlockProducer, ProductionResult},
    ethereum_block_storage::{
        BlockType, EthereumBlockStorage, FinalizedBlock, ProducerParams, ReproduceParams,
    },
    metrics_reporter::MetricsReporter,
    multiplexed_solana_client::MultiplexedSolanaClient,
    parsers::block_parser::{BlockParseResult, BlockParser, TxResult},
    pending_blocks::{PendingBlocks, PendingL2Block},
    produced_blocks::{BlockParams, ProducedBlocks},
    rollup_indexer::RollupIndexer,
    solana_block_loader::SolanaBlockLoader,
    solana_block_storage::SolanaBlockStorage,
    standalone_indexer::StandaloneIndexer,
};
use {
    ethers::{
        addressbook::Address,
        prelude::{H256, U256},
    },
    solana_sdk::keccak::hash,
};

#[cfg(test)]
pub mod test {
    use {
        crate::{
            error::ProgramResult,
            indexer::{
                parsers::{
                    block_parser::{GasReport, TxResult},
                    log_parser::ExitReason,
                },
                SolanaBlockStorage,
            },
        },
        ethers::{
            core::k256::ecdsa::SigningKey,
            prelude::{transaction::eip2718::TypedTransaction, OtherFields},
            signers::{Signer, Wallet},
            types::{Address, Bytes, NameOrAddress, Transaction, TransactionRequest, U256, U64},
        },
        rand::{random, thread_rng},
        solana_sdk::clock::Slot,
        solana_transaction_status::UiConfirmedBlock,
        std::{
            collections::BTreeMap,
            sync::{Arc, Mutex},
        },
    };

    /// A `SolanaBlockStorage` double that records what it is asked to do, in order, into
    /// `events`, and keeps the not-yet-Finalized blocks of one fork in `unfinalized` the way
    /// the Postgres storage does: `mark_finalized` removes the slots it is given,
    /// `set_finalized_slot` empties it, `update_finalized_blocks` and `replace_finalized_blocks` remove the slots they replace.
    pub struct ScriptedStorage {
        pub events: Arc<Mutex<Vec<String>>>,
        pub unfinalized: Mutex<BTreeMap<Slot, UiConfirmedBlock>>,
        pub last_slot: Option<Slot>,
        pub queried: Mutex<Vec<Slot>>,
        /// Makes `replace_finalized_blocks_removing` fail, as a database that is down would.
        pub fail_replace: std::sync::atomic::AtomicBool,
    }

    impl ScriptedStorage {
        fn log(&self, event: String) {
            self.events.lock().unwrap().push(event);
        }
    }

    #[async_trait::async_trait]
    impl SolanaBlockStorage for ScriptedStorage {
        async fn store_blocks(
            &self,
            blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
            finalized_slot: Slot,
        ) -> ProgramResult<()> {
            let first = blocks.keys().next().unwrap();
            let last = blocks.keys().next_back().unwrap();
            self.log(format!("store:{first}..{last} finalized={finalized_slot}"));
            Ok(())
        }

        async fn update_finalized_blocks(
            &self,
            blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        ) -> ProgramResult<()> {
            if !blocks.is_empty() {
                self.log(format!("replace:{:?}", blocks.keys().collect::<Vec<_>>()));
                let mut unfinalized = self.unfinalized.lock().unwrap();
                blocks.keys().for_each(|slot| {
                    unfinalized.remove(slot);
                });
            }
            Ok(())
        }

        async fn replace_finalized_blocks(
            &self,
            blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
        ) -> ProgramResult<()> {
            if !blocks.is_empty() {
                self.log(format!(
                    "replace_finalized:{:?}",
                    blocks.keys().collect::<Vec<_>>()
                ));
                let mut unfinalized = self.unfinalized.lock().unwrap();
                blocks.keys().for_each(|slot| {
                    unfinalized.remove(slot);
                });
            }
            Ok(())
        }

        async fn replace_finalized_blocks_removing(
            &self,
            blocks: BTreeMap<Slot, Arc<UiConfirmedBlock>>,
            removed: &[Slot],
        ) -> ProgramResult<()> {
            if self.fail_replace.load(std::sync::atomic::Ordering::SeqCst) {
                self.log("replace_failed".to_string());
                return Err(crate::error::RomeEvmError::Custom("db down".to_string()));
            }
            if removed.is_empty() {
                return self.replace_finalized_blocks(blocks).await;
            }
            self.log(format!(
                "replace_finalized:{:?} remove:{removed:?}",
                blocks.keys().collect::<Vec<_>>()
            ));
            let mut unfinalized = self.unfinalized.lock().unwrap();
            blocks
                .keys()
                .chain(removed.iter())
                .for_each(|slot| {
                    unfinalized.remove(slot);
                });
            Ok(())
        }

        async fn get_block(&self, slot: Slot) -> ProgramResult<Option<Arc<UiConfirmedBlock>>> {
            self.queried.lock().unwrap().push(slot);
            Ok(None)
        }

        async fn retain_from_slot(&self, _from_slot: Slot) -> ProgramResult<()> {
            Ok(())
        }

        async fn get_last_slot(&self) -> ProgramResult<Option<Slot>> {
            Ok(self.last_slot)
        }

        async fn set_finalized_slot(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            self.log("set_finalized".to_string());
            Ok(std::mem::take(&mut *self.unfinalized.lock().unwrap()))
        }

        async fn get_unfinalized_blocks(
            &self,
            _slot: Slot,
        ) -> ProgramResult<BTreeMap<Slot, UiConfirmedBlock>> {
            self.log("read".to_string());
            Ok(self.unfinalized.lock().unwrap().clone())
        }

        async fn mark_finalized(&self, slots: &[Slot]) -> ProgramResult<()> {
            self.log(format!("mark:{slots:?}"));
            let mut unfinalized = self.unfinalized.lock().unwrap();
            slots.iter().for_each(|slot| {
                unfinalized.remove(slot);
            });
            Ok(())
        }
    }

    pub fn create_wallet() -> Wallet<SigningKey> {
        Wallet::new(&mut thread_rng())
    }

    pub fn create_result(gas_report: GasReport) -> TxResult {
        TxResult {
            exit_reason: ExitReason {
                code: 0,
                reason: "".to_string(),
                return_value: vec![],
            },
            logs: vec![],
            gas_report,
            footprint: None,
            slot_number: 0,
            timestamp: 0,
        }
    }

    pub const SIMPLE_TX_GAS: U256 = U256::one();

    pub async fn create_simple_tx(
        chain_id: Option<U64>,
        wallet: &Wallet<SigningKey>,
        gas_recipient: Option<Address>,
    ) -> (Transaction, TxResult) {
        let to = Address::random();
        let value = U256::from(100);
        let gas_price = U256::from(1);
        let gas = U256::from(SIMPLE_TX_GAS);
        let nonce = U256::from(random::<u32>());

        let tx_request = TypedTransaction::Legacy(TransactionRequest {
            from: Some(wallet.address()),
            to: Some(NameOrAddress::Address(to)),
            gas: Some(gas),
            gas_price: Some(gas_price),
            value: Some(value),
            data: None,
            nonce: Some(nonce),
            chain_id,
        });

        let signature = wallet.sign_transaction(&tx_request).await.unwrap();

        (
            Transaction {
                hash: tx_request.hash(&signature),
                nonce: *tx_request.nonce().unwrap(),
                block_hash: None,
                block_number: None,
                transaction_index: None,
                from: wallet.address(),
                to: Some(to),
                value,
                gas_price: Some(gas_price),
                gas,
                input: Bytes::new(),
                v: U64::from(signature.v),
                r: signature.r,
                s: signature.s,
                source_hash: Default::default(),
                mint: None,
                is_system_tx: false,
                transaction_type: None,
                access_list: None,
                max_priority_fee_per_gas: None,
                max_fee_per_gas: None,
                chain_id: Some(U256::from(chain_id.unwrap().as_u64())),
                other: OtherFields::default(),
            },
            create_result(GasReport {
                gas_value: gas,
                gas_price,
                gas_recipient,
            }),
        )
    }

    pub async fn create_big_tx(
        chain_id: Option<U64>,
        wallet: &Wallet<SigningKey>,
        gas_recipient: Option<Address>,
    ) -> (Transaction, TxResult) {
        let value = U256::from(100);
        let gas_price = U256::from(1);
        let gas = U256::from(22000);
        let nonce = U256::from(random::<u32>());
        let data = Bytes::from(vec![0u8; 128]);

        let tx_request = TypedTransaction::Legacy(TransactionRequest {
            from: Some(wallet.address()),
            to: None,
            gas: Some(gas),
            gas_price: Some(gas_price),
            value: Some(value),
            data: Some(data.clone()),
            nonce: Some(nonce),
            chain_id,
        });

        let signature = wallet.sign_transaction(&tx_request).await.unwrap();

        (
            Transaction {
                hash: tx_request.hash(&signature),
                nonce: *tx_request.nonce().unwrap(),
                block_hash: None,
                block_number: None,
                transaction_index: None,
                from: wallet.address(),
                to: None,
                value,
                gas_price: Some(gas_price),
                gas,
                input: data,
                v: U64::from(signature.v),
                r: signature.r,
                s: signature.s,
                source_hash: Default::default(),
                mint: None,
                is_system_tx: false,
                transaction_type: None,
                access_list: None,
                max_priority_fee_per_gas: None,
                max_fee_per_gas: None,
                chain_id: Some(U256::from(chain_id.unwrap().as_u64())),
                other: OtherFields::default(),
            },
            create_result(GasReport {
                gas_value: gas,
                gas_price: U256::one(),
                gas_recipient,
            }),
        )
    }
}

pub fn calc_contract_address(
    from: &Address,
    to: &Option<Address>,
    nonce: &U256,
) -> Option<Address> {
    if to.is_some() {
        return None;
    }

    let mut rlp = rlp::RlpStream::new_list(2);
    rlp.append(from);
    rlp.append(nonce);
    let hash = hash(&rlp.out());
    Some(Address::from(H256::from(hash.to_bytes())))
}
