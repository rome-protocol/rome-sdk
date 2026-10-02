use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        indexer::{
            BlockParams, BlockProducer, BlockType, EthereumBlockStorage, ProducerParams,
            ProductionResult,
        },
    },
    ethers::{prelude::U64, types::H256},
    std::{
        ops::{Add, AddAssign},
        sync::Arc,
    },
};

pub struct SingleStateBlockProducer {
    ethereum_block_storage: Arc<dyn EthereumBlockStorage>,
}

impl SingleStateBlockProducer {
    #[allow(clippy::new_without_default)]
    pub fn new(ethereum_block_storage: Arc<dyn EthereumBlockStorage>) -> Self {
        Self {
            ethereum_block_storage,
        }
    }
}

#[async_trait::async_trait]
impl BlockProducer for SingleStateBlockProducer {
    async fn last_produced_block(&self) -> ProgramResult<U64> {
        Ok(self
            .ethereum_block_storage
            .latest_block()
            .await?
            .unwrap_or(U64::zero()))
    }

    async fn get_block_params(&self, block_number: U64) -> ProgramResult<BlockParams> {
        let Some(BlockType::BlockWithHashes(block)) = self
            .ethereum_block_storage
            .get_block_by_number(block_number, false)
            .await?
        else {
            return Err(Custom(format!("block #{} not found", block_number).into()));
        };

        Ok(BlockParams {
            hash: block
                .hash
                .expect(format!("hash does not set for block {:?}", block_number).as_str())
                .into(),
            parent_hash: Some(block.parent_hash),
            number: block_number,
            timestamp: block.timestamp,
        })
    }

    #[tracing::instrument(
        name = "block_producer::produce_blocks",
        skip(self, producer_params, limit)
    )]
    async fn produce_blocks(
        &self,
        producer_params: &ProducerParams,
        limit: Option<usize>,
    ) -> ProgramResult<ProductionResult> {
        let mut result = ProductionResult::default();
        let (mut current_block_number, mut parent_blockhash) =
            if let Some(parent_hash) = producer_params.parent_hash {
                (
                    self.ethereum_block_storage
                        .get_block_number(&parent_hash)
                        .await?
                        .ok_or(Custom(format!("parent #{} not found", parent_hash).into()))?
                        .add(1),
                    parent_hash,
                )
            } else {
                (U64::one(), H256::zero())
            };

        let mut produced = 0;
        for (slot_number, pending_l1_block, l2_block_idx, _) in
            producer_params.pending_blocks.iter()
        {
            result.produced_blocks.insert(
                *slot_number,
                *l2_block_idx,
                BlockParams {
                    hash: pending_l1_block.blockhash,
                    parent_hash: Some(parent_blockhash),
                    number: current_block_number,
                    timestamp: pending_l1_block.timestamp,
                },
            );

            current_block_number.add_assign(1.into());
            parent_blockhash = pending_l1_block.blockhash;
            produced += 1;
            if let Some(limit) = limit {
                if produced >= limit {
                    break;
                }
            }
        }

        Ok(result)
    }
}
