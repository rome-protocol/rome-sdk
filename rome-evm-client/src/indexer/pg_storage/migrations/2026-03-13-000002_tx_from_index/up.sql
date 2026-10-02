-- Adds from_address column to evm_tx so we can answer eth_getTransactionCount at a historical block.
-- New transactions inserted by Hercules will have from_address populated.
-- Existing rows keep NULL (will be undercounted until reindexed).

ALTER TABLE evm_tx ADD COLUMN IF NOT EXISTS from_address VARCHAR(42);
CREATE INDEX IF NOT EXISTS idx_evm_tx_from_address ON evm_tx(from_address);

-- Returns the number of transactions sent FROM `addr` in blocks with number <= block_num.
CREATE OR REPLACE FUNCTION get_tx_count_at_block(addr VARCHAR(42), block_num BIGINT)
    RETURNS BIGINT
    LANGUAGE SQL STABLE AS
$$
SELECT COUNT(*)::BIGINT
FROM evm_tx et
         JOIN eth_block_txs ebt ON ebt.tx_hash = et.tx_hash
         JOIN eth_block eb
              ON eb.slot_number = ebt.slot_number AND eb.slot_block_idx = ebt.slot_block_idx
WHERE LOWER(et.from_address) = LOWER(addr)
  AND (eb.params).number <= block_num
$$;
