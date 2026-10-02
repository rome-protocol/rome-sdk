DROP FUNCTION IF EXISTS get_tx_count_at_block(VARCHAR, BIGINT);
DROP INDEX IF EXISTS idx_evm_tx_from_address;
ALTER TABLE evm_tx DROP COLUMN IF EXISTS from_address;
