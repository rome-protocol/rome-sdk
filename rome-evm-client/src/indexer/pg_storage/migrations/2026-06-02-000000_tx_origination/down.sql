DROP INDEX IF EXISTS idx_evm_tx_solana_signer;
DROP INDEX IF EXISTS idx_evm_tx_origination;
ALTER TABLE evm_tx DROP COLUMN IF EXISTS solana_signer;
ALTER TABLE evm_tx DROP COLUMN IF EXISTS origination;
