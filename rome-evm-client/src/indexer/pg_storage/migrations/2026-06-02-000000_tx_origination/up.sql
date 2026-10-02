-- Adds the origination "gate" + controlling Solana signer to evm_tx, for
-- Solana-native (DoTxUnsigned) transactions. Existing/ECDSA rows default to
-- 'ecdsa' / NULL. Populated by Hercules going forward (Task 2.2 write path).
ALTER TABLE evm_tx
    ADD COLUMN IF NOT EXISTS origination   VARCHAR(16) NOT NULL DEFAULT 'ecdsa',
    ADD COLUMN IF NOT EXISTS solana_signer VARCHAR(64);   -- base58 Solana pubkey; NULL for ecdsa

-- Partial indexes: the vast majority of rows are ecdsa/NULL, so index only the
-- Solana-native subset (cheap, keeps the "Solana→rome-evm" queries fast).
CREATE INDEX IF NOT EXISTS idx_evm_tx_origination
    ON evm_tx (origination) WHERE origination <> 'ecdsa';
CREATE INDEX IF NOT EXISTS idx_evm_tx_solana_signer
    ON evm_tx (solana_signer) WHERE solana_signer IS NOT NULL;
