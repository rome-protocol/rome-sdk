-- One Solana tx can carry several EVM txs (a pack of Rome calls, calls made by CPI), and each
-- needs its own (evm_tx_hash, sol_signature, slot_number) row. UNIQUE (slot_number,
-- sol_signature) allowed one. The primary key (evm_tx_hash, sol_signature) stays.
-- Metadata only: the index it dropped is replaced by evm_tx_sol_tx_slot_sig_idx (previous
-- migration). Which rows the indexer writes is the `one_leg_per_evm_tx` setting (off by
-- default, which writes what the constraint allowed).
ALTER TABLE evm_tx_sol_tx
    DROP CONSTRAINT IF EXISTS evm_tx_sol_tx_slot_number_sol_signature_key;
