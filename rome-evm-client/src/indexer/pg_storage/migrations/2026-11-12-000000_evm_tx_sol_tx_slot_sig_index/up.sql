-- A plain (non-unique) index on (slot_number, sol_signature), built before the next migration
-- drops the UNIQUE constraint of the same columns. The constraint's index is what the reads by
-- slot range (rome-via-sync's mirror pass, `DELETE ... WHERE slot_number >= from_slot` in
-- replace_finalized_blocks) and the one-leg-per-signature check of the default write path use;
-- dropping the constraint alone would leave them scanning the table.
-- CONCURRENTLY: no lock that blocks reads or writes. It cannot run in a transaction, hence
-- metadata.toml and the single statement of this file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS evm_tx_sol_tx_slot_sig_idx
    ON evm_tx_sol_tx (slot_number, sol_signature);
