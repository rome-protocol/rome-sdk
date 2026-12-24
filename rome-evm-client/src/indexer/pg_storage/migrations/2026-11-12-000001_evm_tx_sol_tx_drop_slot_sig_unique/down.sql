-- Fails if two rows share (slot_number, sol_signature), i.e. if `one_leg_per_evm_tx` was on:
-- delete the extra rows first (keep one row per slot_number, sol_signature).
ALTER TABLE evm_tx_sol_tx
    ADD CONSTRAINT evm_tx_sol_tx_slot_number_sol_signature_key UNIQUE (slot_number, sol_signature);
