-- Per-leg intra-block ordinal so an iterative EVM tx's Solana legs are
-- reconstructable in execution order even when multiple legs land in the SAME
-- Solana block. tx_idx = the leg's Solana-tx position within its block;
-- instr_idx = the rome-evm instruction's position within that Solana tx.
-- Legacy rows (pre-migration) default to 0/0 — their true intra-slot order is
-- recoverable only by re-querying the chain.
ALTER TABLE evm_tx_sol_tx
    ADD COLUMN tx_idx INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN instr_idx INTEGER NOT NULL DEFAULT 0;
