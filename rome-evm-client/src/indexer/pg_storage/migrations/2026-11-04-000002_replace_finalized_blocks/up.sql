-- The replace path of the indexer setting `finalize_after_recheck`: the
-- finalized recheck found that a stored Solana block changed on chain, and the changed block
-- replaces the stored one.
--
-- `update_finalized_block2` (2025-03-04-143155) is left as it is: the setting-off path calls
-- it.
--
-- The two procedures below are called in ONE transaction by `replace_finalized_blocks` (Rust):
-- first every changed block is written (`replace_finalized_block`), then the Rome data built
-- from the old blocks is deleted (`invalidate_rome_from_slot`). The replacement slot becomes
-- Finalized in the same commit that removes the Rome blocks, receipts, logs and Solana legs of
-- the old block, so no reader sees the replacement as Finalized next to stale Rome data.

-- Writes the replacement block of one slot: sol_slot (parent, status Finalized, blockhash,
-- timestamp) and sol_block. `parent_slot_val` is NULL when the parent lies before the first
-- slot the indexer stores, as in `store_blocks`.
CREATE OR REPLACE PROCEDURE replace_finalized_block(
    slot_number_val BIGINT,
    parent_slot_val BIGINT,
    block BYTEA,
    blockhash_val TEXT,
    timestamp_val BIGINT
)  LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO sol_slot (slot_number, parent_slot, status, blockhash, timestamp)
    VALUES (
            slot_number_val,
            parent_slot_val,
            'Finalized'::slotstatus,
            blockhash_val,
            timestamp_val
           )
    ON CONFLICT (slot_number) DO UPDATE SET
                              parent_slot = EXCLUDED.parent_slot,
                              status = EXCLUDED.status,
                              blockhash = EXCLUDED.blockhash,
                              timestamp = EXCLUDED.timestamp;

    INSERT INTO sol_block (slot_number, block_data)
    VALUES (slot_number_val, block)
    ON CONFLICT (slot_number) DO UPDATE SET block_data = EXCLUDED.block_data;
END;
$$;

-- Deletes the Rome data of every slot from `from_slot` up: the rows `clean_from_slot` deletes
-- (eth_block_txs, eth_block, evm_tx_result), plus the evm_log index rows and the Solana legs
-- (evm_tx_sol_tx). From `from_slot` up, not only the
-- replaced slot: the blocks above it were chained onto the old one, as the reorg event
-- (`clean_from_slot`) treats them. `evm_tx` (rlp by hash) is shared by hash and stays.
CREATE OR REPLACE PROCEDURE invalidate_rome_from_slot(
    from_slot BIGINT
)  LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM eth_block_txs WHERE slot_number >= from_slot;
    DELETE FROM eth_block WHERE slot_number >= from_slot;
    DELETE FROM evm_log WHERE slot_number >= from_slot;
    DELETE FROM evm_tx_sol_tx WHERE slot_number >= from_slot;
    DELETE FROM evm_tx_result WHERE slot_number >= from_slot;
END;
$$;
