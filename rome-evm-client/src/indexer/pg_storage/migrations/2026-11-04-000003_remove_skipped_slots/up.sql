-- The skipped-slot case of the indexer setting `finalize_after_recheck`:
-- the finalized recheck of a stored slot finds that every provider reports the slot as skipped,
-- so the block stored for it (fetched at Confirmed) is not on the finalized chain and has no
-- replacement.
--
-- `remove_skipped_slots` deletes the sol_slot rows of those slots; sol_block follows by
-- ON DELETE CASCADE. It is called in ONE transaction by `replace_finalized_blocks_removing`
-- (Rust), after `replace_finalized_block` has written the replacements (a replaced child
-- takes its new parent_slot there) and `invalidate_rome_from_slot` has deleted the Rome data
-- from the lowest changed slot up, so no eth_block, evm_tx_result, evm_log or evm_tx_sol_tx row
-- still points at a removed slot. A sol_slot row that still names a removed slot as its parent
-- makes the DELETE fail on sol_slot_parent_slot_fkey: the whole transaction is rolled back and
-- the pass retries, which is the safe outcome.
CREATE OR REPLACE PROCEDURE remove_skipped_slots(
    slots BIGINT[]
)  LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM sol_slot WHERE slot_number = ANY(slots);
END;
$$;
