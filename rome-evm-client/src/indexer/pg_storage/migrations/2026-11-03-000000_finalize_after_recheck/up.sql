-- A read-only half of `set_finalized_slot`, so the indexer can recheck the stored blocks of a
-- fork BEFORE it marks their slots Finalized (indexer setting `finalize_after_recheck`). The
-- marking is a plain UPDATE by slot number in the Rust storage. `set_finalized_slot` itself is
-- left as it is for the setting-off path.

-- Same rows `set_finalized_slot(slot)` returns (the not-yet-Finalized slots of the fork ending
-- at `slot`, with their stored blocks), but writes nothing.
CREATE OR REPLACE FUNCTION get_unfinalized_fork_blocks(slot BIGINT)
    RETURNS TABLE (
                      slot_number BIGINT,
                      block_data BYTEA
                  )
    LANGUAGE plpgsql STABLE AS $$
BEGIN
    RETURN QUERY
        WITH RECURSIVE fork AS
            (
            SELECT
                first_s.slot_number,
                first_s.parent_slot
            FROM sol_slot AS first_s
            WHERE first_s.slot_number = slot
              AND first_s.status <> 'Finalized'::slotstatus
            UNION
            SELECT
                parent.slot_number,
                parent.parent_slot
            FROM sol_slot AS parent
                     INNER JOIN fork AS f
                                ON f.parent_slot = parent.slot_number
            WHERE parent.status <> 'Finalized'::slotstatus
            )
        SELECT f.slot_number, b.block_data
        FROM fork AS f
                 INNER JOIN sol_block AS b ON b.slot_number = f.slot_number;
END;
$$;
