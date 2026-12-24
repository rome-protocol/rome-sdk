-- `get_unfinalized_fork_blocks` walks down the parent links through Finalized rows as well and
-- keeps only the unfinalized slots as candidates, so the unfinalized slots below a stored
-- Finalized descendant (a block stored Finalized by `store_blocks`, or a replaced block) are
-- still returned and a failed recheck (indexer setting `finalize_after_recheck`) can be
-- retried. `set_finalized_slot` is left as it is for the setting-off path.
--
-- Bound: the walk reads at most 1000 Finalized rows in a row (`finalized_run`), so an idle pass
-- with nothing left to finalize reads about 1000 rows and stops; an unfinalized slot under a run
-- of 1000 or more Finalized rows is not reached. A run of unfinalized rows is not bounded, as in
-- `set_finalized_slot`.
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
                first_s.parent_slot,
                first_s.status,
                CASE WHEN first_s.status = 'Finalized'::slotstatus THEN 1 ELSE 0 END AS finalized_run
            FROM sol_slot AS first_s
            WHERE first_s.slot_number = slot
            UNION
            SELECT
                parent.slot_number,
                parent.parent_slot,
                parent.status,
                CASE WHEN parent.status = 'Finalized'::slotstatus THEN f.finalized_run + 1 ELSE 0 END
            FROM sol_slot AS parent
                     INNER JOIN fork AS f
                                ON f.parent_slot = parent.slot_number
            WHERE f.finalized_run < 1000
            )
        SELECT f.slot_number, b.block_data
        FROM fork AS f
                 INNER JOIN sol_block AS b ON b.slot_number = f.slot_number
        WHERE f.status <> 'Finalized'::slotstatus;
END;
$$;
