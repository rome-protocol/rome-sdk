-- get_logs_for_block_range_filtered_index_bounds: same rows, same order, same arguments as
-- get_logs_for_block_range_filtered, but the slot bounds are read from the two ends of the
-- block window instead of from every eth_block row in it.
--
-- Why: the `bounds` CTE of the old function takes min/max(slot_number) over every eth_block
-- row whose (params).number is in the window. The only index on the number,
-- eth_block_number ON eth_block(((params).number)), does not hold slot_number, so the CTE
-- fetches every row of the window from the heap, so its cost grows with the window, not with
-- the result.
--
-- How: take the lowest and the highest block number inside the window with two index-ordered
-- lookups (ORDER BY (params).number ASC / DESC LIMIT 1 on eth_block_number), then read the
-- slots of the rows that carry exactly those two numbers (an equality lookup on the same
-- index, a handful of rows). lo = min slot at the lowest number, hi = max slot at the
-- highest number. No new index is needed.
--
-- Correctness: the final WHERE filters on the block number, so the bounds only have to be a
-- superset: every eth_block row with a number in the window must have a slot in [lo, hi].
-- That holds when slot_number never decreases as (params).number increases over ALL eth_block
-- rows, orphaned and replaced rows included. It is guaranteed ONLY where number = slot for
-- every row, that is hercules parse_mode single_state_slot_aligned:
--   * the number is written with the row and equals its slot (store_single_state_header_into_db,
--     block_params), and block_produced only fills NULL params, so a row's number and slot
--     never change: number and slot rise together whatever happens to a row later.
-- It is NOT guaranteed in producer mode (parse_mode single_state): block numbers are taken
-- from the parent block there, so a number can appear again at a higher slot after a fork,
-- and a window ending on such a number could then miss logs. Turn get_logs_index_bounds on
-- only for chains that run single_state_slot_aligned.
-- Taking min/max over ALL rows that share the lowest and the highest number (not one row) also
-- covers equal numbers at different slots at the window ends. Rows with NULL params (not yet
-- produced) have a NULL number, are outside every window, and are skipped by the range
-- predicate exactly as before.
--
-- Empty and odd windows: no row in the window, from_block > to_block (BETWEEN with the bounds
-- reversed matches nothing) and a window past the head give lo and hi NULL, so `matched` is
-- empty, as in the old function. A window whose ends fall in gaps between stored numbers
-- starts from the nearest stored number inside the window.
--
-- Everything after `bounds` is the old body unchanged, including the MATERIALIZED notes in
-- get_logs_via_evm_log. The old function stays for the setting-off path.
CREATE OR REPLACE FUNCTION get_logs_for_block_range_filtered_index_bounds(
    from_block BIGINT,
    to_block BIGINT,
    addresses TEXT[],
    topic0 TEXT[],
    topic1 TEXT[],
    topic2 TEXT[],
    topic3 TEXT[],
    max_rows BIGINT
)
    RETURNS TABLE (
        tx_hash VARCHAR(66),
        tx_result JSONB,
        receipt_params JSONB
    )
AS $$
-- Locals avoid the parameter/column name collision described in get_logs_via_evm_log.
DECLARE
    p_addresses TEXT[] := addresses;
    p_topic0 TEXT[] := topic0;
    p_topic1 TEXT[] := topic1;
    p_topic2 TEXT[] := topic2;
    p_topic3 TEXT[] := topic3;
BEGIN
    RETURN QUERY
        WITH low_end AS MATERIALIZED (
            SELECT (eb.params).number AS n
            FROM eth_block eb
            WHERE (eb.params).number BETWEEN from_block AND to_block
            ORDER BY (eb.params).number ASC
            LIMIT 1
        ),
        high_end AS MATERIALIZED (
            SELECT (eb.params).number AS n
            FROM eth_block eb
            WHERE (eb.params).number BETWEEN from_block AND to_block
            ORDER BY (eb.params).number DESC
            LIMIT 1
        ),
        bounds AS MATERIALIZED (
            SELECT
                (SELECT min(eb.slot_number) FROM eth_block eb, low_end le
                 WHERE (eb.params).number = le.n) AS lo,
                (SELECT max(eb.slot_number) FROM eth_block eb, high_end he
                 WHERE (eb.params).number = he.n) AS hi
        ),
        matched AS MATERIALIZED (
            SELECT DISTINCT l.slot_number AS slot, l.tx_hash AS hash
            FROM evm_log l, bounds b
            WHERE l.slot_number BETWEEN b.lo AND b.hi
              AND (p_addresses IS NULL OR cardinality(p_addresses) = 0
                   OR l.address = ANY(p_addresses))
              AND (p_topic0 IS NULL OR cardinality(p_topic0) = 0
                   OR l.topic0 = ANY(p_topic0))
              AND (p_topic1 IS NULL OR cardinality(p_topic1) = 0
                   OR l.topic1 = ANY(p_topic1))
              AND (p_topic2 IS NULL OR cardinality(p_topic2) = 0
                   OR l.topic2 = ANY(p_topic2))
              AND (p_topic3 IS NULL OR cardinality(p_topic3) = 0
                   OR l.topic3 = ANY(p_topic3))
        )
        SELECT
            ebt.tx_hash,
            etr.tx_result,
            etr.receipt_params
        FROM matched m
                 INNER JOIN evm_tx_result etr
                            ON etr.slot_number = m.slot AND etr.tx_hash = m.hash
                 INNER JOIN eth_block_txs ebt
                            ON ebt.slot_number = m.slot AND ebt.tx_hash = m.hash
                 INNER JOIN eth_block eb
                            ON eb.slot_number = ebt.slot_number
                                AND eb.slot_block_idx = ebt.slot_block_idx
        -- Boundary slots can hold blocks outside the range; bounds is a superset.
        WHERE (eb.params).number BETWEEN from_block AND to_block
          AND etr.receipt_params IS NOT NULL
        ORDER BY (eb.params).number, ebt.tx_idx
        LIMIT max_rows;
END;
$$ LANGUAGE plpgsql;
