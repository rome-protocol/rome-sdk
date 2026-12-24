-- get_logs_for_block_range_filtered_index_bounds, second body: the work is bounded by the
-- result cap (`max_rows`), not by how many txs match in the window. Same arguments, same
-- rows, same order, same cap semantics as the previous body (migration
-- 2026-11-04-000000_get_logs_index_bounds, which this replaces and the down migration
-- restores). Called only when the get_logs_index_bounds setting is on; the old function
-- get_logs_for_block_range_filtered is untouched.
--
-- Why: the previous body materializes every matching tx of the window in `matched` and joins and
-- sorts all of them before LIMIT, so for a busy address the cost grows with the number of
-- matches, not with the cap (the caller passes cap + 1 and errors on cap + 1 rows).
--
-- How (three steps, every one exact):
--  1. lo / hi: the slot bounds of the window, from its two ends, exactly as the previous body.
--  2. Find a CUT slot. get_logs_candidates reads the evm_log rows of the address (or topic0)
--     in slot order from the (address, slot_number) / (topic0, slot_number) index and stops
--     after k rows, flagging the rows that also satisfy the remaining topic predicates
--     (cand_ok). Count how many flagged txs survive the real filters (receipt_params NOT
--     NULL, block number in the range, the joins), the same joins as step 3. Fewer than
--     max_rows survive and the stream was cut short: k grows (by the shortfall, at most x8)
--     and the step repeats. The stream ending before k rows means the whole window is small:
--     no cut. The budget is spent on REJECTED rows only (cand_ok false: the stream read a row
--     the topic filter does not want), never on the extra logs of txs that match: once the
--     rejected rows reach 4 x max_rows the filter is sparse relative to its address or topic0
--     (address + a rare topic), so there is no cut and step 3 runs over the whole window,
--     exactly as the previous body and with the planner free to use whichever index suits the filter.
--     Growth keeps a round's expected rejections within the budget, so step 2 then cost
--     about 5 x max_rows index entries more than the previous body. A hot address whose matching txs carry
--     many logs each is never given up on: nothing is rejected, k grows until max_rows txs
--     survive.
--  3. Run the previous body's query (matched, joins, ORDER BY number, tx_idx, LIMIT max_rows) over the
--     slots lo .. cut only; cut = the slot of the max_rows-th surviving candidate.
--
-- Exactness: the cut window holds at least max_rows result rows (they were counted), so the
-- first max_rows rows of the whole window in (number, tx_idx) order all lie in it, PROVIDED
-- a row outside the window sorts after every row inside it. That is slot order = block-number
-- order, which the bounds already need (see the previous body): it holds on single_state_slot_aligned
-- chains (one block per slot, number = slot) and nowhere else, so, as for the previous body, turn
-- get_logs_index_bounds on only there. Rows that share a number at different slots (a fork row
-- beside the canonical one; absent when number = slot) could still sort inside the cut, so the
-- cut is widened to the last slot that carries the cut's block number: every row beyond it has
-- a strictly higher number. No cut (small window, or budget): the whole window is read, as in
-- the previous body. So: true count <= max_rows gives the same rows in the same order; true count above
-- gives max_rows rows, which the caller (max_rows = cap + 1) reports as the overflow error,
-- with no false overflow when filters drop candidates and no missed one. max_rows NULL or
-- <= 0 skips step 2 (LIMIT NULL / 0 / negative behave as in the previous body).
--
-- One snapshot: both functions are STABLE, so every statement of a call, the count and the
-- final read included, runs on the calling query's snapshot (as the previous body's single statement did).
-- As VOLATILE each statement would take its own READ COMMITTED snapshot, and a reorg delete
-- and re-insert committing between the count and the final read could leave fewer than
-- max_rows rows in the cut window while rows exist beyond it.
--
-- Plan stability. Step 2's stream is the only part whose plan decides how much is read, so
-- get_logs_candidates forces its shape instead of leaving it to estimates: one ordered index
-- scan with LIMIT per address (or per topic0 value, or the primary key when neither is
-- given), through a LATERAL per value so each value's own index is used, and
-- enable_seqscan / enable_bitmapscan / enable_sort off for that function only (SET clause: the
-- setting ends with the call), so a bitmap scan or a sort of every match is never chosen.
-- The LIMIT sits on the raw index stream, never behind a filter, so the rows read are bounded
-- by k whatever the filters. Step 3 keeps the previous body's shape, MATERIALIZED `matched` included
-- (inlining it can pick a much slower plan), now over a bounded window.
CREATE OR REPLACE FUNCTION get_logs_candidates(
    p_lo BIGINT,
    p_hi BIGINT,
    p_addresses TEXT[],
    p_topic0 TEXT[],
    p_topic1 TEXT[],
    p_topic2 TEXT[],
    p_topic3 TEXT[],
    p_k BIGINT
)
    RETURNS TABLE (
        cand_slot BIGINT,
        cand_hash VARCHAR(66),
        cand_ok BOOLEAN
    )
AS $$
BEGIN
    -- At most p_k evm_log rows with the lowest slots among those of the driving address (or
    -- topic0 value), each with cand_ok = whether it satisfies the other predicates. A tx with
    -- several rows shows up several times; the caller counts DISTINCT txs. Wildcard = NULL or
    -- empty array.
    IF p_addresses IS NOT NULL AND cardinality(p_addresses) > 0 THEN
        RETURN QUERY
            SELECT x.s, x.h, x.ok
            FROM unnest(p_addresses) AS a(v),
                 LATERAL (
                     SELECT l.slot_number AS s, l.tx_hash AS h,
                            ((p_topic0 IS NULL OR cardinality(p_topic0) = 0
                              OR l.topic0 = ANY(p_topic0))
                             AND (p_topic1 IS NULL OR cardinality(p_topic1) = 0
                                  OR l.topic1 = ANY(p_topic1))
                             AND (p_topic2 IS NULL OR cardinality(p_topic2) = 0
                                  OR l.topic2 = ANY(p_topic2))
                             AND (p_topic3 IS NULL OR cardinality(p_topic3) = 0
                                  OR l.topic3 = ANY(p_topic3))) AS ok
                     FROM evm_log l
                     WHERE l.address = a.v
                       AND l.slot_number BETWEEN p_lo AND p_hi
                     ORDER BY l.slot_number
                     LIMIT p_k
                 ) x
            ORDER BY x.s
            LIMIT p_k;
    ELSIF p_topic0 IS NOT NULL AND cardinality(p_topic0) > 0 THEN
        RETURN QUERY
            SELECT x.s, x.h, x.ok
            FROM unnest(p_topic0) AS a(v),
                 LATERAL (
                     SELECT l.slot_number AS s, l.tx_hash AS h,
                            ((p_topic1 IS NULL OR cardinality(p_topic1) = 0
                              OR l.topic1 = ANY(p_topic1))
                             AND (p_topic2 IS NULL OR cardinality(p_topic2) = 0
                                  OR l.topic2 = ANY(p_topic2))
                             AND (p_topic3 IS NULL OR cardinality(p_topic3) = 0
                                  OR l.topic3 = ANY(p_topic3))) AS ok
                     FROM evm_log l
                     WHERE l.topic0 = a.v
                       AND l.slot_number BETWEEN p_lo AND p_hi
                     ORDER BY l.slot_number
                     LIMIT p_k
                 ) x
            ORDER BY x.s
            LIMIT p_k;
    ELSE
        RETURN QUERY
            SELECT l.slot_number, l.tx_hash,
                   ((p_topic1 IS NULL OR cardinality(p_topic1) = 0
                     OR l.topic1 = ANY(p_topic1))
                    AND (p_topic2 IS NULL OR cardinality(p_topic2) = 0
                         OR l.topic2 = ANY(p_topic2))
                    AND (p_topic3 IS NULL OR cardinality(p_topic3) = 0
                         OR l.topic3 = ANY(p_topic3)))
            FROM evm_log l
            WHERE l.slot_number BETWEEN p_lo AND p_hi
            ORDER BY l.slot_number
            LIMIT p_k;
    END IF;
END;
$$ LANGUAGE plpgsql STABLE
    SET enable_seqscan = off
    SET enable_bitmapscan = off
    SET enable_sort = off;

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
    v_lo BIGINT;
    v_hi BIGINT;
    v_k NUMERIC;
    v_budget NUMERIC;
    v_rej BIGINT;
    v_cut BIGINT;
    v_cand BIGINT;
    v_good BIGINT;
    v_cut_number BIGINT;
    v_tie_hi BIGINT;
BEGIN
    -- 1. Slot bounds from the two ends of the window (as the previous body).
    SELECT min(eb.slot_number) INTO v_lo
    FROM eth_block eb
    WHERE (eb.params).number = (SELECT (e.params).number FROM eth_block e
                                WHERE (e.params).number BETWEEN from_block AND to_block
                                ORDER BY (e.params).number ASC
                                LIMIT 1);
    SELECT max(eb.slot_number) INTO v_hi
    FROM eth_block eb
    WHERE (eb.params).number = (SELECT (e.params).number FROM eth_block e
                                WHERE (e.params).number BETWEEN from_block AND to_block
                                ORDER BY (e.params).number DESC
                                LIMIT 1);
    IF v_lo IS NULL OR v_hi IS NULL THEN
        RETURN; -- no block in the window (empty, from > to, past the head)
    END IF;

    -- 2. Find the cut slot: stream candidates in slot order until max_rows of them survive
    -- the real filters, growing the stream when too few do, up to the budget.
    IF max_rows IS NOT NULL AND max_rows > 0 THEN
        v_k := max_rows;
        v_budget := max_rows::NUMERIC * 4;
        LOOP
            WITH cand AS MATERIALIZED (
                SELECT c.cand_slot, c.cand_hash, c.cand_ok
                FROM get_logs_candidates(v_lo, v_hi, p_addresses, p_topic0, p_topic1,
                                         p_topic2, p_topic3, v_k::BIGINT) c
            ),
            good AS MATERIALIZED (
                SELECT d.cand_slot
                FROM (SELECT DISTINCT cand_slot, cand_hash FROM cand WHERE cand_ok) d
                         INNER JOIN evm_tx_result etr
                                    ON etr.slot_number = d.cand_slot AND etr.tx_hash = d.cand_hash
                         INNER JOIN eth_block_txs ebt
                                    ON ebt.slot_number = d.cand_slot AND ebt.tx_hash = d.cand_hash
                         INNER JOIN eth_block eb
                                    ON eb.slot_number = ebt.slot_number
                                        AND eb.slot_block_idx = ebt.slot_block_idx
                WHERE (eb.params).number BETWEEN from_block AND to_block
                  AND etr.receipt_params IS NOT NULL
            )
            -- good is read only when the stream was cut short (CASE).
            SELECT
                (SELECT count(*) FROM cand),
                CASE WHEN (SELECT count(*) FROM cand) >= v_k
                     THEN (SELECT count(*) FROM good) END,
                CASE WHEN (SELECT count(*) FROM cand) >= v_k
                     THEN (SELECT g.cand_slot FROM good g
                           ORDER BY g.cand_slot OFFSET max_rows - 1 LIMIT 1) END,
                (SELECT count(*) FROM cand WHERE cand_ok IS NOT TRUE)
            INTO v_cand, v_good, v_cut, v_rej;

            -- Stream ended before k rows: it holds every candidate of the window (v_good
            -- is NULL). Else max_rows survivors: enough. Else the budget of rejected rows
            -- is spent.
            EXIT WHEN v_cand < v_k OR v_good >= max_rows OR v_rej >= v_budget;
            -- Too few survived: scale k by the shortfall (10% over), at least +1, at most
            -- x8, and so that the next round's expected rejections stay within the budget
            -- (no limit when nothing was rejected).
            v_k := least(v_k * 8,
                         greatest(v_k + 1, ceil(v_k * max_rows * 1.1 / greatest(v_good, 1))),
                         greatest(v_k + 1, floor(v_k * v_budget / greatest(v_rej, 1))));
        END LOOP;

        IF v_cand >= v_k AND v_good >= max_rows THEN
            -- Cut short with max_rows survivors at or below v_cut: keep every row that
            -- shares the cut's block number (see the header).
            SELECT max((e.params).number) INTO v_cut_number
            FROM eth_block e
            WHERE e.slot_number = (SELECT max(e2.slot_number) FROM eth_block e2
                                   WHERE e2.slot_number <= v_cut
                                     AND (e2.params).number IS NOT NULL);
            SELECT max(e.slot_number) INTO v_tie_hi
            FROM eth_block e
            WHERE (e.params).number = v_cut_number;
            v_hi := least(v_hi, greatest(v_cut, coalesce(v_tie_hi, v_cut)));
        END IF;
    END IF;

    -- 3. The previous body's query over the slots v_lo .. v_hi.
    RETURN QUERY
        WITH matched AS MATERIALIZED (
            SELECT DISTINCT l.slot_number AS slot, l.tx_hash AS hash
            FROM evm_log l
            WHERE l.slot_number BETWEEN v_lo AND v_hi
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
        -- Boundary slots can hold blocks outside the range; the slot bounds are a superset.
        WHERE (eb.params).number BETWEEN from_block AND to_block
          AND etr.receipt_params IS NOT NULL
        ORDER BY (eb.params).number, ebt.tx_idx
        LIMIT max_rows;
END;
$$ LANGUAGE plpgsql STABLE;
