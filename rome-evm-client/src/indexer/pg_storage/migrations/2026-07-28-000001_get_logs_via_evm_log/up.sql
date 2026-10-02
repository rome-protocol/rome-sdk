-- Serve eth_getLogs from evm_log instead of unnesting tx_result->'logs' for every tx
-- in the block range: filter on the index, then join back on primary keys.
--
-- Both CTEs are MATERIALIZED deliberately. Inlining lets the planner choose between a
-- presorted index scan and a parallel sort for ORDER BY ... LIMIT, and past ~530 blocks
-- it picks wrong — two plans estimated 0.14% apart, 11x apart in runtime.
--
-- topic0..topic3 are both parameter names and evm_log columns, so bare references are
-- ambiguous. CREATE OR REPLACE cannot rename parameters, hence the p_* locals. The
-- matched CTE aliases to slot/hash because RETURNS TABLE names become plpgsql variables.
--
-- Semantics are unchanged and load-bearing: NULL or empty array = wildcard, topics are
-- position-aware (AND across positions, OR within one), and the match is tx-level with
-- the caller still applying the per-log filter.
--
-- Makes evm_log AUTHORITATIVE: a tx with no index rows is invisible — fewer logs, no
-- error. Do not apply where the backfill is not verified complete.
CREATE OR REPLACE FUNCTION get_logs_for_block_range_filtered(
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
-- Locals avoid the parameter/column name collision described above.
DECLARE
    p_addresses TEXT[] := addresses;
    p_topic0 TEXT[] := topic0;
    p_topic1 TEXT[] := topic1;
    p_topic2 TEXT[] := topic2;
    p_topic3 TEXT[] := topic3;
BEGIN
    RETURN QUERY
        WITH bounds AS MATERIALIZED (
            SELECT min(eb.slot_number) AS lo, max(eb.slot_number) AS hi
            FROM eth_block eb
            WHERE (eb.params).number BETWEEN from_block AND to_block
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
