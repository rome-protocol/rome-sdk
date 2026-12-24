-- Restores the previous body of get_logs_for_block_range_filtered_index_bounds exactly (copied
-- from 2026-11-04-000000_get_logs_index_bounds/up.sql) and drops the candidate stream.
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

DROP FUNCTION IF EXISTS get_logs_candidates(BIGINT, BIGINT, TEXT[], TEXT[], TEXT[], TEXT[], TEXT[], BIGINT);
