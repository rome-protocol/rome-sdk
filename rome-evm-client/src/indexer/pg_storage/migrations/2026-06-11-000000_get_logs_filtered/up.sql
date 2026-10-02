-- Filtered variant of get_logs_for_block_range: address/topic predicates and
-- the row cap run server-side, so a selective eth_getLogs over a wide block
-- range no longer ships (and the caller no longer materializes) every tx row
-- in the range. The unfiltered get_logs_for_block_range stays in place for
-- mixed-version rollouts; new code calls this one.
--
-- Semantics mirror the Rust-side per-log filter exactly:
--   * addresses / topicN: NULL or empty array = wildcard.
--   * topics are position-aware (AND across positions, OR within one).
--   * a log lacking topic position N never matches a non-wildcard topicN.
-- The EXISTS check is tx-level (>=1 matching log); the caller still applies
-- the per-log filter to drop a matching tx's non-matching logs.
--
-- All comparisons are on lowercase 0x-hex strings — the shape ethers' serde
-- writes into tx_result (guarded by tx_result_log_serde_is_lowercase_0x_hex).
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
BEGIN
    RETURN QUERY
        SELECT
            ebt.tx_hash,
            etr.tx_result,
            etr.receipt_params
        FROM eth_block eb
                 INNER JOIN eth_block_txs ebt
                            ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
                 INNER JOIN evm_tx_result etr
                            ON etr.slot_number = eb.slot_number AND etr.tx_hash = ebt.tx_hash
        WHERE (eb.params).number BETWEEN from_block AND to_block
          AND etr.receipt_params IS NOT NULL
          AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(etr.tx_result->'logs') AS l
              WHERE (addresses IS NULL OR cardinality(addresses) = 0
                     OR lower(l->>'address') = ANY(addresses))
                AND (topic0 IS NULL OR cardinality(topic0) = 0
                     OR lower(l->'topics'->>0) = ANY(topic0))
                AND (topic1 IS NULL OR cardinality(topic1) = 0
                     OR lower(l->'topics'->>1) = ANY(topic1))
                AND (topic2 IS NULL OR cardinality(topic2) = 0
                     OR lower(l->'topics'->>2) = ANY(topic2))
                AND (topic3 IS NULL OR cardinality(topic3) = 0
                     OR lower(l->'topics'->>3) = ANY(topic3))
          )
        ORDER BY (eb.params).number, ebt.tx_idx
        LIMIT max_rows;
END;
$$ LANGUAGE plpgsql;
