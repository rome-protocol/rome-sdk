-- Restores the JSONB-unnest body. Lossless: this function is the only reader of
-- evm_log, so reverting needs no data migration.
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
