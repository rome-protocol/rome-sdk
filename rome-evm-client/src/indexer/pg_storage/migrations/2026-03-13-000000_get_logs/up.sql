CREATE OR REPLACE FUNCTION get_logs_for_block_range(from_block BIGINT, to_block BIGINT)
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
        ORDER BY (eb.params).number, ebt.tx_idx;
END;
$$ LANGUAGE plpgsql;
