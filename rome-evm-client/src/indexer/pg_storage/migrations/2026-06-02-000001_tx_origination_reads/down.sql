-- Restore the original read-function signatures (no from_address / origination
-- in the RETURNS TABLE). Mirror of up.sql: DROP then CREATE because the return
-- type changes. Bodies copied verbatim from 2024-12-27-090400_client_read_methods
-- (get_transaction, get_block_transactions) and 2026-03-13-000001_block_tx_index
-- (get_block_receipts_data).

DROP FUNCTION IF EXISTS get_transaction(VARCHAR(66));
CREATE FUNCTION get_transaction(tx_hash_val VARCHAR(66))
    RETURNS TABLE (
        slot_number BIGINT,
        rlp BYTEA,
        tx_result JSONB,
        receipt_params JSONB
    )
    AS $$
BEGIN
    RETURN QUERY
        SELECT
            etr.slot_number,
            et.rlp,
            etr.tx_result,
            etr.receipt_params
        FROM evm_tx et
            INNER JOIN evm_tx_result etr
                ON et.tx_hash = etr.tx_hash
        WHERE et.tx_hash = tx_hash_val;
END;
$$ LANGUAGE plpgsql;

------------------------------------------------------------------------------------------------------------------------

DROP FUNCTION IF EXISTS get_block_receipts_data(BIGINT);
CREATE FUNCTION get_block_receipts_data(block_number_value BIGINT)
    RETURNS TABLE (
        tx_hash VARCHAR(66),
        rlp BYTEA,
        tx_result JSONB,
        receipt_params JSONB
    )
AS $$
BEGIN
    RETURN QUERY
        SELECT
            ebt.tx_hash,
            et.rlp,
            etr.tx_result,
            etr.receipt_params
        FROM eth_block eb
                 INNER JOIN eth_block_txs ebt
                            ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
                 INNER JOIN evm_tx_result etr
                            ON etr.slot_number = eb.slot_number AND etr.tx_hash = ebt.tx_hash
                 INNER JOIN evm_tx et
                            ON et.tx_hash = etr.tx_hash
        WHERE (eb.params).number = block_number_value
          AND etr.receipt_params IS NOT NULL
        ORDER BY ebt.tx_idx;
END;
$$ LANGUAGE plpgsql;

------------------------------------------------------------------------------------------------------------------------

DROP FUNCTION IF EXISTS get_block_transactions(BIGINT);
CREATE FUNCTION get_block_transactions(block_number_value BIGINT)
    RETURNS TABLE (
        tx_hash VARCHAR(66),
        rlp BYTEA,
        receipt_params JSONB
                  )
AS $$
BEGIN
    RETURN QUERY
        SELECT
            ebt.tx_hash,
            et.rlp,
            etr.receipt_params
        FROM eth_block eb
                 INNER JOIN eth_block_txs ebt
                            ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
                 INNER JOIN evm_tx_result etr
                            ON etr.slot_number = eb.slot_number AND etr.tx_hash = ebt.tx_hash
                 INNER JOIN evm_tx et
                            ON et.tx_hash = etr.tx_hash
        WHERE (eb.params).number = block_number_value
        ORDER BY ebt.tx_idx;
END;
$$ LANGUAGE plpgsql;
