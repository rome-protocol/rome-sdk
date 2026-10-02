-- Surface `from_address` + `origination` from the read functions so the storage
-- layer can resolve `from` WITHOUT ecrecover for Solana-native (DoTxUnsigned)
-- transactions (which have no signature to recover). The base columns are added
-- by 2026-06-02-000000_tx_origination (from_address by 2026-03-13-000002).
--
-- NOTE: adding columns to a function's RETURNS TABLE changes its return type,
-- which `CREATE OR REPLACE FUNCTION` rejects ("cannot change return type of
-- existing function"). So each function is DROPped then re-CREATEd. Argument
-- signatures are unchanged, so dependent callers re-bind fine. Diesel applies
-- this at deploy.

-- get_transaction(tx_hash): + et.from_address, et.origination
DROP FUNCTION IF EXISTS get_transaction(VARCHAR(66));
CREATE FUNCTION get_transaction(tx_hash_val VARCHAR(66))
    RETURNS TABLE (
        slot_number BIGINT,
        rlp BYTEA,
        tx_result JSONB,
        receipt_params JSONB,
        from_address VARCHAR(42),
        origination VARCHAR(16)
    )
    AS $$
BEGIN
    RETURN QUERY
        SELECT
            etr.slot_number,
            et.rlp,
            etr.tx_result,
            etr.receipt_params,
            et.from_address,
            et.origination
        FROM evm_tx et
            INNER JOIN evm_tx_result etr
                ON et.tx_hash = etr.tx_hash
        WHERE et.tx_hash = tx_hash_val;
END;
$$ LANGUAGE plpgsql;

------------------------------------------------------------------------------------------------------------------------

-- get_block_receipts_data(block_number): + et.from_address, et.origination
DROP FUNCTION IF EXISTS get_block_receipts_data(BIGINT);
CREATE FUNCTION get_block_receipts_data(block_number_value BIGINT)
    RETURNS TABLE (
        tx_hash VARCHAR(66),
        rlp BYTEA,
        tx_result JSONB,
        receipt_params JSONB,
        from_address VARCHAR(42),
        origination VARCHAR(16)
    )
AS $$
BEGIN
    RETURN QUERY
        SELECT
            ebt.tx_hash,
            et.rlp,
            etr.tx_result,
            etr.receipt_params,
            et.from_address,
            et.origination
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

-- get_block_transactions(block_number): + et.from_address, et.origination
DROP FUNCTION IF EXISTS get_block_transactions(BIGINT);
CREATE FUNCTION get_block_transactions(block_number_value BIGINT)
    RETURNS TABLE (
        tx_hash VARCHAR(66),
        rlp BYTEA,
        receipt_params JSONB,
        from_address VARCHAR(42),
        origination VARCHAR(16)
                  )
AS $$
BEGIN
    RETURN QUERY
        SELECT
            ebt.tx_hash,
            et.rlp,
            etr.receipt_params,
            et.from_address,
            et.origination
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
