-- Old-id compatibility for the sender-bound id of Solana-wallet external-V1 txs
-- (indexer setting `solana_v1_sender_bound_id_slot`, storage setting `solana_v1_old_id_lookup`).
--
-- From the setting's slot on, such a tx is stored under keccak256("RomeSolanaV1TxId" ||
-- signing_hash || wallet pubkey). The old id is the signing hash, keccak256(0x02 || body), which
-- the wallet signed and clients computed and polled; it does not include the sender.
-- `evm_tx_v1_alias(signing_hash, tx_hash)` maps an old id to every tx stored under a bound id for
-- it. It is written only for those txs: no DDL on the hot `evm_tx` table, no scan of it. Nothing
-- reads it unless `solana_v1_old_id_lookup` is on, and a row whose tx has no `evm_tx_result` is
-- ignored, so rows a fork or a cleanup left behind do no harm.
--
-- No table scan, but still a statement of DDL: ask for the lock for a few seconds at
-- most, never queue behind a long query.
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS evm_tx_v1_alias (
    signing_hash VARCHAR(66) NOT NULL,
    tx_hash VARCHAR(66) NOT NULL,
    PRIMARY KEY (signing_hash, tx_hash)
);

-- `get_transaction` plus the old-id fallback in ONE call: the primary-key lookup first, and only
-- when it finds nothing the alias lookup, which answers when the old id maps to exactly one tx
-- that has a result. Same columns as `get_transaction` and `resolved_hash`, the id the row is
-- stored under (the asked id on a primary-key hit).
DROP FUNCTION IF EXISTS get_transaction_v1_alias(VARCHAR(66));
CREATE FUNCTION get_transaction_v1_alias(tx_hash_val VARCHAR(66))
    RETURNS TABLE (
        slot_number BIGINT,
        rlp BYTEA,
        tx_result JSONB,
        receipt_params JSONB,
        from_address VARCHAR(42),
        resolved_hash VARCHAR(66)
    )
AS $$
DECLARE
    alias_hash VARCHAR(66);
    alias_count BIGINT;
BEGIN
    RETURN QUERY
        SELECT
            etr.slot_number,
            et.rlp,
            etr.tx_result,
            etr.receipt_params,
            et.from_address,
            et.tx_hash
        FROM evm_tx et
        INNER JOIN evm_tx_result etr
            ON et.tx_hash = etr.tx_hash
        WHERE et.tx_hash = tx_hash_val;
    IF FOUND THEN
        RETURN;
    END IF;

    SELECT MIN(c.tx_hash), COUNT(*) INTO alias_hash, alias_count
    FROM (
        SELECT DISTINCT a.tx_hash
        FROM evm_tx_v1_alias a
        WHERE a.signing_hash = tx_hash_val
          AND EXISTS (SELECT 1 FROM evm_tx_result r WHERE r.tx_hash = a.tx_hash)
    ) c;
    IF alias_count = 1 THEN
        RETURN QUERY
            SELECT
                etr.slot_number,
                et.rlp,
                etr.tx_result,
                etr.receipt_params,
                et.from_address,
                et.tx_hash
            FROM evm_tx et
            INNER JOIN evm_tx_result etr
                ON et.tx_hash = etr.tx_hash
            WHERE et.tx_hash = alias_hash;
    END IF;
END;
$$ LANGUAGE plpgsql;

-- The Solana signatures of an EVM tx (`evm_tx_sol_tx`), with the same old-id fallback.
DROP FUNCTION IF EXISTS get_sol_sigs_v1_alias(VARCHAR(66));
CREATE FUNCTION get_sol_sigs_v1_alias(tx_hash_val VARCHAR(66))
    RETURNS TABLE (
        sol_signature TEXT,
        slot_number BIGINT
    )
AS $$
DECLARE
    alias_hash VARCHAR(66);
    alias_count BIGINT;
BEGIN
    RETURN QUERY
        SELECT s.sol_signature, s.slot_number
        FROM evm_tx_sol_tx s
        WHERE s.evm_tx_hash = tx_hash_val
        ORDER BY s.slot_number ASC;
    IF FOUND THEN
        RETURN;
    END IF;

    SELECT MIN(c.tx_hash), COUNT(*) INTO alias_hash, alias_count
    FROM (
        SELECT DISTINCT a.tx_hash
        FROM evm_tx_v1_alias a
        WHERE a.signing_hash = tx_hash_val
          AND EXISTS (SELECT 1 FROM evm_tx_result r WHERE r.tx_hash = a.tx_hash)
    ) c;
    IF alias_count = 1 THEN
        RETURN QUERY
            SELECT s.sol_signature, s.slot_number
            FROM evm_tx_sol_tx s
            WHERE s.evm_tx_hash = alias_hash
            ORDER BY s.slot_number ASC;
    END IF;
END;
$$ LANGUAGE plpgsql;
