-- Backfill evm_log from historical evm_tx_result.tx_result JSONB.
-- $1 = slot lower bound (inclusive), $2 = upper bound (exclusive).
--
-- Run in chunks via backfill_evm_log.sh; not a migration, the full range is hundreds
-- of millions of slots. Loaded verbatim by backfill_reproduces_live_ingest_rows_exactly,
-- so the tested statement cannot drift from the operated one.
--
-- WITH ORDINALITY is 1-based, log_ordinal is 0-based. A missing topic position must be
-- NULL, never '', or it would satisfy a non-wildcard filter. The CASE guards rows whose
-- `logs` key is absent or not an array. ON CONFLICT DO NOTHING makes chunks idempotent,
-- so this is resumable and safe to run while ingest is live.
INSERT INTO evm_log (slot_number, tx_hash, log_ordinal, address, topic0, topic1, topic2, topic3)
SELECT
    etr.slot_number,
    etr.tx_hash,
    (l.ord - 1)::int,
    lower(l.value->>'address'),
    lower(l.value->'topics'->>0),
    lower(l.value->'topics'->>1),
    lower(l.value->'topics'->>2),
    lower(l.value->'topics'->>3)
FROM evm_tx_result etr
         CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(etr.tx_result->'logs') = 'array'
                 THEN etr.tx_result->'logs'
             ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS l(value, ord)
WHERE etr.slot_number >= $1
  AND etr.slot_number < $2
ON CONFLICT DO NOTHING;
