-- Selectivity index for eth_getLogs: one row per log, carrying only what a filter
-- predicate needs. NOT a copy of the payload — Log objects are still built from
-- evm_tx_result.tx_result, which stays the single source of truth for contents.
--
-- Keyed by slot, not block number, because write_slot_txs must not touch eth_block
-- (the restart cursor is MAX(slot_number) FROM eth_block WHERE params IS NOT NULL),
-- so the block number is not known here. Block ranges resolve to slots at query time.
--
-- No FK to evm_tx_result: it costs a parent probe per log row where logs outnumber
-- txs ~10:1, and an orphan row is inert since the read path joins through
-- evm_tx_result anyway. See bench_evm_log_ingest_overhead.
CREATE TABLE evm_log (
    slot_number BIGINT NOT NULL,
    tx_hash VARCHAR(66) NOT NULL,
    -- 0-based within its tx; + receipt_params.first_log_index = block-level logIndex.
    log_ordinal INTEGER NOT NULL,
    address VARCHAR(42) NOT NULL,
    -- NULL means the log has no topic at this position, which must FAIL a
    -- non-wildcard filter there — so NULL, never ''.
    topic0 VARCHAR(66),
    topic1 VARCHAR(66),
    topic2 VARCHAR(66),
    topic3 VARCHAR(66),
    -- Leading slot_number also serves a slot-range scan, so no separate index on it.
    PRIMARY KEY (slot_number, tx_hash, log_ordinal)
);

-- Equality column first, range column second: eth_getLogs is always "these
-- addresses (or topics), within this slot range".
CREATE INDEX evm_log_address_slot ON evm_log (address, slot_number);
CREATE INDEX evm_log_topic0_slot ON evm_log (topic0, slot_number);
