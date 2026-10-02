-- Expose the canonical stored tx_hash (eth_block_txs.tx_hash) on the pending-tx
-- view, so block production can key receipt finalization on it. For solana_unsigned
-- txs the canonical hash keccak(sol_sig‖idx) differs from keccak(rlp); without this
-- column the producer re-derives keccak(rlp) and never writes receipt_params for
-- those txs. The view already JOINs eth_block_txs (ebt) — this only SELECTs its
-- tx_hash; no new joins, no row-set change.
CREATE OR REPLACE VIEW pending_transactions_with_slot_statuses2 (
    slot_number, slot_status, slot_blockhash, slot_timestamp, slot_block_idx,
    gas_recipient, eth_blockhash, tx_idx, rlp, tx_result, tx_hash
    )
AS SELECT
       pb.slot_number,
       pb.slot_status,
       pb.slot_blockhash,
       pb.slot_timestamp,
       pb.slot_block_idx,
       pb.gas_recipient,
       (pb.params).blockhash,
       ebt.tx_idx,
       et.rlp,
       etr.tx_result,
       ebt.tx_hash
   FROM pending_blocks_with_slot_statuses2 pb
            INNER JOIN eth_block_txs AS ebt ON ebt.slot_number = pb.slot_number AND ebt.slot_block_idx = pb.slot_block_idx
            INNER JOIN evm_tx AS et ON et.tx_hash = ebt.tx_hash
            INNER JOIN evm_tx_result AS etr ON etr.slot_number = ebt.slot_number AND etr.tx_hash = ebt.tx_hash;
