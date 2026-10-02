-- Restore the view to its pre-2026-06-03 definition: drop the tx_hash column
-- that was added to allow block production to key receipt finalization on the
-- canonical hash for solana_unsigned txs.
CREATE OR REPLACE VIEW pending_transactions_with_slot_statuses2 (
    slot_number, slot_status, slot_blockhash, slot_timestamp, slot_block_idx,
    gas_recipient, eth_blockhash, tx_idx, rlp, tx_result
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
       etr.tx_result
   FROM pending_blocks_with_slot_statuses2 pb
            INNER JOIN eth_block_txs AS ebt ON ebt.slot_number = pb.slot_number AND ebt.slot_block_idx = pb.slot_block_idx
            INNER JOIN evm_tx AS et ON et.tx_hash = ebt.tx_hash
            INNER JOIN evm_tx_result AS etr ON etr.slot_number = ebt.slot_number AND etr.tx_hash = ebt.tx_hash;
