-- The old function is untouched; dropping the new one only disables the
-- get_logs_index_bounds setting's path.
DROP FUNCTION IF EXISTS get_logs_for_block_range_filtered_index_bounds(
    BIGINT, BIGINT, TEXT[], TEXT[], TEXT[], TEXT[], TEXT[], BIGINT
);
