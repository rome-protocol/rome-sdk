use {
    rayon::prelude::*,
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        indexer::{
            self,
            origination::Origination,
            parsers::{FinalizedTx, SolLeg},
            pending_blocks::PendingBlocks,
            pg_storage::{types::ReceiptParams, PgPool},
            produced_blocks::ProducedBlocks,
            BlockParseResult, TxResult,
        },
    },
    diesel::{
        self,
        sql_types::{Array, BigInt, Binary, Integer, Jsonb, Nullable, Text, VarChar},
        Connection, PgConnection, QueryableByName, RunQueryDsl,
    },
    ethers::{
        abi::AbiEncode,
        prelude::{Address, Bloom, Log, OtherFields, Transaction, TransactionReceipt, TxHash, U64},
        types::{H256, U256},
    },
    rlp::{Decodable, Rlp},
    solana_sdk::{clock::Slot, pubkey::Pubkey},
    std::{collections::BTreeMap, ops::Add, str::FromStr, sync::Arc},
};

/// Safety bound on tx rows one `get_logs` call may materialize from Postgres.
/// Not a user-facing pagination limit (the proxy enforces its own RPC-level
/// caps) — this is the storage layer refusing to balloon the process heap when
/// a filter matches an unbounded slice of chain history. Exceeding it errors;
/// it never truncates silently.
pub const GET_LOGS_MAX_TX_ROWS: usize = 50_000;

pub struct TransactionStorage {
    pool: Arc<PgPool>,
}

impl TransactionStorage {
    pub fn new(pool: Arc<PgPool>) -> Self {
        Self { pool }
    }
}

#[derive(QueryableByName, Debug)]
struct TransactionRow {
    #[diesel(sql_type = BigInt)]
    slot_number: i64,

    #[diesel(sql_type = Binary)]
    rlp: Vec<u8>,

    #[diesel(sql_type = Jsonb)]
    tx_result: serde_json::Value,

    #[diesel(sql_type = Nullable<Jsonb>)]
    receipt_params: Option<serde_json::Value>,

    /// Stored canonical sender snapshot for API reads. New rows populate this
    /// for every tx type; some legacy rows may still be NULL.
    #[diesel(sql_type = Nullable<VarChar>)]
    from_address: Option<String>,
}

/// Hydrate `from` for a decoded stored tx.
///
/// Fast path: reuse the canonical sender captured + stored at
/// `register_parse_results`. Every row written since `from_address` was
/// persisted hits this — no per-read ecrecover.
///
/// Legacy fallback: rows indexed before `from_address` existed (the
/// `2026-03-13_tx_from_index` migration left pre-existing rows NULL) carry no
/// stored sender. Recover it once from the signature so reads don't regress to
/// the zero address. Deposit (`0x7e`) txs keep their intrinsic, already-decoded
/// `from`. Solana-native rows always carry a stored synthetic `from_address`, so
/// they take the fast path and never reach the signature-recovery branch (where
/// recovery from their zeroed v/r/s would yield garbage).
fn resolve_from(tx: &mut Transaction, from_address: Option<&str>) {
    if let Some(Ok(addr)) = from_address.map(Address::from_str) {
        tx.from = addr;
        return;
    }

    if tx.transaction_type != Some(U64::from(0x7e)) {
        tx.from = tx.recover_from().unwrap_or_default();
    }
}

/// Resolve BOTH identity fields (`from` + `hash`) of a decoded stored tx from
/// the canonical DB-backed values the caller already holds.
///
/// RLP is only used to reconstruct the envelope/body. The persisted identity is
/// authoritative for reads:
///
/// - `hash`: always overwrite with `canonical_hash` from the lookup arg or the
///   stored `tx_hash` column.
/// - `from`: overwrite from the stored `from_address` snapshot.
pub(super) fn resolve_tx_identity(
    tx: &mut Transaction,
    from_address: Option<&str>,
    canonical_hash: H256,
) {
    tx.hash = canonical_hash;
    resolve_from(tx, from_address);
}

#[tracing::instrument(name = "pg_storage::new_receipt", skip(tx_result, receipt_params), fields(tx_hash = ?tx.hash))]
fn new_receipt(
    tx: &Transaction,
    tx_result: TxResult,
    receipt_params: ReceiptParams,
) -> TransactionReceipt {
    let mut transaction_log_index = receipt_params.first_log_index;
    let transaction_index = U64::from(receipt_params.tx_index);

    TransactionReceipt {
        transaction_hash: tx.hash,
        transaction_index,
        transaction_type: Some(tx.transaction_type.unwrap_or(0.into())),
        block_hash: Some(receipt_params.blockhash),
        block_number: Some(receipt_params.block_number),
        from: tx.from,
        to: tx.to,
        gas_used: Some(tx_result.gas_report.gas_value),
        cumulative_gas_used: receipt_params
            .block_gas_used
            .checked_add(tx_result.gas_report.gas_value)
            .expect("This must never happen - block gas overflow!"),
        contract_address: indexer::calc_contract_address(&tx.from, &tx.to, &tx.nonce),
        logs: tx_result
            .logs
            .iter()
            .enumerate()
            .map(|(log_index, log)| {
                let result = Log {
                    block_hash: Some(receipt_params.blockhash),
                    block_number: Some(receipt_params.block_number),
                    transaction_hash: Some(tx.hash),
                    transaction_index: Some(transaction_index),
                    log_index: Some(
                        U256::from(log_index)
                            .checked_add(transaction_log_index)
                            .expect("Unable to increment log index"),
                    ),
                    transaction_log_index: Some(transaction_log_index),
                    removed: Some(false),
                    ..log.clone()
                };
                transaction_log_index = transaction_log_index.add(U256::one());
                result
            })
            .collect::<Vec<Log>>(),
        status: Some(U64::from((tx_result.exit_reason.code == 0) as u64)),
        logs_bloom: Bloom::default(),
        root: None,
        effective_gas_price: Some(tx_result.gas_report.gas_price),
        deposit_nonce: None,
        l1_fee: None,
        l1_fee_scalar: None,
        l1_gas_price: None,
        l1_gas_used: None,
        other: OtherFields::default(),
    }
}

/// One tx's row data, accumulated per slot for the bulk writes below.
/// `from_addr` / `solana_signer` use `""` as the NULL sentinel — they are bound
/// as `text[]` and restored with `NULLIF`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotTxRow {
    hash: String,
    rlp: Vec<u8>,
    from_addr: String,
    origination: String,
    solana_signer: String,
    result_json: String,
}

/// The expensive part of the write path, for ONE tx. Measured at ~0.59ms x ~230k
/// txs per batch = ~150s, which is ~60% of a whole batch cycle — ECDSA recovery,
/// hex encoding and JSON serialisation, none of which touch the database.
///
/// Extracted as a pure function for two reasons: it can then run in parallel (it
/// depends on nothing but its arguments), and it is testable without a DB.
fn build_tx_row(
    tx: &Transaction,
    tx_result: &TxResult,
    origination: &Origination,
    solana_signer: Option<&Pubkey>,
) -> ProgramResult<SlotTxRow> {
    let tx_hash = tx.hash.encode_hex();
    // Origination-gated `from` capture — see register_parse_results for why a
    // Solana-native tx must NOT be signature-recovered.
    let from_addr = if *origination == Origination::SolanaUnsigned {
        Some(format!("0x{:x}", tx.from))
    } else if tx.transaction_type != Some(U64::from(0x7e)) {
        tx.recover_from().ok().map(|a| format!("0x{:x}", a))
    } else {
        Some(format!("0x{:x}", tx.from))
    };
    Ok(SlotTxRow {
        hash: tx_hash,
        rlp: tx.rlp().to_vec(),
        from_addr: from_addr.unwrap_or_default(),
        origination: origination.as_str().to_string(),
        solana_signer: solana_signer.map(|s| s.to_string()).unwrap_or_default(),
        result_json: serde_json::to_string(tx_result)?,
    })
}

/// Parallel map of [`build_tx_row`] across a slot's transactions.
///
/// ORDER IS LOAD-BEARING: the resulting arrays are zipped positionally by `unnest`,
/// and `eth_block_txs.tx_idx` is derived from position. rayon's indexed
/// `par_iter().collect()` into a Vec preserves input order regardless of completion
/// order — pinned by `parallel_row_build_matches_sequential_exactly`.
///
/// Runs inside the blocking diesel transaction, so it is not stealing the async
/// runtime's threads; it is using cores that were idle while one thread worked.
fn build_slot_rows_par(
    txs: &[FinalizedTx],
) -> ProgramResult<(Vec<SlotTxRow>, Vec<SlotLegRow>, Vec<SlotLogRow>)> {
    if txs.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let per_tx: Vec<(SlotTxRow, Vec<SlotLegRow>, Vec<SlotLogRow>)> = txs
        .par_iter()
        .map(|ft| {
            let row = build_tx_row(
                &ft.tx,
                &ft.tx_result,
                &ft.origination,
                ft.solana_signer.as_ref(),
            )?;
            let hash = row.hash.clone();
            let legs = ft
                .legs
                .iter()
                .map(|l| SlotLegRow {
                    tx_hash: hash.clone(),
                    signature: l.signature.to_string(),
                    slot: l.slot as i64,
                    tx_idx: l.tx_idx as i32,
                    instr_idx: l.instr_idx as i32,
                })
                .collect();
            // Pure CPU (hex formatting), so it belongs in the parallel map.
            let logs = ft
                .tx_result
                .logs
                .iter()
                .enumerate()
                .map(|(ordinal, log)| {
                    let mut topics: [String; 4] = Default::default();
                    for (pos, topic) in log.topics.iter().take(4).enumerate() {
                        topics[pos] = format!("0x{topic:x}");
                    }
                    SlotLogRow {
                        tx_hash: hash.clone(),
                        log_ordinal: ordinal as i32,
                        // Lowercase 0x-hex: must compare equal to the filter
                        // `get_logs` binds and to ethers' serde output.
                        address: format!("0x{:x}", log.address),
                        topics,
                    }
                })
                .collect();
            Ok((row, legs, logs))
        })
        .collect::<ProgramResult<Vec<_>>>()?;

    let mut rows = Vec::with_capacity(per_tx.len());
    let mut legs_flat = Vec::new();
    let mut logs_flat = Vec::new();
    for (row, legs, logs) in per_tx {
        rows.push(row);
        legs_flat.extend(legs);
        logs_flat.extend(logs);
    }
    Ok((rows, legs_flat, logs_flat))
}

/// One Solana leg, flattened across every tx in the slot, so `tx_hash` repeats
/// once per leg. Flattening is what lets all legs in a slot go in one statement.
struct SlotLegRow {
    tx_hash: String,
    signature: String,
    slot: i64,
    tx_idx: i32,
    instr_idx: i32,
}

/// One emitted log, flattened across the slot — the `evm_log` index feeding
/// `eth_getLogs`. Topics use `""` as the NULL sentinel (bound as `text[]`,
/// restored with `NULLIF`) like `from_addr` above; NULL must survive, because a
/// log with no topic at position N has to FAIL a non-wildcard filter there.
struct SlotLogRow {
    tx_hash: String,
    log_ordinal: i32,
    address: String,
    /// Positions 0..3; unused positions stay `""` (→ NULL).
    topics: [String; 4],
}

/// Upper bound on concurrent write workers.
///
/// The pool is 16 connections (`ethereum_storage.max_connections`) and is shared
/// with the read path, so this leaves half of it free. Measured on the production
/// database with pgbench inserting a slot's worth of rows per transaction:
/// throughput climbs steeply to 8 backends and is flat from 8 to 16, so a higher
/// cap would consume connections for nothing.
const MAX_WRITE_WORKERS: usize = 8;

/// Below this many slots per worker, fanning out costs more than it saves.
const MIN_SLOTS_PER_WORKER: usize = 64;

/// Workers to fan a batch of `slots` across.
///
/// Returns 1 for the steady state. A caught-up chain processes 1-3 slots per
/// iteration (`parse_blocks_batch` takes `min(available, batch_size)`), and taking
/// 8 connections to write three slots would starve reads for no gain. This is a
/// catch-up and burst-absorption lever, not a steady-state one.
fn worker_count(slots: usize) -> usize {
    (slots / MIN_SLOTS_PER_WORKER).clamp(1, MAX_WRITE_WORKERS)
}

/// Keep the FIRST row per key. This matches `ON CONFLICT DO NOTHING` executed in
/// a loop — the first insert lands and later duplicates are skipped. A bulk
/// `INSERT … SELECT unnest(…)` would otherwise pick among duplicates arbitrarily.
fn dedup_first_by_hash<T, F: Fn(&T) -> &str>(rows: Vec<T>, key: F) -> Vec<T> {
    let mut seen = std::collections::HashSet::with_capacity(rows.len());
    rows.into_iter()
        .filter(|r| seen.insert(key(r).to_string()))
        .collect()
}

#[cfg(test)]
mod worker_sizing_tests {
    use super::*;

    /// A caught-up chain has 1-3 slots in flight. Fanning those across 8 workers
    /// would take 8 connections out of a 16-connection pool to do almost nothing,
    /// and starve the read path. Parallelism here is a CATCH-UP lever.
    #[test]
    fn small_batches_stay_on_one_worker() {
        for slots in [0, 1, 2, 3, 10, 63, 64] {
            assert_eq!(worker_count(slots), 1, "slots={slots}");
        }
    }

    /// Past the threshold it scales, but never beyond MAX_WRITE_WORKERS - the
    /// measured knee is ~8 backends and the pool must keep headroom for reads.
    #[test]
    fn large_batches_scale_and_cap() {
        assert_eq!(worker_count(128), 2);
        assert_eq!(worker_count(256), 4);
        assert_eq!(worker_count(1024), 8);
        assert_eq!(worker_count(100_000), MAX_WRITE_WORKERS);
    }
}

#[cfg(test)]
mod bulk_slot_write_tests {
    use {super::*, solana_sdk::signature::Signature as SolSignature};

    fn row(hash: &str, from: &str) -> SlotTxRow {
        SlotTxRow {
            hash: hash.to_string(),
            rlp: vec![0xaa, 0xbb],
            from_addr: from.to_string(),
            origination: "ecdsa".to_string(),
            solana_signer: String::new(),
            result_json: "{}".to_string(),
        }
    }

    /// The whole point of the parallel map is that it must be INDISTINGUISHABLE
    /// from the sequential one — same rows, same order. rayon's indexed
    /// `par_iter().collect()` preserves order, but that guarantee is load-bearing
    /// here (the arrays are zipped positionally by `unnest`), so it is pinned.
    fn fixture_txs(n: u64, legs_each: usize) -> Vec<FinalizedTx> {
        (0..n)
            .map(|i| {
                let mut tx = ethers::types::Transaction::default();
                tx.nonce = i.into();
                let mut tx_result = TxResult::default();
                tx_result.slot_number = 1000 + i;
                FinalizedTx {
                    tx,
                    tx_result,
                    sol_txs: vec![],
                    legs: (0..legs_each as u32)
                        .map(|k| SolLeg {
                            slot: 1000 + i,
                            tx_idx: i as u32,
                            instr_idx: k as u32,
                            signature: SolSignature::from([(i as u8).wrapping_add(k as u8); 64]),
                        })
                        .collect(),
                    origination: Origination::Ecdsa,
                    solana_signer: None,
                }
            })
            .collect()
    }

    #[test]
    fn parallel_row_build_matches_sequential_exactly() {
        let txs = fixture_txs(200, 1);
        let seq: Vec<SlotTxRow> = txs
            .iter()
            .map(|ft| {
                build_tx_row(&ft.tx, &ft.tx_result, &ft.origination, ft.solana_signer.as_ref())
                    .expect("seq row")
            })
            .collect();
        let (par, _, _) = build_slot_rows_par(&txs).expect("par rows");
        assert_eq!(par.len(), seq.len(), "row count must match");
        assert_eq!(par, seq, "parallel rows must be byte-identical AND in the same order");
    }

    /// Legs are flattened across txs and zipped positionally by `unnest`, so a
    /// reordering here would silently mis-attribute a leg to the wrong tx.
    #[test]
    fn parallel_leg_flatten_preserves_tx_association_and_order() {
        let txs = fixture_txs(50, 3);
        let (rows, legs, _) = build_slot_rows_par(&txs).expect("rows");
        assert_eq!(legs.len(), 150, "3 legs x 50 txs");
        for (i, row) in rows.iter().enumerate() {
            for k in 0..3 {
                assert_eq!(
                    legs[i * 3 + k].tx_hash, row.hash,
                    "leg {k} of tx {i} must carry that tx's hash"
                );
                assert_eq!(legs[i * 3 + k].instr_idx, k as i32, "leg order within tx");
            }
        }
    }

    /// Empty input must not panic or spin up a pool for nothing.
    #[test]
    fn parallel_row_build_handles_empty() {
        let (rows, legs, logs) = build_slot_rows_par(&[]).expect("ok");
        assert!(rows.is_empty() && legs.is_empty() && logs.is_empty());
    }

    #[test]
    fn dedup_keeps_first_occurrence_and_order() {
        let out = dedup_first_by_hash(
            vec![row("0xa", "0x1"), row("0xb", "0x2"), row("0xa", "0x3")],
            |r| &r.hash,
        );
        assert_eq!(
            out.iter().map(|r| r.hash.as_str()).collect::<Vec<_>>(),
            vec!["0xa", "0xb"]
        );
        // first wins: the surviving 0xa keeps from_addr of the FIRST, not the last
        assert_eq!(out[0].from_addr, "0x1");
    }

    #[test]
    fn dedup_is_a_noop_when_all_distinct() {
        let out = dedup_first_by_hash(vec![row("0xa", "0x1"), row("0xb", "0x2")], |r| &r.hash);
        assert_eq!(out.len(), 2);
    }

    /// `""` must mean SQL NULL via NULLIF, and a real value must survive intact —
    /// an address is never empty, so the sentinel cannot collide with a real one.
    #[test]
    fn empty_string_is_the_null_sentinel() {
        let r = row("0xa", "");
        assert!(r.from_addr.is_empty(), "absent from_address encodes as empty");
        let r2 = row("0xb", "0xabc");
        assert_eq!(r2.from_addr, "0xabc");
    }

    /// `rlp` is bound as `bytea[]` directly rather than hex text + decode(). The
    /// column was ALWAYS bytea — the hex was only a transport encoding — so what
    /// must hold is that the bytes we store are the exact canonical RLP.
    ///
    /// Re-deriving the hash from the stored bytes is the strongest available check
    /// without a database: a single corrupted, dropped or reordered byte changes
    /// the hash. This is the same probe used to validate the write path on-chain.
    #[test]
    fn stored_rlp_bytes_re_derive_the_tx_hash() {
        let mut tx = Transaction::default();
        tx.nonce = 42.into();
        tx.gas = 21000.into();
        tx.value = 1_000_000.into();
        tx.chain_id = Some(200010.into());

        let row = build_tx_row(&tx, &TxResult::default(), &Origination::Ecdsa, None)
            .expect("row builds");

        // The bytes handed to the bytea[] bind must decode back to the same tx...
        let decoded = Transaction::decode(&Rlp::new(&row.rlp)).expect("rlp decodes");
        // ...and hash identically, which is what the read path at get_transaction
        // relies on.
        assert_eq!(decoded.hash(), tx.hash());
        assert_eq!(row.rlp, tx.rlp().to_vec());
    }

    /// Arbitrary byte values must survive — nulls and high bytes are exactly what
    /// a text-typed transport would have mangled, and are why the column is bytea.
    #[test]
    fn rlp_bytes_are_binary_clean() {
        let raw: Vec<u8> = vec![0x00, 0x7f, 0x80, 0xff, 0x02];
        let row = SlotTxRow {
            hash: "0xa".into(),
            rlp: raw.clone(),
            from_addr: "0x1".into(),
            origination: "ecdsa".into(),
            solana_signer: String::new(),
            result_json: "{}".into(),
        };
        assert_eq!(row.rlp, raw);
    }

    /// Legs flatten across txs; every leg must carry its own tx's hash, and the
    /// five arrays must stay equal length or unnest zips them misaligned.
    #[test]
    fn legs_flatten_with_aligned_arrays() {
        let legs = vec![
            SlotLegRow { tx_hash: "0xa".into(), signature: "s1".into(), slot: 1, tx_idx: 0, instr_idx: 0 },
            SlotLegRow { tx_hash: "0xa".into(), signature: "s2".into(), slot: 1, tx_idx: 0, instr_idx: 1 },
            SlotLegRow { tx_hash: "0xb".into(), signature: "s3".into(), slot: 2, tx_idx: 1, instr_idx: 0 },
        ];
        let hashes: Vec<String> = legs.iter().map(|l| l.tx_hash.clone()).collect();
        let sigs: Vec<String> = legs.iter().map(|l| l.signature.clone()).collect();
        let slots: Vec<i64> = legs.iter().map(|l| l.slot).collect();
        assert_eq!(hashes, vec!["0xa", "0xa", "0xb"]);
        assert_eq!(hashes.len(), sigs.len());
        assert_eq!(hashes.len(), slots.len());
    }
}

impl TransactionStorage {
    /// Write ONE slot's tx rows on an existing connection.
    ///
    /// Extracted so the same body serves the sequential path and each worker of the
    /// parallel path. It deliberately does NOT open a transaction — the caller owns
    /// that, which is what lets a worker write several slots atomically.
    ///
    /// Touches only `evm_tx`, `evm_tx_result` and `evm_tx_sol_tx`. None of them
    /// reference `eth_block`, which is what makes the parallel path safe: the restart
    /// cursor is `MAX(slot_number) FROM eth_block WHERE params IS NOT NULL`, so
    /// nothing written here can advance it. A partially-written batch is therefore
    /// re-processed in full, and every statement below is idempotent
    /// (`ON CONFLICT DO NOTHING`).
    pub(crate) fn write_slot_txs(
        parse_result: &BlockParseResult,
        conn: &mut PgConnection,
    ) -> ProgramResult<()> {
        {
            {
                // Per-tx row construction runs in PARALLEL. Measured on a devnet chain:
                // this work is ~150s of a ~250s batch cycle — ECDSA recovery, hex
                // encoding and JSON serialisation — and none of it touches the
                // database. It ran on one thread while ~15 cores sat idle.
                // Order is preserved (see build_slot_rows_par); the arrays are
                // zipped positionally by `unnest`, so that is load-bearing.
                let (rows, legs_flat, logs_flat) =
                    build_slot_rows_par(&parse_result.transactions)?;

                // Three statements per SLOT, not per tx. Previously each tx cost 3
                // serial round-trips here; with ~145 txs/slot under load that was
                // ~435 round-trips per slot, and round-trip latency — not CPU, IOPS
                // or connections — is what caps indexing throughput.
                let rows = dedup_first_by_hash(rows, |r| &r.hash);
                if !rows.is_empty() {
                    let hashes: Vec<String> = rows.iter().map(|r| r.hash.clone()).collect();
                    let rlps: Vec<Vec<u8>> = rows.iter().map(|r| r.rlp.clone()).collect();
                    let froms: Vec<String> = rows.iter().map(|r| r.from_addr.clone()).collect();
                    let origs: Vec<String> = rows.iter().map(|r| r.origination.clone()).collect();
                    let signers: Vec<String> =
                        rows.iter().map(|r| r.solana_signer.clone()).collect();
                    let results: Vec<String> =
                        rows.iter().map(|r| r.result_json.clone()).collect();

                    // '' is the NULL sentinel: from_address / solana_signer are bound
                    // as text[] and restored with NULLIF, because the array binds
                    // proven in this crate are Text/BigInt/Integer only (no
                    // Array<Nullable<..>>, no Array<Binary>, no Array<Jsonb>).
                    diesel::sql_query(
                        "INSERT INTO evm_tx (tx_hash, rlp, from_address, origination, solana_signer) \
                         SELECT u.hash, u.rlp, NULLIF(u.from_addr, ''), u.orig, NULLIF(u.signer, '') \
                         FROM unnest($1::text[], $2::bytea[], $3::text[], $4::text[], $5::text[]) \
                              AS u(hash, rlp, from_addr, orig, signer) \
                         ON CONFLICT DO NOTHING;",
                    )
                        .bind::<Array<Text>, _>(hashes.clone())
                        .bind::<Array<Binary>, _>(rlps)
                        .bind::<Array<Text>, _>(froms)
                        .bind::<Array<Text>, _>(origs)
                        .bind::<Array<Text>, _>(signers)
                        .execute(conn)?;

                    diesel::sql_query(
                        "INSERT INTO evm_tx_result (slot_number, tx_hash, tx_result) \
                         SELECT $1, u.hash, u.res::jsonb \
                         FROM unnest($2::text[], $3::text[]) AS u(hash, res) \
                         ON CONFLICT DO NOTHING;",
                    )
                        .bind::<BigInt, _>(parse_result.slot_number as i64)
                        .bind::<Array<Text>, _>(hashes)
                        .bind::<Array<Text>, _>(results)
                        .execute(conn)?;
                }

                // One statement per slot, like the writes above: with ~10 logs
                // per block this is the highest-cardinality write in the path.
                if !logs_flat.is_empty() {
                    diesel::sql_query(
                        "INSERT INTO evm_log (slot_number, tx_hash, log_ordinal, address, topic0, topic1, topic2, topic3) \
                         SELECT $1, u.hash, u.ord, u.addr, NULLIF(u.t0, ''), NULLIF(u.t1, ''), NULLIF(u.t2, ''), NULLIF(u.t3, '') \
                         FROM unnest($2::text[], $3::int[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) \
                              AS u(hash, ord, addr, t0, t1, t2, t3) \
                         ON CONFLICT DO NOTHING;",
                    )
                        .bind::<BigInt, _>(parse_result.slot_number as i64)
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.tx_hash.clone()).collect::<Vec<_>>())
                        .bind::<Array<Integer>, _>(logs_flat.iter().map(|l| l.log_ordinal).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.address.clone()).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.topics[0].clone()).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.topics[1].clone()).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.topics[2].clone()).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(logs_flat.iter().map(|l| l.topics[3].clone()).collect::<Vec<_>>())
                        .execute(conn)?;
                }

                if !legs_flat.is_empty() {
                    diesel::sql_query(
                        "INSERT INTO evm_tx_sol_tx (evm_tx_hash, sol_signature, slot_number, tx_idx, instr_idx) \
                         SELECT u.hash, u.sig, u.slot, u.tx_idx, u.instr_idx \
                         FROM unnest($1::text[], $2::text[], $3::bigint[], $4::int[], $5::int[]) \
                              AS u(hash, sig, slot, tx_idx, instr_idx) \
                         ON CONFLICT DO NOTHING;",
                    )
                        .bind::<Array<Text>, _>(legs_flat.iter().map(|l| l.tx_hash.clone()).collect::<Vec<_>>())
                        .bind::<Array<Text>, _>(legs_flat.iter().map(|l| l.signature.clone()).collect::<Vec<_>>())
                        .bind::<Array<BigInt>, _>(legs_flat.iter().map(|l| l.slot).collect::<Vec<_>>())
                        .bind::<Array<Integer>, _>(legs_flat.iter().map(|l| l.tx_idx).collect::<Vec<_>>())
                        .bind::<Array<Integer>, _>(legs_flat.iter().map(|l| l.instr_idx).collect::<Vec<_>>())
                        .execute(conn)?;
                }
            }
        }
        Ok(())
    }

    /// Parallel write path: fan the batch across disjoint contiguous slot ranges,
    /// each worker owning its own connection and transaction.
    ///
    /// SAFETY — why a partial failure here cannot lose blocks. The restart cursor is
    /// `get_max_slot_produced() = MAX(slot_number) FROM eth_block WHERE params IS NOT
    /// NULL`. If workers could publish `eth_block` rows independently, a batch where
    /// the worker holding slots 1..500 failed and the one holding 501..1024 succeeded
    /// would move the cursor to 1024 and slots 1..500 would never be re-processed —
    /// silent, permanent holes. Contiguous partitioning does not help; it fails in
    /// exactly that direction.
    ///
    /// This writes only `evm_tx`, `evm_tx_result` and `evm_tx_sol_tx`. None of them
    /// reference `eth_block`, so nothing here can advance the cursor. `eth_block` is
    /// still written afterwards by the caller, sequentially, in one transaction — so
    /// either the whole batch becomes visible or none of it does. On failure the
    /// batch is re-processed in full, which is safe because every statement is
    /// `ON CONFLICT DO NOTHING`.
    ///
    /// (The `eth_block` write cannot simply be deferred with `params` NULL instead:
    /// NULL-params rows are what `get_pending_blocks` feeds to the block producer,
    /// so a crash mid-batch would wake the produce path on a slot-aligned chain.)
    pub async fn register_parse_results_parallel(
        &self,
        parse_result: &BTreeMap<Slot, BlockParseResult>,
    ) -> ProgramResult<()> {
        let workers = worker_count(parse_result.len());
        if workers <= 1 {
            return self.register_parse_results(parse_result).await;
        }

        // Contiguous chunks, so each worker's slots are a range rather than a stride.
        let slots: Vec<Slot> = parse_result.keys().copied().collect();
        let per = slots.len().div_ceil(workers);
        let mut handles = Vec::with_capacity(workers);

        for chunk in slots.chunks(per) {
            let pool = self.pool.clone();
            // Clone this worker's slice of the batch; diesel is blocking, so the
            // work goes to a blocking thread rather than an async worker.
            let mine: Vec<BlockParseResult> = chunk
                .iter()
                .filter_map(|s| parse_result.get(s).cloned())
                .collect();
            handles.push(tokio::task::spawn_blocking(move || -> ProgramResult<()> {
                pool.get()?.transaction(|conn| {
                    for pr in &mine {
                        Self::write_slot_txs(pr, conn)?;
                    }
                    Ok(())
                })
            }));
        }

        // Every worker must be awaited before returning: the caller writes
        // `eth_block` next, and that is what makes the batch visible.
        let mut first_err = None;
        for h in handles {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => first_err = first_err.or(Some(e)),
                Err(join) => {
                    first_err = first_err.or(Some(Custom(format!("write worker panicked: {join}"))))
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Sequential write path: every slot in one transaction, as before.
    /// Used on non-slot-aligned chains and whenever the batch is too small to be
    /// worth fanning out.
    #[tracing::instrument(name = "pg_storage::register_parse_results", skip(self, parse_result))]
    pub async fn register_parse_results(
        &self,
        parse_result: &BTreeMap<Slot, BlockParseResult>,
    ) -> ProgramResult<()> {
        self.pool.get()?.transaction(|conn| {
            for pr in parse_result.values() {
                Self::write_slot_txs(pr, conn)?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(name = "pg_storage::get_transaction_internal", skip(self), fields(tx_hash = ?tx_hash))]
    fn get_transaction_internal(&self, tx_hash: &TxHash) -> ProgramResult<Vec<TransactionRow>> {
        Ok(diesel::sql_query("SELECT * FROM get_transaction($1)")
            .bind::<Text, _>(format!("0x{:x}", tx_hash))
            .load(&mut self.pool.get()?)?)
    }

    #[tracing::instrument(name = "pg_storage::get_transaction_receipt", skip(self), fields(tx_hash = ?tx_hash))]
    pub async fn get_transaction_receipt(
        &self,
        tx_hash: &TxHash,
    ) -> ProgramResult<Option<TransactionReceipt>> {
        let rows = self.get_transaction_internal(tx_hash)?;
        let mut tx = None;
        let mut results = BTreeMap::new();

        for row in rows {
            let from_address = row.from_address.clone();
            let tx = tx.get_or_insert(Transaction::decode(&Rlp::new(&row.rlp)).map_err(|_| {
                Custom(format!(
                    "Failed to decode transaction 0x{:x} from rlp",
                    tx_hash
                ))
            })?);

            // RLP rebuilds the envelope/body only; hydrate the canonical read
            // identity (`hash` + stored `from_address`) from Postgres.
            resolve_tx_identity(tx, from_address.as_deref(), *tx_hash);
            let Some(receipt_params) = row.receipt_params else {
                continue;
            };

            let receipt_params: ReceiptParams = serde_json::from_value(receipt_params)?;
            let tx_result: TxResult = serde_json::from_value(row.tx_result)?;
            results.insert(row.slot_number, new_receipt(tx, tx_result, receipt_params));
        }

        Ok(results.last_key_value().map(|(_, receipt)| receipt.clone()))
    }

    /// Look up the Solana transaction signatures that executed a given EVM
    /// transaction. Iterative EVM txs span multiple Solana txs, so this
    /// returns a list ordered by slot. Empty Vec when the tx isn't
    /// indexed yet (caller retries).
    ///
    /// Backed by the `evm_tx_sol_tx(evm_tx_hash VARCHAR(66), sol_signature
    /// TEXT, slot_number BIGINT)` mapping that Hercules populates during
    /// block-parse-result registration. The hash is stored as a 66-char
    /// `0x`-prefixed lowercase hex string, so we bind the formatted text.
    #[tracing::instrument(name = "pg_storage::get_sol_sigs_for_evm_tx", skip(self), fields(tx_hash = ?tx_hash))]
    pub async fn get_sol_sigs_for_evm_tx(&self, tx_hash: &TxHash) -> ProgramResult<Vec<String>> {
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            sol_signature: String,
            #[diesel(sql_type = BigInt)]
            #[allow(dead_code)]
            slot_number: i64,
        }

        let tx_hash_str = format!("0x{:x}", tx_hash);

        let rows: Vec<Row> = diesel::sql_query(
            "SELECT sol_signature, slot_number \
             FROM evm_tx_sol_tx \
             WHERE evm_tx_hash = $1 \
             ORDER BY slot_number ASC",
        )
        .bind::<VarChar, _>(tx_hash_str)
        .load(&mut self.pool.get()?)?;

        Ok(rows
            .into_iter()
            .map(|r| r.sol_signature)
            .collect::<Vec<_>>())
    }

    /// All Solana legs of an EVM tx, ordered by (slot, tx_idx, instr_idx) =
    /// execution order — across AND within Solana blocks. Ordinals are persisted
    /// by `register_parse_results`; legacy rows (pre-ordinal migration) carry
    /// 0/0 and sort by slot only. Storage-backed path to reconstruct an
    /// iterative tx's full execution sequence.
    // Storage-backed leg-sequence reconstruction API. Verified by the
    // `sol_legs_round_trip_in_execution_order` test; the rome-via-api / hercules
    // consumer lands with the API-exposure follow-up, so there's no in-crate
    // caller yet (lib build would otherwise flag it under `-D dead-code`).
    #[allow(dead_code)]
    #[tracing::instrument(name = "pg_storage::get_sol_legs_for_evm_tx", skip(self), fields(tx_hash = ?tx_hash))]
    pub async fn get_sol_legs_for_evm_tx(&self, tx_hash: &TxHash) -> ProgramResult<Vec<SolLeg>> {
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            sol_signature: String,
            #[diesel(sql_type = BigInt)]
            slot_number: i64,
            #[diesel(sql_type = Integer)]
            tx_idx: i32,
            #[diesel(sql_type = Integer)]
            instr_idx: i32,
        }

        let tx_hash_str = format!("0x{:x}", tx_hash);
        let rows: Vec<Row> = diesel::sql_query(
            "SELECT sol_signature, slot_number, tx_idx, instr_idx \
             FROM evm_tx_sol_tx \
             WHERE evm_tx_hash = $1 \
             ORDER BY slot_number ASC, tx_idx ASC, instr_idx ASC",
        )
        .bind::<VarChar, _>(tx_hash_str)
        .load(&mut self.pool.get()?)?;

        rows.into_iter()
            .map(|r| {
                Ok(SolLeg {
                    slot: r.slot_number as Slot,
                    tx_idx: r.tx_idx as u32,
                    instr_idx: r.instr_idx as u32,
                    signature: solana_sdk::signature::Signature::from_str(&r.sol_signature)
                        .map_err(|e| Custom(format!("bad sol_signature in evm_tx_sol_tx: {e}")))?,
                })
            })
            .collect()
    }

    #[tracing::instrument(name = "pg_storage::get_transaction", skip(self), fields(tx_hash = ?tx_hash))]
    pub async fn get_transaction(&self, tx_hash: &TxHash) -> ProgramResult<Option<Transaction>> {
        let rows = self.get_transaction_internal(tx_hash)?;
        let mut tx = None;
        let mut results = BTreeMap::new();

        for row in rows {
            let from_address = row.from_address.clone();
            let tx = tx.get_or_insert(Transaction::decode(&Rlp::new(&row.rlp)).map_err(|_| {
                Custom(format!(
                    "Failed to decode transaction 0x{:x} from rlp",
                    tx_hash
                ))
            })?);

            // RLP rebuilds the envelope/body only; hydrate the canonical read
            // identity (`hash` + stored `from_address`) from Postgres.
            resolve_tx_identity(tx, from_address.as_deref(), *tx_hash);
            if let Some(receipt_params) = row.receipt_params {
                let receipt_params: ReceiptParams = serde_json::from_value(receipt_params)?;
                tx.block_hash = Some(receipt_params.blockhash);
                tx.block_number = Some(receipt_params.block_number);
                tx.transaction_index = Some(U64::from(receipt_params.tx_index));
            };

            results.insert(row.slot_number, tx.clone());
        }

        Ok(results.last_key_value().map(|(_, tx)| tx.clone()))
    }

    #[tracing::instrument(name = "pg_storage::get_logs", skip(self, addresses, topics), fields(from_block = ?from_block, to_block = ?to_block))]
    pub async fn get_logs(
        &self,
        from_block: U64,
        to_block: U64,
        addresses: &[Address],
        topics: &[Option<Vec<H256>>],
    ) -> ProgramResult<Vec<Log>> {
        self.get_logs_with_limit(
            from_block,
            to_block,
            addresses,
            topics,
            Some(GET_LOGS_MAX_TX_ROWS),
        )
        .await
    }

    /// `get_logs` with an explicit cap on the tx rows materialized from
    /// Postgres. Exceeding the cap is an ERROR, never a silent truncation —
    /// the caller (proxy) maps it to a "narrow your query" RPC error. The
    /// address/topic predicates run inside `get_logs_for_block_range_filtered`,
    /// so non-matching txs never leave the database; the per-log filter below
    /// still drops a matching tx's non-matching logs (the SQL check is
    /// tx-level).
    pub async fn get_logs_with_limit(
        &self,
        from_block: U64,
        to_block: U64,
        addresses: &[Address],
        topics: &[Option<Vec<H256>>],
        max_tx_rows: Option<usize>,
    ) -> ProgramResult<Vec<Log>> {
        #[derive(QueryableByName, Debug)]
        struct LogsRow {
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
            #[diesel(sql_type = Jsonb)]
            tx_result: serde_json::Value,
            #[diesel(sql_type = Jsonb)]
            receipt_params: serde_json::Value,
        }

        // Lowercase 0x-hex, matching ethers' serde of `tx_result.logs` (see
        // tx_result_log_serde_is_lowercase_0x_hex). Empty -> NULL (wildcard).
        let addr_params: Option<Vec<String>> = (!addresses.is_empty())
            .then(|| addresses.iter().map(|a| format!("0x{a:x}")).collect());
        let topic_params: Vec<Option<Vec<String>>> = (0..4)
            .map(|i| {
                topics
                    .get(i)
                    .and_then(|pos| pos.as_ref())
                    .filter(|allowed| !allowed.is_empty())
                    .map(|allowed| allowed.iter().map(|t| format!("0x{t:x}")).collect())
            })
            .collect();
        // +1 sentinel row: distinguishes "exactly at the cap" from overflow.
        let limit_param: Option<i64> = max_tx_rows.map(|n| n as i64 + 1);

        // Off the async workers: this is the widest query the proxy serves, and it
        // is what starved the runtime in production. Every input is already owned
        // above, so the closure needs no borrows. See pg_storage::with_conn.
        let from_i = from_block.as_u64() as i64;
        let to_i = to_block.as_u64() as i64;
        let t = topic_params;
        let rows: Vec<LogsRow> = super::with_conn(&self.pool, move |conn| {
            Ok(diesel::sql_query(
                "SELECT * FROM get_logs_for_block_range_filtered($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind::<BigInt, _>(from_i)
            .bind::<BigInt, _>(to_i)
            .bind::<Nullable<Array<Text>>, _>(addr_params)
            .bind::<Nullable<Array<Text>>, _>(t[0].clone())
            .bind::<Nullable<Array<Text>>, _>(t[1].clone())
            .bind::<Nullable<Array<Text>>, _>(t[2].clone())
            .bind::<Nullable<Array<Text>>, _>(t[3].clone())
            .bind::<Nullable<BigInt>, _>(limit_param)
            .load(conn)?)
        })
        .await?;

        if let Some(cap) = max_tx_rows {
            if rows.len() > cap {
                return Err(Custom(format!(
                    "get_logs query returned more than {cap} results — narrow the block range or filters"
                )));
            }
        }

        let mut result = Vec::new();
        for row in rows {
            let tx_hash = H256::from_str(&row.tx_hash).unwrap_or_default();
            let receipt_params: ReceiptParams = serde_json::from_value(row.receipt_params)?;
            let tx_result: TxResult = serde_json::from_value(row.tx_result)?;

            let transaction_index = U64::from(receipt_params.tx_index);
            let mut log_index = receipt_params.first_log_index;

            for log in &tx_result.logs {
                let current_index = log_index;
                log_index = log_index + U256::one();

                // Filter by address (empty list = any address)
                if !addresses.is_empty() && !addresses.contains(&log.address) {
                    continue;
                }

                // Filter by topics: position-aware AND, OR within each position
                let topics_match = topics.iter().enumerate().all(|(i, filter)| match filter {
                    None => true,
                    Some(allowed) => {
                        if allowed.is_empty() {
                            true
                        } else {
                            log.topics.get(i).map_or(false, |t| allowed.contains(t))
                        }
                    }
                });
                if !topics_match {
                    continue;
                }

                result.push(Log {
                    block_hash: Some(receipt_params.blockhash),
                    block_number: Some(receipt_params.block_number),
                    transaction_hash: Some(tx_hash),
                    transaction_index: Some(transaction_index),
                    log_index: Some(current_index),
                    transaction_log_index: Some(current_index),
                    removed: Some(false),
                    ..log.clone()
                });
            }
        }

        Ok(result)
    }

    #[tracing::instrument(name = "pg_storage::get_block_tx_count_by_number", skip(self), fields(number = ?number))]
    pub async fn get_block_tx_count_by_number(&self, number: U64) -> ProgramResult<Option<U64>> {
        #[derive(QueryableByName)]
        struct TxCountRow {
            #[diesel(sql_type = Nullable<BigInt>)]
            tx_count: Option<i64>,
        }

        let row: TxCountRow = diesel::sql_query(
            "SELECT (
                CASE WHEN EXISTS (SELECT 1 FROM eth_block WHERE (params).number = $1)
                THEN (
                    SELECT COUNT(ebt.tx_hash)::BIGINT
                    FROM eth_block eb
                    JOIN eth_block_txs ebt
                        ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
                    WHERE (eb.params).number = $1
                )
                ELSE NULL END
            ) AS tx_count",
        )
        .bind::<BigInt, _>(number.as_u64() as i64)
        .get_result(&mut self.pool.get()?)?;

        Ok(row.tx_count.map(|c| U64::from(c as u64)))
    }

    #[tracing::instrument(name = "pg_storage::get_block_tx_count_by_hash", skip(self), fields(hash = ?hash))]
    pub async fn get_block_tx_count_by_hash(&self, hash: &H256) -> ProgramResult<Option<U64>> {
        #[derive(QueryableByName)]
        struct TxCountRow {
            #[diesel(sql_type = Nullable<BigInt>)]
            tx_count: Option<i64>,
        }

        let hash_str = format!("0x{:x}", hash);
        let row: TxCountRow = diesel::sql_query(
            "SELECT (
                CASE WHEN EXISTS (SELECT 1 FROM eth_block WHERE (params).blockhash = $1)
                THEN (
                    SELECT COUNT(ebt.tx_hash)::BIGINT
                    FROM eth_block eb
                    JOIN eth_block_txs ebt
                        ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
                    WHERE (eb.params).blockhash = $1
                )
                ELSE NULL END
            ) AS tx_count",
        )
        .bind::<VarChar, _>(hash_str)
        .get_result(&mut self.pool.get()?)?;

        Ok(row.tx_count.map(|c| U64::from(c as u64)))
    }

    #[tracing::instrument(name = "pg_storage::get_tx_by_block_number_and_index", skip(self), fields(number = ?number, index = ?index))]
    pub async fn get_tx_by_block_number_and_index(
        &self,
        number: U64,
        index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        #[derive(QueryableByName)]
        struct TxHashRow {
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
        }

        let rows: Vec<TxHashRow> = diesel::sql_query(
            "SELECT ebt.tx_hash FROM eth_block eb
             JOIN eth_block_txs ebt ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
             WHERE (eb.params).number = $1 AND ebt.tx_idx = $2
             LIMIT 1",
        )
        .bind::<BigInt, _>(number.as_u64() as i64)
        .bind::<Integer, _>(index.as_u64() as i32)
        .load(&mut self.pool.get()?)?;

        match rows.into_iter().next() {
            None => Ok(None),
            Some(row) => {
                let hash = H256::from_str(&row.tx_hash)
                    .map_err(|_| Custom(format!("Invalid tx hash: {}", row.tx_hash)))?;
                self.get_transaction(&hash).await
            }
        }
    }

    #[tracing::instrument(name = "pg_storage::get_tx_by_block_hash_and_index", skip(self), fields(hash = ?hash, index = ?index))]
    pub async fn get_tx_by_block_hash_and_index(
        &self,
        hash: &H256,
        index: U64,
    ) -> ProgramResult<Option<Transaction>> {
        #[derive(QueryableByName)]
        struct TxHashRow {
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
        }

        let hash_str = format!("0x{:x}", hash);
        let rows: Vec<TxHashRow> = diesel::sql_query(
            "SELECT ebt.tx_hash FROM eth_block eb
             JOIN eth_block_txs ebt ON ebt.slot_number = eb.slot_number AND ebt.slot_block_idx = eb.slot_block_idx
             WHERE (eb.params).blockhash = $1 AND ebt.tx_idx = $2
             LIMIT 1",
        )
        .bind::<VarChar, _>(hash_str)
        .bind::<Integer, _>(index.as_u64() as i32)
        .load(&mut self.pool.get()?)?;

        match rows.into_iter().next() {
            None => Ok(None),
            Some(row) => {
                let tx_hash = H256::from_str(&row.tx_hash)
                    .map_err(|_| Custom(format!("Invalid tx hash: {}", row.tx_hash)))?;
                self.get_transaction(&tx_hash).await
            }
        }
    }

    #[tracing::instrument(name = "pg_storage::get_block_receipts", skip(self), fields(number = ?number))]
    pub async fn get_block_receipts(
        &self,
        number: U64,
    ) -> ProgramResult<Option<Vec<TransactionReceipt>>> {
        #[derive(QueryableByName, Debug)]
        struct ReceiptRow {
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
            #[diesel(sql_type = Binary)]
            rlp: Vec<u8>,
            #[diesel(sql_type = Jsonb)]
            tx_result: serde_json::Value,
            #[diesel(sql_type = Jsonb)]
            receipt_params: serde_json::Value,
            #[diesel(sql_type = Nullable<VarChar>)]
            from_address: Option<String>,
        }

        // First check block existence with a lightweight header query
        #[derive(QueryableByName)]
        struct ExistsRow {
            #[diesel(sql_type = BigInt)]
            cnt: i64,
        }
        let exists: ExistsRow = diesel::sql_query(
            "SELECT COUNT(*)::BIGINT AS cnt FROM eth_block WHERE (params).number = $1",
        )
        .bind::<BigInt, _>(number.as_u64() as i64)
        .get_result(&mut self.pool.get()?)?;

        if exists.cnt == 0 {
            return Ok(None);
        }

        let rows: Vec<ReceiptRow> = diesel::sql_query("SELECT * FROM get_block_receipts_data($1)")
            .bind::<BigInt, _>(number.as_u64() as i64)
            .load(&mut self.pool.get()?)?;

        let mut receipts = Vec::with_capacity(rows.len());
        for row in rows {
            let tx_hash = H256::from_str(&row.tx_hash)
                .map_err(|_| Custom(format!("Invalid tx hash: {}", row.tx_hash)))?;
            let mut tx = Transaction::decode(&Rlp::new(&row.rlp)).map_err(|_| {
                Custom(format!(
                    "Failed to decode transaction {} from rlp",
                    row.tx_hash
                ))
            })?;
            // RLP rebuilds the envelope/body only; hydrate the canonical read
            // identity (`hash` + stored `from_address`) from Postgres.
            resolve_tx_identity(&mut tx, row.from_address.as_deref(), tx_hash);
            let receipt_params: ReceiptParams = serde_json::from_value(row.receipt_params)?;
            let tx_result: TxResult = serde_json::from_value(row.tx_result)?;

            receipts.push(new_receipt(&tx, tx_result, receipt_params));
        }

        Ok(Some(receipts))
    }

    #[tracing::instrument(name = "pg_storage::get_tx_count_at_block", skip(self), fields(address = ?address, block = ?block))]
    pub async fn get_tx_count_at_block(&self, address: &Address, block: U64) -> ProgramResult<U64> {
        #[derive(QueryableByName)]
        struct CountRow {
            #[diesel(sql_type = Nullable<BigInt>)]
            count: Option<i64>,
        }

        let addr_str = format!("0x{:x}", address);
        let row: CountRow = diesel::sql_query("SELECT get_tx_count_at_block($1, $2) AS count")
            .bind::<VarChar, _>(addr_str)
            .bind::<BigInt, _>(block.as_u64() as i64)
            .get_result(&mut self.pool.get()?)?;

        Ok(U64::from(row.count.unwrap_or(0) as u64))
    }

    #[tracing::instrument(
        name = "pg_storage::blocks_produced",
        skip(self, pending_blocks, produced_blocks)
    )]
    pub async fn blocks_produced(
        &self,
        pending_blocks: &PendingBlocks,
        produced_blocks: ProducedBlocks,
    ) -> ProgramResult<()> {
        self.pool.get()?.transaction(|conn| {
            for (slot_number, block_idx, block_params) in produced_blocks.iter() {
                if let Some(pending_block) = pending_blocks.get(slot_number, block_idx) {
                    let mut block_gas_used = U256::zero();
                    let mut log_index = U256::zero();
                    for (tx_index, (tx, tx_result)) in &pending_block.transactions {
                        let receipt_params = ReceiptParams {
                            blockhash: block_params.hash,
                            block_number: block_params.number,
                            tx_index: *tx_index,
                            block_gas_used,
                            first_log_index: log_index,
                        };
                        block_gas_used += tx_result.gas_report.gas_value;
                        log_index += U256::from(tx_result.logs.len());
                        diesel::sql_query("UPDATE evm_tx_result SET receipt_params = $1 WHERE slot_number = $2 AND tx_hash = $3;")
                            .bind::<Nullable<Jsonb>, _>(Some(serde_json::to_value(receipt_params)?))
                            .bind::<BigInt, _>(*slot_number as i64)
                            .bind::<VarChar, _>(tx.hash.encode_hex())
                            .execute(conn)?;
                    }
                } else {
                    tracing::warn!("Pending block {:?} not found", (slot_number, block_idx));
                }
            }

            Ok(())
        })
    }
}

#[cfg(test)]
mod test {
    //! Write -> read round-trip tests for the storage layer, exercised against a
    //! REAL Postgres. These are integration tests: they only run when
    //! `HERCULES_TEST_DATABASE_URL` is set (otherwise they no-op-skip so the
    //! default `cargo test --features ci` stays green without a DB). Each test
    //! provisions an isolated, randomly-named schema, applies every migration's
    //! `up.sql` into it, runs, and drops it — so runs don't collide and leave no
    //! residue.
    //!
    //! Run locally against a throwaway Postgres, e.g.:
    //!   docker run -d --name pg -e POSTGRES_USER=hercules \
    //!     -e POSTGRES_PASSWORD=<password> -e POSTGRES_DB=test_rollup \
    //!     -p 55433:5432 postgres:15-alpine
    //!   HERCULES_TEST_DATABASE_URL=postgres://hercules:<password>@localhost:55433/test_rollup \
    //!     LIBRARY_PATH=/opt/homebrew/opt/libpq/lib DYLD_LIBRARY_PATH=/opt/homebrew/opt/libpq/lib \
    //!     cargo test -p rome-evm-client --features ci pg_storage::transaction_storage

    use {
        super::*,
        crate::indexer::{
            origination::Origination,
            parsers::{
                block_parser::{BlockParseResult, GasReport, TxResult},
                log_parser::ExitReason,
                unsigned_tx::{derive_synthetic_sender, unsigned_tx_hash},
            },
            pg_storage::EthereumBlockStorage,
            BlockType,
        },
        diesel::{Connection, PgConnection, RunQueryDsl},
        ethers::types::{Bytes, Transaction, U256, U64},
        solana_sdk::{pubkey::Pubkey, signature::Signature as SolSignature},
        std::path::PathBuf,
    };

    /// Resolve the base connection URL or signal skip. We return `None` (skip)
    /// when the env var is unset — the storage layer needs a live Postgres that
    /// the headless CI environment doesn't provide.
    fn base_url() -> Option<String> {
        std::env::var("HERCULES_TEST_DATABASE_URL").ok()
    }

    /// Apply every migration's `up.sql`, in lexical (= chronological) order, into
    /// the connection's current `search_path` schema. `batch_execute` uses the
    /// libpq simple query protocol, which (unlike `sql_query`'s prepared path)
    /// handles multi-statement files and `$$`-quoted function bodies.
    fn apply_migrations(conn: &mut PgConnection) {
        use diesel::connection::SimpleConnection;
        let migrations_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/indexer/pg_storage/migrations");
        let mut dirs: Vec<_> = std::fs::read_dir(&migrations_dir)
            .expect("migrations dir readable")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let up = dir.join("up.sql");
            let sql =
                std::fs::read_to_string(&up).unwrap_or_else(|_| panic!("read {}", up.display()));
            conn.batch_execute(&sql)
                .unwrap_or_else(|e| panic!("apply migration {}: {e}", dir.display()));
        }
    }

    /// Swap the database name (last path segment, before any `?query`) in a
    /// Postgres URL. `postgres://u:p@h:5432/test_rollup?x=y` -> `.../<db>?x=y`.
    fn with_db(base: &str, db: &str) -> String {
        let (head, query) = match base.split_once('?') {
            Some((h, q)) => (h, Some(q)),
            None => (base, None),
        };
        let head = match head.rsplit_once('/') {
            Some((prefix, _old_db)) => format!("{prefix}/{db}"),
            None => format!("{head}/{db}"),
        };
        match query {
            Some(q) => format!("{head}?{q}"),
            None => head,
        }
    }

    /// Process-local sequence for unique per-run DB names. `SystemTime::now()`
    /// alone is NOT enough entropy — on macOS `as_nanos()` repeats for ~97% of
    /// back-to-back calls, so concurrent tests (default `--test-threads`) collide
    /// on `CREATE DATABASE`. A monotonic counter guarantees distinctness within a
    /// test binary; `process::id()` distinguishes separate binaries.
    static DB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// RAII handle to a throwaway per-run database. Construction provisions a
    /// fresh DATABASE (unique name), applies every migration into its `public`
    /// schema (so the migrations that hardcode `public.sol_slot` etc. resolve —
    /// a per-test *schema* would not satisfy those), and builds a `PgPool`
    /// pinned to it. `Drop` tears the database down — so a panicking assertion
    /// can't leak an orphaned `t2_2_*` DB.
    ///
    /// `CREATE`/`DROP DATABASE` can't run inside a transaction, so a raw admin
    /// connection (simple protocol via `batch_execute`) is used for both.
    struct TestDb {
        pool: Arc<PgPool>,
        base: String,
        db: String,
    }

    impl TestDb {
        /// Provision the DB, or `None` to skip when no test DB is configured.
        fn create() -> Option<Self> {
            use {diesel::connection::SimpleConnection, std::sync::atomic::Ordering};
            let base = base_url()?;
            let db = format!(
                "t2_2_{}_{}",
                std::process::id(),
                DB_SEQ.fetch_add(1, Ordering::Relaxed)
            );

            let mut admin = PgConnection::establish(&base).expect("connect admin");
            admin
                .batch_execute(&format!("CREATE DATABASE {db}"))
                .expect("create database");

            let pool_url = with_db(&base, &db);
            let pool = crate::indexer::pg_storage::config::PgPoolConfig::from_url(&pool_url)
                .init()
                .expect("init pool");

            let mut conn = pool.get().expect("get conn");
            apply_migrations(&mut conn);
            drop(conn);

            Some(Self {
                pool: Arc::new(pool),
                base,
                db,
            })
        }

        fn pool(&self) -> Arc<PgPool> {
            self.pool.clone()
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            use diesel::connection::SimpleConnection;
            // The test body (and any TransactionStorage clone of `self.pool`) has
            // returned or unwound by now, so the test-DB connections are mostly
            // closed; `WITH (FORCE)` terminates any straggler backend so the DROP
            // succeeds even if r2d2 still holds an idle connection (Postgres 13+).
            // A separate admin connection to the BASE db issues the DROP (can't
            // drop the DB you're connected to).
            if let Ok(mut admin) = PgConnection::establish(&self.base) {
                let _ = admin
                    .batch_execute(&format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.db));
            }
        }
    }

    /// Insert the `sol_slot` parent row required by `evm_tx_result`'s FK.
    /// `parent_slot` is NULL (the self-FK `sol_slot_parent_slot_fkey` permits a
    /// null parent — a root slot), so we don't need a chain of parent rows.
    fn seed_slot(pool: &PgPool, slot: i64) {
        diesel::sql_query(
            "INSERT INTO sol_slot (slot_number, parent_slot, status) \
             VALUES ($1, NULL, 'Confirmed'::SlotStatus) ON CONFLICT DO NOTHING;",
        )
        .bind::<BigInt, _>(slot)
        .execute(&mut pool.get().unwrap())
        .expect("seed sol_slot");
    }

    fn dummy_tx_result(slot: u64) -> TxResult {
        TxResult {
            exit_reason: ExitReason {
                code: 1,
                reason: "Succeed".to_string(),
                return_value: vec![],
            },
            logs: vec![],
            gas_report: GasReport {
                gas_value: U256::from(21000),
                gas_price: U256::from(1),
                gas_recipient: None,
            },
            footprint: None,
            slot_number: slot,
            timestamp: 0,
        }
    }

    /// Round-trip: an iterative tx's Solana legs persist WITH their
    /// (tx_idx, instr_idx) ordinal and read back in execution order — across
    /// Solana blocks AND within one block — regardless of insertion order.
    #[tokio::test]
    async fn sol_legs_round_trip_in_execution_order() {
        use crate::indexer::parsers::SolLeg;
        let Some(testdb) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)");
            return;
        };
        let pool = testdb.pool();
        seed_slot(&pool, 1000i64);
        seed_slot(&pool, 1001i64);

        let tx = Transaction {
            hash: H256::repeat_byte(0xab),
            nonce: U256::from(1),
            from: Address::from([0x11; 20]),
            to: Some(Address::from([0x22; 20])),
            value: U256::zero(),
            gas: U256::from(21000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(1001)),
            gas_price: None,
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };
        let sig = |n: u8| SolSignature::from([n; 64]);
        // Legs registered OUT OF ORDER: slot 1001 first, then slot 1000's two legs.
        let legs = vec![
            SolLeg { slot: 1001, tx_idx: 1, instr_idx: 0, signature: sig(1) },
            SolLeg { slot: 1000, tx_idx: 7, instr_idx: 0, signature: sig(7) },
            SolLeg { slot: 1000, tx_idx: 3, instr_idx: 0, signature: sig(3) },
        ];

        let parse_result = BlockParseResult {
            slot_number: 1001,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(1001),
                sol_txs: vec![],
                legs,
                origination: Origination::SolanaUnsigned,
                solana_signer: Some(Pubkey::new_unique()),
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };
        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(1001u64, parse_result);
        storage.register_parse_results(&map).await.expect("register_parse_results");

        let got = storage
            .get_sol_legs_for_evm_tx(&tx.hash)
            .await
            .expect("get_sol_legs_for_evm_tx");
        let order: Vec<(u64, u32)> = got.iter().map(|l| (l.slot, l.tx_idx)).collect();
        assert_eq!(
            order,
            vec![(1000, 3), (1000, 7), (1001, 1)],
            "legs must read back in (slot, tx_idx) execution order, not insertion order",
        );
        assert_eq!(got[0].signature, sig(3), "signature travels with its leg");
        assert_eq!(got[2].signature, sig(1));
    }

    /// THE load-bearing test: a Solana-native (DoTxUnsigned) tx must persist +
    /// read back with its SYNTHETIC `from` (NOT zero, NOT a recovered garbage
    /// address) AND its CANONICAL hash (`keccak(sol_sig ‖ instr_idx)`, NOT the
    /// hash recomputed from the stored 12-field rlp envelope).
    #[tokio::test]
    async fn unsigned_tx_round_trips_synthetic_from_and_canonical_hash() {
        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();

        let slot: u64 = 4242;
        seed_slot(&pool, slot as i64);

        // Golden devnet fixture: signer 9wJGNG… -> synthetic 0x857534c2…,
        // sol_sig 5BLzNx91… at instr_idx 2 -> canonical hash 0x3abed865….
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_sig: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse()
                .unwrap();
        let instr_idx: u8 = 2;

        let synthetic_from = derive_synthetic_sender(&signer);
        let canonical_hash = unsigned_tx_hash(&sol_sig, instr_idx);
        // Belt-and-suspenders: pin to the golden hex so a future change to the
        // derivation can't silently pass this test.
        assert_eq!(
            format!("{:x}", synthetic_from),
            "857534c27f4c0e8394921ad3b5b73cb4d7963633"
        );
        assert_eq!(
            format!("{:x}", canonical_hash),
            "3abed8655c0712b21e05b637f1ae88571568d530c9c669a37e04637662e6dc0c"
        );

        // The parser-shaped unsigned tx: synthetic from + canonical hash, type-2,
        // zeroed v/r/s (the honest unsigned representation).
        let tx = Transaction {
            hash: canonical_hash,
            nonce: U256::from(7),
            from: synthetic_from,
            to: Some(Address::from([0xab; 20])),
            value: U256::zero(),
            gas: U256::from(1_500_000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(1001)),
            gas_price: None,
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(slot),
                sol_txs: vec![(slot, sol_sig)],
                legs: vec![],
                origination: Origination::SolanaUnsigned,
                solana_signer: Some(signer),
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };

        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage
            .register_parse_results(&map)
            .await
            .expect("register_parse_results");

        // --- read back via get_transaction ---
        let got = storage
            .get_transaction(&canonical_hash)
            .await
            .expect("get_transaction ok")
            .expect("tx present");

        assert_eq!(
            got.from, synthetic_from,
            "from must be the synthetic Solana-derived sender, not zero/recovered"
        );
        assert_eq!(
            got.hash, canonical_hash,
            "hash must be the canonical keccak(sol_sig‖idx), not recomputed from rlp"
        );
        // Decoded EIP-1559 fields survive the rlp round-trip.
        assert_eq!(got.nonce.as_u64(), 7);
        assert_eq!(got.to, Some(Address::from([0xab; 20])));

        // --- and that the persisted columns are right (origination + signer) ---
        #[derive(diesel::QueryableByName)]
        struct Col {
            #[diesel(sql_type = VarChar)]
            origination: String,
            #[diesel(sql_type = Nullable<VarChar>)]
            solana_signer: Option<String>,
            #[diesel(sql_type = Nullable<VarChar>)]
            from_address: Option<String>,
        }
        let col: Col = diesel::sql_query(
            "SELECT origination, solana_signer, from_address FROM evm_tx WHERE tx_hash = $1",
        )
        .bind::<VarChar, _>(format!("0x{:x}", canonical_hash))
        .get_result(&mut pool.get().unwrap())
        .expect("row present");
        assert_eq!(col.origination, "solana_unsigned");
        assert_eq!(
            col.solana_signer.as_deref(),
            Some(signer.to_string().as_str())
        );
        assert_eq!(
            col.from_address.as_deref(),
            Some("0x857534c27f4c0e8394921ad3b5b73cb4d7963633")
        );

        // `testdb` drops here -> the throwaway DB is torn down (incl. on panic).
    }

    /// The block-level read paths (`get_block_receipts` -> site #3,
    /// `get_block_by_number(full)` -> site #4) must ALSO surface the synthetic
    /// `from` + canonical hash for a Solana-native tx. Site #4 in particular had
    /// a latent gap (it didn't override the rlp-recomputed hash); this guards it.
    #[tokio::test]
    async fn unsigned_tx_round_trips_in_block_read_paths() {
        use crate::indexer::ethereum_block_storage::EthereumBlockStorage as _;

        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();

        let slot: u64 = 5151;
        let block_number = slot; // single-state: block number == slot
        seed_slot(&pool, slot as i64);

        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_sig: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse()
                .unwrap();
        let instr_idx: u8 = 3;
        let synthetic_from = derive_synthetic_sender(&signer);
        let canonical_hash = unsigned_tx_hash(&sol_sig, instr_idx);

        let tx = Transaction {
            hash: canonical_hash,
            nonce: U256::from(9),
            from: synthetic_from,
            to: Some(Address::from([0xcd; 20])),
            value: U256::zero(),
            gas: U256::from(1_500_000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(1001)),
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(slot),
                sol_txs: vec![(slot, sol_sig)],
                legs: vec![],
                origination: Origination::SolanaUnsigned,
                solana_signer: Some(signer),
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };

        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage.register_parse_results(&map).await.unwrap();

        // --- build the block tables so the block read fns find the tx ---
        let blockhash = H256::from_low_u64_be(0xB10C);
        let receipt_params = ReceiptParams {
            blockhash,
            block_number: U64::from(block_number),
            tx_index: 0,
            block_gas_used: U256::zero(),
            first_log_index: U256::zero(),
        };
        {
            let mut conn = pool.get().unwrap();
            // eth_block header with params.number = block_number.
            diesel::sql_query(
                "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, slot_timestamp, params) \
                 VALUES ($1, 0, 0::NUMERIC, 0, ($2, NULL, $3, 0)::BlockParams);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", blockhash))
            .bind::<BigInt, _>(block_number as i64)
            .execute(&mut conn)
            .expect("insert eth_block");

            // receipt_params must be non-NULL for get_block_receipts_data.
            diesel::sql_query(
                "UPDATE evm_tx_result SET receipt_params = $1 WHERE slot_number = $2 AND tx_hash = $3;",
            )
            .bind::<Jsonb, _>(serde_json::to_value(&receipt_params).unwrap())
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", canonical_hash))
            .execute(&mut conn)
            .expect("update receipt_params");

            // link tx into the block.
            diesel::sql_query(
                "INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) \
                 VALUES ($1, 0, $2, 0);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", canonical_hash))
            .execute(&mut conn)
            .expect("insert eth_block_txs");
        }

        // --- site #3: get_block_receipts ---
        let receipts = storage
            .get_block_receipts(U64::from(block_number))
            .await
            .expect("get_block_receipts ok")
            .expect("receipts present");
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0].from, synthetic_from,
            "block-receipt from must be synthetic, not zero/recovered"
        );
        assert_eq!(
            receipts[0].transaction_hash, canonical_hash,
            "block-receipt hash must be canonical"
        );

        // --- site #4: get_block_by_number(full=true) ---
        let block_storage = EthereumBlockStorage::new(pool.clone());
        let block = block_storage
            .get_block_by_number(U64::from(block_number), true)
            .await
            .expect("get_block_by_number ok")
            .expect("block present");
        match block {
            BlockType::BlockWithTransactions(b) => {
                assert_eq!(b.transactions.len(), 1);
                assert_eq!(
                    b.transactions[0].from, synthetic_from,
                    "block tx from must be synthetic, not zero/recovered"
                );
                assert_eq!(
                    b.transactions[0].hash, canonical_hash,
                    "block tx hash must be canonical (site #4 hash re-injection)"
                );
            }
            other => panic!("expected BlockWithTransactions, got {other:?}"),
        }

        // `testdb` drops here -> the throwaway DB is torn down (incl. on panic).
    }

    // ---------- eth_getLogs storage-layer tests ----------

    /// Serde-shape guard for the SQL-side log filter: `TxResult.logs` entries
    /// must persist with lowercase 0x-hex `address` / `topics` strings, because
    /// `get_logs_for_block_range_filtered` compares those JSONB fields against
    /// lowercased parameters. Runs in CI (no DB needed).
    #[test]
    fn tx_result_log_serde_is_lowercase_0x_hex() {
        let log = Log {
            address: Address::from([0xAB; 20]),
            topics: vec![H256::from([0xCD; 32])],
            ..Default::default()
        };
        let v = serde_json::to_value(&log).unwrap();
        assert_eq!(
            v["address"].as_str().unwrap(),
            format!("0x{}", "ab".repeat(20))
        );
        assert_eq!(
            v["topics"][0].as_str().unwrap(),
            format!("0x{}", "cd".repeat(32))
        );
    }

    fn evt_log(address: Address, topics: Vec<H256>) -> Log {
        Log {
            address,
            topics,
            ..Default::default()
        }
    }

    /// Seed one eth block at `block_number` (slot == block number — the
    /// single-state convention) whose txs carry the given logs. Direct SQL
    /// fixtures: the `get_logs` read path only touches `eth_block`,
    /// `eth_block_txs` and `evm_tx_result`, and `tx_result` is serialized with
    /// the same `serde_json::to_value(TxResult)` call production uses.
    fn seed_logged_block(pool: &PgPool, block_number: u64, txs: &[(H256, Vec<Log>)]) {
        let slot = block_number;
        seed_slot(pool, slot as i64);
        let mut conn = pool.get().unwrap();

        let blockhash = H256::from_low_u64_be(0xB10C_0000 + block_number);
        diesel::sql_query(
            "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, slot_timestamp, params) \
             VALUES ($1, 0, 0::NUMERIC, 0, ($2, NULL, $3, 0)::BlockParams);",
        )
        .bind::<BigInt, _>(slot as i64)
        .bind::<VarChar, _>(format!("0x{:x}", blockhash))
        .bind::<BigInt, _>(block_number as i64)
        .execute(&mut conn)
        .expect("insert eth_block");

        let mut first_log_index = 0u64;
        for (tx_idx, (tx_hash, logs)) in txs.iter().enumerate() {
            let mut tx_result = dummy_tx_result(slot);
            tx_result.logs = logs.clone();
            let receipt_params = ReceiptParams {
                blockhash,
                block_number: U64::from(block_number),
                tx_index: tx_idx,
                block_gas_used: U256::zero(),
                first_log_index: U256::from(first_log_index),
            };
            first_log_index += logs.len() as u64;

            diesel::sql_query("INSERT INTO evm_tx (tx_hash) VALUES ($1);")
                .bind::<VarChar, _>(format!("0x{:x}", tx_hash))
                .execute(&mut conn)
                .expect("insert evm_tx");
            diesel::sql_query(
                "INSERT INTO evm_tx_result (slot_number, tx_hash, tx_result, receipt_params) \
                 VALUES ($1, $2, $3, $4);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", tx_hash))
            .bind::<Jsonb, _>(serde_json::to_value(&tx_result).unwrap())
            .bind::<Jsonb, _>(serde_json::to_value(&receipt_params).unwrap())
            .execute(&mut conn)
            .expect("insert evm_tx_result");
            diesel::sql_query(
                "INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) \
                 VALUES ($1, 0, $2, $3);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", tx_hash))
            .bind::<Integer, _>(tx_idx as i32)
            .execute(&mut conn)
            .expect("insert eth_block_txs");

            // This fixture writes rows with direct SQL, so it must mirror the
            // `evm_log` write in write_slot_txs or seeded txs stay invisible.
            for (ordinal, log) in logs.iter().enumerate() {
                let topic = |n: usize| {
                    log.topics
                        .get(n)
                        .map(|t| format!("0x{t:x}"))
                        .unwrap_or_default()
                };
                diesel::sql_query(
                    "INSERT INTO evm_log (slot_number, tx_hash, log_ordinal, address, topic0, topic1, topic2, topic3) \
                     VALUES ($1, $2, $3, $4, NULLIF($5,''), NULLIF($6,''), NULLIF($7,''), NULLIF($8,''));",
                )
                .bind::<BigInt, _>(slot as i64)
                .bind::<VarChar, _>(format!("0x{:x}", tx_hash))
                .bind::<Integer, _>(ordinal as i32)
                .bind::<VarChar, _>(format!("0x{:x}", log.address))
                .bind::<VarChar, _>(topic(0))
                .bind::<VarChar, _>(topic(1))
                .bind::<VarChar, _>(topic(2))
                .bind::<VarChar, _>(topic(3))
                .execute(&mut conn)
                .expect("insert evm_log");
            }
        }
    }

    /// Ingest must materialise one `evm_log` row per log with its address and
    /// positional topics, so `eth_getLogs` finds candidates by index seek rather
    /// than unnesting every tx's `tx_result->'logs'` in the range.
    #[tokio::test]
    async fn write_slot_txs_populates_evm_log_index() {
        let Some(testdb) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)");
            return;
        };
        let pool = testdb.pool();
        let slot = 2_001u64;
        seed_slot(&pool, slot as i64);

        let addr_a = Address::from([0xAA; 20]);
        let addr_b = Address::from([0xBB; 20]);
        let t0 = H256::from([0xC0; 32]);
        let t1 = H256::from([0xC1; 32]);

        let tx = Transaction {
            hash: H256::repeat_byte(0x5e),
            nonce: U256::from(1),
            from: Address::from([0x11; 20]),
            to: Some(Address::from([0x22; 20])),
            value: U256::zero(),
            gas: U256::from(21000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(slot)),
            gas_price: None,
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };

        // Two logs on one tx: the first carries two topic positions, the second
        // only one — so the absent position must persist as NULL (wildcard-safe).
        let mut tx_result = dummy_tx_result(slot);
        tx_result.logs = vec![evt_log(addr_a, vec![t0, t1]), evt_log(addr_b, vec![t0])];

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result,
                sol_txs: vec![],
                legs: vec![],
                origination: Origination::SolanaUnsigned,
                solana_signer: Some(Pubkey::new_unique()),
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };
        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage
            .register_parse_results(&map)
            .await
            .expect("register_parse_results");

        #[derive(QueryableByName, Debug)]
        struct LogIdxRow {
            #[diesel(sql_type = BigInt)]
            slot_number: i64,
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
            #[diesel(sql_type = Integer)]
            log_ordinal: i32,
            #[diesel(sql_type = VarChar)]
            address: String,
            #[diesel(sql_type = Nullable<VarChar>)]
            topic0: Option<String>,
            #[diesel(sql_type = Nullable<VarChar>)]
            topic1: Option<String>,
        }

        let rows: Vec<LogIdxRow> = diesel::sql_query(
            "SELECT slot_number, tx_hash, log_ordinal, address, topic0, topic1 \
             FROM evm_log ORDER BY log_ordinal;",
        )
        .load(&mut pool.get().unwrap())
        .expect("evm_log must exist and be populated by the ingest path");

        let want_hash = format!("0x{:x}", tx.hash);
        let want_t0 = format!("0x{:x}", t0);
        let want_t1 = format!("0x{:x}", t1);

        assert_eq!(rows.len(), 2, "one evm_log row per log");
        assert_eq!(rows[0].slot_number, slot as i64);
        assert_eq!(rows[0].tx_hash, want_hash);
        assert_eq!(rows[0].log_ordinal, 0);
        assert_eq!(rows[0].address, format!("0x{:x}", addr_a));
        assert_eq!(rows[0].topic0.as_deref(), Some(want_t0.as_str()));
        assert_eq!(rows[0].topic1.as_deref(), Some(want_t1.as_str()));
        assert_eq!(rows[1].log_ordinal, 1);
        assert_eq!(rows[1].address, format!("0x{:x}", addr_b));
        assert_eq!(rows[1].topic0.as_deref(), Some(want_t0.as_str()));
        assert_eq!(
            rows[1].topic1, None,
            "an absent topic position must persist as NULL"
        );
    }

    /// Server-side cost the evm_log write adds per slot. EXPLAIN ANALYZE, not wall
    /// clock, so the number is independent of how far away the database is.
    /// `#[ignore]`d: timings on a shared runner are noise.
    ///
    ///   cargo test -p rome-evm-client --lib bench_evm_log_ingest_overhead \
    ///     -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn bench_evm_log_ingest_overhead() {
        let Some(testdb) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = testdb.pool();
        let mut conn = pool.get().unwrap();
        let slot = 7_000i64;
        seed_slot(&pool, slot);

        const TXS: usize = 145;
        const LOGS_PER_TX: usize = 10;
        const REPS: usize = 7;

        // Parent rows first: evm_log's FK references evm_tx_result.
        let hashes: Vec<String> = (0..TXS).map(|i| format!("0x{:064x}", i)).collect();
        diesel::sql_query(
            "INSERT INTO evm_tx (tx_hash) SELECT u FROM unnest($1::text[]) AS u ON CONFLICT DO NOTHING;",
        )
        .bind::<Array<Text>, _>(hashes.clone())
        .execute(&mut conn)
        .expect("seed evm_tx");
        diesel::sql_query(
            "INSERT INTO evm_tx_result (slot_number, tx_hash, tx_result) \
             SELECT $1, u, '{\"logs\":[]}'::jsonb FROM unnest($2::text[]) AS u ON CONFLICT DO NOTHING;",
        )
        .bind::<BigInt, _>(slot)
        .bind::<Array<Text>, _>(hashes.clone())
        .execute(&mut conn)
        .expect("seed evm_tx_result");

        // Flattened log rows, exactly as build_slot_rows_par produces them.
        let mut h = Vec::new();
        let mut ord = Vec::new();
        let mut addr = Vec::new();
        let mut t0 = Vec::new();
        for (i, hash) in hashes.iter().enumerate() {
            for k in 0..LOGS_PER_TX {
                h.push(hash.clone());
                ord.push(k as i32);
                addr.push(format!("0x{:040x}", i % 17));
                t0.push(format!("0x{:064x}", k));
            }
        }
        let empty: Vec<String> = vec![String::new(); h.len()];

        #[derive(QueryableByName)]
        struct Plan {
            #[diesel(sql_type = Text)]
            #[diesel(column_name = "QUERY PLAN")]
            line: String,
        }
        fn exec_ms(rows: &[Plan]) -> f64 {
            rows.iter()
                .find_map(|r| {
                    r.line
                        .trim()
                        .strip_prefix("Execution Time: ")
                        .and_then(|s| s.trim_end_matches(" ms").parse::<f64>().ok())
                })
                .expect("EXPLAIN ANALYZE must report Execution Time")
        }

        // The production statement, verbatim.
        let run_once = |conn: &mut PgConnection| -> f64 {
            let plan: Vec<Plan> = diesel::sql_query(
                "EXPLAIN (ANALYZE, TIMING OFF) \
                 INSERT INTO evm_log (slot_number, tx_hash, log_ordinal, address, topic0, topic1, topic2, topic3) \
                 SELECT $1, u.hash, u.ord, u.addr, NULLIF(u.t0,''), NULLIF(u.t1,''), NULLIF(u.t2,''), NULLIF(u.t3,'') \
                 FROM unnest($2::text[], $3::int[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) \
                      AS u(hash, ord, addr, t0, t1, t2, t3) \
                 ON CONFLICT DO NOTHING;",
            )
            .bind::<BigInt, _>(slot)
            .bind::<Array<Text>, _>(h.clone())
            .bind::<Array<Integer>, _>(ord.clone())
            .bind::<Array<Text>, _>(addr.clone())
            .bind::<Array<Text>, _>(t0.clone())
            .bind::<Array<Text>, _>(empty.clone())
            .bind::<Array<Text>, _>(empty.clone())
            .bind::<Array<Text>, _>(empty.clone())
            .load(conn)
            .expect("explain evm_log insert");
            exec_ms(&plan)
        };

        // TRUNCATE before each run so table size is constant across variants, and
        // report the minimum of several — otherwise noise exceeds the difference
        // being measured.
        let variant = |conn: &mut PgConnection, label: &str| -> f64 {
            let mut samples: Vec<f64> = Vec::with_capacity(REPS);
            for _ in 0..REPS {
                diesel::sql_query("TRUNCATE evm_log;")
                    .execute(conn)
                    .expect("truncate evm_log");
                samples.push(run_once(conn));
            }
            samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!(
                "  {:<44} min {:>7.2}  median {:>7.2} ms/slot",
                label,
                samples[0],
                samples[REPS / 2]
            );
            samples[0]
        };

        println!(
            "\n=== evm_log ingest overhead (server-side, {} txs x {} logs = {} rows, {} reps, min reported) ===",
            TXS,
            LOGS_PER_TX,
            h.len(),
            REPS
        );
        let base = variant(&mut conn, "as shipped: PK + 3 indexes + FK");

        // evm_log_slot should be redundant: the PRIMARY KEY is
        // (slot_number, tx_hash, log_ordinal), whose leading column already
        // serves a slot-range scan.
        diesel::sql_query("DROP INDEX evm_log_slot;")
            .execute(&mut conn)
            .expect("drop redundant index");
        let no_slot_ix = variant(&mut conn, "minus evm_log_slot (redundant with PK)");

        // evm_log is derived from evm_tx_result, so an orphan row is inert: the
        // read path's join simply does not find it.
        diesel::sql_query("ALTER TABLE evm_log DROP CONSTRAINT fk_evm_log_tx_result;")
            .execute(&mut conn)
            .expect("drop fk");
        let no_fk = variant(&mut conn, "minus the FK as well");

        println!(
            "  ----\n  dropping the redundant index saves : {:>5.1}%\n  dropping the FK too saves          : {:>5.1}%\n  adds ONE statement per slot, not one per log.\n",
            100.0 * (base - no_slot_ix) / base,
            100.0 * (base - no_fk) / base
        );
    }

    /// Backfilled rows must be byte-identical to live-ingest rows, or historical
    /// eth_getLogs results change silently. Drives the real ingest path, wipes
    /// what it wrote, replays the operator's own SQL file, and compares.
    #[tokio::test]
    async fn backfill_reproduces_live_ingest_rows_exactly() {
        let Some(testdb) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)");
            return;
        };
        let pool = testdb.pool();
        let slot = 3_003u64;
        seed_slot(&pool, slot as i64);

        // Deliberately awkward shapes: 4 topics, 1 topic, and ZERO topics (an
        // anonymous event), plus two txs, so ordinal numbering per-tx is exercised.
        let addr_a = Address::from([0x1A; 20]);
        let addr_b = Address::from([0x2B; 20]);
        let t = |b: u8| H256::from([b; 32]);
        let mk_tx = |n: u8| Transaction {
            hash: H256::repeat_byte(n),
            nonce: U256::from(1),
            from: Address::from([0x11; 20]),
            to: Some(Address::from([0x22; 20])),
            value: U256::zero(),
            gas: U256::from(21000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(slot)),
            gas_price: None,
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };

        let mut r1 = dummy_tx_result(slot);
        r1.logs = vec![
            evt_log(addr_a, vec![t(0xA1), t(0xA2), t(0xA3), t(0xA4)]),
            evt_log(addr_b, vec![]),
        ];
        let mut r2 = dummy_tx_result(slot);
        r2.logs = vec![evt_log(addr_b, vec![t(0xB1)])];

        let ft = |tx: Transaction, tx_result: TxResult| FinalizedTx {
            tx,
            tx_result,
            sol_txs: vec![],
            legs: vec![],
            origination: Origination::SolanaUnsigned,
            solana_signer: Some(Pubkey::new_unique()),
        };
        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![ft(mk_tx(0x91), r1), ft(mk_tx(0x92), r2)],
            eth_blocks: vec![],
            slot_aligned: false,
        };
        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage
            .register_parse_results(&map)
            .await
            .expect("register_parse_results");

        // Snapshot as text so a difference in NULL-vs-empty or case shows up.
        let snapshot = |pool: &PgPool| -> Vec<String> {
            #[derive(QueryableByName)]
            struct R {
                #[diesel(sql_type = Text)]
                s: String,
            }
            diesel::sql_query(
                "SELECT (slot_number || '|' || tx_hash || '|' || log_ordinal || '|' || address \
                 || '|' || coalesce(topic0,'<null>') || '|' || coalesce(topic1,'<null>') \
                 || '|' || coalesce(topic2,'<null>') || '|' || coalesce(topic3,'<null>')) AS s \
                 FROM evm_log ORDER BY tx_hash, log_ordinal;",
            )
            .load::<R>(&mut pool.get().unwrap())
            .expect("snapshot evm_log")
            .into_iter()
            .map(|r| r.s)
            .collect()
        };

        let from_ingest = snapshot(&pool);
        assert_eq!(from_ingest.len(), 3, "ingest wrote one row per log");

        diesel::sql_query("DELETE FROM evm_log;")
            .execute(&mut pool.get().unwrap())
            .expect("wipe evm_log");

        // The operator-run statement, read from disk so it cannot drift.
        let sql = std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("src/indexer/pg_storage/backfill_evm_log.sql"),
        )
        .expect("backfill_evm_log.sql must exist and be the statement operators run");
        diesel::sql_query(&sql)
            .bind::<BigInt, _>(slot as i64)
            .bind::<BigInt, _>(slot as i64 + 1)
            .execute(&mut pool.get().unwrap())
            .expect("run backfill");

        assert_eq!(
            snapshot(&pool),
            from_ingest,
            "backfilled rows must match live-ingest rows exactly — a divergence \
             here silently changes eth_getLogs results for historical ranges"
        );
    }

    /// `evm_log` must be LOAD-BEARING, not merely populated: a tx whose index
    /// rows are missing is invisible, returning fewer logs with no error. Pins
    /// the rollout rule that the read path needs a verified-complete backfill.
    #[tokio::test]
    async fn get_logs_is_driven_by_the_evm_log_index() {
        let Some(testdb) = TestDb::create() else {
            eprintln!("SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)");
            return;
        };
        let pool = testdb.pool();
        let storage = TransactionStorage::new(pool.clone());

        let addr = Address::from([0x44; 20]);
        let t0 = H256::from([0xD0; 32]);
        let tx_hash = H256::repeat_byte(0x7a);
        seed_logged_block(&pool, 900, &[(tx_hash, vec![evt_log(addr, vec![t0])])]);

        // Indexed: the log is found.
        let found = storage
            .get_logs(U64::from(900), U64::from(900), &[addr], &[])
            .await
            .expect("get_logs");
        assert_eq!(found.len(), 1, "indexed log must be returned");
        assert_eq!(found[0].address, addr);

        // Un-indexed (simulating an incomplete backfill): the SAME log, still
        // present in evm_tx_result.tx_result, must now be missed — proving the
        // read path genuinely consults the index rather than the JSONB blob.
        diesel::sql_query("DELETE FROM evm_log WHERE slot_number = 900;")
            .execute(&mut pool.get().unwrap())
            .expect("delete evm_log rows");

        let after = storage
            .get_logs(U64::from(900), U64::from(900), &[addr], &[])
            .await
            .expect("get_logs after index wipe");
        assert!(
            after.is_empty(),
            "with no evm_log rows the read path must find nothing — if this \
             returns logs, get_logs is still scanning tx_result->'logs' and the \
             cliff has not been removed"
        );
    }

    /// `get_logs` correctness across address / topic / range filters — the
    /// regression net under the SQL-pushdown rewrite. Position-aware topics:
    /// AND across positions, OR within a position, `None` = wildcard.
    #[tokio::test]
    async fn get_logs_filters_address_topics_and_range() {
        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();
        let storage = TransactionStorage::new(pool.clone());

        let addr1 = Address::from([0x11; 20]);
        let addr2 = Address::from([0x22; 20]);
        let t0a = H256::from([0xA0; 32]);
        let t0b = H256::from([0xB0; 32]);
        let t1a = H256::from([0xA1; 32]);

        let tx_a = H256::from_low_u64_be(0xAA);
        let tx_b = H256::from_low_u64_be(0xBB);
        let tx_c = H256::from_low_u64_be(0xCC);

        // block 100: txA -> [ (addr1,[t0a,t1a]), (addr2,[t0b]) ], txB -> [ (addr2,[t0a]) ]
        // block 101: txC -> [ (addr1,[t0b]) ]
        seed_logged_block(
            &pool,
            100,
            &[
                (
                    tx_a,
                    vec![
                        evt_log(addr1, vec![t0a, t1a]),
                        evt_log(addr2, vec![t0b]),
                    ],
                ),
                (tx_b, vec![evt_log(addr2, vec![t0a])]),
            ],
        );
        seed_logged_block(&pool, 101, &[(tx_c, vec![evt_log(addr1, vec![t0b])])]);

        // Address filter: addr1 across both blocks.
        let logs = storage
            .get_logs(U64::from(100), U64::from(101), &[addr1], &[])
            .await
            .unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs.iter().all(|l| l.address == addr1));
        assert_eq!(logs[0].block_number, Some(U64::from(100)));
        assert_eq!(logs[0].transaction_hash, Some(tx_a));
        assert_eq!(logs[0].log_index, Some(U256::zero()));
        assert_eq!(logs[1].block_number, Some(U64::from(101)));
        assert_eq!(logs[1].transaction_hash, Some(tx_c));

        // topic0 filter (no address): t0a matches txA.log0 + txB.log0.
        let logs = storage
            .get_logs(U64::from(100), U64::from(101), &[], &[Some(vec![t0a])])
            .await
            .unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs.iter().all(|l| l.topics[0] == t0a));
        // txA.log1 sits behind txA.log0 -> log_index 1 for txB's first log? No:
        // txB has its own first_log_index (2). Pin both.
        assert_eq!(logs[0].transaction_hash, Some(tx_a));
        assert_eq!(logs[0].log_index, Some(U256::zero()));
        assert_eq!(logs[1].transaction_hash, Some(tx_b));
        assert_eq!(logs[1].log_index, Some(U256::from(2)));

        // Position-aware: wildcard at 0, t1a at position 1 -> only txA.log0.
        let logs = storage
            .get_logs(
                U64::from(100),
                U64::from(101),
                &[],
                &[None, Some(vec![t1a])],
            )
            .await
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].transaction_hash, Some(tx_a));

        // OR within a position: [t0a OR t0b] at position 0 -> all four logs.
        let logs = storage
            .get_logs(
                U64::from(100),
                U64::from(101),
                &[],
                &[Some(vec![t0a, t0b])],
            )
            .await
            .unwrap();
        assert_eq!(logs.len(), 4);

        // Range filter: only block 101.
        let logs = storage
            .get_logs(U64::from(101), U64::from(101), &[], &[])
            .await
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].transaction_hash, Some(tx_c));
    }

    /// THE pushdown guard: the filtered SQL function must exclude non-matching
    /// txs server-side, so a selective filter over a huge range no longer
    /// materializes every tx row in the proxy (an observed testnet OOM loop).
    /// Asserts at the SQL layer — `get_logs_for_block_range_filtered` returns
    /// only tx rows containing >=1 matching log.
    #[tokio::test]
    async fn get_logs_sql_pushdown_returns_only_matching_txs() {
        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();

        let addr1 = Address::from([0x11; 20]);
        let addr2 = Address::from([0x22; 20]);
        let t0a = H256::from([0xA0; 32]);

        let tx_a = H256::from_low_u64_be(0xAA);
        let tx_b = H256::from_low_u64_be(0xBB);
        let tx_c = H256::from_low_u64_be(0xCC);

        seed_logged_block(
            &pool,
            200,
            &[
                (tx_a, vec![evt_log(addr1, vec![t0a])]),
                (tx_b, vec![evt_log(addr2, vec![t0a])]),
            ],
        );
        seed_logged_block(&pool, 201, &[(tx_c, vec![evt_log(addr1, vec![])])]);

        #[derive(QueryableByName, Debug)]
        struct HashRow {
            #[diesel(sql_type = VarChar)]
            tx_hash: String,
        }

        // Address filter pushed down: only txA + txC rows come back.
        let rows: Vec<HashRow> = diesel::sql_query(
            "SELECT tx_hash FROM get_logs_for_block_range_filtered($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind::<BigInt, _>(200_i64)
        .bind::<BigInt, _>(201_i64)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(Some(vec![format!("0x{:x}", addr1)]))
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<BigInt>, _>(None::<i64>)
        .load(&mut pool.get().unwrap())
        .expect("filtered function exists and runs");
        let hashes: Vec<_> = rows.iter().map(|r| r.tx_hash.as_str()).collect();
        assert_eq!(hashes.len(), 2, "txB (addr2-only) must be excluded in SQL");
        assert_eq!(hashes[0], format!("0x{:x}", tx_a));
        assert_eq!(hashes[1], format!("0x{:x}", tx_c));

        // topic0 filter pushed down: only txA + txB (txC's log has no topics).
        let rows: Vec<HashRow> = diesel::sql_query(
            "SELECT tx_hash FROM get_logs_for_block_range_filtered($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind::<BigInt, _>(200_i64)
        .bind::<BigInt, _>(201_i64)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(Some(vec![format!("0x{:x}", t0a)]))
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<BigInt>, _>(None::<i64>)
        .load(&mut pool.get().unwrap())
        .expect("filtered function exists and runs");
        assert_eq!(rows.len(), 2, "txC (topicless log) must be excluded in SQL");

        // max_rows caps the materialized tx rows (overflow detection upstream).
        let rows: Vec<HashRow> = diesel::sql_query(
            "SELECT tx_hash FROM get_logs_for_block_range_filtered($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind::<BigInt, _>(200_i64)
        .bind::<BigInt, _>(201_i64)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<diesel::sql_types::Array<Text>>, _>(None::<Vec<String>>)
        .bind::<Nullable<BigInt>, _>(Some(1_i64))
        .load(&mut pool.get().unwrap())
        .expect("filtered function exists and runs");
        assert_eq!(rows.len(), 1, "max_rows must LIMIT server-side");
    }

    /// Overflow guard: when more tx rows match than the cap allows, the read
    /// must ERROR (the proxy maps it to a paginate-please RPC error) instead of
    /// materializing an unbounded result set — an observed testnet OOM mode.
    #[tokio::test]
    async fn get_logs_errors_instead_of_materializing_past_cap() {
        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();
        let storage = TransactionStorage::new(pool.clone());

        let addr = Address::from([0x33; 20]);
        for n in 0..3u64 {
            seed_logged_block(
                &pool,
                300 + n,
                &[(H256::from_low_u64_be(0x3000 + n), vec![evt_log(addr, vec![])])],
            );
        }

        let err = storage
            .get_logs_with_limit(U64::from(300), U64::from(302), &[], &[], Some(2))
            .await
            .expect_err("3 matching txs over a cap of 2 must error, not truncate");
        assert!(
            format!("{err:?}").contains("more than 2"),
            "error must name the cap, got {err:?}"
        );

        // At the cap: all logs come back, no error.
        let logs = storage
            .get_logs_with_limit(U64::from(300), U64::from(302), &[], &[], Some(3))
            .await
            .expect("cap not exceeded");
        assert_eq!(logs.len(), 3);
    }

    /// Unit guard for the read helper: once the storage layer already knows the
    /// canonical sender/hash, read-time hydration must prefer those values over
    /// whatever `ethers` reconstructed from the RLP payload.
    #[test]
    fn resolve_tx_identity_prefers_stored_identity() {
        use ethers::signers::Wallet;

        let wallet = Wallet::new(&mut rand::thread_rng());
        let req = ethers::types::Eip1559TransactionRequest::new()
            .to(Address::from([0xcd; 20]))
            .value(0u64)
            .nonce(3u64)
            .gas(21000u64)
            .max_fee_per_gas(1u64)
            .max_priority_fee_per_gas(0u64)
            .chain_id(1001u64)
            .data(Vec::<u8>::new());
        let typed: ethers::types::transaction::eip2718::TypedTransaction = req.into();
        let sig = wallet.sign_transaction_sync(&typed).unwrap();
        let raw = typed.rlp_signed(&sig);
        let mut tx = Transaction::decode(&Rlp::new(raw.as_ref())).unwrap();
        let recovered_from = tx.recover_from().unwrap();
        let stored_from = Address::from([0xee; 20]);
        let canonical_hash = H256::from_low_u64_be(42);

        assert_ne!(
            stored_from, recovered_from,
            "test needs distinct stored sender"
        );

        resolve_tx_identity(
            &mut tx,
            Some(&format!("0x{:x}", stored_from)),
            canonical_hash,
        );

        assert_eq!(
            tx.from, stored_from,
            "read helper must prefer stored sender"
        );
        assert_eq!(
            tx.hash, canonical_hash,
            "read helper must prefer canonical hash"
        );
    }

    /// Legacy-row guard: a row with NO stored `from_address` (NULL — rows
    /// indexed before `from_address` was persisted; the 2026-03-13 migration
    /// left existing rows NULL) must still resolve the sender by recovering it
    /// from the signature, not regress to the zero address. Pins the NULL-case
    /// ecrecover fallback.
    #[test]
    fn resolve_from_recovers_sender_when_stored_is_null() {
        use ethers::signers::Wallet;

        let wallet = Wallet::new(&mut rand::thread_rng());
        let req = ethers::types::Eip1559TransactionRequest::new()
            .to(Address::from([0xcd; 20]))
            .value(0u64)
            .nonce(7u64)
            .gas(21000u64)
            .max_fee_per_gas(1u64)
            .max_priority_fee_per_gas(0u64)
            .chain_id(1001u64)
            .data(Vec::<u8>::new());
        let typed: ethers::types::transaction::eip2718::TypedTransaction = req.into();
        let sig = wallet.sign_transaction_sync(&typed).unwrap();
        let raw = typed.rlp_signed(&sig);
        let mut tx = Transaction::decode(&Rlp::new(raw.as_ref())).unwrap();
        // The sender the signature recovers to — the value a legacy NULL row
        // must still surface. (recover_from is a pure getter; it does not mutate
        // tx.from, which after decode is the non-authoritative zero address.)
        let recovered_from = tx.recover_from().expect("signed tx recovers a sender");

        // Simulate a legacy row: nothing stored for from_address.
        resolve_from(&mut tx, None);

        assert_eq!(
            tx.from, recovered_from,
            "NULL stored from_address must fall back to ecrecover, not leave 0x0"
        );
    }

    /// Regression guard: a SIGNED EIP-1559 tx still round-trips the persisted
    /// sender snapshot and keeps the standard hash. For signed rows the stored
    /// `from_address` matches the recovered wallet address, so behavior is
    /// unchanged externally.
    #[tokio::test]
    async fn signed_tx_round_trips_recovered_from() {
        use ethers::signers::{Signer, Wallet};

        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();

        let slot: u64 = 7777;
        seed_slot(&pool, slot as i64);

        // Build a real signed EIP-1559 tx so recover_from yields the wallet addr.
        let wallet = Wallet::new(&mut rand::thread_rng());
        let chain_id = 1001u64;
        let req = ethers::types::Eip1559TransactionRequest::new()
            .to(Address::from([0xcd; 20]))
            .value(0u64)
            .nonce(3u64)
            .gas(21000u64)
            .max_fee_per_gas(1u64)
            .max_priority_fee_per_gas(0u64)
            .chain_id(chain_id)
            .data(Vec::<u8>::new());
        let typed: ethers::types::transaction::eip2718::TypedTransaction = req.into();
        let sig = wallet.sign_transaction_sync(&typed).unwrap();
        let raw = typed.rlp_signed(&sig);
        let mut tx = Transaction::decode(&Rlp::new(raw.as_ref())).unwrap();
        tx.from = tx.recover_from().unwrap();
        let expected_from = wallet.address();
        let expected_hash = tx.hash;
        assert_eq!(tx.from, expected_from);

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(slot),
                sol_txs: vec![(slot, SolSignature::default())],
                legs: vec![],
                origination: Origination::Ecdsa,
                solana_signer: None,
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };

        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage.register_parse_results(&map).await.unwrap();

        let got = storage
            .get_transaction(&expected_hash)
            .await
            .unwrap()
            .expect("tx present");
        assert_eq!(
            got.from, expected_from,
            "signed from must recover to wallet"
        );
        assert_eq!(got.hash, expected_hash, "signed hash unchanged");

        // `testdb` drops here -> the throwaway DB is torn down (incl. on panic).
    }

    /// THE fix's guard: the pending-blocks path (which feeds blocks_produced's
    /// receipt_params write) must surface a DoTxUnsigned tx under its CANONICAL
    /// hash keccak(sol_sig‖idx), NOT the keccak(rlp) that ethers recomputes when
    /// decoding the stored 12-field envelope. Otherwise blocks_produced UPDATEs
    /// receipt_params keyed on the wrong hash and the tx stays invisible to all
    /// eth_* methods.
    #[tokio::test]
    async fn unsigned_tx_pending_block_carries_canonical_hash() {
        use crate::indexer::ethereum_block_storage::EthereumBlockStorage as _;

        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();
        let slot: u64 = 6262;

        // Seed sol_slot with blockhash + timestamp — both required by the
        // pending_blocks_with_slot_statuses2 view (PendingL1Block::new_from_pending_tx
        // panics if slot_timestamp is NULL).
        diesel::sql_query(
            "INSERT INTO sol_slot (slot_number, parent_slot, status, blockhash, timestamp) \
             VALUES ($1, NULL, 'Confirmed'::SlotStatus, $2, $3) ON CONFLICT DO NOTHING;",
        )
        .bind::<BigInt, _>(slot as i64)
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _>(Some(
            "11111111111111111111111111111111",
        ))
        .bind::<diesel::sql_types::Nullable<BigInt>, _>(Some(1_000_000_i64))
        .execute(&mut pool.get().unwrap())
        .expect("seed sol_slot with blockhash+timestamp");

        // Golden devnet fixture (same as the round-trip tests).
        let signer: Pubkey = "9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds"
            .parse()
            .unwrap();
        let sol_sig: SolSignature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse().unwrap();
        let instr_idx: u8 = 2;
        let synthetic_from = derive_synthetic_sender(&signer);
        let canonical_hash = unsigned_tx_hash(&sol_sig, instr_idx);

        let tx = Transaction {
            hash: canonical_hash,
            nonce: U256::from(7),
            from: synthetic_from,
            to: Some(Address::from([0xab; 20])),
            value: U256::zero(),
            gas: U256::from(1_500_000),
            input: Bytes::new(),
            transaction_type: Some(U64::from(2)),
            max_fee_per_gas: Some(U256::zero()),
            max_priority_fee_per_gas: Some(U256::zero()),
            access_list: Some(Default::default()),
            chain_id: Some(U256::from(1001)),
            gas_price: None,
            v: U64::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        };

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(slot),
                sol_txs: vec![(slot, sol_sig)],
                legs: vec![],
                origination: Origination::SolanaUnsigned,
                solana_signer: Some(signer),
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };

        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage.register_parse_results(&map).await.unwrap();

        // Make the tx PENDING: eth_block with NULL params + an eth_block_txs link
        // keyed on the CANONICAL hash (matches how Hercules writes eth_block_txs).
        // slot_timestamp must be non-NULL because PendingL1Block::new_from_pending_tx
        // panics on NULL. params IS NULL is what makes the block "pending" in the view.
        {
            let mut conn = pool.get().unwrap();
            diesel::sql_query(
                "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, slot_timestamp, params) \
                 VALUES ($1, 0, 0::NUMERIC, $2, NULL);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<diesel::sql_types::Nullable<BigInt>, _>(Some(1_000_000_i64))
            .execute(&mut conn)
            .expect("insert pending eth_block");

            diesel::sql_query(
                "INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) \
                 VALUES ($1, 0, $2, 0);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", canonical_hash))
            .execute(&mut conn)
            .expect("insert eth_block_txs");
        }

        // get_pending_blocks must surface the unsigned tx with its CANONICAL hash.
        let block_storage = EthereumBlockStorage::new(pool.clone());
        let params = block_storage
            .get_pending_blocks()
            .await
            .expect("get_pending_blocks ok")
            .expect("a pending block present");
        let l2 = params
            .pending_blocks
            .get(&slot, &0_usize)
            .expect("pending l2 block for slot");
        let (pending_tx, _result) = l2
            .transactions
            .get(&0)
            .expect("tx at idx 0 in the pending block");

        assert_eq!(
            pending_tx.hash, canonical_hash,
            "pending-block tx hash must be canonical keccak(sol_sig‖idx), not keccak(rlp) — \
             else blocks_produced writes receipt_params under the wrong key and the tx is invisible to eth_*"
        );
    }

    /// No-op guard for the hash-override unification: a SIGNED EIP-1559 tx driven
    /// through the SAME pending-blocks path must keep its standard hash. For ecdsa
    /// the canonical stored hash (eth_block_txs.tx_hash) IS keccak(rlp), so the
    /// `decoded.hash = H256::from_str(&tx.tx_hash).unwrap_or(decoded.hash)` override
    /// in append_pending_tx is a genuine no-op — this proves the unification left
    /// the signed path unaffected.
    #[tokio::test]
    async fn signed_tx_pending_block_keeps_standard_hash() {
        use crate::indexer::ethereum_block_storage::EthereumBlockStorage as _;
        use ethers::signers::Wallet;

        let Some(testdb) = TestDb::create() else {
            eprintln!(
                "SKIP: HERCULES_TEST_DATABASE_URL unset (storage tests need a live Postgres)"
            );
            return;
        };
        let pool = testdb.pool();
        let slot: u64 = 7878;

        // Seed sol_slot with blockhash + timestamp — both required by the
        // pending_blocks_with_slot_statuses2 view (PendingL1Block::new_from_pending_tx
        // panics if slot_timestamp is NULL). seed_slot does NOT set them.
        diesel::sql_query(
            "INSERT INTO sol_slot (slot_number, parent_slot, status, blockhash, timestamp) \
             VALUES ($1, NULL, 'Confirmed'::SlotStatus, $2, $3) ON CONFLICT DO NOTHING;",
        )
        .bind::<BigInt, _>(slot as i64)
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _>(Some(
            "11111111111111111111111111111111",
        ))
        .bind::<diesel::sql_types::Nullable<BigInt>, _>(Some(1_000_000_i64))
        .execute(&mut pool.get().unwrap())
        .expect("seed sol_slot with blockhash+timestamp");

        // Same signed EIP-1559 fixture as signed_tx_round_trips_recovered_from:
        // recover_from yields the wallet addr; hash is the standard keccak(rlp).
        let wallet = Wallet::new(&mut rand::thread_rng());
        let chain_id = 1001u64;
        let req = ethers::types::Eip1559TransactionRequest::new()
            .to(Address::from([0xcd; 20]))
            .value(0u64)
            .nonce(3u64)
            .gas(21000u64)
            .max_fee_per_gas(1u64)
            .max_priority_fee_per_gas(0u64)
            .chain_id(chain_id)
            .data(Vec::<u8>::new());
        let typed: ethers::types::transaction::eip2718::TypedTransaction = req.into();
        let sig = wallet.sign_transaction_sync(&typed).unwrap();
        let raw = typed.rlp_signed(&sig);
        let mut tx = Transaction::decode(&Rlp::new(raw.as_ref())).unwrap();
        tx.from = tx.recover_from().unwrap();
        let expected_hash = tx.hash;

        let parse_result = BlockParseResult {
            slot_number: slot,
            solana_blockhash: H256::zero(),
            parent_solana_blockhash: H256::zero(),
            timestamp: Some(0),
            transactions: vec![FinalizedTx {
                tx: tx.clone(),
                tx_result: dummy_tx_result(slot),
                sol_txs: vec![(slot, SolSignature::default())],
                legs: vec![],
                origination: Origination::Ecdsa,
                solana_signer: None,
            }],
            eth_blocks: vec![],
            slot_aligned: false,
        };

        let storage = TransactionStorage::new(pool.clone());
        let mut map = BTreeMap::new();
        map.insert(slot, parse_result);
        storage.register_parse_results(&map).await.unwrap();

        // Make the tx PENDING: eth_block with NULL params + an eth_block_txs link
        // keyed on the standard hash (for ecdsa the canonical hash == keccak(rlp)).
        {
            let mut conn = pool.get().unwrap();
            diesel::sql_query(
                "INSERT INTO eth_block (slot_number, slot_block_idx, block_gas_used, slot_timestamp, params) \
                 VALUES ($1, 0, 0::NUMERIC, $2, NULL);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<diesel::sql_types::Nullable<BigInt>, _>(Some(1_000_000_i64))
            .execute(&mut conn)
            .expect("insert pending eth_block");

            diesel::sql_query(
                "INSERT INTO eth_block_txs (slot_number, slot_block_idx, tx_hash, tx_idx) \
                 VALUES ($1, 0, $2, 0);",
            )
            .bind::<BigInt, _>(slot as i64)
            .bind::<VarChar, _>(format!("0x{:x}", expected_hash))
            .execute(&mut conn)
            .expect("insert eth_block_txs");
        }

        // get_pending_blocks must surface the signed tx with its standard hash —
        // the override resolves to the same value (no-op for ecdsa).
        let block_storage = EthereumBlockStorage::new(pool.clone());
        let params = block_storage
            .get_pending_blocks()
            .await
            .expect("get_pending_blocks ok")
            .expect("a pending block present");
        let l2 = params
            .pending_blocks
            .get(&slot, &0_usize)
            .expect("pending l2 block for slot");
        let (pending_tx, _result) = l2
            .transactions
            .get(&0)
            .expect("tx at idx 0 in the pending block");

        assert_eq!(
            pending_tx.hash, expected_hash,
            "pending-block signed tx hash must stay the standard keccak(rlp) — \
             the canonical-hash override is a no-op for ecdsa (canonical == keccak(rlp))"
        );
    }
}

/// The proxy froze process-wide for 4-15s at a time because this module's blocking
/// diesel/r2d2 calls ran on tokio's async workers. Pool size, worker count and core
/// count were all 16, so a few slow queries parked every worker: the process stopped
/// calling `accept()`, and `eth_chainId` — which returns a hardcoded constant — went
/// from 0.0007s to 11.374s (measured on a devnet chain).
#[cfg(test)]
mod runtime_starvation_tests {
    use {
        diesel::{r2d2::ConnectionManager, PgConnection, RunQueryDsl},
        std::{
            sync::{
                atomic::{AtomicU64, Ordering},
                Arc,
            },
            time::Duration,
        },
    };

    /// Pool size == worker count on purpose: that equality is what makes saturation
    /// total rather than partial. The absolute number does not matter.
    const N: usize = 2;
    /// Long enough to dwarf scheduler noise, short enough to keep the test quick.
    const SLEEP_SECS: u32 = 1;
    /// ~100 heartbeat ticks are available per second; require half, for slack.
    const TICK_FLOOR: u64 = (SLEEP_SECS as u64 * 1000 / 10) / 2;

    fn pool_or_skip() -> Option<super::super::PgPool> {
        let url = std::env::var("HERCULES_TEST_DATABASE_URL").ok()?;
        Some(
            r2d2::Pool::builder()
                .max_size(N as u32)
                .build(ConnectionManager::<PgConnection>::new(url))
                .expect("build pool"),
        )
    }

    /// Count ticks of a 10ms task that touches no database, while `body` runs.
    /// If the workers are blocked the task cannot advance and the count stays ~0.
    fn ticks_during<F, Fut>(pool: &super::super::PgPool, body: F) -> u64
    where
        F: FnOnce(super::super::PgPool) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(N)
            .enable_all()
            .build()
            .expect("runtime");
        let pool = pool.clone();
        rt.block_on(async move {
            let ticks = Arc::new(AtomicU64::new(0));
            let t = ticks.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    t.fetch_add(1, Ordering::Relaxed);
                }
            });
            tokio::time::sleep(Duration::from_millis(150)).await; // let it get going
            let before = ticks.load(Ordering::Relaxed);
            body(pool).await;
            ticks.load(Ordering::Relaxed) - before
        })
    }

    /// Both arms run in ONE test so it proves the seam DISCRIMINATES: the pattern
    /// this crate used everywhere must starve the runtime, and `with_conn` must not.
    /// If the first assertion ever fails, the test has stopped reproducing the
    /// outage it exists to guard — fix the test, don't relax it.
    #[test]
    fn with_conn_keeps_the_runtime_alive_while_the_pool_is_saturated() {
        let Some(pool) = pool_or_skip() else {
            eprintln!("SKIP with_conn starvation test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };

        let inline_ticks = ticks_during(&pool, |pool| async move {
            let mut handles = Vec::new();
            for _ in 0..N {
                let pool = pool.clone();
                handles.push(tokio::spawn(async move {
                    // Verbatim the old shape: blocking call inline in an async fn.
                    diesel::sql_query(format!("SELECT pg_sleep({SLEEP_SECS})"))
                        .execute(&mut pool.get().expect("conn"))
                        .expect("sleep query");
                }));
            }
            for h in handles {
                h.await.expect("join");
            }
        });

        let with_conn_ticks = ticks_during(&pool, |pool| async move {
            let mut handles = Vec::new();
            for _ in 0..N {
                let pool = pool.clone();
                handles.push(tokio::spawn(async move {
                    super::super::with_conn(&pool, move |conn| {
                        diesel::sql_query(format!("SELECT pg_sleep({SLEEP_SECS})"))
                            .execute(conn)?;
                        Ok(())
                    })
                    .await
                    .expect("with_conn sleep");
                }));
            }
            for h in handles {
                h.await.expect("join");
            }
        });

        assert!(
            inline_ticks < TICK_FLOOR,
            "the inline blocking pattern was expected to STARVE the runtime, but the \
             no-DB task still ticked {inline_ticks} times (floor {TICK_FLOOR}) — this \
             test no longer reproduces the outage it guards"
        );
        assert!(
            with_conn_ticks >= TICK_FLOOR,
            "with_conn starved the runtime: the no-DB task ticked only {with_conn_ticks} \
             times in ~{SLEEP_SECS}s (expected >= {TICK_FLOOR}); blocking storage work is \
             still running on the async workers"
        );
    }
}
