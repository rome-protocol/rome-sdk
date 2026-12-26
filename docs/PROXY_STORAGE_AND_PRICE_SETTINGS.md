# Proxy, indexer and price-source settings

A reference for operators who run a Rome proxy and the Hercules indexer (both in
[rome-apps](https://github.com/rome-protocol/rome-apps)). The settings below are implemented in
this SDK, or passed to it by the proxy. The proxy and Hercules read them from their YAML files.

Rules for the settings in section 1:

- Every setting here is off by default. With the key absent, answers, errors and SQL are those
  of the service without it. Two exceptions: `statement_timeout_sec` is 60 seconds unless set
  to `0`, and the migrations of `one_leg_per_evm_tx` apply whatever the setting (with it off,
  Hercules writes at most one `evm_tx_sol_tx` row per Solana transaction, with a statement of
  its own).
- Switch settings on one at a time and check real sends and reads after each.
- Where a setting needs a database migration, apply the migration first. Neither the SDK nor
  Hercules runs migrations itself.

Keys named `ethereum_storage.*`, `solana.*` or "proxy, top level" belong to the proxy. Keys
named `storage.*`, `block_loader.*` or `rollup_indexer.*` belong to Hercules.

## 1. Indexer, storage and proxy settings

| Key | Default | What it does |
|---|---|---|
| `finalized_safe_tags` (proxy, top level) | `false` | Serves the block tags `safe` and `finalized`. See 1.1. |
| `ethereum_storage.pg_reads_off_workers`, `storage.pg_reads_off_workers` | `false` | Runs Postgres reads on the blocking pool instead of a tokio worker. Writes are unchanged. |
| `block_loader.index_head_slot`, `rollup_indexer.index_head_slot` | `false` | Indexes through the newest slot. Set both. See 1.2. |
| `block_loader.finalize_after_recheck` | `false` | Rechecks the stored blocks of a finalizing slot before marking it Finalized. See 1.3. |
| `block_loader.finalize_interval_ms` | absent | Runs the finalized update at least this often. See 1.2. |
| `rollup_indexer.reorg_cursor_never_forward` | `false` | A reorg event moves the parser cursor to the lower of the event slot and the slot the pass stopped at. |
| `ethereum_storage.get_logs_index_bounds` | `false` | Faster `eth_getLogs` over wide block ranges. Exact only on slot-aligned chains. See 1.4. |
| `ethereum_storage.connection.statement_timeout_sec`, `storage.connection.statement_timeout_sec` | `60` | Server-side limit in seconds on one query. `0`: no `statement_timeout` is set. |
| `ethereum_storage.pg_read_max_in_flight` and four related keys | off | Limits on reads and on `eth_getLogs` results. See 1.5. |
| `rollup_indexer.block_parser.per_instruction_tx_result` | `false` | Each EVM tx of a Solana tx with several Rome instructions takes the events, exit reason and gas of its own instruction. |
| `rollup_indexer.block_parser.index_cpi_rome_calls`, `block_loader.index_cpi_rome_calls` | `false` | Indexes Rome calls that another Solana program makes by CPI. See 1.6. |
| `rollup_indexer.block_parser.rome_program_logs_only` | `false` | Counts a `Program data:` line only when the Rome program wrote it. Recommended on. See 1.7. |
| `rollup_indexer.block_parser.reject_truncated_logs` | `false` | Does not index a Rome instruction whose log the runtime cut. Recommended on. See 1.7. |
| `block_loader.refetch_truncated_logs` | `false` | Fetches a transaction with a cut log once more from the primary providers before storing it. |
| `storage.one_leg_per_evm_tx` | `false` | Writes an `evm_tx_sol_tx` row for every EVM tx of a Solana tx. See 1.8. |
| `storage.clean_from_slot_removes_logs_and_legs` | `false` | The cleanup of a slot range also deletes its `evm_log` and `evm_tx_sol_tx` rows. Needs migration `2026-11-04-000002`. |
| `ethereum_storage.receipt_log_index_fix` | `false` | A receipt's `logIndex` equals the one `eth_getLogs` returns. Changes reads only. |
| `ethereum_storage.fill_block_fields` | `false` | Blocks and receipts are served with `logsBloom`; a block with transactions no longer shows the empty-list `transactionsRoot` and `receiptsRoot`. Changes reads only. See 1.14. |
| `solana.single_account_reads_via_multiple` | `false` | A single-account read uses `getMultipleAccounts`, so a node error stays a transport error. Needs the in-process emulator build. |
| `measure_unlimited_log` (proxy, top level) | `false` | The CU and heap measurement keeps the whole program log. Turn it on only when the RPC nodes record the full log and `reject_truncated_logs` is on. |
| `iterative_consolidate_high_heap` (proxy, top level) | `false` | Iterative plans also consolidate legs whose heap peak is above the headroom line. |
| `emulate_pre_instructions` (proxy, top level) | `false` | Lets a request carry `opts.preInstructions`. See 1.9. |
| `rollup_indexer.block_parser.settle_deposit_synthesis` | absent | Stores a deposit-typed tx for each inbound bridge settlement. See 1.10. |
| `rollup_indexer.block_parser.solana_v1_sender_bound_id_slot`, `ethereum_storage.solana_v1_old_id_lookup`, `solana_v1_sender_bound_id` | off | Sender-bound ids for Solana-wallet transactions. See 1.11. |
| `block_loader.client.emergency_providers` | absent | Solana RPC providers tried after the primary ones. See 1.12. |
| `solana.failover`, `solana.confirm.poll_on_ws_drop` | off | Solana RPC failover for the proxy. See 1.13. |
| `logs_by_block_hash`, `shutdown_drain_ms`, `transport_errors_as_internal` (proxy, top level) | `false`, `0`, `false` | `eth_getLogs` by block hash; drain on SIGTERM/SIGINT; a Solana node that gives no answer is `-32603`. See 1.14. |

### 1.1 `finalized_safe_tags`

With it on, `safe` is the block `latest` returns. `finalized` is the newest produced Rome block
whose Solana slot the indexer has marked Finalized: never above `latest`, and block 0 until such
a block exists. No extra Solana call is made; `finalized` lags while the indexer is behind the
head and never runs ahead of it.

What a tag does depends on the method:

- Block lookups (`eth_getBlockByNumber`, `eth_getBlockReceipts`,
  `eth_getBlockTransactionCountByNumber`, `eth_getTransactionByBlockNumberAndIndex`,
  `eth_feeHistory`): with the setting off, `safe` and `finalized` are refused. `earliest` and
  `pending` are refused whether it is on or off, except that `eth_getBlockByNumber` answers
  `pending` as `latest`.
- Log queries (`eth_getLogs`, `eth_newFilter`): with the setting off, `safe` and `finalized`
  are not refused; both are treated as `latest`. `earliest` is block 0 and `pending` is
  `latest`, on or off.
- State reads (`eth_call`, `eth_getBalance`, `eth_getCode`, `eth_getTransactionCount`,
  `eth_getStorageAt`): the setting does not change them. They answer `safe` and `finalized`
  with the latest state, on or off.

### 1.2 `index_head_slot` and `finalize_interval_ms`

With `index_head_slot` on, the block loader loads through the confirmed slot itself and the
rollup indexer parses through the newest stored slot. Off, each stops one slot short. Set the
key under both `block_loader` and `rollup_indexer`.

The finalized update runs in the caught-up pass, the pass with nothing left to load. Set
`finalize_interval_ms` together with `index_head_slot`: the loader then also runs the update in
other passes whenever it has not run for that many milliseconds. Start with a few seconds.

```yaml
block_loader:
  index_head_slot: true
  finalize_interval_ms: 5000
rollup_indexer:
  index_head_slot: true
```

### 1.3 `finalize_after_recheck`

The loader reads the stored blocks of a finalizing slot, rechecks them against the finalized
chain, and only then marks the slots Finalized. A changed block is replaced, and the Rome data
built from the old one is deleted and parsed again. A slot every provider reports as skipped is
removed. A failed recheck is logged, leaves the slot unmarked and is retried on the next pass.

Apply migrations `2026-11-03-000000`, `2026-11-03-000001`, `2026-11-04-000002` and
`2026-11-04-000003` before turning it on.

The walk for unfinalized slots reads at most 1000 Finalized rows in a row, so an unfinalized
slot under a run of 1000 or more is not reached.

### 1.4 `get_logs_index_bounds`

On, `eth_getLogs` finds the slot bounds of the block window from its two ends and stops reading
once the result cap is reached. It returns the same rows in the same order as the function used
when it is off.

It is exact only where Hercules runs `parse_mode: single_state_slot_aligned`, where the block
number is the slot. Keep it off on `single_state` chains. `get_logs_index_bounds_guard: true`
makes the proxy check this at start (one scan of `eth_block`) and refuse to start if a block
number differs from its slot.

Apply migrations `2026-11-04-000000` and `2026-11-04-000001` before turning it on. With the
first missing, every `eth_getLogs` fails.

### 1.5 Read and result limits

All are under `ethereum_storage`.

| Key | What it does |
|---|---|
| `pg_read_max_in_flight` | At most this many Postgres reads in flight. A read past the limit fails at once with `too many database reads in flight`. |
| `pg_read_max_wait_ms` | With the key above: a read that has waited longer than this for a worker and a connection is abandoned without running. |
| `get_logs_max_logs` | `eth_getLogs` fails with `returned more than N logs` instead of returning more. It never truncates. |
| `get_logs_max_response_bytes` | The same, for an estimate of the JSON size of the matching logs. |
| `get_logs_index_bounds_guard` | See 1.4. |

### 1.6 CPI'd Rome calls

A Rome call that another Solana program makes by CPI gets a receipt and logs like a top-level
one, from its own slice of the transaction's log.

- Set `index_cpi_rome_calls` under both `block_loader` (keeps the transactions whose only Rome
  instruction is a CPI) and `rollup_indexer.block_parser` (parses them). Hercules refuses to
  start when the two differ.
- It requires `rollup_indexer.block_parser.per_instruction_tx_result`.
- It applies to slots indexed after it is on. Stored rows are not rewritten.

The sender of a CPI'd `DoTxUnsigned` is found among the accounts of the call. When the indexer
cannot tell which account signed, it records the call with `from` = the zero address, logs an
error and raises the `cpi_rome_call_not_indexed` counter; when it finds none, the call is not
indexed, with the same error and counter.

```yaml
rollup_indexer:
  block_parser:
    per_instruction_tx_result: true
    index_cpi_rome_calls: true
block_loader:
  index_cpi_rome_calls: true
```

### 1.7 Log checks

`rome_program_logs_only`: a `Program data:` line counts as Rome's only when the Rome program is
the innermost open invocation at that line. An ignored marker line is logged as an error and
raises `rome_log_foreign_marker_ignored`. A slice whose runtime lines do not nest is read as
with the setting off and raises `rome_log_unattributed`.

`reject_truncated_logs`: a Rome instruction whose log the runtime cut (`Log truncated`) gets no
receipt, logs or legs, an error line and the `rome_log_truncated_total` counter. A larger
`--log-messages-bytes-limit` on the RPC nodes makes such cuts rarer.

Both apply to slots indexed after they are on. We recommend turning both on for a new chain
from the start.

`block_loader.refetch_truncated_logs` is a separate setting: before the loader stores a
transaction whose log is cut, it fetches it once more from the primary providers and stores the
new copy if its log is whole. We recommend leaving it off: the refetched copy is not checked
against the slot.

### 1.8 `one_leg_per_evm_tx`

One Solana transaction can carry several EVM transactions. With the setting on, each gets its
own `evm_tx_sol_tx` row. It applies to slots indexed after it is on.

Apply migrations `2026-11-12-000000` and `2026-11-12-000001` first.

If you also run the explorer from rome-apps, prepare it before you switch this on. Its mirror,
`rome-via-sync`, must no longer have a unique index on
`(chain_id, slot_number, sol_signature)` (its migrations
`0021_evm_tx_sol_tx_slot_sig_index` and `0022_evm_tx_sol_tx_drop_slot_sig_unique`), and
`scope_shared_sol_tx` must be on in the `[features]` block of `rome-via-enrich`. With the index
still there, the mirror stops copying these rows at the first Solana transaction that has two
of them. With a rome-apps version that lacks these migrations or that setting, leave
`one_leg_per_evm_tx` off.

To go back to an indexer version that does not know the setting: turn it off, check that no two
rows share `(slot_number, sol_signature)` (delete the extra ones), then run the down migration
of `2026-11-12-000001`.

### 1.9 Pre-instructions

A request may carry instructions that run before the call in the same Solana transaction, so
that emulation sees their effect. It is opt-in per request (`opts.preInstructions`) and behind
`emulate_pre_instructions`; while the switch is off, such a request is refused. The switch needs
the proxy's read pool (`read_pool_enabled`, on by default).

The proxy picks a limits profile from `opts.profile`, else from `call.to`, else the default.
The default profile adds no programs and uses `pre_instruction_limits`.

| Limit | Default | Fixed ceiling |
|---|---|---|
| `max_instructions` | 8 | 8 |
| `max_accounts_per_instruction` | 16 | 32 |
| `max_distinct_accounts` | 16 | 32 |
| `max_account_bytes` | 16 KiB | 64 KiB |
| `max_total_bytes` | 64 KiB | 256 KiB |
| `max_cu` | 1,400,000 | 1,400,000 |

A named profile (`pre_instruction_profiles[]`) has a `name`, `contracts`, `added_programs` (at
most 4; never the Rome program, a loader or a builtin) and optional `limits`. Allowed programs
are System, SPL Token, Token-2022, the associated token account program, Rome `ActivateAta` and
the profile's added programs.

```yaml
emulate_pre_instructions: true
pre_instruction_limits:
  max_cu: 1000000
pre_instruction_profiles:
  - name: example
    contracts: ["0x..."]
    added_programs: []
```

### 1.10 `settle_deposit_synthesis`

For each `settle_inbound_bridge_v2` instruction of this chain at or after `enable_slot`, the
parser stores one deposit-typed (`0x7E`) transaction: `from` and `to` are the user, `value` is
the bridged amount in wei, with no calldata, no gas and no logs.

| Key | Meaning |
|---|---|
| `enable_slot` | Required. Slots below it are never synthesized. |
| `gas_mint_decimals` | Required. Decimals of the chain's gas mint. |

There is no backfill. Set the same values on every indexer of a chain.

```yaml
rollup_indexer:
  block_parser:
    settle_deposit_synthesis:
      enable_slot: 123456789
      gas_mint_decimals: 6
```

### 1.11 Sender-bound ids of Solana-wallet transactions

From `solana_v1_sender_bound_id_slot` on, a Solana-wallet external-V1 transaction is stored
under

`id = keccak256("RomeSolanaV1TxId" || signing_hash || ed25519 pubkey)`

where `signing_hash = keccak256(0x02 || body)` is what the wallet signs (16 ASCII bytes of tag,
32-byte hash, 32-byte key). Test vector: `signing_hash = 0x11..11`, `pubkey = 0x22..22` gives
`0x058941a9f39cf113eb00c09c504e88080690a27d80243508e5c9227a257db3a7`.

Order to turn it on:

1. Apply migration `2026-11-18-000000`.
2. `ethereum_storage.solana_v1_old_id_lookup` on in every proxy, before the slot, so a lookup by
   the signing hash still finds the transaction.
3. The same `solana_v1_sender_bound_id_slot` on every indexer of the chain, a slot that is still
   ahead; change the indexers in a quiet window.
4. `solana_v1_sender_bound_id` and `solana_v1_sender_bound_id_slot` in the proxies, so that
   sends return the new id once the slot is reached.

To go back: turn `solana_v1_sender_bound_id` off first, then unset the slot. Rows stored since
the slot keep their new ids, but re-indexing those slots without the setting rewrites them to
the old ids.

### 1.12 `emergency_providers`

For a block or transaction load, the client tries the `providers` that hold the slot in the
order written, then the `emergency_providers` that hold it. On an error it moves to the next;
when all fail, the list is tried again after `retry_int_sec`, up to `block_retries` or
`tx_retries` times. `refetch_truncated_logs` uses the primary `providers` only.

```yaml
block_loader:
  client:
    providers: ["https://primary-a", "https://primary-b"]
    emergency_providers: ["https://emergency-a"]
```

### 1.13 RPC failover and the confirmation poll

Keys of the proxy's `solana` block. With them absent, the client is built as before and no
failover metric is exposed.

```yaml
solana:
  rpc_url: <primary node>
  failover:
    enabled: true
    urls: ["<fallback node url>"]   # ordered, never the primary; may carry a key
    probe_interval_up_ms: 5000
    probe_interval_down_ms: 1000
    fail_to_switch: 2
    probe_ok_to_return: 2
    max_slot_lag: 25
    request_timeout_ms: 5000
  confirm:
    mode: ws
    poll_on_ws_drop: true
```

- While the primary is in use, the fallback gets no traffic. A call that fails with a transport
  failure (connect error, timeout, 5xx, io error, JSON-RPC -32005) is retried once on the
  fallback. An application error passes through.
- After `fail_to_switch` consecutive transport failures or failed probes the fallback is used.
  Probes of the primary check `getHealth`, that the slot advances and, while on the fallback,
  that the primary is at most `max_slot_lag` slots behind it. `probe_ok_to_return` healthy
  probes in a row switch back.
- The transaction-history reads the indexer uses go to the primary only, as do the price
  sources, the priority-fee poll and the websocket confirmation stream.
- URLs are redacted in logs, metrics and errors.
- Metrics: `rome_solana_failover_active`, `rome_solana_failover_switches_total`,
  `rome_solana_failover_call_failures_total`, `rome_solana_failover_calls_total`,
  `rome_solana_failover_probe_total`. Alert on the fallback being in use and on a sustained rate
  of switches.

`poll_on_ws_drop` (with `mode: ws` and `on_ws_fail: poll`): when every websocket stream drops
while a signature is awaited, a `getSignatureStatuses` poll also starts for it.

### 1.14 `fill_block_fields`, `logs_by_block_hash`, `shutdown_drain_ms`, `transport_errors_as_internal`

All four are proxy settings and all are off by default.

`ethereum_storage.fill_block_fields` (`pg_storage` only; `EthereumBlockStorage::with_fill_block_fields`
in this SDK) is computed when a block or receipt is read. Nothing stored changes and no reindex is
needed.

- A receipt's `logsBloom` is the bloom of its logs (addresses and topics).
- A block with transactions has the `logsBloom` of all their logs (one more query), and
  `transactionsRoot` and `receiptsRoot` set to `0x00..01`. These are markers, not tries: clients
  such as go-ethereum only check a root against the empty-list root. The block hash is the Solana
  blockhash and does not depend on them; the indexer and the block producers do not read them.
- A block without transactions is unchanged.

`logs_by_block_hash`: `eth_getLogs` with `blockHash` answers with the logs of exactly that block,
with the address and topic filters. `blockHash` with `fromBlock` or `toBlock`, or a value that is
not a 32-byte hex hash, is `-32602`. An unknown hash is `-32000 unknown block`. Off, `blockHash`
is ignored and the latest block answers. Filters and subscriptions are not changed.

`shutdown_drain_ms` (milliseconds, `0` = off): on SIGTERM or SIGINT the proxy stops accepting
connections, lets the requests in progress and their sends finish, and exits `0` when they are
done or when the time is up, logging what was left. While it is set, each send runs in its own
task, so it finishes even if its client disconnects. `/healthz` (on `metrics_host`) answers `503`
while draining. The container stop time must be longer than this value.

`transport_errors_as_internal`: a connect error, timeout, io error, HTTP 5xx or HTTP 429 from the
Solana node reaches the client as `-32603` `Solana node request failed`, with no `data`. Reverts,
emulation errors, Solana program errors and JSON-RPC error answers from the node are unchanged.
The cause is logged at `warn`, except for a handler that panicked on the request's own task
(`eth_estimateGas`, for one): then only the panic line is logged, without the cause when
`redact_panic_payloads` is on. Nothing is retried.

## 2. Price sources

The proxy's `price_manager` block names where the price of the chain's gas token comes from. A
chain whose gas token is SOL needs none.

| `type` | Keys | `fallback` | Source |
|---|---|---|---|
| `meteora_damm_v1_pool` | `pool_address`, `min_price`, `max_price` | optional | Reserve ratio of a Meteora DAMM v1 pool. |
| `meteora_damm_v2_pool` | `pool_address`, `min_price`, `max_price` | optional | `sqrt_price` of a Meteora DAMM v2 pool. |
| `rome_dex_pool` | `dex_program`, `pool`, `min_price`, `max_price`, `min_sol_reserve` | optional | Reserve ratio of a constant-product pool of the Rome DEX program. |
| `atlas_book` | `book_address`, `base_feed`, `quote_feed`, `max_age_s`, `min_price`, `max_price` | optional | Two signed prices in an `AtlasBook` contract on this chain, read from Solana. |
| `fixed` | `price` | ignored | A constant. No pool, no RPC. |
| `hermes_api` | `url` | ignored | A Pyth Hermes endpoint. |

The price is **gas tokens per SOL**. `fixed.price`, `min_price` and `max_price` use the same
unit; `min_sol_reserve` is an amount of SOL. `eth_gasPrice` is built from this rate with a 2%
reserve, and a send must carry at least the price without the reserve.

`min_price` and `max_price` clamp the price. The gas price accepts a rate strictly between 1e-9
and 1e9. On `rome_dex_pool` and `atlas_book` a bad clamp (not finite, not positive, or minimum
above maximum; on `atlas_book` a minimum equal to the maximum too) stops the proxy at start,
in a nested fallback too.

### 2.1 `rome_dex_pool`

Each poll (every 15 s) reads the pool, its two vaults and its two mints in one call. The price
is the reserve ratio adjusted for the mints' decimals. A read is refused when the pool account
is not owned by `dex_program` or is not at its canonical address; the pool is not an
initialized constant-product pool; a vault holds less than its protocol fees; one side is not
WSOL or the other is not the chain's gas mint; the SOL reserve is below `min_sol_reserve` or a
side is empty; or the price is outside the accepted range.

### 2.2 `atlas_book`

| Key | Meaning |
|---|---|
| `book_address` | The `AtlasBook` contract on this chain (`0x`, 20 bytes). |
| `base_feed` | Feed id of SOL/USD (bytes4, `0x` hex). |
| `quote_feed` | Feed id of the chain's gas token / USD. |
| `max_age_s` | Oldest accepted age in seconds, applied to each feed. |
| `min_price`, `max_price` | Optional clamp. |
| `fallback` | Optional, any `price_manager` block. |

The price is `base_feed / quote_feed`. The source reads the book's storage accounts from Solana
and never calls its own chain, so the contract at `book_address` must keep its `_entries`
mapping at storage slot 4. A read is refused when an account or record is missing, the
status of a feed is not live, a price is zero, a timestamp is older than `max_age_s` or after
the Solana clock, or the rate is outside the accepted range. Something has to keep the book up
to date: keep a pool or `fixed` source below it as `fallback`.

An unknown key in an `atlas_book` block fails at start, so a misspelled guard is not silently
ignored. Quote `book_address`, `base_feed` and `quote_feed` in YAML: an unquoted `0x...` is read
as a number.

```yaml
price_manager:
  type: atlas_book
  book_address: "0x..."
  base_feed: "0x0000027b"
  quote_feed: "0x0000028a"
  max_age_s: 300
  fallback:
    type: rome_dex_pool
    dex_program: <dex program id>
    pool: <pool address>
```

### 2.3 Fallback chains

A pool or book source can name a `fallback`, nested to any depth.

- A source is read every 15 s. After a failed read it is retried after 1 s (a Meteora source
  only when it is part of a chain).
- After a failed read the source keeps serving its last good price for up to one interval, then
  serves its fallback. With no good price yet it serves the fallback. When it reads again it
  serves its own price again.
- If the fallback has no price either, the source keeps serving its last good price. A source
  with no fallback does the same while it cannot be read.
- At start, a source with a fallback that cannot be read starts on the fallback. Without a
  fallback, an unreadable source at start is an error. A fallback that cannot start does not
  stop the proxy; its start is retried every second.
- A fallback that stops after it has started stops the source above it, and with it the proxy.

Failed reads are logged at error level, once per interval while they continue, and a change of
the serving source is logged at info level.

```yaml
price_manager:
  type: rome_dex_pool
  dex_program: <dex program id>
  pool: <pool address>
  min_sol_reserve: 1
  fallback:
    type: meteora_damm_v1_pool
    pool_address: <pool address>
    fallback:
      type: fixed
      price: 10
```
