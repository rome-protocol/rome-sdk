# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [0.9.1]

Needs `mollusk` `v0.9.0`, as `v0.9.0` does. The new setting is off unless set.

### Added

- `ethereum_storage.fill_block_fields` (`pg_storage`): blocks and receipts are read with
  `logsBloom` computed from their logs, and a block with transactions with a `transactionsRoot`
  and `receiptsRoot` that are not the empty-list root. Nothing stored changes.
- `RomeEvmError::SolanaTransport` and `RomeEvmError::is_no_answer_from_node`: a send that failed
  because the Solana node gave no answer is told apart from a failed transaction. It prints like
  `Custom`, so messages are unchanged. `rome_solana::failover::no_answer_from_node` adds HTTP 429
  to the transport classes and leaves out -32005.
- Settings of the proxy that go with this release:
  [`docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md`](docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md) 1.14.

## [0.9.0]

Changes since the first source-available release. This release needs `mollusk` `v0.9.0`.
Every new setting is off by default; see
[`docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md`](docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md) and
[`docs/PRIORITY_FEE.md`](docs/PRIORITY_FEE.md).

### Added

- Gas price sources: `rome_dex_pool` (a constant-product Rome DEX pool) and `atlas_book` (two
  signed prices in an `AtlasBook` contract on the chain itself). Meteora and pool sources take
  a nested `fallback` source.
- Priority fee priced from the accounts a transaction writes (`PriFeeCfg::per_account`), with
  the bid fitted to the signed gas limit at send.
- Solana RPC failover (`solana.failover`) and a poll fallback for websocket confirmations
  (`solana.confirm.poll_on_ws_drop`).
- `safe` and `finalized` block tags (`RomeEVMClient::with_finalized_safe_tags`).
- Account discovery that sees the instructions running before a call in the same Solana
  transaction, with bounds and profiles (`rome_evm_client::tx::pre_ix`).
- Sender-bound EVM transaction ids for Solana-wallet transactions, and a lookup by the earlier
  id.
- Indexer: per-instruction transaction results; Rome calls made by CPI; Rome log lines only
  from the Rome program; refusal and refetch of truncated logs; an `evm_tx_sol_tx` row for
  every EVM transaction of a Solana transaction; indexing through the newest slot; recheck
  before finalization; removal of log and leg rows on cleanup; a reorg cursor that never moves
  forward; synthesis of deposit transactions for bridge settlements.
- Storage: Postgres reads on the blocking pool, bounded read admission, `eth_getLogs` size
  limits and faster slot bounds, receipt `logIndex` matching `eth_getLogs`.
- Single-account reads that keep the transport error
  (`single_account_reads_via_multiple`).
- CU and heap measurement with the whole program log (`measure_unlimited_log`), and
  consolidation of iterative plans with a high heap peak (`iterative_consolidate_high_heap`).
- Nine database migrations (`2026-11-03-000000` to `2026-11-18-000000`). Apply them before
  switching on the settings that need them; applying them does not rewrite stored rows.

### Changed

- The off-chain SVM (`mollusk`) takes rent and built-in programs again at an epoch change, and
  has a separate engine with a compute-unit limit for pre-instructions.
- The iterative leg ceiling `MAX_LEGS` is 160, and a plan that outgrows it says so.
- Provider URLs are reduced to scheme, host and port in logs and returned errors.

### Fixed

- Reading a Meteora DAMM v1 price from a pool with an empty token B reserve returns an error.
