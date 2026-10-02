# rome-jito-bundler

Jito Block Engine bundle submission for the Rome SDK.

A Jito bundle is a group of up to five Solana transactions that land in
the same slot, in order, or not at all. This crate lets a caller compose
flows that need **all-or-nothing semantics across several Solana
transactions**, for example flows that exceed a single transaction's
compute, account or size budget but must still be atomic.

Bundling is off by default. `rome-sdk` only uses it when it is built with
a `BundlerConfig` (see [Using it from rome-sdk](#using-it-from-rome-sdk)).

## Surface

| Type | Notes |
|---|---|
| `BundleBuilder` | `from_single_tx`, `from_txs` (1 to 4 inner transactions) and builder-style `add_tx()`. A tip transaction is appended internally, so a bundle holds at most 4 inner transactions plus 1 tip (Jito's limit of 5). |
| `BundleHandle` | Returned by `BundleBuilder::submit`. `await_outcome()` polls the Block Engine (`getBundleStatuses`, plus `getInflightBundleStatuses`) until a terminal state and applies the configured fallback policy. |
| `BundleOutcome` | `Landed { sigs, slot, tip_requested_lamports }`, `FellBackToSequential { sig, why, .. }` or `Failed { reason }`. |
| `TipStrategy` | `Fixed { lamports }`; `Percentile { p }` (25, 50, 75, 95 or 99, from the tip-floor feed); `Custom(Arc<dyn Fn>)` for caller-supplied pricing; `Adaptive { base_lamports, target_landed_pct, step_factor }`, which reads the crate's own landed/attempted counters when the `metrics` feature is enabled. |
| `LandingTarget` | `BySlots { slots }` (about 400 ms per slot); `ByDeadline { deadline_unix_secs }`; `Likelihood { min_pct, poll_ms }`, which re-evaluates the landing estimate on every poll and gives up once `probability * 100 < min_pct`. |
| `FallbackPolicy` | `NeverFallback` (atomic or nothing); `FallbackToSequential` (single-transaction bundles only, through the `SequentialFallback` trait; `SolanaTowerFallback` resubmits through `SolanaTower`); `RetryAsBundle { max_attempts }` (resubmits as a bundle, preserving atomicity, within the original blockhash validity window). |
| `LandingEstimate` | Returned by `BundleBuilder::estimate_landing()`: landing probability, tip percentile, p50/p75/p90/p95 tip levels and recent landed/attempted counts. The pure `estimate()` function accepts synthetic inputs for testing. The model is provisional. |
| `LeaderScheduleSource` | Trait providing the share of upcoming leader slots held by Jito-enabled validators (`async fn jito_coverage_pct(next_slot_count)`). `RpcLeaderScheduleSource` implements it with Solana JSON-RPC (`getEpochInfo` + `getLeaderSchedule`) and a caller-supplied list of Jito validator pubkeys. Wire it with `BundleBuilder::with_leader_schedule_source`. With no source, or when the source returns an error, coverage is taken as `1.0` (an overestimate) and a warning is logged. |
| `BundlerConfig` | Cluster (`Mainnet`, `Testnet`, `Devnet`, `Disabled`); `block_engine_url` override; `block_engine_url_per_chain: HashMap<u64, String>` keyed by Rome chain ID; default tip strategy, landing target and fallback policy; min/max tip lamports; `poll_interval_ms`; `http_timeout_ms`; `enable_for_cross_rollup`; `evm_priority_fee_threshold_wei` (opt-in threshold for proxy-side bundle dispatch via `RomeEVMClient::send_transaction_via_bundle`). Implements `Default` (cluster `Disabled`), so struct literals can use `..Default::default()`. |
| `JitoBundleClient` | HTTP client for `sendBundle`, `getBundleStatuses`, `getInflightBundleStatuses` and `getTipAccounts`. `JitoBundleClient::new_for_chain(cfg, chain_id)` honors per-chain URL overrides; `JitoBundleClient::new(cfg)` skips the per-chain tier. |

Block Engine URL precedence: per-chain override, then `block_engine_url`,
then the cluster default. `Cluster::Devnet` has no public Jito Block
Engine and resolves to no URL unless an override is set.
`Cluster::Disabled` makes `submit()` return an error without any HTTP
call, which suits local validators and CI.

Other helpers: `tip_floor::spawn_poller` and `TipFloorSnapshot` (tip-floor
feed), `tip_accounts::pick_random` (tip account selection) and
`build_tip_ix` (the tip transfer instruction).

### Metrics

With the default `metrics` feature, the crate registers six Prometheus
metrics against the default registry (via `rome-obs/prometheus`):
`rome_jito_bundle_submitted_total`, `rome_jito_bundle_landed_total`,
`rome_jito_bundle_dropped_total`, `rome_jito_bundle_fell_back_total`,
`rome_jito_bundle_landing_seconds` and `rome_jito_bundle_tip_lamports`.
Without the feature these calls are no-ops.

## Using it from rome-sdk

`rome-sdk` re-exports the crate as `rome_sdk::rome_jito_bundler`, so a
separate dependency is not required.

- `Rome::new_with_config_and_bundler(config, gas_price_mul, Some(bundler_config))`
  creates a `Rome` with a Jito client.
- `Rome::send_and_confirm` routes a transaction through a bundle when
  `enable_for_cross_rollup` is set and the transaction is cross-rollup or
  cross-chain; otherwise it uses `SolanaTower`.
- `Rome::send_via_bundle_explicit(tx, overrides)` always submits through
  the bundler and returns the `BundleHandle` without awaiting it.
- `BundleOverrides` overrides the tip strategy, landing target or
  fallback policy for one call.

## Building and testing

This crate depends on `rome-solana`, which pulls in `rome-evm`, so a
network feature is required (see the workspace
[README](../README.md#building-and-testing)):

```bash
cargo test -p rome-jito-bundler --features ci
```

The unit and integration tests use mocked HTTP endpoints. The tests in
`tests/e2e.rs` talk to a live Solana validator and Jito Block Engine; they
are marked `#[ignore]` and are skipped by default. To run them, set the
endpoint environment variables listed at the top of `tests/e2e.rs`, then:

```bash
cargo test -p rome-jito-bundler --features ci --test e2e -- --ignored --nocapture
```

When the endpoint variables are unset, these tests print a message and
return early.

## Examples

```text
rome-jito-bundler/examples/
├── cardo_compose.rs        # three-transaction atomic intent (swap + lend + claim) with RetryAsBundle
├── compound_liquidate.rs   # two-transaction liquidate + collateral claim with NeverFallback and a Custom tip
├── metahook_callback.rs    # token transfer + EVM callback + post-update
└── jb7b_runner.rs          # submits many small bundles to a Block Engine and records landing rate and latency to CSV

rome-sdk/examples/
├── rhea_via_bundle.rs      # a RheaTx through Rome::send_via_bundle_explicit
└── romulus_via_bundle.rs   # a RomulusTx (EVM tx + native Solana instruction) as one bundle
```

Each example reads its endpoints, keypair paths and tuning values from the
environment variables listed at the top of the example file. Use test
keys only. For example:

```bash
cargo run -p rome-jito-bundler --example cardo_compose --features ci
cargo run -p rome-sdk --example rhea_via_bundle --features ci
```

Pick `--features testnet` or `--features mainnet` instead of `ci` to match
the Rome EVM deployment you target.

## Caveats

1. **The tip is paid by the operator.** The bundle payer funds the Jito
   tip from its own SOL balance. There is no mechanism to charge the tip
   to the end user or refund it on fallback.
2. **Wire a `LeaderScheduleSource` in production.** Without one, leader
   coverage is assumed to be `1.0`, which overestimates the landing
   probability when few upcoming leaders run Jito.
3. **Start the tip-floor poller first.** `estimate_landing` and
   `TipStrategy::Percentile` / `Custom` need a cached `TipFloorSnapshot`
   and return `BundleError::Config` when none is available. Let
   `tip_floor::spawn_poller` run for at least one tick (default
   `poll_interval_ms = 5000`) before submitting. Jito's `getTipFloor` is
   only available on mainnet; on testnet the snapshot stays empty, so use
   `TipStrategy::Fixed` there.
4. **No public Block Engine on Solana devnet.** Use `Cluster::Testnet`
   for Solana testnet, set `block_engine_url` for a self-hosted Block
   Engine, or use `Cluster::Disabled`.
5. **`TipStrategy::Adaptive` is not calibrated.** Its step function in
   `src/estimate.rs` is intended for mainnet conditions and has not been
   tuned against real tip distributions.
6. **An inflight `Invalid` status is transient.** Right after
   `sendBundle`, `getInflightBundleStatuses` can report `Invalid` while
   the Block Engine is still processing the bundle; it then moves to
   `Pending` and `Landed`. The poll loop only stops early on `Failed`.
7. **`FallbackToSequential` gives up atomicity.** It resubmits a
   single-transaction bundle as an ordinary transaction. Use
   `NeverFallback` or `RetryAsBundle` when atomicity matters.

See [CHANGELOG.md](CHANGELOG.md) for the change history.
