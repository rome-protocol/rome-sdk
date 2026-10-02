# Changelog: `rome-jito-bundler`

All notable changes to the `rome-jito-bundler` crate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and the crate follows [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased] (pre-1.0)

No version has been tagged yet. The items below are available on the
default branch as a workspace dependency.

### Added

#### Core bundle surface
- Types: `BundlerConfig`, `Cluster`, `TipStrategy`, `LandingTarget`,
  `FallbackPolicy`, `BundleError`, `TimeoutReason`.
- HTTP client `JitoBundleClient`: `sendBundle`, `getBundleStatuses`,
  `getTipAccounts` (cache priming) and a `current_tip_floor` accessor.
- Tip-floor poller (`tip_floor::spawn_poller`), `TipFloorSnapshot` and
  `TipFloorSnapshot::percentile_lamports`.
- Tip-account selector (`tip_accounts::pick_random`).
- Submission state machine: `BundleBuilder::submit` returns a
  `BundleHandle`; `BundleHandle::await_outcome` polls Jito until a terminal
  state and dispatches `FallbackPolicy::FallbackToSequential` through the
  `SequentialFallback` trait.
- Tip-instruction builder (`build_tip_ix`).
- Provisional `LandingEstimate` and the pure `estimate()` function.
- Six Prometheus metrics behind `feature = "metrics"`
  (`rome_jito_bundle_{submitted,landed,dropped,fell_back}_total`,
  `rome_jito_bundle_landing_seconds`, `rome_jito_bundle_tip_lamports`),
  with no-op shims when the feature is off.

#### `TipStrategy::Custom` and rome-sdk re-export
- `TipStrategy::Custom(Arc<dyn Fn>)` for caller-supplied tip pricing.
- `rome-sdk` re-exports the crate as `rome_sdk::rome_jito_bundler`.

#### Multi-transaction bundles
- `BundleBuilder::from_txs` (1 to 4 inner transactions) and builder-style
  `add_tx()`. The tip transaction is appended internally, up to 4 inner
  plus 1 tip (Jito's limit of 5).
- Execution path for `FallbackPolicy::FallbackToSequential`.

#### `BundleOverrides` and explicit handle
- `BundleOverrides` for per-call overrides.
- `Rome::send_via_bundle_explicit` returns an un-awaited `BundleHandle`.

#### `TipStrategy::Adaptive`
- `TipStrategy::Adaptive { base_lamports, target_landed_pct, step_factor }`,
  driven by the crate's Prometheus counters under `feature = "metrics"`.
- `LandingEstimate` fills `recent_landed_n` / `recent_attempted_n` from the
  same counters.
- The step function in `estimate.rs` targets mainnet conditions and has not
  been calibrated on testnet (no `getTipFloor` there and little auction
  pressure).

#### `LeaderScheduleSource`
- `LeaderScheduleSource` trait
  (`async fn jito_coverage_pct(next_slot_count) -> Result<f32, BundleError>`)
  and `BundleBuilder::with_leader_schedule_source`.
- With no source wired, coverage defaults to `1.0` (an overestimate).
  Errors from the source also fall back to `1.0` with a `tracing::warn!`.
- Built-in `RpcLeaderScheduleSource` backed by Solana JSON-RPC
  (`getEpochInfo` + `getLeaderSchedule`) and a caller-supplied list of Jito
  validator pubkeys.

#### `LandingTarget::Likelihood`
- `LandingTarget::Likelihood { min_pct, poll_ms }`. `await_outcome`
  re-reads `LandingEstimate.probability` on every poll and returns
  `Err(Timeout(Likelihood))` once `probability * 100 < min_pct`.

#### `FallbackPolicy::RetryAsBundle`
- `FallbackPolicy::RetryAsBundle { max_attempts }`: retries as a bundle,
  preserving atomicity, reusing the original transactions within Solana's
  blockhash validity window (about 150 slots).

#### Examples and live end-to-end tests
- Three builder-pattern examples (`cardo_compose`, `compound_liquidate`,
  `metahook_callback`) that double as `#[ignore]`-gated end-to-end tests
  in `tests/e2e.rs`.
- `examples/jb7b_runner.rs`: submits a configurable number of bundles to a
  Block Engine and records per-bundle landing outcome and latency to CSV.
- `rome-sdk/examples/rhea_via_bundle.rs`: composes a `RheaTx` with
  `Rome::compose_rollup_tx` and sends it through
  `send_via_bundle_explicit`.
- `rome-sdk/examples/romulus_via_bundle.rs`: an EVM transaction and a
  native Solana instruction bundled atomically as a `RomulusTx`.

#### Proxy-side bundle dispatch
- `RomeEVMClient::send_transaction_via_bundle` dispatch path. Off by
  default; opt in with `BundlerConfig.evm_priority_fee_threshold_wei`.

#### Cluster and per-chain Block Engine selection
- `Cluster::Testnet` variant. `Cluster::Devnet` resolves to no Block
  Engine URL (Jito has no public Solana devnet Block Engine).
- Per-chain Block Engine override:
  `BundlerConfig.block_engine_url_per_chain: HashMap<u64, String>`,
  `BundlerConfig::resolve_block_engine_url(chain_id)` and
  `JitoBundleClient::new_for_chain(cfg, chain_id)`. Precedence: per-chain,
  then per-config, then per-cluster default. `JitoBundleClient::new(cfg)`
  keeps its previous behavior and skips the per-chain tier.

### Fixed

#### Inflight `Invalid` status treated as transient
- Right after `sendBundle`, the inflight status can be `Invalid` while the
  Block Engine is still validating the bundle. `await_outcome` previously
  treated this as `BundleError::Rejected`; it is now treated as transient.

#### Early exit on Block Engine `Failed`
- `getInflightBundleStatuses` is probed alongside `getBundleStatuses`. When
  the Block Engine reports `Failed`, the poll loop returns
  `BundleError::Rejected` instead of waiting out the slot window.

#### `Default` for `BundlerConfig`
- Added a manual `Default` impl so that downstream code building
  `BundlerConfig { .. }` literals keeps compiling when fields are added
  (use `..Default::default()`). Serde-deserialized and struct-literal
  configs now share the same defaults. The default cluster is `Disabled`,
  so a default config stays inert until explicitly enabled.
- Regression tests in `src/config.rs`:
  `struct_literal_compiles_without_per_chain_field_via_default`,
  `default_impl_yields_safe_disabled_config`,
  `pre_per_chain_field_config_still_deserializes`.

### Tests

#### Failure-mode coverage
- `handle_be_outage_mid_poll_surfaces_unreachable`: a Block Engine HTTP 500
  during polling surfaces as `BundleError::BlockEngineUnreachable(_)`,
  distinct from `Timeout`. Fallback does not fire on a transient outage.
- `likelihood_tip_floor_spike_triggers_timeout`: `evaluate_likelihood`
  re-reads the latest `TipFloorSnapshot` on every poll; a mid-flight
  snapshot change makes `Likelihood` return `Err(Timeout(Likelihood))` once
  probability drops below `min_pct`.
- `likelihood_leader_coverage_drop_triggers_timeout`: a stateful
  `LeaderScheduleSource` mock that drops from 1.0 to 0.0 drives the
  probability to zero and triggers `Err(Timeout(Likelihood))`.

### Known limitations

- `TipStrategy::Percentile` and `Custom` have no tip-floor data on Solana
  testnet, because Jito's `getTipFloor` is mainnet-only.
- `TipStrategy::Adaptive` is not calibrated.
- Without a wired `LeaderScheduleSource`, leader coverage defaults to
  `1.0` (an overestimate).
- No end-to-end example yet covers a cross-rollup `RemusTx` sent as a
  bundle.
