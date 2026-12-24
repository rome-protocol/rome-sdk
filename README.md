# Rome SDK

Rust SDK for building on Rome Protocol. Rome runs EVM chains whose state
lives on Solana and is executed by the Rome EVM on-chain program. The SDK
composes signed EVM transactions (and optionally native Solana
instructions) into Solana transactions, submits them, and tracks
confirmation.

This repository is **source-available** under an all-rights-reserved
license that permits personal, non-commercial use. See
[License](#license).

---

## Table of contents

- [Overview](#overview)
- [Workspace crates](#workspace-crates)
- [Repository layout and prerequisites](#repository-layout-and-prerequisites)
- [Building and testing](#building-and-testing)
- [Cargo features](#cargo-features)
- [Using the SDK from another project](#using-the-sdk-from-another-project)
- [Configuration](#configuration)
- [API overview](#api-overview)
- [Examples](#examples)
- [Observability](#observability)
- [Terminology](#terminology)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

The SDK supports three kinds of transactions:

| Type | Description | Struct |
|------|-------------|--------|
| **Single rollup** | One EVM transaction on one Rome chain | `RheaTx` |
| **Cross-rollup** | Several EVM transactions on different Rome chains, executed atomically in one Solana transaction | `RemusTx` |
| **Cross-chain** | EVM transactions plus native Solana instructions, executed atomically in one Solana transaction | `RomulusTx` |

Each transaction is settled on Solana by the Rome EVM program. Large EVM
transactions that do not fit in one Solana transaction (1232-byte limit)
are staged across several Solana transactions using holder accounts.

### Transaction lifecycle

```
User signs EVM tx
      |
      v
Rome::compose_*_tx()
      |-- TxBuilder: validate, emulate, estimate gas
      |-- ResourceFactory: acquire payer + holder / fee recipient
      '-- build Solana instructions
                |
                v
Rome::send_and_confirm()
      |-- SolanaTower: submit to Solana RPC (optionally via a Jito bundle)
      |-- poll confirmation
      '-- return Solana signature
```

For `RemusTx` and `RomulusTx`, every EVM instruction (and every Solana
instruction for `RomulusTx`) goes into one Solana transaction, so they
all succeed or all fail together.

---

## Workspace crates

| Crate | Purpose |
|-------|---------|
| `rome-sdk` | Main entry point: `Rome`, `RomeConfig`, the `RheaTx` / `RemusTx` / `RomulusTx` transaction types, and an optional Jito bundle send path. Re-exports `rome-evm-client`, `rome-solana`, `rome-utils`, `rome-meteora` and `rome-jito-bundler`. |
| `rome-evm-client` | EVM-side client: `RomeEVMClient`, transaction builders (atomic, iterative, holder-based, cross-rollup and cross-chain), emulation against the Rome EVM emulator, payer and holder resource management, gas price managers (Pyth, Meteora, Rome DEX, AtlasBook, fixed), and a rollup block indexer with in-memory and Postgres storage. |
| `rome-solana` | Solana-side plumbing: `SolanaTower` (RPC submission and confirmation), RPC failover, instruction batching and transaction composition, confirmation strategies, priority fees, payer loading, the slot clock indexer, Geyser consumer and producer, and a submit-side load splitter across several RPC nodes. |
| `rome-jito-bundler` | Jito Block Engine bundle submission: `BundleBuilder`, `BundleHandle`, tip strategies, landing targets, fallback policies, a landing estimator and optional Prometheus metrics. See [`rome-jito-bundler/README.md`](rome-jito-bundler/README.md). |
| `rome-meta-hook` | Client for the Rome Meta-Hook Router program: managing Token-2022 transfer-hook configurations, resolving extra account metas, and building transfers with compute-budget estimates. |
| `rome-meteora` | Readers for Meteora DAMM v1 and DAMM v2 pools, used for price derivation. The pool, vault and swap layouts are decoded by Rome's own code; no Meteora source is included. |
| `rome-obs` | Observability: logging, OpenTelemetry tracing and metrics over OTLP, and optional Prometheus metrics. See [`rome-obs/README.md`](rome-obs/README.md). |
| `rome-utils` | Shared utilities: RLP and hex helpers, a JSON-RPC client, JWT auth helpers, holder factory, service runner and pollers. |

---

## Repository layout and prerequisites

The workspace has path dependencies on two sibling repositories:

- `../rome-evm` (the `program` and `emulator` crates):
  <https://github.com/rome-protocol/rome-evm>
- `../mollusk`: <https://github.com/rome-protocol/mollusk>

### Compatibility

Use these versions together:

| Repository | Version |
|------------|---------|
| `rome-sdk` | `v0.9.0` |
| `mollusk` | `v0.9.0` (required) |
| `rome-evm` | `v0.9.0` (commit `5ae501d`) |

`rome-sdk` `v0.9.0` needs `mollusk` `v0.9.0`: it uses functions that earlier `mollusk`
revisions do not have.

Clone all three next to each other:

```bash
mkdir rome && cd rome
git clone --branch v0.9.0 https://github.com/rome-protocol/rome-sdk.git
git clone --branch v0.9.0 https://github.com/rome-protocol/rome-evm.git
git clone --branch v0.9.0 https://github.com/rome-protocol/mollusk.git
# rome/
# ├── rome-sdk/
# ├── rome-evm/
# └── mollusk/
```

Other prerequisites:

- A recent stable Rust toolchain (`rome-meteora` uses edition 2024, so
  Rust 1.85 or later is required).
- For running examples: access to a Solana RPC endpoint that serves a
  Rome EVM deployment, a funded Solana keypair, and a funded EVM key on
  the target Rome chain.

Some dependencies and `[patch]` entries in the root `Cargo.toml` are
fetched from git repositories under `github.com/rome-protocol`, so the
first build needs network access.

---

## Building and testing

`rome-evm` has **no default network feature**. Any build that compiles
`rome-evm` must enable exactly one of `ci`, `testnet` or `mainnet`
somewhere in the dependency graph. Use `ci` for local work.

Check the whole workspace (the network feature is enabled through the
workspace's own default features, so no flag is needed):

```bash
cd rome-sdk
cargo check --workspace --all-targets
```

Build or test a single crate that depends on `rome-evm`, passing the
network feature explicitly:

```bash
cargo test -p rome-sdk --features ci
cargo test -p rome-solana --features ci
cargo test -p rome-evm-client --features ci
cargo test -p rome-meta-hook --features ci
cargo test -p rome-jito-bundler --features ci
```

The general pattern is `cargo <check|build|test> -p <crate> --features ci`.
Running `cargo check -p rome-sdk` without a network feature fails while
compiling `rome-evm`.

To build for another network, name the crate, for example
`cargo build -p rome-sdk --features testnet` (or `mainnet`). The same
flag at the workspace root fails to compile `rome-evm`, because some
members enable `ci` by default.

`rome-utils`, `rome-obs` and `rome-meteora` do not depend on `rome-evm`
and build without extra features:

```bash
cargo test -p rome-utils -p rome-obs -p rome-meteora
```

Some tests in `rome-jito-bundler` (`tests/e2e.rs`) talk to a live Solana
validator and Jito Block Engine. They are marked `#[ignore]` and are
skipped by a normal `cargo test`. See
[`rome-jito-bundler/README.md`](rome-jito-bundler/README.md) for how to
run them.

---

## Cargo features

| Crate | Feature | Default | Effect |
|-------|---------|---------|--------|
| `rome-sdk` | `emulator-inproc` | yes | Run the Rome EVM emulator in process (forwards to `rome-evm-client`). |
| `rome-sdk` | `emulator-rpc` | no | Also compile the RPC emulator backend, which talks to a standalone emulator service. |
| `rome-sdk` | `ci` / `testnet` / `mainnet` | no | Network selection, forwarded to `rome-evm-client` (and from there to `rome-evm`). Each also enables `emulator-inproc`. |
| `rome-evm-client` | `ci` | yes | Network selection for `rome-evm`; also enables `emulator-inproc`. |
| `rome-evm-client` | `testnet` / `mainnet` | no | Network selection for `rome-evm`; also enable `emulator-inproc`. |
| `rome-evm-client` | `emulator-inproc` / `emulator-rpc` | via `ci` | Emulator backends. They are additive: with both compiled in, the RPC backend is selected at runtime when `EMULATOR_RPC_URL` is set. |
| `rome-solana` | `emulator-inproc` | yes | In-process emulator types. |
| `rome-solana` | `emulator-rpc` | no | RPC emulator backend. |
| `rome-solana` | `ci` / `testnet` / `mainnet` | no | Network selection for `rome-evm`; each also enables `emulator-inproc`. |
| `rome-meta-hook` | `ci` | yes | Network selection, forwarded to `rome-evm-client`. |
| `rome-meta-hook` | `testnet` / `mainnet` | no | Network selection, forwarded to `rome-evm-client`. |
| `rome-jito-bundler` | `metrics` | yes | Prometheus metrics on the bundle submit and await path (enables `rome-obs/prometheus`). |
| `rome-jito-bundler` | `ci` | no | Network selection for standalone builds and tests. |
| `rome-obs` | `prometheus` | no | Pull-based Prometheus metrics (`rome_obs::prom::gather_text`). |

At least one emulator backend (`emulator-inproc` or `emulator-rpc`) must
be enabled in `rome-sdk`, `rome-evm-client` and `rome-solana`, or the
build fails with a `compile_error!`. Some calls (for example
`Rome::transaction_count`) are only implemented for the in-process
backend.

---

## Using the SDK from another project

The workspace refers to `rome-evm` and `mollusk` by relative path
(`../rome-evm`, `../mollusk`). Cargo cannot resolve those paths inside a
git checkout of this repository, so the supported way to depend on the
SDK is a **path dependency** with the sibling layout described above:

```toml
[dependencies]
rome-sdk = { path = "../rome-sdk/rome-sdk", features = ["testnet"] }
```

Pick the network feature (`ci`, `testnet` or `mainnet`) that matches the
Rome EVM deployment you target. Your project also needs the same
`[patch]` entries as this repository's root `Cargo.toml` (patches only
take effect from the top-level workspace).

One of them points `mollusk` at the sibling checkout. `rome-evm` names
`mollusk` by git revision, while this workspace uses `../mollusk`; without
the patch a build links two different copies of it. A workspace that
depends on the SDK, such as [rome-apps](https://github.com/rome-protocol/rome-apps),
needs:

```toml
[patch."https://github.com/rome-protocol/mollusk"]
mollusk = { path = "../mollusk" }
```

Check with `cargo tree -i mollusk`: it must show one `mollusk`, from the
sibling path.

The source repository is
`https://github.com/rome-protocol/rome-sdk`. A plain git dependency
(`rome-sdk = { git = "https://github.com/rome-protocol/rome-sdk" }`) only
works in an environment where the relative sibling paths resolve, so the
path-based setup above is recommended.

---

## Configuration

`RomeConfig` is loaded from JSON (`RomeConfig::load_json`) or YAML
(`RomeConfig::load_yml`). A template with placeholder values is in
[`example.config.json`](example.config.json):

```json
{
  "rpc_url": "https://api.devnet.solana.com",
  "commitment": "confirmed",
  "rollups": {
    "200003": "REPLACE_WITH_ROME_EVM_PROGRAM_ID",
    "200004": "REPLACE_WITH_ROME_EVM_PROGRAM_ID",
    "200010": "REPLACE_WITH_ROME_EVM_PROGRAM_ID"
  },
  "payers": [
    {
      "payer_keypair": "/path/to/solana-payer-keypair.json",
      "number_holders": 16
    }
  ],
  "hermes_api_url": "https://hermes.pyth.network"
}
```

### `RomeConfig` fields

| Field | Type | Description |
|-------|------|-------------|
| `rpc_url` | `Url` | Solana RPC endpoint used for reads, confirmation and submission. Defaults to `http://localhost:8899`. |
| `rpc_urls` | `Vec<Url>` | Optional extra RPC nodes; transaction submission is round-robined across `rpc_url` and these. Defaults to empty. |
| `commitment` | `CommitmentLevel` | Solana commitment level (`processed`, `confirmed`, `finalized`). Defaults to `confirmed`. |
| `confirm` | object | Optional confirmation backend settings. Defaults to polling every 200 ms. |
| `rollups` | `HashMap<u64, String>` | Map of Rome chain ID to the Rome EVM program address serving that chain. |
| `payers` | `Vec<PayerConfig>` | Solana payers that fund transactions. |
| `hermes_api_url` | `String` | Pyth Hermes price feed API, used for gas pricing. |

`rpc_url`, `rpc_urls`, `commitment` and `confirm` come from
`rome_solana::config::SolanaConfig`, which is flattened into
`RomeConfig`.

### `PayerConfig` fields

| Field | Type | Description |
|-------|------|-------------|
| `payer_keypair` | path | Path to a Solana keypair JSON file (as written by `solana-keygen new`). |
| `number_holders` | `u64` | Number of holder account indices this payer manages. |
| `fee_recipients` | `Vec<Address>` | EVM fee-recipient addresses. |

Each payer must set exactly one of `number_holders` or `fee_recipients`.

---

## API overview

### `Rome`

The main coordinator. Signatures below are abbreviated from
`rome-sdk/src/rome.rs`. `ProgramResult<T>` is
`Result<T, rome_evm_client::error::RomeEvmError>`.

```rust
impl Rome {
    /// Build from a RomeConfig and start background services.
    /// `gas_price_mul` scales the gas price derived from the price feed.
    pub async fn new_with_config(config: RomeConfig, gas_price_mul: f64) -> anyhow::Result<Self>;

    /// Same as `new_with_config`, with optional Jito bundle integration.
    pub async fn new_with_config_and_bundler(
        config: RomeConfig,
        gas_price_mul: f64,
        bundler_config: Option<BundlerConfig>,
    ) -> anyhow::Result<Self>;

    /// Compose a single-rollup transaction.
    pub async fn compose_rollup_tx<'a>(&self, tx: RheaTx<'a>) -> ProgramResult<RomeTx<'a>>;

    /// Compose a cross-rollup atomic transaction.
    pub async fn compose_cross_rollup_tx<'a>(&self, tx: RemusTx<'a>) -> ProgramResult<RomeTx<'_>>;

    /// Compose a cross-chain atomic transaction (EVM + Solana).
    pub async fn compose_cross_chain_tx<'a>(
        &self,
        tx: RomulusTx<'a>,
        signers: Vec<Arc<Keypair>>,
    ) -> ProgramResult<RomeTx<'_>>;

    /// Send a composed transaction and wait for Solana confirmation.
    pub async fn send_and_confirm(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
    ) -> anyhow::Result<Signature>;

    /// Like `send_and_confirm`, with per-call bundle overrides.
    pub async fn send_and_confirm_with_overrides(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
        overrides: BundleOverrides,
    ) -> anyhow::Result<Signature>;

    /// Always submit through the configured Jito bundler and return the
    /// un-awaited handle. Requires `new_with_config_and_bundler`.
    pub async fn send_via_bundle_explicit(
        &self,
        tx: &mut dyn AdvanceTx<'_, Error = RomeEvmError>,
        overrides: BundleOverrides,
    ) -> anyhow::Result<BundleHandle>;

    /// Estimate gas for a transaction request (`chain_id` must be set).
    pub async fn estimate_gas(&self, tx: &TransactionRequest) -> ProgramResult<U256>;

    /// Current transaction count (nonce) of an address. In-process emulator backend only.
    pub fn transaction_count(&self, address: Address, chain_id: u64) -> ProgramResult<u64>;

    /// RollupBuilder for a chain ID, or for the chain ID of a transaction.
    pub fn get_rollup_builder(&self, chain_id: u64) -> ProgramResult<&RollupBuilder>;
    pub fn get_rollup_builder_for_tx(&self, tx: &TypedTransaction) -> ProgramResult<&RollupBuilder>;

    /// The underlying SolanaTower.
    pub fn solana(&self) -> &SolanaTower;
}
```

`RomeTx<'a>` is a boxed `rome_solana::batch::AdvanceTx`.

### Transaction types

```rust
// A typed EVM transaction plus its signature.
EthSignedTxTuple::new(tx: TypedTransaction, sig: Signature)

RheaTx::new(tx: EthSignedTxTuple)
RemusTx::new(txs: Vec<EthSignedTxTuple>)
RomulusTx::new(eth_txs: Vec<EthSignedTxTuple>, sol_ixs: Vec<Instruction>)
```

### Minimal example

```rust
use ethers::signers::LocalWallet;
use rome_sdk::{RheaTx, Rome, RomeConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = RomeConfig::load_json("example.config.json".into()).await?;
    let rome = Rome::new_with_config(config, 1.0).await?;

    // Build a TransactionRequest (see rome-sdk/examples/common/mod.rs),
    // fill `gas` with `rome.estimate_gas(&req).await?`, then sign it.
    let wallet: LocalWallet = std::env::var("ROME_EXAMPLE_EVM_PRIVATE_KEY")?.parse()?;
    let tx = build_and_sign_tx(&rome, &wallet).await?; // -> EthSignedTxTuple

    let mut rome_tx = rome.compose_rollup_tx(RheaTx::new(tx)).await?;
    let signature = rome.send_and_confirm(&mut *rome_tx).await?;
    println!("confirmed: {signature}");
    Ok(())
}
```

---

Operator settings of the proxy and the indexer are described in
[`docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md`](docs/PROXY_STORAGE_AND_PRICE_SETTINGS.md),
and priority fees in [`docs/PRIORITY_FEE.md`](docs/PRIORITY_FEE.md). Changes
are listed in [`CHANGELOG.md`](CHANGELOG.md).

---

## Examples

Runnable examples live in `rome-sdk/examples/`:

| Example | Description |
|---------|-------------|
| `rhea` | Single EVM transfer on one Rome chain. |
| `remus` | Atomic EVM transfers on two Rome chains. |
| `romulus` | Atomic EVM transfers plus a native Solana transfer in one transaction. |
| `rhea_via_bundle` | A `RheaTx` sent through a Jito Block Engine with `send_via_bundle_explicit`. |
| `romulus_via_bundle` | A `RomulusTx` (EVM tx plus native Solana instruction) sent as a Jito bundle. |
| `overlay_nonce_thread` | Emulates several same-sender transactions in nonce order using the overlay emulator (read-only). |
| `send_pack_proof` | Sends several same-sender transactions as one coalesced pack (submits real transactions). |

`rome-jito-bundler/examples/` and `rome-solana/examples/` contain further
examples for those crates.

The `rhea`, `remus`, `romulus`, `overlay_nonce_thread` and
`send_pack_proof` examples read their configuration from
`./example.config.json` (relative to the directory you run `cargo`
from) and their keys from environment variables:

| Variable | Contents |
|----------|----------|
| `ROME_EXAMPLE_EVM_PRIVATE_KEY` | Hex-encoded EVM private key of a funded test account (with or without `0x`). |
| `ROME_EXAMPLE_SOLANA_KEYPAIR` | Path to a Solana keypair JSON file, for examples that sign native Solana instructions. |

Never use keys that hold real funds for these examples.

```bash
cd rome-sdk
# edit example.config.json: RPC URL, Rome EVM program IDs for the chain IDs
# used by the example, and the payer keypair path

export ROME_EXAMPLE_EVM_PRIVATE_KEY=0x...            # funded test key
export ROME_EXAMPLE_SOLANA_KEYPAIR=/path/to/test-keypair.json

cargo run -p rome-sdk --example rhea --features ci
```

Use `--features testnet` or `--features mainnet` instead of `ci` to match
the Rome EVM deployment you target. The chain IDs each example uses are
constants at the top of the example file; make sure `rollups` in the
config has an entry for each of them.

The `*_via_bundle` examples take their configuration (config path, keys,
Block Engine URL, tip and landing settings) from the environment
variables listed at the top of each example file.

---

## Observability

`rome-obs` provides logging plus OpenTelemetry tracing and metrics,
configured through environment variables. See
[`rome-obs/README.md`](rome-obs/README.md) for the full list and
defaults.

---

## Terminology

| Term | Definition |
|------|-----------|
| **Rollup / Rome chain** | An EVM chain whose state is held on Solana and executed by the Rome EVM program. |
| **Holder** | An account used to stage large EVM transaction data on-chain before execution. |
| **Payer** | A Solana keypair that pays transaction fees. |
| **Tower** | `SolanaTower`, the SDK's abstraction over Solana RPC submission and confirmation. |
| **Rhea** | Single-rollup transaction type. |
| **Remus** | Cross-rollup atomic transaction type. |
| **Romulus** | Cross-chain (EVM plus Solana) atomic transaction type. |
| **Bundle** | A group of up to five Solana transactions submitted to a Jito Block Engine that land together or not at all. |

---

## Security

Do not report security vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md).

## Contributing

External pull requests are not accepted at this time. Bug reports are
welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright © 2024 Coin Vesting Inc. d/b/a Rome Protocol. All rights
reserved.

This software is source-available. Under the terms in
[LICENSE](LICENSE) it may be used for personal, non-commercial purposes
only. Commercial use requires the express written permission of Rome
Protocol; see [LICENSE](LICENSE) for how to make an inquiry.
