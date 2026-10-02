# Contributing

Thank you for your interest in the Rome SDK.

## Pull requests

**External pull requests are not accepted at this time.** This repository is published as source-available so that the SDK can be read, built and used under the terms of the [LICENSE](LICENSE). Development happens internally, and pull requests opened against this repository will be closed without review.

## Bug reports

Bug reports for non-security issues are welcome. Open a GitHub issue that includes:

- what you did (commands, code, configuration with secrets removed, or a minimal reproduction)
- what you expected and what happened instead
- the commit you were using, the Cargo features you enabled, and the network or cluster if relevant

**Security issues must not be reported as public issues.** Follow [SECURITY.md](SECURITY.md) instead.

Never include private keys, keypair files, API tokens or other secrets in an issue.

## License

This software is source-available under the terms in [LICENSE](LICENSE): free for personal, non-commercial use only. Commercial use requires written permission from Rome Protocol.

## Developer guide

You are welcome to build and test the code locally for personal, non-commercial purposes.

### Layout

The workspace has path dependencies on two sibling repositories, `../rome-evm` (the `program` and `emulator` crates) and `../mollusk`, so all three must be checked out next to each other:

```bash
mkdir rome && cd rome
git clone https://github.com/rome-protocol/rome-sdk.git
git clone https://github.com/rome-protocol/rome-evm.git
git clone https://github.com/rome-protocol/mollusk.git
# rome/
# ├── rome-sdk/
# ├── rome-evm/
# └── mollusk/
```

### Toolchain

A recent stable Rust toolchain. `rome-meteora` uses edition 2024, so Rust 1.85 or later is required. The first build needs network access to fetch git dependencies and `[patch]` sources from `github.com/rome-protocol`.

### Network feature

`rome-evm` has no default network feature. Every build that compiles it must enable exactly one of `ci`, `testnet` or `mainnet`. Use `ci` for local work.

### Build and test

Check the whole workspace:

```bash
cd rome-sdk
cargo check --workspace --all-targets
```

Test a single crate that depends on `rome-evm` with the pattern `cargo test -p <crate> --features ci`:

```bash
cargo test -p rome-sdk --features ci
cargo test -p rome-solana --features ci
cargo test -p rome-evm-client --features ci
cargo test -p rome-meta-hook --features ci
cargo test -p rome-jito-bundler --features ci
```

Crates that do not depend on `rome-evm` need no feature:

```bash
cargo test -p rome-utils -p rome-obs -p rome-meteora
```

Tests that need a live validator or Jito Block Engine (`rome-jito-bundler/tests/e2e.rs`) are `#[ignore]`d. Run them with `-- --ignored` after setting the environment variables listed at the top of that file.

### Running examples

See [Examples](README.md#examples) in the README. In short: fill in `example.config.json`, export `ROME_EXAMPLE_EVM_PRIVATE_KEY` and `ROME_EXAMPLE_SOLANA_KEYPAIR` (test keys only), and run

```bash
cargo run -p rome-sdk --example rhea --features ci
```

Other examples read the environment variables listed at the top of each example file.

### Cargo features

The full feature list per crate is in [Cargo features](README.md#cargo-features) in the README.
