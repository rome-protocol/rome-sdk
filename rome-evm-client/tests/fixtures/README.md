# Test fixtures

- `sbpfv3_return_ok.so`: a hand-assembled SBPF v3 program that returns 0. It is not Rome
  code: it is an unmodified copy of a test ELF in the `solana-bpf-loader-program` crate,
  version 4.2.1 (`test_elfs/out/`), from <https://github.com/anza-xyz/agave>, licensed
  under the Apache License, Version 2.0 ([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0)).
- `rome_dex/*.json`: snapshots of public on-chain accounts of Rome DEX pools and the
  reserve figures read from them, used by the Rome DEX price source tests.
