# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests or discussions.**

Report them privately through GitHub's private vulnerability reporting:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected crate and the version or commit, and steps or a proof of concept to reproduce it. If you know the impact, include it.

We will acknowledge your report and keep you informed as we investigate. Please give us reasonable time to investigate and remediate before any public disclosure, and do not exploit the issue against live networks or against other users' funds or data.

## Scope

In scope: the Rust crates in this repository.

| Crate | Location |
|---|---|
| `rome-sdk` | `rome-sdk/` |
| `rome-evm-client` | `rome-evm-client/` |
| `rome-solana` | `rome-solana/` |
| `rome-jito-bundler` | `rome-jito-bundler/` |
| `rome-meta-hook` | `rome-meta-hook/` |
| `rome-meteora` (Rome-authored code) | `rome-meteora/src/*.rs` |
| `rome-obs` | `rome-obs/` |
| `rome-utils` | `rome-utils/` |

Out of scope:

- The examples under `*/examples/` and the placeholder `example.config.json`. They are illustrations, not production code.
- The Rome EVM program and emulator, which live in the separate `rome-evm` repository. Report issues there through that repository's security policy.
- Third-party dependencies, unless the issue is exploitable through these crates. Report other dependency issues upstream.

## Bug bounty

There is currently no bug bounty program, and no reward is promised for reports. We appreciate responsible disclosure and, with your permission, are happy to credit reporters.
