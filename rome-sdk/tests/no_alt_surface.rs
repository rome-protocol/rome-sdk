//! Grep-gate: the client-side ALT subsystem (persistent-ALT manager/registry/
//! provisioning, the dynamic-ALT tx-compose legs, and the deleted-program
//! `emulator::get_alt` surface) must be fully removed from the four crates
//! that used to carry it. This is a source-text gate, not a compile gate —
//! it catches a reintroduced `use` or a stray reference even if it happens
//! to compile (e.g. a vendored-looking local shim).
//!
//! Mutation-proof: this test is RED today (the ALT subsystem still exists);
//! after Slice S1's deletion it must go GREEN. Verified by re-adding a
//! scratch `use solana_address_lookup_table_interface::state::AddressLookupTable;`
//! locally and confirming the test fails, per the plan's TDD step.
use std::fs;
use std::path::{Path, PathBuf};

/// Patterns naming the deleted ALT subsystem. Scoped to source text only —
/// Cargo.lock / target / vendored deps are never walked (see `SCAN_DIRS`).
const BANNED_PATTERNS: &[&str] = &[
    "get_alt",
    "AltSlots",
    "address_lookup_table",
    "AddressLookupTable",
    "AddressLookupTableAccount",
    "persistent_alt",
    "use_alt",
    "alt_manager",
    "alt_registry",
    "alt_provision",
];

/// Every dir the plan names as in-scope for the removal.
fn scan_dirs(workspace_root: &Path) -> Vec<PathBuf> {
    ["rome-solana/src", "rome-evm-client/src", "rome-sdk/src", "rome-jito-bundler/src"]
        .iter()
        .map(|rel| workspace_root.join(rel))
        .collect()
}

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is .../rome-sdk/rome-sdk (this crate); the workspace
    // root (Cargo.toml with `[workspace] members = [...]`) is one level up.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("rome-sdk crate has a parent dir")
        .to_path_buf()
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn alt_subsystem_has_no_source_references() {
    let root = workspace_root();
    let mut hits: Vec<String> = Vec::new();

    for dir in scan_dirs(&root) {
        assert!(
            dir.is_dir(),
            "expected scan dir to exist: {} (scope moved? update SCAN_DIRS)",
            dir.display()
        );
        let mut files = Vec::new();
        walk_rs_files(&dir, &mut files);
        assert!(
            !files.is_empty(),
            "expected at least one .rs file under {}",
            dir.display()
        );

        for file in files {
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            for pattern in BANNED_PATTERNS {
                if text.contains(pattern) {
                    hits.push(format!("{}: contains {:?}", file.display(), pattern));
                }
            }
        }
    }

    assert!(
        hits.is_empty(),
        "ALT subsystem surface still present (S1 removal incomplete):\n{}",
        hits.join("\n")
    );
}

/// Patterns naming the legacy Solana-tx sender B4 removes: the legacy
/// compose fns, the `TxVersion::Legacy` variant/tag, the S2.0 selection API,
/// and the three per-family retag macros. Source-text gate — catches a
/// reintroduced reference even if it happens to compile.
///
/// Mutation-proof: RED today (the legacy sender still exists — ~50 raw hits
/// per the B4 spec's exhaustiveness grep); GREEN after B4's A-E land.
/// Verified by re-adding a scratch `compose_legacy_solana` token locally and
/// confirming the test fails, then removing it.
const LEGACY_SENDER_BANNED_PATTERNS: &[&str] = &[
    "compose_legacy_solana",
    "TxVersion::Legacy",
    "with_tx_version",
    "select_tx_version",
    "advance_with_version!",
    "advance_with_version_it!",
    "advance_with_version_parallel!",
];

/// Every workspace crate's `src/` plus the two example dirs that carry
/// legacy compose today — the gate must catch example-level reintroduction
/// too.
fn legacy_scan_dirs(workspace_root: &Path) -> Vec<PathBuf> {
    [
        "rome-sdk/src",
        "rome-solana/src",
        "rome-evm-client/src",
        "rome-utils/src",
        "rome-obs/src",
        "rome-meteora/src",
        "rome-meta-hook/src",
        "rome-jito-bundler/src",
        "rome-solana/examples",
        "rome-sdk/examples",
    ]
    .iter()
    .map(|rel| workspace_root.join(rel))
    .collect()
}

#[test]
fn legacy_sender_has_no_source_references() {
    let root = workspace_root();
    let mut hits: Vec<String> = Vec::new();

    for dir in legacy_scan_dirs(&root) {
        assert!(
            dir.is_dir(),
            "expected scan dir to exist: {} (scope moved? update legacy_scan_dirs)",
            dir.display()
        );
        let mut files = Vec::new();
        walk_rs_files(&dir, &mut files);
        assert!(
            !files.is_empty(),
            "expected at least one .rs file under {}",
            dir.display()
        );

        for file in files {
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            for pattern in LEGACY_SENDER_BANNED_PATTERNS {
                if text.contains(pattern) {
                    hits.push(format!("{}: contains {:?}", file.display(), pattern));
                }
            }
        }
    }

    assert!(
        hits.is_empty(),
        "legacy Solana-tx sender surface still present (B4 removal incomplete):\n{}",
        hits.join("\n")
    );
}
