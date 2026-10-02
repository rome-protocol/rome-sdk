//! v1 transaction composition (SIMD-0385, `solana-message` 4.4.1's `v1::Message`).
//!
//! Two responsibilities live here:
//! - [`compose_v1_message`] — the seam. A thin delegation to the stdlib
//!   `v1::Message::try_compile_with_config`, which already does dedup + compile +
//!   config attach + lifetime specifier. Kept as its own function/signature so a
//!   different v1 message-composer (if one lands from elsewhere) can be swapped in
//!   without touching any call site — every chokepoint in `batch/ix.rs` calls only
//!   this fn.
//! - [`v1_config_from_ixs`] — the mirror-carrier. The v1 message-config fields
//!   (`priority_fee`, `compute_unit_limit`, `loaded_accounts_data_size_limit`,
//!   `heap_size`) are DERIVED from the same (byte-identical to legacy) leading
//!   `ComputeBudget` instruction pair the on-chain sibling-walk reads — so the
//!   config and the mirror pair cannot diverge; there is only one authored value.
//!   v1 unset-config defaults are fail-closed (CU 0 / loaded-bytes 0 — see
//!   `solana-message-4.4.1/src/versions/v1/config.rs:25-29` and
//!   `solana-runtime-transaction-4.2.1/src/transaction_meta.rs:122-127`), so every
//!   field this fn derives is `Some(..)` except `priority_fee` (`None` iff no
//!   priced `SetComputeUnitPrice` ix is present — legacy behavior when unpriced).

use {
    solana_compute_budget::compute_budget_limits::{
        DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, MAX_COMPUTE_UNIT_LIMIT,
        MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
    },
    solana_message::{v1, CompileError},
    solana_sdk::{hash::Hash, instruction::Instruction, pubkey::Pubkey},
};

/// Errors from v1 message composition / config derivation. Named Rome-domain
/// errors so a caller sees why a compose failed instead of an opaque
/// `SanitizeError` / `SignerError`.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum V1ComposeError {
    /// `cu * price` (micro-lamports) overflowed u64 on the ceil-div to lamports.
    /// Theoretical at realistic cu/price magnitudes — reported rather than
    /// silently wrapped or truncated.
    #[error("v1 priority-fee overflow: cu={cu} price={price}")]
    PriorityFeeOverflow { cu: u32, price: u64 },
    /// The underlying `try_compile_with_config` failed (account-index overflow,
    /// address-table-lookup overflow, or an instruction referencing an unknown key).
    #[error("v1 message compile failed: {0}")]
    Compile(#[from] CompileError),
    /// Fail-loud backstop: the composed message's unique account-key count exceeds
    /// v1's hard 64-address cap. Checked BEFORE sanitize/sign so the caller gets a
    /// Rome-domain error instead of `SanitizeError::IndexOutOfBounds`.
    #[error("v1 account bound exceeded: {keys} keys > cap {cap}")]
    AccountBoundExceeded { keys: usize, cap: usize },
    /// `1 (payer) + signers.len()` exceeds v1's hard 12-signature cap.
    #[error("v1 signer cap exceeded: {signers} signers > cap {cap}")]
    SignerCapExceeded { signers: usize, cap: usize },
    /// `VersionedTransaction::try_new` signing failed. Rendered to a `String`
    /// (rather than `#[from] SignerError`) because `SignerError` isn't `Clone`/
    /// `PartialEq`, which this error type needs for the test-vector assertions.
    #[error("v1 tx signing failed: {0}")]
    Sign(String),
}

/// v1's hard per-message address cap (`solana_message::v1::MAX_ADDRESSES`).
pub const V1_MAX_ACCOUNTS: usize = v1::MAX_ADDRESSES as usize;
/// v1's hard per-message signature cap (`solana_message::v1::MAX_SIGNATURES`).
pub const V1_MAX_SIGNATURES: usize = v1::MAX_SIGNATURES as usize;

/// `ceil(cu * price / 1_000_000)` — the flat lamport total the v1 `config.priority_fee`
/// field carries. Mirrors the on-chain `Origin::priority_fee` ceil-div
/// (rome-evm `program/src/state/origin.rs:396-404`) exactly, so the v1
/// runtime charge (flat) == legacy runtime charge (same ceil-div) == the on-chain
/// read. A u128 intermediate avoids overflow on the multiply; the ceil-div result
/// is asserted back into u64 (reported as an error rather than silently wrapped —
/// lamport totals at realistic cu/price never approach u64::MAX).
pub fn priority_lamports(cu: u32, price: u64) -> Result<u64, V1ComposeError> {
    let micro_lamports = (cu as u128).saturating_mul(price as u128);
    let lamports = micro_lamports.saturating_add(999_999) / 1_000_000;
    u64::try_from(lamports).map_err(|_| V1ComposeError::PriorityFeeOverflow { cu, price })
}

/// Decode of a single `ComputeBudget` instruction's raw wire bytes — mirrors the
/// discriminator layout `ComputeBudgetInstruction::{request_heap_frame,
/// set_compute_unit_limit, set_compute_unit_price}` encode (see
/// `solana-compute-budget-interface-3.0.0/src/lib.rs`'s `to_instruction!` macro):
/// `[discriminator: u8, value: LE bytes]`.
enum BudgetIx {
    RequestHeapFrame(u32),
    SetComputeUnitLimit(u32),
    SetComputeUnitPrice(u64),
}

fn decode_budget_ix(data: &[u8]) -> Option<BudgetIx> {
    match (data.first()?, data.len()) {
        (1, len) if len >= 5 => Some(BudgetIx::RequestHeapFrame(u32::from_le_bytes(
            data[1..5].try_into().ok()?,
        ))),
        (2, len) if len >= 5 => Some(BudgetIx::SetComputeUnitLimit(u32::from_le_bytes(
            data[1..5].try_into().ok()?,
        ))),
        (3, len) if len >= 9 => Some(BudgetIx::SetComputeUnitPrice(u64::from_le_bytes(
            data[1..9].try_into().ok()?,
        ))),
        _ => None,
    }
}

/// Parse a batch's leading `ComputeBudget` instructions and project the v1
/// message config. Replicates (a) legacy runtime defaults for unset limits and
/// (b) the on-chain sibling-walk fee formula exactly — see module docs.
pub fn v1_config_from_ixs(ixs: &[Instruction]) -> v1::TransactionConfig {
    let mut limit_ix: Option<u32> = None;
    let mut price_ix: Option<u64> = None;
    let mut heap_ix: Option<u32> = None;
    let mut non_budget_count: u32 = 0;

    for ix in ixs {
        if ix.program_id != solana_compute_budget_interface::ID {
            non_budget_count = non_budget_count.saturating_add(1);
            continue;
        }
        match decode_budget_ix(&ix.data) {
            Some(BudgetIx::RequestHeapFrame(bytes)) => heap_ix = Some(bytes),
            Some(BudgetIx::SetComputeUnitLimit(units)) => limit_ix = Some(units),
            Some(BudgetIx::SetComputeUnitPrice(micro_lamports)) => price_ix = Some(micro_lamports),
            None => {}
        }
    }

    // v1 unset compute_unit_limit = 0 (fail-closed) — always Some. Mirrors the
    // legacy per-ix default (200k × non-ComputeBudget ix count), capped.
    let compute_unit_limit = limit_ix.unwrap_or_else(|| {
        DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT
            .saturating_mul(non_budget_count)
            .min(MAX_COMPUTE_UNIT_LIMIT)
    });

    // v1 unset loaded_accounts_data_size_limit = 0 (fail-closed) — always Some,
    // pinned to the legacy default (64 MiB).
    let loaded_accounts_data_size_limit = Some(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES.get());

    // priority_fee mirrors origin.rs's flat default (200_000), NOT the ×N default
    // above — two fields replicate two different legacy consumers. price>0 implies
    // the limit ix is always emitted by the composer (ix.rs), so `limit_ix` is
    // Some whenever this branch is theoretically reached with a bare price.
    let priority_fee = price_ix.filter(|&p| p > 0).map(|price| {
        let limit_for_fee = limit_ix.unwrap_or(200_000);
        priority_lamports(limit_for_fee, price).unwrap_or(u64::MAX)
    });

    v1::TransactionConfig {
        priority_fee,
        compute_unit_limit: Some(compute_unit_limit),
        loaded_accounts_data_size_limit,
        heap_size: heap_ix,
    }
}

/// The bucket-B seam: compose a v1 message from `payer` + `ixs` + `blockhash` +
/// an already-derived `config`. Delegates to the stdlib `try_compile_with_config`
/// (dedup + compile + config attach + lifetime specifier) — every v1 compose
/// chokepoint in `batch/ix.rs` calls only this fn, so swapping in a different v1
/// message-composer later is a one-file change.
pub fn compose_v1_message(
    payer: &Pubkey,
    ixs: &[Instruction],
    blockhash: Hash,
    config: v1::TransactionConfig,
) -> Result<v1::Message, CompileError> {
    v1::Message::try_compile_with_config(payer, ixs, blockhash, config)
}

/// Fail-loud backstop (§2.5.1): reject a composed v1 message whose unique
/// account-key count exceeds the hard 64-address cap BEFORE sanitize/sign.
pub(crate) fn check_v1_account_bound(msg: &v1::Message) -> Result<(), V1ComposeError> {
    let keys = msg.account_keys.len();
    if keys > V1_MAX_ACCOUNTS {
        return Err(V1ComposeError::AccountBoundExceeded {
            keys,
            cap: V1_MAX_ACCOUNTS,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_message::{compiled_instruction::CompiledInstruction, MessageHeader, VersionedMessage},
        solana_sdk::{sanitize::Sanitize, signature::Keypair, signer::Signer},
    };

    fn rome_ix(payer: &Pubkey) -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![solana_sdk::instruction::AccountMeta::new(*payer, true)],
            data: vec![0xAB, 0xCD],
        }
    }

    // --- test 1: compose_v1_sets_config_and_mirror_consistently ---

    #[test]
    fn compose_v1_sets_config_and_mirror_consistently() {
        let payer = Keypair::new();
        let cu = 1_400_000u32;
        let price = 3u64;
        let ixs = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(cu),
            ComputeBudgetInstruction::set_compute_unit_price(price),
            ComputeBudgetInstruction::request_heap_frame(262_144),
            rome_ix(&payer.pubkey()),
        ];

        let config = v1_config_from_ixs(&ixs);
        let msg = compose_v1_message(&payer.pubkey(), &ixs, Hash::default(), config.clone())
            .expect("compose must succeed");

        // (a) VersionedMessage::V1
        let versioned = VersionedMessage::V1(msg.clone());
        assert!(matches!(versioned, VersionedMessage::V1(_)));

        // (b) mirror pair present, byte-identical to legacy compose, within the 4
        // ixs preceding the rome ix.
        let cb_ids: Vec<usize> = msg
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, ix)| {
                msg.account_keys[ix.program_id_index as usize]
                    == solana_compute_budget_interface::ID
            })
            .map(|(i, _)| i)
            .collect();
        assert_eq!(cb_ids.len(), 3, "limit + price + heap ixs all present");
        let rome_ix_idx = msg.instructions.len() - 1;
        for idx in &cb_ids {
            assert!(
                rome_ix_idx - idx <= 4,
                "ComputeBudget ix at {idx} must sit within 4 slots of the rome ix at {rome_ix_idx}"
            );
        }

        // (c) priority_fee ceil-div, with a remainder-case vector too.
        assert_eq!(config.priority_fee, Some(5), "ceil(1_400_000*3/1e6) == 5");
        assert_eq!(priority_lamports(1_000_001, 1).unwrap(), 2, "remainder case ceils up");

        // (d) CU limit / loaded-bytes / heap all Some at the emitted values.
        assert_eq!(config.compute_unit_limit, Some(1_400_000));
        assert_eq!(config.loaded_accounts_data_size_limit, Some(64 * 1024 * 1024));
        assert_eq!(config.heap_size, Some(262_144));
    }

    // --- test 2: v1_config_defaults_are_never_fail_closed ---

    #[test]
    fn v1_config_defaults_are_never_fail_closed() {
        let payer = Pubkey::new_unique();
        // No ComputeBudget ixs at all — 3 plain ixs.
        let ixs = vec![rome_ix(&payer), rome_ix(&payer), rome_ix(&payer)];

        let config = v1_config_from_ixs(&ixs);

        assert_eq!(config.compute_unit_limit, Some(600_000), "200k x 3 non-budget ixs");
        assert_eq!(config.loaded_accounts_data_size_limit, Some(64 * 1024 * 1024));
        assert_eq!(config.priority_fee, None, "unpriced batch — no fee, not Some(0)");
        assert_eq!(config.heap_size, None, "no RequestHeapFrame ix — v1 None means 32KiB default");
    }

    // --- test 3: v1_composer_rejects_duplicate_accounts (+ negative control) ---

    #[test]
    fn v1_composer_dedups_and_sanitizes_ok() {
        let payer = Keypair::new();
        let dup = Pubkey::new_unique();
        let ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![
                solana_sdk::instruction::AccountMeta::new(dup, false),
                solana_sdk::instruction::AccountMeta::new(dup, false), // duplicated
            ],
            data: vec![1],
        };
        let ixs = vec![ix];

        let config = v1_config_from_ixs(&ixs);
        let msg = compose_v1_message(&payer.pubkey(), &ixs, Hash::default(), config)
            .expect("compose must succeed");

        let unique: std::collections::BTreeSet<_> = msg.account_keys.iter().collect();
        assert_eq!(
            unique.len(),
            msg.account_keys.len(),
            "compose must dedup account keys"
        );
        assert!(msg.sanitize().is_ok(), "deduped message must sanitize Ok");
    }

    /// Negative control (control-varies-the-world): a HAND-BUILT v1 message that
    /// skips our compose path and carries a duplicate key directly in
    /// `account_keys` must fail `sanitize()` — proves the ruler (`sanitize`)
    /// actually measures duplication, so the positive result above isn't a
    /// vacuous pass.
    #[test]
    fn hand_built_duplicate_message_fails_sanitize() {
        let dup = Pubkey::new_unique();
        let program = Pubkey::new_unique();
        let msg = v1::Message::new(
            MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            v1::TransactionConfig::empty(),
            Hash::default(),
            vec![dup, dup, program], // fee payer duplicated with account index 1
            vec![CompiledInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: vec![],
            }],
        );
        assert!(msg.sanitize().is_err(), "duplicate account_keys must fail sanitize");
    }

    // --- test 4: v1_composer_respects_account_bound (both directions) ---

    #[test]
    fn v1_composer_respects_account_bound_both_directions() {
        let payer = Keypair::new();

        // 63 unique tx-accounts + payer + rome program id => 65 > 64 → rejected.
        let metas: Vec<_> = (0..63)
            .map(|_| solana_sdk::instruction::AccountMeta::new(Pubkey::new_unique(), false))
            .collect();
        let over_ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: metas,
            data: vec![],
        };
        let config = v1_config_from_ixs(std::slice::from_ref(&over_ix));
        let msg = compose_v1_message(&payer.pubkey(), &[over_ix], Hash::default(), config)
            .expect("compile itself succeeds; the bound is Rome-domain, not stdlib");
        let err = check_v1_account_bound(&msg).unwrap_err();
        assert!(matches!(
            err,
            V1ComposeError::AccountBoundExceeded { keys: 65, cap: 64 }
        ));

        // 60 unique tx-accounts + payer + rome program id => 62 <= 64 → composes
        // and sanitizes Ok.
        let metas_ok: Vec<_> = (0..60)
            .map(|_| solana_sdk::instruction::AccountMeta::new(Pubkey::new_unique(), false))
            .collect();
        let ok_ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: metas_ok,
            data: vec![],
        };
        let config = v1_config_from_ixs(std::slice::from_ref(&ok_ix));
        let msg = compose_v1_message(&payer.pubkey(), &[ok_ix], Hash::default(), config)
            .expect("compose must succeed");
        assert!(check_v1_account_bound(&msg).is_ok());
        assert!(msg.sanitize().is_ok());

        // The emulator may already report both the payer and the Rome
        // program id. There is no extra reservation in that case: compile
        // must deduplicate them and admit exactly 64 static keys.
        let program = Pubkey::new_unique();
        let mut exact_metas: Vec<_> = (0..62)
            .map(|_| solana_sdk::instruction::AccountMeta::new(Pubkey::new_unique(), false))
            .collect();
        exact_metas.push(solana_sdk::instruction::AccountMeta::new(
            payer.pubkey(),
            true,
        ));
        exact_metas.push(solana_sdk::instruction::AccountMeta::new_readonly(
            program, false,
        ));
        let exact_ix = Instruction {
            program_id: program,
            accounts: exact_metas,
            data: vec![],
        };
        let config = v1_config_from_ixs(std::slice::from_ref(&exact_ix));
        let msg = compose_v1_message(&payer.pubkey(), &[exact_ix], Hash::default(), config)
            .expect("64-key message must compile");
        assert_eq!(msg.account_keys.len(), V1_MAX_ACCOUNTS);
        assert!(check_v1_account_bound(&msg).is_ok());
        assert!(msg.sanitize().is_ok());
    }

    // --- test 7: packed_tx_len_v1_counts_config_bytes ---

    #[test]
    fn v1_message_size_counts_config_bytes() {
        let payer = Keypair::new();
        let unpriced = vec![rome_ix(&payer.pubkey())];
        let priced = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(200_000),
            ComputeBudgetInstruction::set_compute_unit_price(1),
            rome_ix(&payer.pubkey()),
        ];

        let unpriced_config = v1_config_from_ixs(&unpriced);
        let unpriced_msg =
            compose_v1_message(&payer.pubkey(), &unpriced, Hash::default(), unpriced_config).unwrap();

        // Build a config that differs from the priced batch's derived config only
        // by the presence of `priority_fee`, isolating the +8-byte delta the
        // config.rs mask predicts (u64 priority fee field, config.rs:74-76) from
        // the size delta the extra ComputeBudget ix itself would also add.
        let mut isolated_config = v1_config_from_ixs(&unpriced);
        isolated_config.priority_fee = Some(1);
        let priced_msg_isolated =
            compose_v1_message(&payer.pubkey(), &unpriced, Hash::default(), isolated_config).unwrap();

        assert_eq!(
            priced_msg_isolated.size(),
            unpriced_msg.size() + 8,
            "priority_fee (u64) adds exactly 8 config-mask bytes"
        );

        // And a full realistic priced batch's config actually carries priority_fee.
        let priced_config = v1_config_from_ixs(&priced);
        assert!(priced_config.priority_fee.is_some());
    }

    // --- test 8: compose_v1_with_signers_caps_at_12 (config-derivation half; the
    // compose-time enforcement is exercised in batch/ix.rs's own tests) ---

    #[test]
    fn priority_lamports_ceil_div_vectors() {
        assert_eq!(priority_lamports(1_400_000, 3).unwrap(), 5);
        assert_eq!(priority_lamports(1_000_001, 1).unwrap(), 2);
        assert_eq!(priority_lamports(1_000_000, 1).unwrap(), 1);
        assert_eq!(priority_lamports(0, 5).unwrap(), 0);
        assert_eq!(priority_lamports(5, 0).unwrap(), 0);
    }
}
