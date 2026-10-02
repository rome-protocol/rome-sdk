//! B3a: real-substrate proof that our v1 transaction path is accepted,
//! executed, and returned as a genuine v1 tx by a live v1-gated validator.
//!
//! Exercises the SAME compose chokepoints B2's on-chain callers use —
//! `AtomicIxBatch::new_composible_owned` (ComputeBudget prefixing) into
//! `compose_v1_solana_tx` (`compose_v1_message` + `v1_config_from_ixs` +
//! `VersionedTransaction::try_new`, in `rome-solana/src/batch/{ix,v1}.rs`) —
//! no hand-rolled v1 message. The Rome EVM program isn't deployed on the
//! target validator, so the trailing instruction is a plain System transfer
//! instead of a Rome instruction; the composer doesn't care what program the
//! trailing instruction targets, so this exercises the real compose / config
//! / sign chokepoints with no shim.
//!
//! B4: this build is v1-only (the legacy-message control leg and its compose
//! helper are gone) — no gate-off / interim-sender baseline to compare against.
//!
//! B4 M2 (holder-shaped leg, honest scope): after the enum shrink, the
//! nested-transmit `Parallel` step (`TransmitTx::advance`, consumed directly
//! by `AtomicTxHolder`/`IterativeTxHolder` without going through
//! `advance_with_version`) now tags `TxVersion::V1` at the source instead of
//! a hardcoded Legacy that survived the caller's version choice. This
//! example proves the WIRE-LEVEL half of that fix: multiple legs, each
//! composed + submitted the same way `TransmitTx`'s `Parallel(batch, V1)`
//! step would land its chunks, all confirm as genuine `VersionedMessage::V1`
//! txs. The target is a bare Solana validator — the rome-evm program (the
//! actual `TransmitTx`/`DoTxHolder` target) isn't deployed there, so the full
//! holder EXECUTION semantics (transmit chunks -> reassemble -> execute)
//! are NOT exercised; that proof needs a cluster with rome-evm deployed. What this DOES
//! prove: the compose chokepoint a holder's nested legs go through emits
//! v1, and every such leg is accepted + lands as v1 on a v1-gated cluster.
//!
//! Run: `V1_WIRE_SMOKE_RPC_URL=<v1-gated validator RPC URL> \
//!       cargo run -p rome-solana --example v1_wire_smoke`

use {
    anyhow::{bail, Context},
    rome_solana::batch::{v1_config_from_ixs, AtomicIxBatch},
    solana_client::{rpc_client::RpcClient, rpc_config::RpcTransactionConfig},
    solana_commitment_config::CommitmentConfig,
    solana_message::VersionedMessage,
    solana_sdk::signature::{Keypair, Signer},
    solana_system_interface::instruction::transfer,
    solana_transaction::versioned::TransactionVersion,
    solana_transaction_status::{EncodedTransaction, UiTransactionEncoding},
};

/// Env var naming the JSON-RPC URL of a v1-gated Solana validator with
/// airdrops enabled. No default.
const RPC_URL_ENV: &str = "V1_WIRE_SMOKE_RPC_URL";
const AIRDROP_LAMPORTS: u64 = 5_000_000_000; // 5 SOL
// Must clear the rent-exempt minimum for a fresh 0-byte account (~890_880
// lamports) — a transfer that leaves the recipient below it is rejected by
// the runtime ("insufficient funds for rent"), even though the ixs
// themselves execute fine (this run's actual failure mode below).
const TRANSFER_LAMPORTS: u64 = 2_000_000;

fn explorer_link(rpc_url: &str, sig: &solana_sdk::signature::Signature) -> String {
    format!("https://explorer.solana.com/tx/{sig}?cluster=custom&customUrl={rpc_url}")
}

/// Poll `getSignatureStatus` until the tx lands (or errors), up to ~30s.
/// `confirm_transaction_with_commitment` is a single point-in-time check, not
/// a wait loop — the airdrop tx is rarely visible on the very next call.
fn wait_for_confirmation(rpc: &RpcClient, sig: &solana_sdk::signature::Signature) -> anyhow::Result<()> {
    for _ in 0..30 {
        if let Some(status) = rpc.get_signature_status(sig)? {
            return status.map_err(|e| anyhow::anyhow!("tx {sig} failed on-chain: {e:?}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
    bail!("tx {sig} did not land within ~30s")
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let rpc_url = std::env::var(RPC_URL_ENV).with_context(|| {
        format!("{RPC_URL_ENV} is not set; export the RPC URL of a v1-gated validator")
    })?;
    let rpc = RpcClient::new_with_commitment(rpc_url.clone(), CommitmentConfig::confirmed());

    // Ephemeral, single-use keypair — generated fresh, airdropped, discarded.
    // NEVER any existing/funded/mainnet key.
    let payer = Keypair::new();
    println!("ephemeral payer: {}", payer.pubkey());

    let airdrop_sig = rpc.request_airdrop(&payer.pubkey(), AIRDROP_LAMPORTS)?;
    wait_for_confirmation(&rpc, &airdrop_sig)?;
    println!("airdrop confirmed: {airdrop_sig}");

    // Trivial executable instruction (System transfer, a few lamports to a
    // fresh unfunded recipient) — the smallest real ix that lets the v1 tx
    // actually execute on a substrate without the Rome program.
    let recipient = Keypair::new().pubkey();
    let transfer_ix = transfer(&payer.pubkey(), &recipient, TRANSFER_LAMPORTS);

    // The REAL composer entry point (batch/ix.rs) — prefixes ComputeBudget
    // ixs (limit + price + heap) exactly as a Rome tx submission does. A
    // priced batch (price > 0) always emits SetComputeUnitLimit +
    // SetComputeUnitPrice regardless of the cu value; heap left at its
    // default (MAX_HEAP_FRAME_BYTES) so RequestHeapFrame is also emitted —
    // all three mirror ixs present, matching the v1.rs unit-test shape.
    let batch = AtomicIxBatch::new_composible_owned(
        transfer_ix,
        None,         // no Ed25519SigVerify prefix
        Some(20_000), // CU limit (generous; a System transfer costs ~150 CU)
        None,         // heap: composer default
        Some(5),      // price, micro-lamports/CU -> triggers the priority-fee mirror
    );

    // --- v1 path: compose_v1_message + v1_config_from_ixs + VersionedTransaction::try_new ---
    let v1_blockhash = rpc.get_latest_blockhash()?;
    let v1_tx = batch
        .compose_v1_solana_tx(&payer, v1_blockhash)
        .context("v1 compose+sign failed")?;
    assert!(
        matches!(v1_tx.message, VersionedMessage::V1(_)),
        "composer must produce VersionedMessage::V1"
    );

    let v1_sig = rpc
        .send_and_confirm_transaction(&v1_tx)
        .context("v1 tx not accepted/confirmed by the live v1-gated validator")?;
    println!("\n=== v1 tx (accepted + executed) ===");
    println!("signature: {v1_sig}");
    println!("explorer:  {}", explorer_link(&rpc_url, &v1_sig));

    // --- fetch the v1 tx back & decode: prove the config mask round-trips ---
    let fetched = rpc.get_transaction_with_config(
        &v1_sig,
        RpcTransactionConfig {
            encoding: Some(UiTransactionEncoding::Base64),
            commitment: Some(CommitmentConfig::confirmed()),
            max_supported_transaction_version: Some(1),
        },
    )?;

    println!("\n=== decoded v1 evidence (round-trip via getTransaction) ===");
    #[allow(deprecated)] // TransactionVersion re-export path; direct crate pinned in dev-deps
    let version = fetched.transaction.version.clone();
    println!("getTransaction `version` field: {version:?}");
    if !matches!(version, Some(TransactionVersion::Number(1))) {
        bail!("expected getTransaction version == Number(1); got {version:?}");
    }

    let EncodedTransaction::Binary(_, _) = &fetched.transaction.transaction else {
        bail!("expected a binary-encoded transaction in the response");
    };
    let decoded = fetched
        .transaction
        .transaction
        .decode()
        .context("failed to decode + sanitize the fetched tx")?;
    let VersionedMessage::V1(decoded_msg) = &decoded.message else {
        bail!("decoded tx is not VersionedMessage::V1 — round trip did not preserve v1");
    };

    let expected_config = v1_config_from_ixs(&batch);
    println!("composer-derived config: {expected_config:?}");
    println!("on-chain decoded config: {:?}", decoded_msg.config);
    if decoded_msg.config != expected_config {
        bail!(
            "on-chain v1 config {:?} != composer-derived config {:?}",
            decoded_msg.config,
            expected_config
        );
    }

    let cb_ix_count = decoded_msg
        .instructions
        .iter()
        .filter(|ix| {
            decoded_msg.account_keys[ix.program_id_index as usize]
                == solana_compute_budget_interface::ID
        })
        .count();
    println!("ComputeBudget ixs present in decoded message: {cb_ix_count}");
    if cb_ix_count < 3 {
        bail!("expected 3 ComputeBudget ixs (limit + price + heap); found {cb_ix_count}");
    }

    if let Some(meta) = &fetched.transaction.meta {
        println!("compute units consumed: {:?}", meta.compute_units_consumed);
    }

    println!(
        "\nB3a PASS: v1 composer tx accepted + executed + round-tripped as version=1 with the \
         composer's config mask intact."
    );

    // --- M2 holder-shaped leg: N legs composed/submitted the way TransmitTx's
    // Parallel(batch, V1) step would land its transmit-chunks, each confirmed
    // as a genuine VersionedMessage::V1 tx. ---
    const HOLDER_LEGS: usize = 3;
    println!("\n=== M2 holder-shaped leg: {HOLDER_LEGS} nested legs ===");
    for i in 0..HOLDER_LEGS {
        let leg_recipient = Keypair::new().pubkey();
        let leg_ix = transfer(&payer.pubkey(), &leg_recipient, TRANSFER_LAMPORTS);
        let leg_batch = AtomicIxBatch::new_composible_owned(
            leg_ix,
            None,
            Some(20_000),
            None,
            Some(5),
        );
        let leg_blockhash = rpc.get_latest_blockhash()?;
        let leg_tx = leg_batch
            .compose_v1_solana_tx(&payer, leg_blockhash)
            .with_context(|| format!("holder leg {i} v1 compose+sign failed"))?;
        assert!(
            matches!(leg_tx.message, VersionedMessage::V1(_)),
            "holder leg {i}: composer must produce VersionedMessage::V1"
        );

        let leg_sig = rpc
            .send_and_confirm_transaction(&leg_tx)
            .with_context(|| format!("holder leg {i} not accepted/confirmed"))?;

        let fetched_leg = rpc.get_transaction_with_config(
            &leg_sig,
            RpcTransactionConfig {
                encoding: Some(UiTransactionEncoding::Base64),
                commitment: Some(CommitmentConfig::confirmed()),
                max_supported_transaction_version: Some(1),
            },
        )?;
        #[allow(deprecated)]
        let leg_version = fetched_leg.transaction.version.clone();
        if !matches!(leg_version, Some(TransactionVersion::Number(1))) {
            bail!("holder leg {i}: expected getTransaction version == Number(1); got {leg_version:?}");
        }
        println!("holder leg {i}: sig={leg_sig} landed version=1 (confirmed via getTransaction)");
    }

    println!(
        "\nM2 PASS: {HOLDER_LEGS} nested-leg wire-level proof — every leg composed, landed, and \
         round-tripped as VersionedMessage::V1. Full holder EXECUTION semantics (rome-evm \
         TransmitTx/DoTxHolder) not exercised — the program isn't deployed on the target \
         validator."
    );
    Ok(())
}
