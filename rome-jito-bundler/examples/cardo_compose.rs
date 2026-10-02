//! Cardo Compose flow — multi-dapp atomic intent.
//!
//! Cardo is the App Distribution Portal for Rome: an EVM-side UI that
//! orchestrates Solana programs via CPI. Compose flows let users execute
//! multi-dapp intents atomically — e.g., "swap on Solana DEX, lend on
//! Compound, claim rewards from a third program" — where each step is a
//! separate Solana transaction (CU/account-budget bound) but ALL must
//! land together.
//!
//! This example shows how to bundle 3 Solana txs (the swap + lend + claim)
//! using `BundleBuilder::new(...).add_tx(...).submit()`. Atomicity is
//! preserved via `FallbackPolicy::RetryAsBundle` — if the first attempt
//! misses its landing target, the bundler resubmits with a fresh tip tx.
//!
//! Run against a test Block Engine (set `JITO_TEST_VM_BUNDLE_URL` first):
//! ```sh
//! cargo run --example cardo_compose --no-default-features
//! ```

use rome_jito_bundler::{
    BundleBuilder, BundleOutcome, BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient,
    LandingTarget, TipStrategy,
};
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Operator-supplied config. In production, load from JSON/YAML so
    // tip clamps + landing targets are operator-tuned per chain.
    let cfg = BundlerConfig {
        cluster: Cluster::Devnet,
        block_engine_url: Some(std::env::var("JITO_TEST_VM_BUNDLE_URL").map_err(|_| {
            anyhow::anyhow!(
                "JITO_TEST_VM_BUNDLE_URL is not set; export the Block Engine bundle \
                 endpoint (e.g. http://<host>:9077/api/v1/bundles)"
            )
        })?),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: 50_000 },
        default_landing_target: LandingTarget::BySlots { slots: 5 },
        default_fallback_policy: FallbackPolicy::RetryAsBundle { max_attempts: 2 },
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    };
    let client = JitoBundleClient::new(&cfg).await?;

    // The bundle payer signs the tip tx. In production, this is an
    // operator-controlled keypair from the resource pool.
    let bundle_payer = Keypair::new();

    // Compose the 3 Solana txs the user's intent decomposes into. Each
    // tx is signed independently by the user (or the appropriate signer
    // for that step). `dummy_tx_for_example` is a placeholder; in real
    // Cardo flows these come from the dapp's tx-builder helpers.
    let blockhash = Hash::default();
    let swap_tx = dummy_tx_for_example(&bundle_payer, blockhash);
    let lend_tx = dummy_tx_for_example(&bundle_payer, blockhash);
    let claim_tx = dummy_tx_for_example(&bundle_payer, blockhash);

    // Builder pattern: append each tx, override tip if needed, submit.
    // FallbackPolicy::RetryAsBundle preserves atomicity on bundle miss.
    let handle = BundleBuilder::new(client, cfg, bundle_payer, blockhash)
        .add_tx(swap_tx)
        .add_tx(lend_tx)
        .add_tx(claim_tx)
        .with_tip_strategy(TipStrategy::Fixed { lamports: 100_000 })
        .submit()
        .await?;

    match handle.await_outcome().await? {
        BundleOutcome::Landed { sigs, slot, tip_requested_lamports } => {
            println!(
                "Cardo compose intent landed in slot {slot} with {} sigs (tip: {tip_requested_lamports} lamports)",
                sigs.len()
            );
            for (i, sig) in sigs.iter().enumerate() {
                println!("  tx[{i}]: {sig}");
            }
        }
        BundleOutcome::FellBackToSequential { .. } => {
            // Won't happen with RetryAsBundle policy; documented for completeness.
            anyhow::bail!("compose intent fell back to sequential (atomicity broken)");
        }
        BundleOutcome::Failed { reason } => {
            anyhow::bail!("compose intent failed: {reason}");
        }
    }

    Ok(())
}

/// Placeholder for an actual Cardo dapp tx. In production, replace with
/// the swap / lend / claim instruction builders from each dapp's adapter.
fn dummy_tx_for_example(payer: &Keypair, blockhash: Hash) -> VersionedTransaction {
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer]).unwrap()
}
