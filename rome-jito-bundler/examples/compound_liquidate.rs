//! Compound atomic liquidation — 2-tx bundle for "liquidate + claim collateral."
//!
//! Compound's liquidation flow on Rome involves two Solana txs that must
//! land together: (1) call `liquidateAccount` on the Compound rollup which
//! seizes the borrower's collateral; (2) claim/transfer that collateral to
//! the liquidator's wallet. If only the first lands, the liquidator has
//! a claim against the protocol but no collateral in hand. If only the
//! second lands, nothing happened. Atomicity is the entire point.
//!
//! This example shows how to use `BundleBuilder::from_txs` with two
//! pre-signed inner txs and `FallbackPolicy::NeverFallback` (no retry —
//! liquidations are competitive; if we missed this slot, the opportunity
//! is gone).
//!
//! Tip strategy uses `TipStrategy::Custom` to pay 90th-percentile when
//! available and a floor of 100k lamports otherwise — competitive
//! liquidator behavior.
//!
//! Run against a test Block Engine (set `JITO_TEST_VM_BUNDLE_URL` first):
//! ```sh
//! cargo run --example compound_liquidate --no-default-features
//! ```

use rome_jito_bundler::{
    BundleBuilder, BundleOutcome, BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient,
    LandingTarget, TipFloorSnapshot, TipStrategy,
};
use solana_sdk::{
    hash::Hash,
    message::{v0, VersionedMessage},
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
        default_tip_strategy: TipStrategy::Fixed { lamports: 100_000 },
        default_landing_target: LandingTarget::BySlots { slots: 3 }, // tight — liquidation is competitive
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 50_000, // floor: outbid most non-liquidator traffic
        max_tip_lamports: 5_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    };
    let client = JitoBundleClient::new(&cfg).await?;
    let bundle_payer = Keypair::new();
    let blockhash = Hash::default();

    // Build the 2 inner txs — placeholders for the actual Compound calls.
    // In production these come from `compound_liquidate_ix(...)` and
    // `compound_claim_collateral_ix(...)` respectively.
    let liquidate_tx = dummy_tx_for_example(&bundle_payer, blockhash);
    let claim_collateral_tx = dummy_tx_for_example(&bundle_payer, blockhash);

    // Custom tip strategy: pay max(p90, 100_000 lamports). The closure
    // receives the live TipFloorSnapshot and operator-supplied config.
    // Returned lamports are clamped by min/max_tip_lamports automatically.
    let competitive_tip: Arc<
        dyn Fn(&TipFloorSnapshot, &BundlerConfig) -> u64 + Send + Sync,
    > = Arc::new(|snap, _cfg| snap.percentile_lamports(95).max(100_000));

    let handle = BundleBuilder::from_txs(
        client,
        cfg,
        bundle_payer,
        vec![liquidate_tx, claim_collateral_tx],
        TipStrategy::Custom(competitive_tip),
        LandingTarget::BySlots { slots: 3 },
        FallbackPolicy::NeverFallback,
        None,
        blockhash,
    )?
    .submit()
    .await?;

    match handle.await_outcome().await? {
        BundleOutcome::Landed { sigs, slot, tip_requested_lamports } => {
            println!(
                "Liquidation atomic bundle landed at slot {slot} (tip: {tip_requested_lamports} lamports)"
            );
            println!("  liquidate sig:        {}", sigs[0]);
            println!("  claim_collateral sig: {}", sigs[1]);
            println!("  tip sig:              {}", sigs[2]);
        }
        BundleOutcome::FellBackToSequential { .. } => {
            // Builder construction enforces this is unreachable for N=2 +
            // FallbackToSequential. NeverFallback also can't reach here.
            unreachable!("NeverFallback never falls back");
        }
        BundleOutcome::Failed { reason } => {
            // Liquidation race lost (someone else beat us, or simulation
            // failed at Jito). Log and move on.
            println!("liquidation bundle failed: {reason}");
        }
    }

    Ok(())
}

fn dummy_tx_for_example(payer: &Keypair, blockhash: Hash) -> VersionedTransaction {
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer]).unwrap()
}
