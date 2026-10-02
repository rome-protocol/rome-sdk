//! MetaHook callback bundle — token transfer + EVM contract callback +
//! post-state-update.
//!
//! When a Token-2022 transfer fires the Meta-Hook Router, the router
//! invokes registered sub-hooks atomically. For a 3-step composition:
//!
//! 1. The token transfer itself (Token-2022 `transferChecked`).
//! 2. The Meta-Hook Router CPI into a Rome EVM contract via the
//!    `MetaHook` instruction.
//! 3. A post-update on a Solana hook registry to mark the callback
//!    completed.
//!
//! These are 3 separate Solana txs (each within its own CU + account
//! budget) that MUST land together — partial landings leave the hook
//! state inconsistent. Multi-tx bundle solves this atomically.
//!
//! Run against a test Block Engine (set `JITO_TEST_VM_BUNDLE_URL` first):
//! ```sh
//! cargo run --example metahook_callback --no-default-features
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
        default_tip_strategy: TipStrategy::Percentile { p: 75 },
        default_landing_target: LandingTarget::BySlots { slots: 5 },
        // RetryAsBundle = atomic-preserving retry on bundle miss.
        // MetaHook callbacks are not as time-critical as liquidations, so
        // we accept a couple retries.
        default_fallback_policy: FallbackPolicy::RetryAsBundle { max_attempts: 3 },
        min_tip_lamports: 5_000,
        max_tip_lamports: 1_000_000,
        poll_interval_ms: 5_000,
        http_timeout_ms: 2_000,
        evm_priority_fee_threshold_wei: None,
    };
    let client = JitoBundleClient::new(&cfg).await?;
    let bundle_payer = Keypair::new();
    let blockhash = Hash::default();

    // The 3 Solana txs the MetaHook composition decomposes into.
    // Real MetaHook flows construct these via:
    //   transfer_tx           = spl_token_2022::instruction::transfer_checked(...)
    //   metahook_callback_tx  = MetaHookClient::build_metahook_invocation(...)
    //   post_update_tx        = hook_registry::instruction::mark_completed(...)
    let transfer_tx = dummy_tx_for_example(&bundle_payer, blockhash);
    let metahook_callback_tx = dummy_tx_for_example(&bundle_payer, blockhash);
    let post_update_tx = dummy_tx_for_example(&bundle_payer, blockhash);

    let handle = BundleBuilder::new(client, cfg, bundle_payer, blockhash)
        .add_tx(transfer_tx)
        .add_tx(metahook_callback_tx)
        .add_tx(post_update_tx)
        .submit()
        .await?;

    match handle.await_outcome().await? {
        BundleOutcome::Landed { sigs, slot, tip_requested_lamports } => {
            println!(
                "MetaHook callback bundle landed at slot {slot} ({} sigs, tip: {tip_requested_lamports} lamports)",
                sigs.len()
            );
        }
        BundleOutcome::FellBackToSequential { .. } => {
            // RetryAsBundle policy never falls back to sequential; this
            // arm is unreachable for this example. Documented for callers
            // who copy the pattern with a different policy.
            unreachable!("RetryAsBundle policy never sequentially falls back");
        }
        BundleOutcome::Failed { reason } => {
            anyhow::bail!("MetaHook bundle failed after retries: {reason}");
        }
    }

    Ok(())
}

fn dummy_tx_for_example(payer: &Keypair, blockhash: Hash) -> VersionedTransaction {
    let message = v0::Message::try_compile(&payer.pubkey(), &[], &[], blockhash).unwrap();
    VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer]).unwrap()
}
