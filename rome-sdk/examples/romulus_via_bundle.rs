//! Phase E2 / Step 3f-E2 — full-cycle live-chain RomulusTx test.
//!
//! Sends one `RomulusTx` (an EVM tx + a native Solana ix bundled atomically)
//! through the complete Rome SDK ↔ bundler integration path against a live
//! Rome chain (e.g. chain 30001 on Solana testnet) and a live
//! Jito Block Engine (`testnet.block-engine.jito.wtf`).
//!
//! Path exercised:
//!
//!   EVM tx + native Solana ix
//!     → RomulusTx::new
//!     → Rome::compose_cross_chain_tx
//!     → Rome::send_via_bundle_explicit
//!     → BundleHandle::await_outcome
//!     → BundleOutcome::Landed { sigs, slot, .. }
//!
//! Single Rome chain — the Romulus form proves EVM ↔ native-Solana atomicity
//! inside one bundle. RemusTx (Phase E3, cross-rollup atomicity) is a
//! separate scope that needs a second Rome chain on Solana real-testnet.
//!
//! Env-var configured (mirrors `rhea_via_bundle.rs` for parity):
//!
//!  - `JB7B_ROME_CONFIG`          Rome config JSON path (required; see
//!                                `example.config.json` for the shape)
//!  - `JB7B_EVM_PRIVKEY_HEX`      EVM payer private key, 0x-prefixed hex
//!                                (required)
//!  - `JB7B_SOL_PAYER_KEYPAIR`    Solana payer keypair JSON path (required —
//!                                pays for the native ix; must hold enough SOL
//!                                for the transfer amount + tx fee)
//!  - `JB7B_SOL_RECIPIENT_PUBKEY` Recipient for the native SOL transfer
//!                                (default: payer self-transfer)
//!  - `JB7B_SOL_TRANSFER_LAMPORTS` Lamports to transfer (default 1; with a
//!                                self-transfer this skips the rent-floor
//!                                trap)
//!  - `JB7B_BLOCK_ENGINE_URL`     Jito Block Engine URL (default
//!                                testnet.block-engine.jito.wtf)
//!  - `JB7B_TIP_LAMPORTS`         Fixed tip per bundle (default 10000)
//!  - `JB7B_LANDING_SLOTS`        LandingTarget::BySlots horizon (default 20)
//!  - `JB7B_CHAIN_ID`             Rome chain id (default 30001)
//!
//! Run:
//! ```sh
//! JB7B_ROME_CONFIG=/path/to/rome-config.json \
//! JB7B_EVM_PRIVKEY_HEX=0x<hex-encoded-key> \
//! JB7B_SOL_PAYER_KEYPAIR=/path/to/solana-keypair.json \
//! cargo run --example romulus_via_bundle
//! ```

use ethers::{
    signers::{LocalWallet, Signer},
    types::{transaction::eip2718::TypedTransaction, TransactionRequest, U256},
};
use rome_jito_bundler::{
    BundleOutcome, BundlerConfig, Cluster, FallbackPolicy, LandingTarget, TipStrategy,
};
use rome_sdk::{BundleOverrides, EthSignedTxTuple, Rome, RomeConfig, RomulusTx};
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Keypair, Signer as SolSigner},
};
use solana_system_interface::instruction as system_instruction;
use std::{env, fs, path::PathBuf, str::FromStr, sync::Arc, time::Instant};

const DEFAULT_BLOCK_ENGINE_URL: &str = "https://testnet.block-engine.jito.wtf/api/v1/bundles";
const DEFAULT_TIP_LAMPORTS: u64 = 10_000;
const DEFAULT_LANDING_SLOTS: u32 = 20;
const DEFAULT_CHAIN_ID: u64 = 30001;
const DEFAULT_SOL_TRANSFER_LAMPORTS: u64 = 1;

fn read_keypair_from_json(path: &PathBuf) -> anyhow::Result<Keypair> {
    let bytes: Vec<u8> = serde_json::from_str(&fs::read_to_string(path)?)?;
    Keypair::try_from(&bytes[..]).map_err(|e| anyhow::anyhow!("keypair parse: {e}"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config_path: PathBuf = env::var("JB7B_ROME_CONFIG")
        .map_err(|_| anyhow::anyhow!("JB7B_ROME_CONFIG required (Rome config JSON path)"))?
        .into();
    let evm_privkey_hex = env::var("JB7B_EVM_PRIVKEY_HEX")
        .map_err(|_| anyhow::anyhow!("JB7B_EVM_PRIVKEY_HEX required (0x-prefixed)"))?;
    let sol_payer_path: PathBuf = env::var("JB7B_SOL_PAYER_KEYPAIR")
        .map_err(|_| anyhow::anyhow!("JB7B_SOL_PAYER_KEYPAIR required (JSON keypair path)"))?
        .into();
    let block_engine_url = env::var("JB7B_BLOCK_ENGINE_URL")
        .unwrap_or_else(|_| DEFAULT_BLOCK_ENGINE_URL.to_string());
    let tip_lamports: u64 = env::var("JB7B_TIP_LAMPORTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_TIP_LAMPORTS);
    let landing_slots: u32 = env::var("JB7B_LANDING_SLOTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_LANDING_SLOTS);
    let chain_id: u64 = env::var("JB7B_CHAIN_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_CHAIN_ID);
    let sol_transfer_lamports: u64 = env::var("JB7B_SOL_TRANSFER_LAMPORTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_SOL_TRANSFER_LAMPORTS);

    let sol_payer = read_keypair_from_json(&sol_payer_path)?;
    // Default recipient = payer (self-transfer). Avoids the rent-exempt
    // floor on the destination — landing a 1-lamport transfer into a fresh
    // pubkey would otherwise be rejected by the validator (rent floor
    // ~890_880 lamports for a fresh account).
    let sol_recipient = match env::var("JB7B_SOL_RECIPIENT_PUBKEY") {
        Ok(s) => Pubkey::from_str(&s)?,
        Err(_) => sol_payer.pubkey(),
    };

    eprintln!("=== romulus_via_bundle — Phase E2 / Step 3f-E2 ===");
    eprintln!("config:           {}", config_path.display());
    eprintln!("chain_id:         {}", chain_id);
    eprintln!("block engine:     {}", block_engine_url);
    eprintln!("tip:              {} lamports", tip_lamports);
    eprintln!("landing target:   BySlots {{ slots: {} }}", landing_slots);
    eprintln!("sol payer:        {}", sol_payer.pubkey());
    eprintln!("sol recipient:    {}", sol_recipient);
    eprintln!("sol transfer:     {} lamports", sol_transfer_lamports);
    eprintln!();

    let config = RomeConfig::load_json(config_path).await?;

    let bundler_cfg = BundlerConfig {
        // The target Rome chain anchors on Solana testnet.
        cluster: Cluster::Testnet,
        block_engine_url: Some(block_engine_url),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed { lamports: tip_lamports },
        default_landing_target: LandingTarget::BySlots { slots: landing_slots },
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 500,
        http_timeout_ms: 4_000,
        evm_priority_fee_threshold_wei: None,
    };

    let rome = Rome::new_with_config_and_bundler(config, 1.0, Some(bundler_cfg)).await?;

    // EVM wallet from env.
    let wallet: LocalWallet = evm_privkey_hex.trim_start_matches("0x").parse()?;
    let from = wallet.address();
    eprintln!("evm payer:        {:?}", from);

    // Build a tiny EVM self-transfer that mirrors rhea_via_bundle for
    // apples-to-apples comparison of CU + landing cost between Rhea and
    // Romulus forms.
    let nonce = rome.transaction_count(from, chain_id)?;
    eprintln!("starting nonce:   {}", nonce);
    let to = from;
    let gas_price_wei = U256::from(100_000_000_000u64);
    let value_wei = U256::from(1u64);

    let mut tx_request = TransactionRequest {
        to: Some(to.into()),
        from: Some(from),
        nonce: Some(nonce.into()),
        chain_id: Some(chain_id.into()),
        gas_price: Some(gas_price_wei),
        value: Some(value_wei),
        ..Default::default()
    };
    tx_request.gas = Some(U256::from(21_000u64));
    let tx: TypedTransaction = TypedTransaction::Legacy(tx_request);

    let sig = wallet.sign_transaction(&tx).await?;
    let signed: EthSignedTxTuple = EthSignedTxTuple::new(tx, sig);
    let evm_tx_hash = signed.tx().hash(&sig);
    eprintln!("evm tx hash:      {:?}", evm_tx_hash);

    // Native Solana ix: SystemProgram::transfer from sol_payer to sol_recipient.
    let sol_ix = system_instruction::transfer(
        &sol_payer.pubkey(),
        &sol_recipient,
        sol_transfer_lamports,
    );
    eprintln!("sol ix:           SystemProgram::transfer({sol_transfer_lamports} lamports)");

    let romulus_tx = RomulusTx::new(vec![signed], vec![sol_ix]);
    let signers = vec![Arc::new(sol_payer)];

    eprintln!("composing cross-chain tx via Rome::compose_cross_chain_tx…");
    let mut rome_tx = rome.compose_cross_chain_tx(romulus_tx, signers).await?;

    eprintln!("submitting via Rome::send_via_bundle_explicit…");
    let t0 = Instant::now();
    let handle = rome
        .send_via_bundle_explicit(&mut *rome_tx, BundleOverrides::default())
        .await?;
    eprintln!("bundle_id:        {}", handle.bundle_id());

    eprintln!("awaiting outcome…");
    let outcome = handle.await_outcome().await?;
    let elapsed = t0.elapsed();
    eprintln!();
    eprintln!("=== outcome ===");
    eprintln!("elapsed:          {} ms", elapsed.as_millis());
    match outcome {
        BundleOutcome::Landed { sigs, slot, tip_requested_lamports } => {
            eprintln!("status:           LANDED ✓");
            eprintln!("landed slot:      {}", slot);
            eprintln!("tip requested:    {} lamports", tip_requested_lamports);
            eprintln!("sigs ({}):", sigs.len());
            for (i, s) in sigs.iter().enumerate() {
                eprintln!("  [{}] {}", i, s);
                eprintln!(
                    "      https://explorer.solana.com/tx/{}?cluster=testnet",
                    s
                );
            }
        }
        BundleOutcome::FellBackToSequential { sig, why, tip_requested_lamports } => {
            eprintln!("status:           FELL BACK TO TOWER");
            eprintln!("reason:           {:?}", why);
            eprintln!("tower sig:        {}", sig);
            eprintln!("tip requested:    {} lamports", tip_requested_lamports);
        }
        BundleOutcome::Failed { reason } => {
            eprintln!("status:           FAILED");
            eprintln!("reason:           {:?}", reason);
            std::process::exit(2);
        }
    }

    // Confirm EVM-side state advanced.
    eprintln!();
    eprintln!("checking on-chain EVM state…");
    if let Ok(post_nonce) = rome.transaction_count(from, chain_id) {
        eprintln!("post-tx nonce:    {} (expected {})", post_nonce, nonce + 1);
    }

    Ok(())
}
