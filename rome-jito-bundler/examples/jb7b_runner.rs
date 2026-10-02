//! Real-Solana-testnet bundle landing-rate validator.
//!
//! Submits N bundles to a live Jito Block Engine and records per-bundle
//! landing outcome + latency. Used to measure landing rate against a
//! target (e.g. ≥85% landing rate at 100 attempts during normal-hours
//! leader coverage).
//!
//! Each bundle contains 2 inner txs (1-lamport SystemProgram transfers
//! between the payer and a configurable recipient) plus a tip tx that the
//! `BundleBuilder` appends automatically. The two inner txs are realistic
//! enough to exercise the full state-update path on Solana without
//! consuming meaningful CU or SOL — landing rate measurement is the
//! point, not throughput or composition complexity.
//!
//! Env-var configured (no clap dep). Defaults target Solana testnet
//! through the public Jito Block Engine.
//!
//!  - `JB7B_RPC_URL`             Solana RPC URL (default api.testnet.solana.com)
//!  - `JB7B_BLOCK_ENGINE_URL`    Jito BE URL (default testnet.block-engine.jito.wtf)
//!  - `JB7B_PAYER_KEYPAIR_PATH`  Path to the bundle payer keypair (required)
//!  - `JB7B_RECIPIENT_PUBKEY`    SOL transfer recipient (default: derived from payer
//!                               via a one-time keypair; persisted only for the run)
//!  - `JB7B_NUM_BUNDLES`         How many bundles to submit (default 100)
//!  - `JB7B_TIP_LAMPORTS`        Fixed tip per bundle (default 10000;
//!                               Percentile is blind on testnet — getTipFloor mainnet-only)
//!  - `JB7B_LANDING_SLOTS`       LandingTarget::BySlots horizon (default 5)
//!  - `JB7B_OUTPUT_CSV`          Per-bundle CSV path (default ./jb7b_results.csv)
//!  - `JB7B_INTER_BUNDLE_DELAY_MS` Delay between bundle submits (default 1500 —
//!                               avoids same-leader-slot collisions + RPC rate-limit)
//!
//! Run:
//! ```sh
//! JB7B_PAYER_KEYPAIR_PATH=/path/to/payer.json \
//! cargo run --example jb7b_runner --no-default-features --release
//! ```
//!
//! Output goes to stdout (one line per bundle) + the CSV file. Final
//! aggregate report prints to stderr.

use rome_jito_bundler::{
    BundleBuilder, BundleOutcome, BundlerConfig, Cluster, FallbackPolicy, JitoBundleClient,
    LandingTarget, TipStrategy,
};
use solana_client::nonblocking::rpc_client::RpcClient;
use solana_commitment_config::CommitmentConfig;
use solana_sdk::{
    message::{v0, VersionedMessage},
    signature::Keypair,
    signer::Signer,
    transaction::VersionedTransaction,
};
use solana_system_interface::instruction as system_instruction;
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    str::FromStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DEFAULT_RPC_URL: &str = "https://api.testnet.solana.com";
const DEFAULT_BLOCK_ENGINE_URL: &str =
    "https://testnet.block-engine.jito.wtf/api/v1/bundles";
const DEFAULT_NUM_BUNDLES: usize = 100;
const DEFAULT_TIP_LAMPORTS: u64 = 10_000;
const DEFAULT_LANDING_SLOTS: u32 = 5;
const DEFAULT_OUTPUT_CSV: &str = "./jb7b_results.csv";
const DEFAULT_INTER_BUNDLE_DELAY_MS: u64 = 1_500;
const TRANSFER_LAMPORTS: u64 = 1;

struct RunCfg {
    rpc_url: String,
    block_engine_url: String,
    payer_path: PathBuf,
    recipient: Option<solana_sdk::pubkey::Pubkey>,
    num_bundles: usize,
    tip_lamports: u64,
    landing_slots: u32,
    output_csv: PathBuf,
    inter_bundle_delay: Duration,
}

fn load_cfg() -> anyhow::Result<RunCfg> {
    let payer_path = env::var("JB7B_PAYER_KEYPAIR_PATH")
        .map_err(|_| anyhow::anyhow!("JB7B_PAYER_KEYPAIR_PATH required"))?;
    let recipient = match env::var("JB7B_RECIPIENT_PUBKEY") {
        Ok(s) => Some(solana_sdk::pubkey::Pubkey::from_str(&s)?),
        Err(_) => None,
    };
    Ok(RunCfg {
        rpc_url: env::var("JB7B_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string()),
        block_engine_url: env::var("JB7B_BLOCK_ENGINE_URL")
            .unwrap_or_else(|_| DEFAULT_BLOCK_ENGINE_URL.to_string()),
        payer_path: PathBuf::from(payer_path),
        recipient,
        num_bundles: env::var("JB7B_NUM_BUNDLES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_NUM_BUNDLES),
        tip_lamports: env::var("JB7B_TIP_LAMPORTS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_TIP_LAMPORTS),
        landing_slots: env::var("JB7B_LANDING_SLOTS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_LANDING_SLOTS),
        output_csv: PathBuf::from(
            env::var("JB7B_OUTPUT_CSV").unwrap_or_else(|_| DEFAULT_OUTPUT_CSV.to_string()),
        ),
        inter_bundle_delay: Duration::from_millis(
            env::var("JB7B_INTER_BUNDLE_DELAY_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_INTER_BUNDLE_DELAY_MS),
        ),
    })
}

fn read_keypair_from_json(path: &PathBuf) -> anyhow::Result<Keypair> {
    let bytes: Vec<u8> = serde_json::from_str(&fs::read_to_string(path)?)?;
    Keypair::try_from(&bytes[..]).map_err(|e| anyhow::anyhow!("keypair parse: {e}"))
}

#[derive(Debug, Clone)]
struct BundleResult {
    bundle_id: usize,
    submit_unix_ms: u128,
    outcome: String, // "landed" | "fell_back" | "failed"
    landed_slot: Option<u64>,
    first_sig: Option<String>,
    latency_ms: u128,
    tip_lamports: u64,
    error: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = load_cfg()?;
    let payer = read_keypair_from_json(&cfg.payer_path)?;
    // Default recipient = payer itself. Self-transfer avoids the rent-exempt
    // invariant on the destination (an ephemeral recipient at 1 lamport sits
    // below the ~890_880-lamport rent floor and the validator rejects, which
    // surfaces as Block-Engine `status: Failed` rather than a landed tx).
    let recipient_pk = cfg.recipient.unwrap_or_else(|| payer.pubkey());

    eprintln!("=== JB7b runner ===");
    eprintln!("payer:           {}", payer.pubkey());
    eprintln!("recipient:       {recipient_pk}");
    eprintln!("rpc:             {}", cfg.rpc_url);
    eprintln!("block engine:    {}", cfg.block_engine_url);
    eprintln!("bundles:         {}", cfg.num_bundles);
    eprintln!("tip (Fixed):     {} lamports", cfg.tip_lamports);
    eprintln!("landing target:  BySlots {{ slots: {} }}", cfg.landing_slots);
    eprintln!("output CSV:      {}", cfg.output_csv.display());
    eprintln!();

    let rpc = RpcClient::new_with_commitment(cfg.rpc_url.clone(), CommitmentConfig::confirmed());
    let bundler_cfg = BundlerConfig {
        // A chain in Rome's `real-testnet` env anchors on Solana testnet;
        // the bundler picks the Jito testnet Block Engine by default.
        cluster: Cluster::Testnet,
        block_engine_url: Some(cfg.block_engine_url.clone()),
        block_engine_url_per_chain: Default::default(),
        enable_for_cross_rollup: true,
        default_tip_strategy: TipStrategy::Fixed {
            lamports: cfg.tip_lamports,
        },
        default_landing_target: LandingTarget::BySlots {
            slots: cfg.landing_slots,
        },
        default_fallback_policy: FallbackPolicy::NeverFallback,
        min_tip_lamports: 1_000,
        max_tip_lamports: 10_000_000,
        poll_interval_ms: 1_000,
        http_timeout_ms: 4_000,
        evm_priority_fee_threshold_wei: None,
    };
    let client = JitoBundleClient::new(&bundler_cfg).await?;

    let mut csv = fs::File::create(&cfg.output_csv)?;
    writeln!(
        csv,
        "bundle_id,submit_unix_ms,outcome,landed_slot,first_sig,latency_ms,tip_lamports,error"
    )?;

    let mut results: Vec<BundleResult> = Vec::with_capacity(cfg.num_bundles);
    for i in 0..cfg.num_bundles {
        let blockhash = match rpc.get_latest_blockhash().await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("bundle {i}: blockhash fetch failed: {e}");
                tokio::time::sleep(cfg.inter_bundle_delay).await;
                continue;
            }
        };
        let tx1_lamports = TRANSFER_LAMPORTS + (i as u64) * 2;
        let tx2_lamports = TRANSFER_LAMPORTS + (i as u64) * 2 + 1;
        let tx1 = sol_self_transfer(&payer, &recipient_pk, tx1_lamports, blockhash)?;
        let tx2 = sol_self_transfer(&payer, &recipient_pk, tx2_lamports, blockhash)?;

        let submit_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let start = Instant::now();
        let submit_res = BundleBuilder::new(client.clone(), bundler_cfg.clone(), payer.insecure_clone(), blockhash)
            .add_tx(tx1)
            .add_tx(tx2)
            .submit()
            .await;

        let result = match submit_res {
            Err(e) => BundleResult {
                bundle_id: i,
                submit_unix_ms,
                outcome: "failed".into(),
                landed_slot: None,
                first_sig: None,
                latency_ms: start.elapsed().as_millis(),
                tip_lamports: cfg.tip_lamports,
                error: Some(format!("submit_err: {e}")),
            },
            Ok(handle) => {
                eprintln!("   bundle {i} submitted, bundle_id={}", handle.bundle_id());
                match handle.await_outcome().await {
                Ok(BundleOutcome::Landed {
                    sigs,
                    slot,
                    tip_requested_lamports,
                }) => BundleResult {
                    bundle_id: i,
                    submit_unix_ms,
                    outcome: "landed".into(),
                    landed_slot: Some(slot),
                    first_sig: sigs.first().map(|s| s.to_string()),
                    latency_ms: start.elapsed().as_millis(),
                    tip_lamports: tip_requested_lamports,
                    error: None,
                },
                Ok(BundleOutcome::FellBackToSequential { .. }) => BundleResult {
                    bundle_id: i,
                    submit_unix_ms,
                    outcome: "fell_back".into(),
                    landed_slot: None,
                    first_sig: None,
                    latency_ms: start.elapsed().as_millis(),
                    tip_lamports: cfg.tip_lamports,
                    error: None,
                },
                Ok(BundleOutcome::Failed { reason }) => BundleResult {
                    bundle_id: i,
                    submit_unix_ms,
                    outcome: "failed".into(),
                    landed_slot: None,
                    first_sig: None,
                    latency_ms: start.elapsed().as_millis(),
                    tip_lamports: cfg.tip_lamports,
                    error: Some(reason.to_string()),
                },
                Err(e) => BundleResult {
                    bundle_id: i,
                    submit_unix_ms,
                    outcome: "failed".into(),
                    landed_slot: None,
                    first_sig: None,
                    latency_ms: start.elapsed().as_millis(),
                    tip_lamports: cfg.tip_lamports,
                    error: Some(format!("await_err: {e}")),
                },
                }
            }
        };

        writeln!(
            csv,
            "{bid},{ts},{out},{slot},{sig},{lat},{tip},{err}",
            bid = result.bundle_id,
            ts = result.submit_unix_ms,
            out = result.outcome,
            slot = result.landed_slot.map(|s| s.to_string()).unwrap_or_default(),
            sig = result.first_sig.clone().unwrap_or_default(),
            lat = result.latency_ms,
            tip = result.tip_lamports,
            err = result.error.clone().unwrap_or_default().replace(',', ";")
        )?;
        csv.flush()?;

        println!(
            "{:>4}/{} {} latency={}ms slot={:?} sig={:?}",
            i + 1,
            cfg.num_bundles,
            result.outcome,
            result.latency_ms,
            result.landed_slot,
            result.first_sig
        );
        results.push(result);
        tokio::time::sleep(cfg.inter_bundle_delay).await;
    }

    print_aggregate(&results, cfg.num_bundles);
    Ok(())
}

fn sol_self_transfer(
    payer: &Keypair,
    recipient: &solana_sdk::pubkey::Pubkey,
    lamports: u64,
    blockhash: solana_sdk::hash::Hash,
) -> anyhow::Result<VersionedTransaction> {
    let ix = system_instruction::transfer(&payer.pubkey(), recipient, lamports);
    let message = v0::Message::try_compile(&payer.pubkey(), &[ix], &[], blockhash)?;
    let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[payer])?;
    Ok(tx)
}

fn print_aggregate(results: &[BundleResult], total_attempted: usize) {
    let landed: Vec<&BundleResult> = results.iter().filter(|r| r.outcome == "landed").collect();
    let landing_rate = if total_attempted == 0 {
        0.0
    } else {
        100.0 * landed.len() as f64 / total_attempted as f64
    };

    let mut latencies: Vec<u128> = landed.iter().map(|r| r.latency_ms).collect();
    latencies.sort_unstable();
    let mean_latency = if latencies.is_empty() {
        0
    } else {
        latencies.iter().sum::<u128>() / latencies.len() as u128
    };
    let p50 = latencies.get(latencies.len() / 2).copied().unwrap_or(0);
    let p95 = latencies
        .get((latencies.len() as f64 * 0.95) as usize)
        .copied()
        .unwrap_or_else(|| latencies.last().copied().unwrap_or(0));

    let failures: Vec<&BundleResult> = results.iter().filter(|r| r.outcome != "landed").collect();

    eprintln!();
    eprintln!("=== JB7b aggregate ===");
    eprintln!("submitted:       {}", results.len());
    eprintln!("expected:        {total_attempted}");
    eprintln!("landed:          {} ({:.2}%)", landed.len(), landing_rate);
    eprintln!(
        "  pass criterion: ≥85.00% — {}",
        if landing_rate >= 85.0 {
            "✓ PASSED"
        } else {
            "✗ FAILED"
        }
    );
    eprintln!("latency (landed only, ms):");
    eprintln!("  mean: {mean_latency}");
    eprintln!("  p50:  {p50}");
    eprintln!("  p95:  {p95}");
    eprintln!("failures: {}", failures.len());
    for r in failures.iter().take(10) {
        eprintln!(
            "  bundle #{} {} — {}",
            r.bundle_id,
            r.outcome,
            r.error.clone().unwrap_or_default()
        );
    }
    if failures.len() > 10 {
        eprintln!("  ... ({} more, see CSV)", failures.len() - 10);
    }
}
