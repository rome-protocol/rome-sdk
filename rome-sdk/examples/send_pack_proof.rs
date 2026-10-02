//! Phase 3 slice 2b proof — `RomeEVMClient::send_pack` lands a coalesced group.
//!
//! Builds N same-sender signed txs (sequential nonces), calls `send_pack`, and
//! asserts every leg confirms. Because `send_pack` returns only after Solana
//! confirmation, all-`Ok` is the proof that the pack landed; the per-tx hashes
//! resolving to one Solana tx (via `rome_solanaTxForEvmTx`) confirms coalescing.
//!
//! This SUBMITS real txs (advances the sender's nonce). Run against a Rome chain:
//!   cargo run --example send_pack_proof --features testnet --no-default-features
//!
//! Builds a `RomeEVMClient` directly (same recipe as `Rome::new_with_config`)
//! because `send_pack` is a client method.

mod common;

use {
    ethers::{
        signers::{LocalWallet, Signer},
        types::{transaction::eip2718::TypedTransaction, Bytes, TransactionRequest, U256},
    },
    rome_sdk::{
        rome_evm_client::{resources::Payer, tx::PackLimits, RomeEVMClient},
        RomeConfig,
    },
    rome_solana::{
        indexers::clock::SolanaClockIndexer, tower::SolanaTower, types::AsyncAtomicRpcClient,
    },
    solana_sdk::pubkey::Pubkey,
    std::{str::FromStr, sync::Arc},
};

const CHAIN_ID: u64 = 200010; // devnet chain id
const PACK_N: u64 = 3;

async fn signed_self_transfer(wallet: &LocalWallet, nonce: u64) -> anyhow::Result<Bytes> {
    let from = wallet.address();
    let req = TransactionRequest {
        to: Some(from.into()),
        from: Some(from),
        nonce: Some(U256::from(nonce)),
        chain_id: Some(CHAIN_ID.into()),
        gas_price: Some(U256::from(1_000_000_000u64)),
        value: Some(U256::one()),
        gas: Some(U256::from(1_000_000u64)),
        ..Default::default()
    };
    let typed = TypedTransaction::Legacy(req);
    let sig = wallet.sign_transaction(&typed).await?;
    Ok(typed.rlp_signed(&sig))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config = RomeConfig::load_json(common::CONFIG_PATH.parse()?).await?;
    let program_id = Pubkey::from_str(
        config
            .rollups
            .get(&CHAIN_ID)
            .expect("chain in config.rollups"),
    )?;
    let payers = Payer::from_config_list(&config.payers).await?;
    let async_rpc_client: AsyncAtomicRpcClient = Arc::new(config.solana_config.into());

    let clock_indexer = SolanaClockIndexer::new(async_rpc_client.clone()).await?;
    let clock = clock_indexer.get_current_clock();
    tokio::spawn(clock_indexer.start());
    let solana = SolanaTower::new(async_rpc_client.clone(), clock);

    let client = RomeEVMClient::new(CHAIN_ID, program_id, solana, None, payers, 1.0, None, None)?;

    let wallet = common::create_wallet();
    let from = wallet.address();
    let nonce = client.transaction_count(from).await?.as_u64();

    let mut rlps = Vec::with_capacity(PACK_N as usize);
    for k in 0..PACK_N {
        rlps.push(signed_self_transfer(&wallet, nonce + k).await?);
    }

    println!(
        "sender {from:?}  nonce {nonce}  send_pack of {PACK_N} txs (nonces {nonce}..={})",
        nonce + PACK_N - 1
    );

    let results = client.send_pack(rlps, PackLimits::solana()).await;

    let mut ok = 0usize;
    for (i, res) in results.iter().enumerate() {
        match res {
            Ok(h) => {
                ok += 1;
                println!("  tx[{i}] (nonce {}) CONFIRMED: {h:?}", nonce + i as u64);
            }
            Err(e) => println!("  tx[{i}] (nonce {}) FAILED: {e}", nonce + i as u64),
        }
    }

    anyhow::ensure!(
        ok == PACK_N as usize,
        "expected all {PACK_N} to confirm, got {ok}"
    );
    println!(
        "PROOF: send_pack confirmed all {PACK_N} same-sender txs. Verify coalescing with \
         rome_solanaTxForEvmTx on the hashes — they should resolve to ONE Solana tx."
    );
    Ok(())
}
