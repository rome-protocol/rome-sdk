//! Phase 3 evidence — same-sender pack via `build_pack` + `RomeOverlayEmulator`.
//!
//! Proves the packer's core: N txs from the SAME sender (nonce N, N+1, …) can't
//! all be emulated against live state — every one past the first fails the
//! on-chain nonce check. Threading them in order through an [`OverlayStore`]
//! (emulate tx_i, merge its writes, emulate tx_{i+1} against `base ⊕ overlay`)
//! lets each see its predecessor's nonce, so `build_pack` assembles all N into
//! one atomic Solana tx. `RomeOverlayEmulator` is the production emulate step;
//! `build_pack` is the FIFO loop the proxy packer will call.
//!
//! Read-only: emulation only, nothing is submitted. The sender just needs to
//! exist on-chain. Run against a Rome chain (needs `example.config.json` with
//! a Solana RPC that serves the chain's rome-evm program accounts):
//!
//! ```sh
//! cargo run --example overlay_nonce_thread --features testnet --no-default-features
//! ```

mod common;

use {
    emulator::account_storage::AccountStorage,
    ethers::{
        signers::{LocalWallet, Signer},
        types::{transaction::eip2718::TypedTransaction, TransactionRequest, U256},
    },
    rome_evm_client::{
        tx::{build_pack, OverlayStore, PackLimits, RomeOverlayEmulator},
        util::load_upgradeable_program,
    },
    rome_sdk::{Rome, RomeConfig},
    rome_solana::batch::OwnedAtomicIxBatch,
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_sdk::instruction::Instruction,
    std::{collections::HashMap, sync::Arc},
};

const CHAIN_ID: u64 = 200010; // devnet chain id
const PACK_N: u64 = 3;

/// Sign a 1-wei self-transfer at `nonce`, returning the signed RLP.
async fn signed_self_transfer(wallet: &LocalWallet, nonce: u64) -> anyhow::Result<Vec<u8>> {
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
    Ok(typed.rlp_signed(&sig).to_vec())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config = RomeConfig::load_json(common::CONFIG_PATH.parse()?).await?;
    let rome = Rome::new_with_config(config, 1.0).await?;

    let wallet = common::create_wallet();
    let from = wallet.address();
    let nonce = rome.transaction_count(from, CHAIN_ID)?;

    let builder = rome.get_rollup_builder(CHAIN_ID)?;
    let resource = Arc::new(builder.resource_factory.get().await?);
    let program_id = *builder.tx_builder.program_id();
    let payer = resource.payer_key();
    let fee_recipient = resource.fee_recipient();

    let base: Arc<dyn AccountStorage> = rome.solana().client().get_account_storage();

    // The rome-evm program account + its upgradeable ELF, for the per-tx Mollusk
    // run inside RomeOverlayEmulator (mirrors what TxBuilder pre-loads).
    let (program, programdata_key, programdata) =
        load_upgradeable_program(&rome.solana().client(), &program_id)?;
    let program_store = HashMap::from([(program_id, program)]);
    let program_elf = HashMap::from([(programdata_key, programdata)]);

    println!(
        "sender {from:?}  on-chain nonce {nonce}  packing nonces {nonce}..={}",
        nonce + PACK_N - 1
    );

    // ---- INDEPENDENT: emulate tx#2 (nonce+1) against live base -> rejected.
    {
        let rlp = signed_self_transfer(&wallet, nonce + 1).await?;
        let mut data = vec![emulator::Instruction::DoTx as u8];
        data.extend_from_slice(&fee_recipient);
        data.extend_from_slice(&rlp);
        match emulator::emulate(&program_id, &data, &payer, base.clone(), None) {
            Err(e) => println!("[independent] nonce {} correctly REJECTED: {e}", nonce + 1),
            Ok(_) => anyhow::bail!(
                "[independent] nonce {} unexpectedly emulated OK — the sender's live nonce \
                 already advanced; re-run or use a fresh sender",
                nonce + 1
            ),
        }
    }

    // ---- OVERLAY PACK: build_pack over N same-sender txs in FIFO order.
    let mut rlps = Vec::with_capacity(PACK_N as usize);
    for k in 0..PACK_N {
        rlps.push(signed_self_transfer(&wallet, nonce + k).await?);
    }

    let emulator_impl = RomeOverlayEmulator {
        program_id,
        payer,
        fee_recipient,
        program_store,
        program_elf,
    };
    let overlay = OverlayStore::new(base.clone());

    // Compose the running ix list into a v1 Solana tx and return its
    // serialized byte length (what the wire budget is measured against).
    // Mirrors `rome-evm-client::client_state_advance::packed_tx_len`'s v1
    // formula: 1-byte `V1_PREFIX` + fixed-length sig array + the real
    // `v1::Message::size()` (bincode/serde does NOT match the SIMD-0385
    // wire format, so that path is never reused here).
    let measure = |ixs: &[Instruction]| -> usize {
        let mut all = Vec::with_capacity(ixs.len() + 1);
        all.push(ComputeBudgetInstruction::set_compute_unit_limit(1_400_000));
        all.extend_from_slice(ixs);
        let Ok(tx) = OwnedAtomicIxBatch::new_owned(all)
            .compose_v1_solana_unsigned_tx(&payer)
        else {
            return usize::MAX;
        };
        let solana_sdk::message::VersionedMessage::V1(msg) = &tx.message else {
            return usize::MAX;
        };
        let sig_bytes = msg.header.num_required_signatures as usize * 64;
        1 + sig_bytes + msg.size()
    };

    let pack = build_pack(&emulator_impl, &overlay, &rlps, measure, &PackLimits::solana());

    println!(
        "[overlay] build_pack: take={} stop={:?} packed_ixs={}",
        pack.take,
        pack.stop,
        pack.ixs.len()
    );
    anyhow::ensure!(
        pack.take == PACK_N as usize,
        "expected all {PACK_N} same-sender txs to pack, took {}",
        pack.take
    );
    println!(
        "PROOF: {PACK_N} same-sender txs (nonces {nonce}..={}) overlay-emulated in order and \
         packed into ONE Solana tx; independent emulation of nonce {} is rejected.",
        nonce + PACK_N - 1,
        nonce + 1
    );

    Ok(())
}
