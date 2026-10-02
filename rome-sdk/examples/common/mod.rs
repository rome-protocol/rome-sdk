use {
    anyhow::Context,
    ethers::{
        signers::{LocalWallet, Signer},
        types::{transaction::eip2718::TypedTransaction, Address, TransactionRequest},
    },
    rome_sdk::{EthSignedTxTuple, Rome},
    solana_sdk::{
        instruction::Instruction,
        pubkey::Pubkey,
        signature::{Keypair, Signer as SolSigner},
    },
    solana_system_interface::instruction::transfer,
};

pub const CONFIG_PATH: &str = "./example.config.json";

pub const TO_ADDRESS: &str = "0xb94f5374fce5edbc8e2a8697c15331677e6ebf0b";

/// Env var holding the hex-encoded EVM private key used by the examples
/// (with or without a `0x` prefix).
pub const EVM_PRIVATE_KEY_ENV: &str = "ROME_EXAMPLE_EVM_PRIVATE_KEY";

/// Env var holding the path to a Solana JSON keypair file (the format
/// written by `solana-keygen new`) used as the payer by the examples.
pub const SOLANA_KEYPAIR_ENV: &str = "ROME_EXAMPLE_SOLANA_KEYPAIR";

/// Build the example EVM wallet from `ROME_EXAMPLE_EVM_PRIVATE_KEY`.
///
/// Panics with a descriptive message if the variable is unset or invalid.
pub fn create_wallet() -> LocalWallet {
    let key = std::env::var(EVM_PRIVATE_KEY_ENV).unwrap_or_else(|_| {
        panic!(
            "{EVM_PRIVATE_KEY_ENV} is not set; export a hex-encoded EVM private key \
             for a funded test account before running this example"
        )
    });
    key.trim()
        .trim_start_matches("0x")
        .parse()
        .unwrap_or_else(|e| panic!("{EVM_PRIVATE_KEY_ENV} is not a valid EVM private key: {e}"))
}

/// Load the example Solana payer from the JSON keypair file named by
/// `ROME_EXAMPLE_SOLANA_KEYPAIR`.
///
/// Panics with a descriptive message if the variable is unset or the file
/// cannot be read or parsed.
#[allow(dead_code)]
pub fn create_solana_payer() -> Keypair {
    let path = std::env::var(SOLANA_KEYPAIR_ENV).unwrap_or_else(|_| {
        panic!(
            "{SOLANA_KEYPAIR_ENV} is not set; export the path to a Solana JSON keypair \
             file (e.g. one created with `solana-keygen new`) before running this example"
        )
    });
    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read Solana keypair file {path}: {e}"));
    let bytes: Vec<u8> = serde_json::from_str(&contents)
        .unwrap_or_else(|e| panic!("Solana keypair file {path} is not a JSON byte array: {e}"));
    Keypair::try_from(bytes.as_slice())
        .unwrap_or_else(|e| panic!("Solana keypair file {path} is not a valid keypair: {e}"))
}

/// Sign a transaction with the wallet and return the [EthSignedTxTuple]
pub async fn sign_tx(
    wallet: &LocalWallet,
    tx: TypedTransaction,
) -> anyhow::Result<EthSignedTxTuple> {
    let sig = wallet
        .sign_transaction(&tx)
        .await
        .context("failed to sign transaction")?;

    Ok(EthSignedTxTuple::new(tx, sig))
}

/// Construct a simple ethereum transfer transaction
pub async fn construct_transfer_tx(
    rome: &Rome,
    wallet: &LocalWallet,
    chain_id: u64,
) -> anyhow::Result<EthSignedTxTuple> {
    // From wallet
    let from = wallet.address();

    // To address
    let to = TO_ADDRESS.parse::<Address>().unwrap();

    // nonce
    let nonce = rome
        .transaction_count(from, chain_id)
        .context("failed to get transaction count")?;

    // create a legacy transaction request
    let mut tx = TransactionRequest {
        to: Some(to.into()),
        from: Some(from),
        nonce: Some(nonce.into()),
        chain_id: Some(chain_id.into()),
        gas_price: Some(1.into()),
        value: Some(100.into()),
        ..Default::default()
    };

    // estimate gas
    tx.gas = Some(rome.estimate_gas(&tx).await.context("failed to estimate gas")?);

    // convert the tx into a legacy tx
    let tx = TypedTransaction::Legacy(tx);

    // sign the transaction
    sign_tx(wallet, tx).await
}

#[allow(dead_code)]
/// Constructs a solana transfer instruction
pub fn construct_solana_transfer_ix(sender: &Keypair) -> Instruction {
    let recipient = Pubkey::new_unique();
    let lamports = 1_000_000; // 0.001 SOL

    transfer(&sender.pubkey(), &recipient, lamports)
}
