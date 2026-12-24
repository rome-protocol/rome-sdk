use {
    crate::indexer::{origination::Origination, parsers::tx_parser::FinalizedTx, TxResult},
    ethers::{
        addressbook::Address,
        prelude::{
            transaction::{eip2718::TypedTransaction, optimism::DepositTransaction},
            Bytes, NameOrAddress, Transaction, TransactionRequest, H256, U256,
        },
        types::U64,
        utils::keccak256,
    },
    rlp::{Decodable, Rlp},
    solana_sdk::clock::Slot,
};

const L1_ATTRIBUTES_DEPOSITOR: [u8; 20] = [
    0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad,
    0xde, 0xad, 0x00, 0x01,
];

const L1_ATTRIBUTES_SC: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x15,
];

const SET_L1_ATTRIBUTES_HASH: [u8; 4] = [0x01, 0x5d, 0x8e, 0xb9];

const L1_ATTRIBUTES_GAS_LIMIT: u64 = 150_000_000;

fn create_l1_attributes_tx_data(
    l1_block_number: Slot,
    l1_blockhash: &H256,
    l1_timestamp: &U256,
) -> Bytes {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 32];

    bytes.extend_from_slice(&SET_L1_ATTRIBUTES_HASH);

    U256::from(l1_block_number).to_big_endian(&mut buf);
    bytes.extend_from_slice(&buf);

    l1_timestamp.to_big_endian(&mut buf);
    bytes.extend_from_slice(&buf);

    U256::zero().to_big_endian(&mut buf); // base_fee
    bytes.extend_from_slice(&buf);

    bytes.extend_from_slice(l1_blockhash.as_bytes());

    U256::from(l1_block_number).to_big_endian(&mut buf); // sequence_number
    bytes.extend_from_slice(&buf);

    bytes.extend_from_slice(H256::zero().as_bytes()); // batcher_hash

    U256::zero().to_big_endian(&mut buf); // fee_overhead
    bytes.extend_from_slice(&buf);

    U256::zero().to_big_endian(&mut buf); // fee_scalar
    bytes.extend_from_slice(&buf);

    Bytes::from(bytes)
}

fn create_l1_attributes_source_hash(l1_block_number: Slot, l1_blockhash: &H256) -> H256 {
    let mut buf = [0u8; 32];
    U256::from(l1_block_number).to_big_endian(&mut buf);

    let mut bytes = Vec::new();
    bytes.extend_from_slice(l1_blockhash.as_bytes());
    bytes.extend_from_slice(&buf);

    let part2 = keccak256(&bytes);
    U256::one().to_big_endian(&mut buf);

    bytes.clear();
    bytes.extend_from_slice(&buf);
    bytes.extend_from_slice(&part2);

    H256::from_slice(&keccak256(&bytes))
}

pub fn create_user_deposit_source_hash(l1_blockhash: &H256, l1_log_index: U256) -> H256 {
    let mut buf = [0u8; 32];
    l1_log_index.to_big_endian(&mut buf);

    let mut bytes = Vec::new();
    bytes.extend_from_slice(l1_blockhash.as_bytes());
    bytes.extend_from_slice(&buf);

    let part2 = keccak256(&bytes);
    U256::zero().to_big_endian(&mut buf);

    bytes.clear();
    bytes.extend_from_slice(&buf);
    bytes.extend_from_slice(&part2);

    H256::from_slice(&keccak256(&bytes))
}

pub fn create_l1_attributes_tx(
    l1_block_number: Slot,
    l1_blockhash: &H256,
    l1_timestamp: &U256,
) -> FinalizedTx {
    let tx = TypedTransaction::DepositTransaction(DepositTransaction {
        tx: TransactionRequest {
            from: Some(Address::from(L1_ATTRIBUTES_DEPOSITOR)),
            to: Some(NameOrAddress::Address(Address::from(L1_ATTRIBUTES_SC))),
            gas: Some(U256::from(L1_ATTRIBUTES_GAS_LIMIT)),
            gas_price: None,
            value: None,
            data: Some(create_l1_attributes_tx_data(
                l1_block_number,
                l1_blockhash,
                l1_timestamp,
            )),
            nonce: None,
            chain_id: None,
        },
        source_hash: create_l1_attributes_source_hash(l1_block_number, l1_blockhash),
        mint: None,
        is_system_tx: true,
    });

    FinalizedTx {
        tx: Transaction::decode(&Rlp::new(tx.rlp().as_ref())).unwrap(),
        tx_result: TxResult::default(),
        // l1 attributes transaction has no corresponding Solana transaction
        sol_txs: [(l1_block_number, Default::default())].into(),
        // ...and therefore no ordinal-bearing Solana legs either.
        legs: Vec::new(),
        // L1-attributes is a synthetic deposit (type 0x7e), not Solana-originated.
        origination: Origination::Ecdsa,
        solana_signer: None,
        signing_hash: None,
    }
}

pub fn update_if_user_deposited_tx(tx: &mut Transaction, l1_blockhash: &H256, l1_log_index: U256) {
    if tx.transaction_type != Some(U64::from(0x7E)) || tx.is_system_tx {
        return;
    }

    tx.source_hash = create_user_deposit_source_hash(l1_blockhash, l1_log_index);
    tx.hash = tx.hash();
}

/// Domain tag for settle-synthesized deposit source hashes — distinct from the
/// L1-attributes (`create_l1_attributes_source_hash`) and user-deposit
/// (`create_user_deposit_source_hash`) domains so the three can never collide.
const SETTLE_DEPOSIT_DOMAIN: &[u8] = b"rome:settle-inbound-bridge:v1";

/// Deterministic per-crossing id: keccak(domain ‖ source_chain_be ‖ source_tx).
/// `(source_chain, source_tx_hash)` is the same pair that keys the on-chain
/// `BridgeProcessed` replay guard — unique per crossing, stable across
/// reindexes and across independent indexers.
pub fn create_settle_source_hash(source_chain: u64, source_tx_hash: &H256) -> H256 {
    let mut bytes = Vec::with_capacity(SETTLE_DEPOSIT_DOMAIN.len() + 8 + 32);
    bytes.extend_from_slice(SETTLE_DEPOSIT_DOMAIN);
    bytes.extend_from_slice(&source_chain.to_be_bytes());
    bytes.extend_from_slice(source_tx_hash.as_bytes());
    H256::from_slice(&keccak256(&bytes))
}

/// Deposit tx (0x7E) synthesized from a `settle_inbound_bridge(_v2)`
/// instruction. `from == to == user`, `value` = the exact wei the program
/// credited (`bridged_amount × 10^(18 − mint_decimals)`), no calldata, no gas.
/// `is_system_tx: true` keeps `update_if_user_deposited_tx` from rewriting the
/// deterministic source hash (it early-returns on system txs).
pub fn create_settle_deposit_tx(
    user: Address,
    bridged_amount: u64,
    gas_mint_decimals: u8,
    source_chain: u64,
    source_tx_hash: &H256,
) -> Transaction {
    let value = U256::from(bridged_amount)
        * U256::exp10(18usize.saturating_sub(gas_mint_decimals as usize));
    let tx = TypedTransaction::DepositTransaction(DepositTransaction {
        tx: TransactionRequest {
            from: Some(user),
            to: Some(NameOrAddress::Address(user)),
            gas: Some(U256::zero()),
            gas_price: None,
            value: Some(value),
            data: None,
            nonce: None,
            chain_id: None,
        },
        source_hash: create_settle_source_hash(source_chain, source_tx_hash),
        mint: None,
        is_system_tx: true,
    });

    Transaction::decode(&Rlp::new(tx.rlp().as_ref())).unwrap()
}
