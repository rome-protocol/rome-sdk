//! Pure helpers for `DoTxUnsigned` — EVM transactions a Solana user originates
//! via the rome-evm program's `DoTxUnsigned` instruction. Such a transaction
//! carries an *unsigned* 9-field EIP-1559 RLP payload (no v/r/s); the EVM `from`
//! is derived from the Solana signer, and the canonical EVM tx hash is minted
//! off-chain (the on-chain hash is slot-derived / colliding / never logged).
//!
//! Three pure, chain-agnostic functions used by the indexer (and later the proxy
//! + the rome-sdk client builder). They take NO chain id / program id / RPC input.

use {
    ethers::types::{transaction::eip2930::AccessList, Bytes, Transaction, H160, H256, U256, U64},
    rlp::{DecoderError, Rlp},
    solana_sdk::{keccak, pubkey::Pubkey, signature::Signature},
};

use crate::error::ProgramResult;

/// Readable form of the Ed25519 authorisation message for an external-V1
/// body: this prefix followed by the lowercase hex of keccak256(0x02 ‖ rlp).
/// Byte-for-byte the program's `config::ED25519_AUTH_MESSAGE_PREFIX`
/// (rome-evm); the raw 32-byte hash stays accepted alongside it.
pub const ED25519_AUTH_MESSAGE_PREFIX: &[u8] = b"Rome authorization\n0x";

/// The readable authorisation message for `hash`: `ED25519_AUTH_MESSAGE_PREFIX`
/// followed by the 64 lowercase hex chars of the hash — what a wallet renders.
pub fn ed25519_envelope(hash: &H256) -> Vec<u8> {
    [ED25519_AUTH_MESSAGE_PREFIX, hex::encode(hash.as_bytes()).as_bytes()].concat()
}

/// Does an Ed25519-signed `message` authorise `hash`? Exactly one of two
/// forms: the raw 32 bytes, or `ED25519_AUTH_MESSAGE_PREFIX` followed by the
/// 64 lowercase hex chars of the hash. Whole-message equality — text that
/// merely contains the hash does not authorise. Mirrors the program's
/// `tx::ed25519::message_authorizes`.
pub fn ed25519_message_authorizes(message: &[u8], hash: &H256) -> bool {
    if message == hash.as_bytes() {
        return true;
    }
    let prefix = ED25519_AUTH_MESSAGE_PREFIX;
    if message.len() != prefix.len() + 64 {
        return false;
    }
    let (head, tail) = message.split_at(prefix.len());
    head == prefix && tail == hex::encode(hash.as_bytes()).as_bytes()
}

/// Canonical EVM tx hash for a `DoTxUnsigned` instruction. The chain's on-chain
/// hash is slot-derived / colliding / never-logged, so the indexer mints a stable
/// id from the Solana signature that carried the instruction + its index within
/// that Solana tx (the index disambiguates two `DoTxUnsigned` under one signature).
/// THE PROXY AND THE rome-sdk CLIENT BUILDER MUST USE THIS EXACT DERIVATION.
/// Byte layout (normative): keccak256( raw-64-byte-signature ‖ u8 instr_idx ).
pub fn unsigned_tx_hash(sol_sig: &Signature, instr_idx: u8) -> H256 {
    let mut buf = Vec::with_capacity(65);
    buf.extend_from_slice(sol_sig.as_ref()); // 64 bytes
    buf.push(instr_idx);
    H256::from(keccak::hash(&buf).to_bytes())
}

/// Domain tag of the hash of a `DoTxUnsigned` that another Solana program issued by
/// CPI (`index_cpi_rome_calls`).
pub const CPI_UNSIGNED_TX_HASH_TAG: &[u8] = b"rome-cpi-unsigned-tx-v1";

/// Canonical EVM tx hash for a `DoTxUnsigned` issued by CPI. Byte layout (normative):
///
/// keccak256( `CPI_UNSIGNED_TX_HASH_TAG` ‖ raw-64-byte-signature ‖ u16-BE top_idx ‖ u16-BE inner_idx )
///
/// `top_idx` is the position of the top-level instruction the CPI runs under, and
/// `inner_idx` the position of the Rome call in that instruction's inner-instruction list
/// (`meta.inner_instructions[..].instructions`), both as Solana reports them. It is built
/// from the transaction signature and two positions only, so independent indexers agree.
/// It cannot collide with a top-level `unsigned_tx_hash` (a 65-byte preimage): this
/// preimage is 91 bytes and starts with the tag.
pub fn cpi_unsigned_tx_hash(sol_sig: &Signature, top_idx: u16, inner_idx: u16) -> H256 {
    let mut buf = Vec::with_capacity(CPI_UNSIGNED_TX_HASH_TAG.len() + 68);
    buf.extend_from_slice(CPI_UNSIGNED_TX_HASH_TAG);
    buf.extend_from_slice(sol_sig.as_ref()); // 64 bytes
    buf.extend_from_slice(&top_idx.to_be_bytes());
    buf.extend_from_slice(&inner_idx.to_be_bytes());
    H256::from(keccak::hash(&buf).to_bytes())
}

/// Domain tag (16 ASCII bytes) of the sender-bound EVM tx id of a Solana-wallet external-V1 tx.
pub const SOLANA_V1_TX_ID_TAG: &[u8; 16] = b"RomeSolanaV1TxId";

/// Sender-bound EVM tx id of a Solana-wallet external-V1 tx (`solana_v1_sender_bound_id_slot`).
/// `signing_hash` is `keccak256(0x02 || unsigned EIP-1559 rlp body)`, what the wallet signs and
/// the program checks; `pubkey` is the Ed25519 key the verifier instruction authorised. Byte
/// layout (normative, shared by the indexer, the proxy and the TS clients):
///
/// keccak256( `SOLANA_V1_TX_ID_TAG` || 32-byte signing_hash || 32-byte ed25519 pubkey )
///
/// The signing hash does not include the wallet; this id does.
pub fn solana_v1_tx_id(signing_hash: &H256, pubkey: &Pubkey) -> H256 {
    H256::from(
        keccak::hashv(&[SOLANA_V1_TX_ID_TAG.as_slice(), signing_hash.as_bytes(), pubkey.as_ref()])
            .to_bytes(),
    )
}

/// Synthetic EVM sender for a Solana key: keccak256(pubkey)[12..32]. Mirrors the
/// rome-evm program's `derive_sender` byte-for-byte (reimplemented here, NOT
/// imported — importing would require the read-only rome-evm repo).
pub fn derive_synthetic_sender(pubkey: &Pubkey) -> H160 {
    H160::from_slice(&keccak::hashv(&[pubkey.as_ref()]).to_bytes()[12..32])
}

/// Decode the bare 9-field unsigned EIP-1559 RLP (chainId, nonce, maxPrio, maxFee,
/// gas, to, value, data, accessList — NO v/r/s, NO 0x02 type-byte prefix) that
/// `DoTxUnsigned` carries. `from` and `hash` are LEFT ZERO and injected by the
/// caller — never recovered from a signature.
///
/// Mirrors rome-evm `program/src/tx/eip1559_unsigned.rs::from_rlp` field
/// order + numeric decoding, INCLUDING its opening `check_rlp(rlp, 9)` validity
/// gate (`tx/mod.rs::check_rlp`): the payload must be a list of EXACTLY 9 items
/// with NO trailing bytes after the RLP body. Since this function is the canonical
/// cross-repo contract, it must agree with the chain on what is a valid payload —
/// a 10-item list or trailing garbage is rejected here exactly as on-chain.
pub fn decode_unsigned_eip1559(payload: &[u8]) -> ProgramResult<Transaction> {
    let rlp = Rlp::new(payload);

    // Strict validity gate mirroring rome-evm `tx/mod.rs::check_rlp(rlp, 9)`:
    //   (a) exactly 9 items (`item_count` also rejects a non-list as RlpExpectedToBeList),
    //   (b) no trailing bytes after the RLP payload.
    if rlp.item_count()? != 9 {
        return Err(DecoderError::RlpIncorrectListLen.into());
    }
    let payload_info = rlp.payload_info()?;
    if payload_info.header_len + payload_info.value_len != payload.len() {
        return Err(DecoderError::RlpInconsistentLengthAndData.into());
    }

    let chain_id = decode_u256(&rlp, 0)?;
    let nonce = decode_u256(&rlp, 1)?;
    let max_priority_fee_per_gas = decode_u256(&rlp, 2)?;
    let max_fee_per_gas = decode_u256(&rlp, 3)?;
    let gas = decode_u256(&rlp, 4)?;
    let to = decode_to(&rlp, 5)?;
    let value = decode_u256(&rlp, 6)?;
    let data: Vec<u8> = rlp.val_at(7)?;
    let access_list: AccessList = rlp.val_at(8)?;

    Ok(Transaction {
        hash: H256::zero(), // injected by caller
        nonce,
        from: H160::zero(), // injected by caller (synthetic)
        to,
        value,
        gas,
        input: Bytes::from(data),
        transaction_type: Some(U64::from(2)),
        max_fee_per_gas: Some(max_fee_per_gas),
        max_priority_fee_per_gas: Some(max_priority_fee_per_gas),
        access_list: Some(access_list),
        chain_id: Some(chain_id),
        gas_price: None,
        v: U64::zero(),
        r: U256::zero(),
        s: U256::zero(),
        ..Default::default()
    })
}

/// Decode an RLP integer slot into `U256`, treating an empty item (`0x80`) as 0.
/// Semantically mirrors `rome-evm`'s `tx/mod.rs::fix`: rejects a
/// leading-zero encoding (`RlpInvalidIndirection`), rejects > 32 bytes
/// (`RlpIsTooBig`), and big-endian zero-pads the bytes into a `U256`. (Not a
/// literal byte-for-byte copy — the `<= 32` / `> 32` length check is written as
/// the inverted, equivalent guard.) We decode the raw item rather than
/// `val_at::<U256>` so an empty (`0x80`) item — the canonical RLP encoding of
/// integer 0, used for maxPrio / maxFee / value on almost every real tx — yields
/// 0 instead of erroring.
fn decode_u256(rlp: &Rlp, index: usize) -> Result<U256, DecoderError> {
    let item = rlp.at(index)?;
    item.decoder().decode_value(|bytes| {
        if !bytes.is_empty() && bytes[0] == 0 {
            return Err(DecoderError::RlpInvalidIndirection);
        }
        if bytes.len() > 32 {
            return Err(DecoderError::RlpIsTooBig);
        }
        let mut buf = [0u8; 32];
        buf[32 - bytes.len()..].copy_from_slice(bytes);
        Ok(U256::from_big_endian(&buf))
    })
}

/// Decode the `to` slot: an empty *data* item means contract-creation (None);
/// otherwise a 20-byte address. Mirrors `rome-evm`'s `tx/mod.rs::decode_to`.
fn decode_to(rlp: &Rlp, index: usize) -> Result<Option<H160>, DecoderError> {
    let to = rlp.at(index)?;
    if to.is_empty() {
        if to.is_data() {
            Ok(None)
        } else {
            // an empty list where an address (or empty data) was expected
            Err(DecoderError::RlpExpectedToBeData)
        }
    } else {
        Ok(Some(to.as_val()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signature::Signature;

    // CONTRACT GATE — cross-repo pin. The proxy + client builder import THIS
    // `unsigned_tx_hash` and must reproduce these exact values for these real
    // on-chain (signature, instruction_index) pairs. Byte layout = keccak256(
    // raw-64-byte-sig ‖ u8-index). Golden values from devnet tx 5BLzNx91… which
    // carries TWO DoTxUnsigned (idx 2 + idx 3) under one signature.
    #[test]
    fn unsigned_tx_hash_golden_contract() {
        let sig: Signature =
            "5BLzNx91G8Fz3vhfhySoAoaAqpTA4kwGspEkvq62DNzZi42h615UrKXsS5DngCQQiyW4Ad5E5dUFESneVaHZiGYz"
                .parse().unwrap();
        assert_eq!(sig.as_ref().len(), 64, "layout: raw 64-byte signature, not base58");
        assert_eq!(format!("{:x}", unsigned_tx_hash(&sig, 2)),
            "3abed8655c0712b21e05b637f1ae88571568d530c9c669a37e04637662e6dc0c");
        assert_eq!(format!("{:x}", unsigned_tx_hash(&sig, 3)),
            "e41b07921c9724f14a74e5dd96b98d526c057d2d2d988e3ca19770d1a072a270");
        assert_ne!(unsigned_tx_hash(&sig, 2), unsigned_tx_hash(&sig, 3)); // index tiebreaker
    }

    // CONTRACT GATE: the shared sender-bound id vector. The same signing hash and pubkey are
    // asserted by the proxy and the TypeScript SDK; the expected value was computed with an
    // independent tool (`cast keccak` and pycryptodome on the 80-byte concatenation).
    #[test]
    fn solana_v1_tx_id_shared_vector() {
        let signing_hash = H256::from([0x11; 32]);
        let pubkey = Pubkey::new_from_array([0x22; 32]);
        let id = solana_v1_tx_id(&signing_hash, &pubkey);
        assert_eq!(
            format!("{id:x}"),
            "058941a9f39cf113eb00c09c504e88080690a27d80243508e5c9227a257db3a7"
        );
        assert_eq!(SOLANA_V1_TX_ID_TAG.len(), 16);
        // Independent of the helper: the same 80 bytes through plain keccak256.
        let mut buf = Vec::new();
        buf.extend_from_slice(b"RomeSolanaV1TxId");
        buf.extend_from_slice(&[0x11; 32]);
        buf.extend_from_slice(&[0x22; 32]);
        assert_eq!(buf.len(), 80);
        assert_eq!(id, H256::from(ethers::utils::keccak256(&buf)));
        // Differs from the signing hash, and per pubkey.
        assert_ne!(id, signing_hash);
        assert_ne!(id, solana_v1_tx_id(&signing_hash, &Pubkey::new_from_array([0x23; 32])));
    }

    #[test]
    fn derive_synthetic_sender_pinned() {
        // TWO real on-chain (Solana pubkey -> synthetic EVM addr) pairs.
        assert_eq!(format!("{:x}", derive_synthetic_sender(
            &"9wJGNGWdFaotGrqBEuAkujhnRi94vyadDS4vz8YeiAds".parse().unwrap())),
            "857534c27f4c0e8394921ad3b5b73cb4d7963633");
        assert_eq!(format!("{:x}", derive_synthetic_sender(
            &"HmhootYjpEQjivKVnBy3d7E684YCwdcSi5moo3Y9keMM".parse().unwrap())),
            "777303509bbe7778ce9cbda6e2aee8e3cfded8c4");
    }

    #[test]
    fn decode_unsigned_round_trips_core_fields() {
        // bare 9-item list: [chain=1001, nonce=3, prio=0, max=0, gas=1_500_000, to=0x..ab, value=0, data=0x, access=[]]
        let payload = build_unsigned_rlp(1001, 3, 0, 0, 1_500_000, Some([0xab; 20]), 0, &[]);
        let tx = decode_unsigned_eip1559(&payload).unwrap();
        assert_eq!(tx.nonce.as_u64(), 3);
        assert_eq!(tx.gas.as_u64(), 1_500_000);
        assert_eq!(tx.transaction_type, Some(2u64.into()));
        assert_eq!(tx.to, Some(ethers::types::H160::from([0xab; 20])));
        assert!(tx.from.is_zero(), "from is injected by the caller, never decoded");
        // The empty (`0x80`) fields must decode to 0 via decode_u256, not error.
        assert_eq!(tx.max_priority_fee_per_gas, Some(U256::zero()));
        assert_eq!(tx.max_fee_per_gas, Some(U256::zero()));
        assert_eq!(tx.value, U256::zero());
    }

    #[test]
    fn decode_unsigned_rejects_malformed_input() {
        // Garbage in -> Err, never panic.
        assert!(decode_unsigned_eip1559(&[0xde, 0xad]).is_err(), "random bytes");
        assert!(decode_unsigned_eip1559(&[]).is_err(), "empty slice");
        // A well-formed 10-item list must be rejected by the strict item-count
        // guard mirroring on-chain `check_rlp(rlp, 9)`.
        let mut s = rlp::RlpStream::new_list(10);
        for _ in 0..10 {
            s.append(&0u64);
        }
        let ten_items = s.out().to_vec();
        assert!(decode_unsigned_eip1559(&ten_items).is_err(), "10-item list");
        // Sanity: a valid 9-item list still decodes (guards the guard isn't over-broad).
        let nine = build_unsigned_rlp(1001, 3, 0, 0, 1_500_000, Some([0xab; 20]), 0, &[]);
        assert!(decode_unsigned_eip1559(&nine).is_ok(), "valid 9-item list");
        // Trailing bytes after a valid 9-item body must be rejected (the second
        // half of on-chain `check_rlp`'s length-consistency check).
        let mut with_trailer = nine.clone();
        with_trailer.push(0x00);
        assert!(decode_unsigned_eip1559(&with_trailer).is_err(), "trailing garbage");
    }

    // Helper: build a bare 9-item EIP-1559 RLP list (NO 0x02 type-byte prefix).
    // Mirror the real wire format. Use the `rlp` crate's RlpStream.
    #[allow(clippy::too_many_arguments)] // mirrors the 9-field EIP-1559 wire layout
    fn build_unsigned_rlp(chain: u64, nonce: u64, prio: u64, max: u64, gas: u64,
        to: Option<[u8;20]>, value: u64, data: &[u8]) -> Vec<u8> {
        let mut s = rlp::RlpStream::new_list(9);
        s.append(&chain); s.append(&nonce); s.append(&prio); s.append(&max); s.append(&gas);
        match to { Some(a) => { s.append(&a.as_ref()); }, None => { s.append_empty_data(); } }
        s.append(&value); s.append(&data);
        s.begin_list(0); // empty access list
        s.out().to_vec()
    }
}
