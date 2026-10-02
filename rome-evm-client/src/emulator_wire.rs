//! rome-sdk's mirror of the `emulator-rpc` JSON-RPC wire types.
//!
//! Source of truth: the wire types of the standalone emulator RPC service
//! (`emulator/api/src/wire.rs`). Every `pub struct` / `pub enum` there has an identical definition
//! here — same field names, same types, same `#[serde(...)]` attributes, so
//! serialization round-trips byte-for-byte across the RPC boundary.
//!
//! rome-sdk only *decodes* these types (it's an RPC client, not the server),
//! so the encode-direction `From<domain-type> for *Wire` conversions that
//! live server-side in the emulator repo (`From<Emulation> for EmulationWire`,
//! `From<RomeAccount> for RomeAccountWire`, `From<Item> for ItemWire`,
//! `From<ExitReason> for ExitReasonWire`, `From<Vm> for VmWire`,
//! `From<Flow> for FlowWire`, `From<U256> for U256Wire`) are intentionally
//! NOT mirrored here — they'd require a `rome-evm` dependency this
//! crate is trying to shed. The Solana-native `Pubkey` / `Account`
//! conversions ARE mirrored since those types come from `solana-sdk`, which
//! rome-sdk depends on regardless.

use serde::{Deserialize, Serialize};
use solana_sdk::{account::Account, pubkey::Pubkey};
use std::str::FromStr;

/// EVM address wire representation: raw 20 bytes.
pub type WireH160 = [u8; 20];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Base58Pubkey(pub String);

impl From<Pubkey> for Base58Pubkey {
    fn from(p: Pubkey) -> Self {
        Self(bs58::encode(p.as_ref()).into_string())
    }
}

impl TryFrom<&Base58Pubkey> for Pubkey {
    type Error = String;
    fn try_from(s: &Base58Pubkey) -> Result<Self, Self::Error> {
        Pubkey::from_str(&s.0).map_err(|e| format!("bad base58 pubkey: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAccount {
    pub lamports: u64,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub owner: Base58Pubkey,
    pub executable: bool,
    pub rent_epoch: u64,
}

impl From<Account> for WireAccount {
    fn from(a: Account) -> Self {
        Self {
            lamports: a.lamports,
            data: a.data,
            owner: a.owner.into(),
            executable: a.executable,
            rent_epoch: a.rent_epoch,
        }
    }
}

impl TryFrom<WireAccount> for Account {
    type Error = String;
    fn try_from(w: WireAccount) -> Result<Self, Self::Error> {
        Ok(Account {
            lamports: w.lamports,
            data: w.data,
            owner: (&w.owner).try_into()?,
            executable: w.executable,
            rent_epoch: w.rent_epoch,
        })
    }
}

mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseRequest {
    pub chain_id: u64,
    pub solana_url: String,
    /// Base58 rome-evm program id. The emulator no longer resolves this from
    /// `chain_id` via a registry (that path was removed) — the
    /// caller supplies it directly on every request.
    pub program_id: Base58Pubkey,
    #[serde(default)]
    pub account_overrides: Vec<(Base58Pubkey, WireAccount)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulateRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    /// Raw Solana instruction data — first byte is the Instruction discriminant,
    /// rest is the instruction-specific payload (RLP tx, holder index, etc.).
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub payer: Base58Pubkey,
    /// Optional Ethereum tx to co-execute (for eth_estimateGas paths).
    pub eth_ix: Option<EthIxWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthIxWire {
    pub program_id: Base58Pubkey,
    pub accounts: Vec<EthAccountMeta>,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthAccountMeta {
    pub pubkey: Base58Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulateResponse {
    pub emulation: EmulationWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulateCallRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub signer: Base58Pubkey,
    // Reuse the Legacy tx wire encoding — same set of fields as EthCallRequest.
    pub from: [u8; 20],
    pub to: [u8; 20],
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub value: U256Wire,
    pub gas_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthCallRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub signer: Base58Pubkey,
    pub from: [u8; 20],
    pub to: [u8; 20],
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub value: U256Wire,
    pub gas_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthCallResponse {
    #[serde(with = "base64_bytes")]
    pub return_data: Vec<u8>,
    /// Currently always 0. rome-evm's `emulator::eth_call`
    /// hardcodes `lamports_fee: 0` when constructing the `Emulation`
    /// report (see `emulator/src/api/eth_call.rs`), so the RPC response
    /// cannot surface real gas usage until that changes upstream.
    pub gas_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthAddrRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub address: [u8; 20],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthStorageRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub address: [u8; 20],
    pub slot: U256Wire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmTxRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub signer: Base58Pubkey,
    pub holder: u64,
    /// 32-byte transaction hash (H256 on the emulator side).
    pub hash: [u8; 32],
    pub session: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmTxResponse {
    pub done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RentRequest {
    #[serde(flatten)]
    pub base: BaseRequest,
    pub data_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupInfo {
    pub chain: u64,
    #[serde(default)]
    pub mint: Option<Base58Pubkey>,
    pub slot: u64,
    pub single_state: bool,
}

/// U256 wire representation: little-endian 32 bytes, base64-encoded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct U256Wire(#[serde(with = "base64_bytes")] pub Vec<u8>);

/// Serde-friendly projection of `emulator::Emulation` — hand-mirrors its
/// shape with wire-safe sub-types. See `emulator/api/src/wire.rs` for the
/// server-side `From<Emulation>` conversion (not mirrored here — decode-only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulationWire {
    pub accounts: Vec<(Base58Pubkey, ItemWire)>,
    pub original: Vec<(Base58Pubkey, WireAccount)>,
    pub upgradeable_elf: Vec<(Base58Pubkey, WireAccount)>,
    pub storage: Vec<(WireH160, Vec<StorageSlot>)>,
    pub vm: Option<VmWire>,
    pub alloc: u64,
    pub dealloc: u64,
    pub alloc_payed: u64,
    pub dealloc_payed: u64,
    pub gas: u64,
    pub syscalls: u64,
    pub flow: FlowWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSlot {
    pub slot: U256Wire,
    pub is_original: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemWire {
    pub account: RomeAccountWire,
    pub address: Option<WireH160>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RomeAccountWire {
    pub lamports: u64,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub owner: Base58Pubkey,
    pub executable: bool,
    pub writable: bool,
    pub signer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmWire {
    pub exit_reason: ExitReasonWire,
    #[serde(default)]
    pub return_value: Option<ReturnValueWire>,
    pub steps_executed: u64,
    pub iteration_count: u64,
    #[serde(default)]
    pub exec_iteration_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnValueWire(#[serde(with = "base64_bytes")] pub Vec<u8>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ExitReasonWire {
    StepLimitReached,
    Succeed(String),
    Error(String),
    Revert(String),
    Fatal(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FlowWire {
    Atomic,
    Iterative,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pubkey_round_trip() {
        let p = Pubkey::new_unique();
        let b58: Base58Pubkey = p.into();
        let back: Pubkey = (&b58).try_into().unwrap();
        assert_eq!(p, back);
    }

    #[test]
    fn account_round_trip() {
        let a = Account {
            lamports: 5,
            data: vec![1, 2, 3, 250],
            owner: Pubkey::new_unique(),
            executable: true,
            rent_epoch: 7,
        };
        let w: WireAccount = a.clone().into();
        let back: Account = w.try_into().unwrap();
        assert_eq!(a.lamports, back.lamports);
        assert_eq!(a.data, back.data);
        assert_eq!(a.owner, back.owner);
        assert_eq!(a.executable, back.executable);
        assert_eq!(a.rent_epoch, back.rent_epoch);
    }

    #[test]
    fn base_request_carries_program_id_on_wire() {
        let p = Pubkey::new_unique();
        let req = BaseRequest {
            chain_id: 1001,
            solana_url: "http://s:8899".into(),
            program_id: p.into(),
            account_overrides: vec![],
        };
        let v: serde_json::Value = serde_json::to_value(&req).unwrap();
        assert_eq!(v["program_id"], serde_json::json!(bs58::encode(p.as_ref()).into_string()));
    }

    #[test]
    fn exit_reason_wire_round_trip_via_json() {
        let json = serde_json::to_string(&ExitReasonWire::Succeed("Stopped".into())).unwrap();
        let back: ExitReasonWire = serde_json::from_str(&json).unwrap();
        match back {
            ExitReasonWire::Succeed(s) => assert_eq!(s, "Stopped"),
            _ => panic!(),
        }
    }
}
