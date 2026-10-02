//! Hand-written, dependency-light readers for the slice of the Meteora DAMM v1
//! (`dynamic-amm`) + Dynamic Vault (`dynamic-vault`) on-chain layouts that the gas-price
//! reader in `dammv1.rs` actually touches. Replaces earlier vendored copies of the
//! upstream crates. Mirrors `dammv2.rs`: `solana_sdk`-native, explicit documented offsets,
//! no anchor, no vendored program crate.
//!
//! Byte-compatible with the deployed Meteora programs. Offsets are absolute from the start
//! of raw account data (anchor 8-byte discriminator at `[0..8]`). The discriminators and
//! every offset are locked by the fixture tests below; the `tests/fixtures/dammv1/*.bin`
//! inputs were serialised by the real Meteora anchor types before they were removed, so a
//! passing test proves these readers match the deployed on-chain layout.

use {
    super::MeteoraResult,
    solana_sdk::{instruction::AccountMeta, pubkey::Pubkey},
};

/// anchor account discriminator `sha256("account:Pool")[..8]`.
pub const POOL_DISCRIMINATOR: [u8; 8] = [241, 154, 109, 4, 17, 177, 109, 188];
/// anchor account discriminator `sha256("account:Vault")[..8]`.
pub const VAULT_DISCRIMINATOR: [u8; 8] = [211, 8, 232, 43, 2, 152, 117, 119];
/// anchor event discriminator `sha256("event:Swap")[..8]`.
pub const SWAP_EVENT_DISCRIMINATOR: [u8; 8] = [81, 108, 227, 190, 205, 208, 10, 196];
/// anchor instruction discriminator `sha256("global:swap")[..8]`.
pub const SWAP_IX_DISCRIMINATOR: [u8; 8] = [248, 198, 158, 145, 225, 117, 135, 200];

const DISC: usize = 8;

fn read_pubkey(data: &[u8], off: usize) -> MeteoraResult<Pubkey> {
    data.get(off..off + 32)
        .and_then(|s| Pubkey::try_from(s).ok())
        .ok_or_else(|| format!("short account data reading pubkey @ {off}").into())
}

fn read_u64(data: &[u8], off: usize) -> MeteoraResult<u64> {
    let s = data
        .get(off..off + 8)
        .ok_or_else(|| format!("short account data reading u64 @ {off}"))?;
    Ok(u64::from_le_bytes(s.try_into().expect("8-byte slice")))
}

/// DAMM v1 `Pool` — only the fields the gas-price reader consumes. Field offsets:
/// `token_a_mint@40 token_b_mint@72 a_vault@104 b_vault@136 a_vault_lp@168 b_vault_lp@200`
/// (then `a_vault_lp_bump@232:u8 enabled@233:bool`) `protocol_token_a_fee@234`
/// `protocol_token_b_fee@266` (then `fee_last_updated_at@298:u64 _padding0@306:[u8;24]`)
/// `fees@330` (4×u64). NB: the `_padding0` gap between `fee_last_updated_at` and `fees`,
/// and that `PoolFees` is 4×u64 (the upstream `// 48` comment is stale), are exactly the
/// transcription traps the fixture test guards.
#[derive(Debug, Clone)]
pub struct Pool {
    pub token_a_mint: Pubkey,
    pub token_b_mint: Pubkey,
    pub a_vault: Pubkey,
    pub b_vault: Pubkey,
    pub a_vault_lp: Pubkey,
    pub b_vault_lp: Pubkey,
    pub protocol_token_a_fee: Pubkey,
    pub protocol_token_b_fee: Pubkey,
    pub fees: PoolFees,
}

#[derive(Debug, Clone, Copy)]
pub struct PoolFees {
    pub trade_fee_numerator: u64,
    pub trade_fee_denominator: u64,
    pub protocol_trade_fee_numerator: u64,
    pub protocol_trade_fee_denominator: u64,
}

impl Pool {
    /// Decode a DAMM v1 pool account. Verifies the anchor discriminator, then reads the
    /// consumed fields by offset; trailing bytes (pool_type … curve_type) are ignored.
    pub fn decode(data: &[u8]) -> MeteoraResult<Self> {
        if data.get(..DISC) != Some(&POOL_DISCRIMINATOR) {
            return Err("not a Meteora DAMM v1 Pool account (discriminator mismatch)".into());
        }
        Ok(Self {
            token_a_mint: read_pubkey(data, 40)?,
            token_b_mint: read_pubkey(data, 72)?,
            a_vault: read_pubkey(data, 104)?,
            b_vault: read_pubkey(data, 136)?,
            a_vault_lp: read_pubkey(data, 168)?,
            b_vault_lp: read_pubkey(data, 200)?,
            protocol_token_a_fee: read_pubkey(data, 234)?,
            protocol_token_b_fee: read_pubkey(data, 266)?,
            fees: PoolFees {
                trade_fee_numerator: read_u64(data, 330)?,
                trade_fee_denominator: read_u64(data, 338)?,
                protocol_trade_fee_numerator: read_u64(data, 346)?,
                protocol_trade_fee_denominator: read_u64(data, 354)?,
            },
        })
    }
}

/// Dynamic Vault `Vault` — only the fields the reader consumes. Offsets:
/// `enabled@8:u8 bumps@9:[u8;2] total_amount@11:u64 token_vault@19`
/// (then `fee_vault@51 token_mint@83`) `lp_mint@115`.
#[derive(Debug, Clone)]
pub struct Vault {
    pub total_amount: u64,
    pub token_vault: Pubkey,
    pub lp_mint: Pubkey,
}

impl Vault {
    pub fn decode(data: &[u8]) -> MeteoraResult<Self> {
        if data.get(..DISC) != Some(&VAULT_DISCRIMINATOR) {
            return Err("not a Meteora Dynamic Vault account (discriminator mismatch)".into());
        }
        Ok(Self {
            total_amount: read_u64(data, 11)?,
            token_vault: read_pubkey(data, 19)?,
            lp_mint: read_pubkey(data, 115)?,
        })
    }
}

/// Meteora DAMM v1 `Swap` event payload (anchor `#[event]`): disc(8) ++ borsh(5×u64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapEvent {
    pub in_amount: u64,
    pub out_amount: u64,
    pub trade_fee: u64,
    pub protocol_fee: u64,
    pub host_fee: u64,
}

impl SwapEvent {
    /// Decode a `Program data:`-logged event. Returns `Ok(None)` if the discriminator is
    /// some other event; `Err` only on a genuinely malformed Swap payload.
    pub fn decode(data: &[u8]) -> MeteoraResult<Option<Self>> {
        if data.len() < DISC {
            return Err("event data too short".into());
        }
        if data[..DISC] != SWAP_EVENT_DISCRIMINATOR {
            return Ok(None);
        }
        Ok(Some(Self {
            in_amount: read_u64(data, DISC)?,
            out_amount: read_u64(data, DISC + 8)?,
            trade_fee: read_u64(data, DISC + 16)?,
            protocol_fee: read_u64(data, DISC + 24)?,
            host_fee: read_u64(data, DISC + 32)?,
        }))
    }
}

/// Meteora DAMM v1 `swap` instruction args (anchor `InstructionData`).
pub struct SwapIx {
    pub in_amount: u64,
    pub minimum_out_amount: u64,
}

impl SwapIx {
    /// Instruction data: disc(8) ++ borsh(in_amount:u64, minimum_out_amount:u64).
    pub fn data(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(DISC + 16);
        d.extend_from_slice(&SWAP_IX_DISCRIMINATOR);
        d.extend_from_slice(&self.in_amount.to_le_bytes());
        d.extend_from_slice(&self.minimum_out_amount.to_le_bytes());
        d
    }
}

/// Accounts for the Meteora DAMM v1 `swap` instruction, in the exact on-chain order with
/// the exact signer/writable flags the program expects.
pub struct SwapAccounts {
    pub pool: Pubkey,
    pub user_source_token: Pubkey,
    pub user_destination_token: Pubkey,
    pub a_vault: Pubkey,
    pub b_vault: Pubkey,
    pub a_token_vault: Pubkey,
    pub b_token_vault: Pubkey,
    pub a_vault_lp_mint: Pubkey,
    pub b_vault_lp_mint: Pubkey,
    pub a_vault_lp: Pubkey,
    pub b_vault_lp: Pubkey,
    pub protocol_token_fee: Pubkey,
    pub user: Pubkey,
    pub vault_program: Pubkey,
    pub token_program: Pubkey,
}

impl SwapAccounts {
    pub fn to_account_metas(&self) -> Vec<AccountMeta> {
        vec![
            AccountMeta::new(self.pool, false),
            AccountMeta::new(self.user_source_token, false),
            AccountMeta::new(self.user_destination_token, false),
            AccountMeta::new(self.a_vault, false),
            AccountMeta::new(self.b_vault, false),
            AccountMeta::new(self.a_token_vault, false),
            AccountMeta::new(self.b_token_vault, false),
            AccountMeta::new(self.a_vault_lp_mint, false),
            AccountMeta::new(self.b_vault_lp_mint, false),
            AccountMeta::new(self.a_vault_lp, false),
            AccountMeta::new(self.b_vault_lp, false),
            AccountMeta::new(self.protocol_token_fee, false),
            AccountMeta::new_readonly(self.user, true),
            AccountMeta::new_readonly(self.vault_program, false),
            AccountMeta::new_readonly(self.token_program, false),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(n: u8) -> Pubkey {
        Pubkey::new_from_array([n; 32])
    }

    #[test]
    fn pool_decode_matches_onchain_layout() {
        let data = include_bytes!("../../tests/fixtures/dammv1/pool.bin");
        let p = Pool::decode(data).unwrap();
        assert_eq!(p.token_a_mint, pk(11));
        assert_eq!(p.token_b_mint, pk(12));
        assert_eq!(p.a_vault, pk(13));
        assert_eq!(p.b_vault, pk(14));
        assert_eq!(p.a_vault_lp, pk(15));
        assert_eq!(p.b_vault_lp, pk(16));
        assert_eq!(p.protocol_token_a_fee, pk(17));
        assert_eq!(p.protocol_token_b_fee, pk(18));
        assert_eq!(p.fees.trade_fee_numerator, 111);
        assert_eq!(p.fees.trade_fee_denominator, 222);
        assert_eq!(p.fees.protocol_trade_fee_numerator, 333);
        assert_eq!(p.fees.protocol_trade_fee_denominator, 444);
    }

    #[test]
    fn vault_decode_matches_onchain_layout() {
        let data = include_bytes!("../../tests/fixtures/dammv1/vault.bin");
        let v = Vault::decode(data).unwrap();
        assert_eq!(v.total_amount, 999);
        assert_eq!(v.token_vault, pk(21));
        assert_eq!(v.lp_mint, pk(22));
    }

    #[test]
    fn swap_event_decode_matches() {
        let data = include_bytes!("../../tests/fixtures/dammv1/swap_event.bin");
        assert_eq!(&data[..8], &SWAP_EVENT_DISCRIMINATOR);
        let ev = SwapEvent::decode(data).unwrap().unwrap();
        assert_eq!(
            ev,
            SwapEvent { in_amount: 1001, out_amount: 2002, trade_fee: 3003, protocol_fee: 4004, host_fee: 5005 }
        );
    }

    #[test]
    fn swap_event_wrong_discriminator_is_none() {
        let mut data = *include_bytes!("../../tests/fixtures/dammv1/swap_event.bin");
        data[0] ^= 0xff;
        assert!(SwapEvent::decode(&data).unwrap().is_none());
    }

    #[test]
    fn swap_ix_data_matches() {
        let want = include_bytes!("../../tests/fixtures/dammv1/swap_ix.bin");
        let got = SwapIx { in_amount: 7007, minimum_out_amount: 8008 }.data();
        assert_eq!(&got, want);
    }

    #[test]
    fn swap_accounts_order_and_flags_match() {
        // Same pubkey assignment the fixture was generated with.
        let accs = SwapAccounts {
            pool: pk(1),
            user_source_token: pk(2),
            user_destination_token: pk(3),
            a_vault: pk(4),
            b_vault: pk(5),
            a_token_vault: pk(6),
            b_token_vault: pk(7),
            a_vault_lp_mint: pk(8),
            b_vault_lp_mint: pk(9),
            a_vault_lp: pk(10),
            b_vault_lp: pk(11),
            protocol_token_fee: pk(12),
            user: pk(13),
            vault_program: pk(14),
            token_program: pk(15),
        };
        let mut got = Vec::new();
        for m in accs.to_account_metas() {
            got.extend_from_slice(m.pubkey.as_ref());
            got.push(m.is_signer as u8);
            got.push(m.is_writable as u8);
        }
        let want = include_bytes!("../../tests/fixtures/dammv1/swap_accounts.bin");
        assert_eq!(&got, want);
    }
}
