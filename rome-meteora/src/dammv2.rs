//! Meteora cp-amm (DAMM v2) pool reader for gas-price derivation.
//!
//! Unlike DAMM v1 (constant-product with Dynamic Vaults, price = vault-LP reserve
//! ratio), a cp-amm pool stores the current price directly as a Q64.64 `sqrt_price`.
//! So the reader is a single account read + arithmetic — no vault-LP math.
//!
//! Pool account layout (1112 bytes, fixed across clusters; verified on-chain
//! against mainnet pool `8Pm2kZpnxD3hoMmt4bjStX2Pw2Z9abpbHzZxMPqxPmie`):
//!   token_a_mint @168 (Pubkey) · token_b_mint @200 (Pubkey) · sqrt_price @456 (u128 LE)

use {
    crate::{dammv1::MeteoraResult, PoolToken},
    bigdecimal::{num_bigint::BigInt, num_traits::pow, BigDecimal, Zero},
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_program_pack::Pack,
    solana_sdk::pubkey::Pubkey,
    spl_token_interface::state::Mint as SplMint,
    std::sync::Arc,
    tokio::sync::RwLock,
};

/// Price of `token_a` denominated in `token_b`, derived from a cp-amm Q64.64
/// `sqrt_price`: `(sqrt_price / 2^64)^2 * 10^(dec_a - dec_b)`.
///
/// `dec_a` / `dec_b` are the on-chain mint decimals of token_a / token_b.
pub fn sqrt_price_to_price(sqrt_price: u128, dec_a: u8, dec_b: u8) -> BigDecimal {
    // ratio = sqrt_price / 2^64 (Q64.64 -> rational); price_raw = ratio^2 (token_b
    // raw units per token_a raw unit). BigInt keeps 2^64 / 10^n exact; BigDecimal
    // division carries default precision.
    let ratio =
        BigDecimal::from(BigInt::from(sqrt_price)) / BigDecimal::from(pow(BigInt::from(2u8), 64));
    let price_raw = &ratio * &ratio;

    // Scale raw -> human by the decimal delta: × 10^(dec_a - dec_b).
    let diff = dec_a as i32 - dec_b as i32;
    let factor = BigDecimal::from(pow(BigInt::from(10u8), diff.unsigned_abs() as usize));
    if diff >= 0 {
        price_raw * factor
    } else {
        price_raw / factor
    }
}

// cp-amm Pool account layout (1112 bytes, fixed across clusters; verified on-chain
// against 8Pm2kZ…). Hand-rolled offsets — no cp-amm IDL to vendor.
const POOL_LEN: usize = 1112;
const OFF_TOKEN_A_MINT: usize = 168;
const OFF_TOKEN_B_MINT: usize = 200;
const OFF_SQRT_PRICE: usize = 456;

fn read_pubkey(data: &[u8], off: usize) -> MeteoraResult<Pubkey> {
    let raw: [u8; 32] = data
        .get(off..off + 32)
        .ok_or("cp-amm pool data too short for pubkey")?
        .try_into()?;
    Ok(Pubkey::new_from_array(raw))
}

/// Extract `(token_a_mint, token_b_mint, sqrt_price)` from a raw cp-amm Pool account.
fn parse_pool_fields(data: &[u8]) -> MeteoraResult<(Pubkey, Pubkey, u128)> {
    if data.len() != POOL_LEN {
        return Err(format!("unexpected cp-amm pool size {} (want {POOL_LEN})", data.len()).into());
    }
    let token_a = read_pubkey(data, OFF_TOKEN_A_MINT)?;
    let token_b = read_pubkey(data, OFF_TOKEN_B_MINT)?;
    let raw: [u8; 16] = data[OFF_SQRT_PRICE..OFF_SQRT_PRICE + 16].try_into()?;
    Ok((token_a, token_b, u128::from_le_bytes(raw)))
}

/// Price of `token` denominated in the opposite token (mirrors `DammV1Pool::get_price`).
fn price_of(token: PoolToken, sqrt_price: u128, dec_a: u8, dec_b: u8) -> MeteoraResult<BigDecimal> {
    let a_in_b = sqrt_price_to_price(sqrt_price, dec_a, dec_b);
    match token {
        PoolToken::TokenA => Ok(a_in_b),
        PoolToken::TokenB => {
            if a_in_b.is_zero() {
                return Err("cp-amm token_a price is zero".into());
            }
            Ok(BigDecimal::from(1) / a_in_b)
        }
    }
}

/// Meteora cp-amm (DAMM v2) pool reader — gas-price source for the proxy.
#[derive(Debug, Clone)]
pub struct DammV2Pool {
    pool_address: Pubkey,
    token_a_mint: Pubkey,
    token_b_mint: Pubkey,
    decimals: [u8; 2],
    sqrt_price: Arc<RwLock<u128>>,
}

impl DammV2Pool {
    pub async fn new(client: &RpcClient, pool_address: &Pubkey) -> MeteoraResult<Self> {
        let account = client.get_account(pool_address).await?;
        let (token_a_mint, token_b_mint, sqrt_price) = parse_pool_fields(&account.data)?;

        let mints = client
            .get_multiple_accounts(&[token_a_mint, token_b_mint])
            .await?;
        let dec_a =
            SplMint::unpack(&mints[0].as_ref().ok_or("cp-amm token_a mint missing")?.data)?.decimals;
        let dec_b =
            SplMint::unpack(&mints[1].as_ref().ok_or("cp-amm token_b mint missing")?.data)?.decimals;

        Ok(Self {
            pool_address: *pool_address,
            token_a_mint,
            token_b_mint,
            decimals: [dec_a, dec_b],
            sqrt_price: Arc::new(RwLock::new(sqrt_price)),
        })
    }

    pub fn address(&self) -> Pubkey {
        self.pool_address
    }
    pub fn token_a(&self) -> Pubkey {
        self.token_a_mint
    }
    pub fn token_b(&self) -> Pubkey {
        self.token_b_mint
    }

    /// Re-read `sqrt_price` from the pool account.
    pub async fn update_price(&self, client: &RpcClient) -> MeteoraResult<u128> {
        let account = client.get_account(&self.pool_address).await?;
        let (_, _, sqrt_price) = parse_pool_fields(&account.data)?;
        *self.sqrt_price.write().await = sqrt_price;
        Ok(sqrt_price)
    }

    pub async fn get_price(&self, token: PoolToken) -> MeteoraResult<BigDecimal> {
        let sqrt_price = *self.sqrt_price.read().await;
        price_of(token, sqrt_price, self.decimals[0], self.decimals[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bigdecimal::ToPrimitive;

    /// Real on-chain value from the mainnet cp-amm pool
    /// `8Pm2kZpnxD3hoMmt4bjStX2Pw2Z9abpbHzZxMPqxPmie` (token_a=WSOL 9-dec,
    /// token_b=USDC 6-dec): `sqrt_price` u128 LE @ offset 456. Decodes to the
    /// live SOL price (~$74.32, between the pool's $70/$440 bounds).
    #[test]
    fn sqrt_price_decodes_to_usdc_per_sol_8pm2kz() {
        let sqrt_price: u128 = 5_028_764_307_534_083_343;
        let price = sqrt_price_to_price(sqrt_price, 9, 6);
        let usd_per_sol = price.to_f64().expect("price -> f64");
        assert!(
            (usd_per_sol - 74.32).abs() < 0.5,
            "expected ~74.32 USDC/SOL from 8Pm2kZ sqrt_price, got {usd_per_sol}"
        );
    }

    /// Inverse orientation sanity: a pool whose sqrt_price encodes price 1.0
    /// with equal decimals must read back ~1.0.
    #[test]
    fn unit_sqrt_price_is_one() {
        let q64: u128 = 1u128 << 64; // sqrt_price for price == 1.0
        let price = sqrt_price_to_price(q64, 6, 6);
        let p = price.to_f64().expect("price -> f64");
        assert!((p - 1.0).abs() < 1e-9, "expected 1.0, got {p}");
    }

    #[test]
    fn parse_pool_fields_reads_offsets() {
        let mut data = vec![0u8; POOL_LEN];
        let a = Pubkey::new_from_array([3u8; 32]);
        let b = Pubkey::new_from_array([7u8; 32]);
        let sp: u128 = 5_028_764_307_534_083_343;
        data[OFF_TOKEN_A_MINT..OFF_TOKEN_A_MINT + 32].copy_from_slice(a.as_ref());
        data[OFF_TOKEN_B_MINT..OFF_TOKEN_B_MINT + 32].copy_from_slice(b.as_ref());
        data[OFF_SQRT_PRICE..OFF_SQRT_PRICE + 16].copy_from_slice(&sp.to_le_bytes());
        let (ga, gb, gsp) = parse_pool_fields(&data).expect("parse");
        assert_eq!(ga, a);
        assert_eq!(gb, b);
        assert_eq!(gsp, sp);
    }

    #[test]
    fn parse_pool_fields_rejects_bad_size() {
        assert!(parse_pool_fields(&[0u8; 1000]).is_err());
    }

    #[test]
    fn price_of_orientation_matches_8pm2kz() {
        let sp: u128 = 5_028_764_307_534_083_343; // WSOL(9)/USDC(6)
        let a = price_of(PoolToken::TokenA, sp, 9, 6).unwrap().to_f64().unwrap();
        let b = price_of(PoolToken::TokenB, sp, 9, 6).unwrap().to_f64().unwrap();
        assert!((a - 74.32).abs() < 0.5, "token_a USDC/SOL ~74.32, got {a}");
        assert!((b - 1.0 / 74.32).abs() < 1e-3, "token_b SOL/USDC ~1/74.32, got {b}");
    }
}
