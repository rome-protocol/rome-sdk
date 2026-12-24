//! Gas-token price read from a Rome DEX pool (the constant-product `rome-dex`
//! program), the sibling of `MeteoraPriceManager`.
//!
//! Each poll reads the pool, its two vaults and its two mints in ONE
//! `getMultipleAccounts` call and decodes them with fixed offsets (no
//! dependency on the rome-dex crate). The pool layout is the program's: byte 0 = version
//! (2), then `SwapV2` packed.

use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        price_manager::{
            chain::{ChainSource, Reader},
            Fallback, PriceManager, RomeDexPoolConfig,
        },
        tx::spl_rate_usable,
        RomeEVMClient,
    },
    async_trait::async_trait,
    bigdecimal::{BigDecimal, RoundingMode, ToPrimitive},
    rome_meteora::clamp_price,
    rome_solana::types::AsyncAtomicRpcClient,
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::{str::FromStr, sync::Arc},
    tokio::{sync::RwLock, task::JoinHandle},
    tokio_util::sync::CancellationToken,
};

// SwapVersion::LATEST_LEN = 1 (version) + SwapV2::LEN (307).
const POOL_LEN: usize = 308;
const SWAP_V2_VERSION: u8 = 2;
const OFF_INITIALIZED: usize = 1;
const OFF_TOKEN_A: usize = 35;
const OFF_TOKEN_B: usize = 67;
const OFF_MINT_A: usize = 131;
const OFF_MINT_B: usize = 163;
const OFF_FEES: usize = 195; // trade num/den, owner num/den: four u64
const OFF_CURVE_TYPE: usize = 259; // 0 = constant product
const OFF_PROTOCOL_FEES_A: usize = 292;
const OFF_PROTOCOL_FEES_B: usize = 300;
// SPL token account: mint at 0, amount at 64. SPL mint: decimals at 44.
const VAULT_MIN_LEN: usize = 72;
const MINT_MIN_LEN: usize = 45;

fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().expect("8 bytes"))
}

fn key_at(d: &[u8], o: usize) -> Pubkey {
    Pubkey::new_from_array(d[o..o + 32].try_into().expect("32 bytes"))
}

/// The fields of a `SwapV2` pool account this price source needs.
struct DexPool {
    token_a: Pubkey,
    token_b: Pubkey,
    mint_a: Pubkey,
    mint_b: Pubkey,
    fee_bps: u16,
    protocol_fees_a: u64,
    protocol_fees_b: u64,
}

fn decode_pool(data: &[u8]) -> Result<DexPool, String> {
    if data.len() < POOL_LEN {
        return Err(format!(
            "pool account is {} bytes, expected {}",
            data.len(),
            POOL_LEN
        ));
    }
    if data[0] != SWAP_V2_VERSION {
        return Err(format!(
            "pool state version is {}, expected {}",
            data[0], SWAP_V2_VERSION
        ));
    }
    if data[OFF_INITIALIZED] != 1 {
        return Err("pool is not initialized".to_string());
    }
    if data[OFF_CURVE_TYPE] != 0 {
        return Err("pool is not a constant-product pool".to_string());
    }
    // The program binds fee_bps (a seed of the pool address) to the stored fees
    // as floor(trade_num * 10000 / trade_den) + floor(owner_num * 10000 / owner_den).
    let term = |n: u64, d: u64| -> u128 {
        if d == 0 {
            0
        } else {
            u128::from(n) * 10_000 / u128::from(d)
        }
    };
    let bps = term(u64_at(data, OFF_FEES), u64_at(data, OFF_FEES + 8))
        + term(u64_at(data, OFF_FEES + 16), u64_at(data, OFF_FEES + 24));
    let fee_bps =
        u16::try_from(bps).map_err(|_| format!("pool fee {} bps does not fit u16", bps))?;
    Ok(DexPool {
        token_a: key_at(data, OFF_TOKEN_A),
        token_b: key_at(data, OFF_TOKEN_B),
        mint_a: key_at(data, OFF_MINT_A),
        mint_b: key_at(data, OFF_MINT_B),
        fee_bps,
        protocol_fees_a: u64_at(data, OFF_PROTOCOL_FEES_A),
        protocol_fees_b: u64_at(data, OFF_PROTOCOL_FEES_B),
    })
}

/// The accounts a poll reads besides the pool, learned from the pool itself.
#[derive(Clone, Copy)]
struct Layout {
    vault_a: Pubkey,
    vault_b: Pubkey,
    mint_a: Pubkey,
    mint_b: Pubkey,
}

#[derive(Clone)]
struct PoolParams {
    dex_program: Pubkey,
    pool: Pubkey,
    gas_mint: Pubkey,
    min_price: Option<f64>,
    max_price: Option<f64>,
    min_sol_lamports: Option<u64>,
}

/// LP-owned reserves of the two sides, split into the gas-token and SOL sides.
#[derive(Debug, PartialEq)]
struct Reading {
    gas_reserve: u64,
    sol_reserve: u64,
    gas_decimals: u8,
    sol_decimals: u8,
}

fn need<'a>(a: &'a Option<Account>, what: &str) -> Result<&'a Account, String> {
    a.as_ref()
        .ok_or_else(|| format!("{} account not found", what))
}

fn is_token_program(owner: &Pubkey) -> bool {
    *owner == spl_token_interface::id() || *owner == spl_token_2022_interface::id()
}

/// Every check that refuses a read. `accts` is [pool, vault A, vault B, mint A, mint B].
fn read_pool(
    params: &PoolParams,
    layout: &Layout,
    accts: &[Option<Account>],
) -> Result<Reading, String> {
    let [pool, vault_a, vault_b, mint_a, mint_b] = accts else {
        return Err(format!("expected 5 accounts, got {}", accts.len()));
    };
    let pool = need(pool, "pool")?;
    if pool.owner != params.dex_program {
        return Err(format!(
            "pool account is owned by {}, not by the dex program {}",
            pool.owner, params.dex_program
        ));
    }
    let p = decode_pool(&pool.data)?;
    // The canonical address, derived exactly as the program derives it.
    let fee_le = p.fee_bps.to_le_bytes();
    let canonical = Pubkey::find_program_address(
        &[
            &b"cp_pool"[..],
            p.mint_a.as_ref(),
            p.mint_b.as_ref(),
            fee_le.as_ref(),
        ],
        &params.dex_program,
    )
    .0;
    if canonical != params.pool {
        return Err(format!(
            "pool address {} is not the canonical address {} of its mints and fee",
            params.pool, canonical
        ));
    }
    if p.token_a != layout.vault_a
        || p.token_b != layout.vault_b
        || p.mint_a != layout.mint_a
        || p.mint_b != layout.mint_b
    {
        return Err("the vaults and mints read are not the pool's own".to_string());
    }
    // One side WSOL, the other the chain's gas mint.
    let wsol = spl_token_interface::native_mint::id();
    let sol_is_a = if p.mint_a == wsol && p.mint_b == params.gas_mint {
        true
    } else if p.mint_b == wsol && p.mint_a == params.gas_mint {
        false
    } else {
        return Err(format!(
            "pool must pair WSOL with the gas mint {} (pool mints {} / {})",
            params.gas_mint, p.mint_a, p.mint_b
        ));
    };

    let (vault_a, vault_b) = (need(vault_a, "vault A")?, need(vault_b, "vault B")?);
    let (mint_a, mint_b) = (need(mint_a, "mint A")?, need(mint_b, "mint B")?);
    for (vault, mint_acc, mint_key, what) in [
        (vault_a, mint_a, p.mint_a, "A"),
        (vault_b, mint_b, p.mint_b, "B"),
    ] {
        if !is_token_program(&mint_acc.owner) || vault.owner != mint_acc.owner {
            return Err(format!(
                "side {} vault or mint is not owned by a token program",
                what
            ));
        }
        if vault.data.len() < VAULT_MIN_LEN || mint_acc.data.len() < MINT_MIN_LEN {
            return Err(format!("side {} vault or mint account is too short", what));
        }
        if key_at(&vault.data, 0) != mint_key {
            return Err(format!("side {} vault holds a different mint", what));
        }
    }
    // The DEX's reserves: vault balance less accrued protocol fees (`lp_owned`,
    // checked_sub: a vault below its fee counter is a violated invariant).
    let lp_owned = |vault: &Account, fees: u64, what: &str| -> Result<u64, String> {
        u64_at(&vault.data, 64)
            .checked_sub(fees)
            .ok_or_else(|| format!("side {} vault holds less than its protocol fees", what))
    };
    let reserve_a = lp_owned(vault_a, p.protocol_fees_a, "A")?;
    let reserve_b = lp_owned(vault_b, p.protocol_fees_b, "B")?;
    let (dec_a, dec_b) = (mint_a.data[44], mint_b.data[44]);
    let (sol_reserve, sol_decimals, gas_reserve, gas_decimals) = if sol_is_a {
        (reserve_a, dec_a, reserve_b, dec_b)
    } else {
        (reserve_b, dec_b, reserve_a, dec_a)
    };
    if let Some(min) = params.min_sol_lamports {
        if sol_reserve < min {
            return Err(format!(
                "SOL reserve {} lamports is below the minimum {}",
                sol_reserve, min
            ));
        }
    }
    if sol_reserve == 0 || gas_reserve == 0 {
        return Err("pool has an empty side".to_string());
    }
    Ok(Reading {
        gas_reserve,
        sol_reserve,
        gas_decimals,
        sol_decimals,
    })
}

/// Refuses settings that would silently switch a guard off or invert it.
pub(crate) fn validate_config(c: &RomeDexPoolConfig) -> Result<(), String> {
    for (name, v) in [("min_price", c.min_price), ("max_price", c.max_price)] {
        if let Some(v) = v {
            if !(v.is_finite() && v > 0.0) {
                return Err(format!("{} must be finite and positive, got {}", name, v));
            }
        }
    }
    if let (Some(min), Some(max)) = (c.min_price, c.max_price) {
        if min > max {
            return Err(format!("min_price {} is above max_price {}", min, max));
        }
    }
    min_sol_lamports(c.min_sol_reserve).map(|_| ())
}

fn min_sol_lamports(min_sol: Option<f64>) -> Result<Option<u64>, String> {
    let Some(sol) = min_sol else { return Ok(None) };
    if sol < 0.0 {
        return Err(format!("min_sol_reserve {} is not a SOL amount", sol));
    }
    let lamports = (sol * 1e9).round();
    if !(lamports.is_finite() && lamports >= 0.0 && lamports < u64::MAX as f64) {
        return Err(format!("min_sol_reserve {} is not a SOL amount", sol));
    }
    Ok(Some(lamports as u64))
}

/// Gas tokens per SOL (the direction and units of the Meteora managers): the
/// reserve ratio adjusted for the mints' decimals, 6 decimals HalfUp, clamped.
/// A result the gas price would refuse (zero, out of range) is no price.
fn price_of(r: &Reading, min: Option<f64>, max: Option<f64>) -> Result<f64, String> {
    let scaled = |amount: u64, decimals: u8| {
        BigDecimal::from_str(&format!("{}e-{}", amount, decimals)).map_err(|e| e.to_string())
    };
    let ratio = scaled(r.gas_reserve, r.gas_decimals)? / scaled(r.sol_reserve, r.sol_decimals)?;
    let price = ratio
        .with_scale_round(6, RoundingMode::HalfUp)
        .to_f64()
        .ok_or_else(|| "Unable to estimate gas token price".to_string())?;
    let price = clamp_price(price, min, max);
    if !spl_rate_usable(price) {
        return Err(format!("price {} is not usable", price));
    }
    Ok(price)
}

/// The seam in front of the account fetch, so tests need no network.
#[async_trait]
pub(crate) trait AccountFetcher: Send + Sync {
    async fn get_accounts(&self, keys: &[Pubkey]) -> Result<Vec<Option<Account>>, String>;
}

pub(crate) struct RpcFetcher(pub(crate) AsyncAtomicRpcClient);

#[async_trait]
impl AccountFetcher for RpcFetcher {
    async fn get_accounts(&self, keys: &[Pubkey]) -> Result<Vec<Option<Account>>, String> {
        self.0
            .get_multiple_accounts(keys)
            .await
            .map_err(|e| format!("{:?}", e))
    }
}

/// Reads the pool; remembers the vaults and mints it learned from the pool itself.
struct DexReader {
    fetcher: Arc<dyn AccountFetcher>,
    params: PoolParams,
    layout: RwLock<Option<Layout>>,
}

#[async_trait]
impl Reader for DexReader {
    async fn read(&self) -> ProgramResult<f64> {
        let pool = self.params.pool;
        let cached = *self.layout.read().await;
        let layout = match cached {
            Some(l) => l,
            None => {
                // First read: learn the vaults and mints from the pool itself.
                let accts =
                    self.fetcher.get_accounts(&[pool]).await.map_err(|e| {
                        Custom(format!("Failed to read Rome DEX pool {}: {}", pool, e))
                    })?;
                let acct = accts.into_iter().next().flatten();
                let p = decode_pool(&need(&acct, "pool").map_err(Custom)?.data).map_err(Custom)?;
                Layout {
                    vault_a: p.token_a,
                    vault_b: p.token_b,
                    mint_a: p.mint_a,
                    mint_b: p.mint_b,
                }
            }
        };
        let keys = [
            pool,
            layout.vault_a,
            layout.vault_b,
            layout.mint_a,
            layout.mint_b,
        ];
        let accts = self
            .fetcher
            .get_accounts(&keys)
            .await
            .map_err(|e| Custom(format!("Failed to read Rome DEX pool {}: {}", pool, e)))?;
        match read_pool(&self.params, &layout, &accts)
            .and_then(|r| price_of(&r, self.params.min_price, self.params.max_price))
        {
            Ok(price) => {
                *self.layout.write().await = Some(layout);
                Ok(price)
            }
            Err(e) => {
                // Learn the vaults and mints from the pool again on the next read.
                *self.layout.write().await = None;
                Err(Custom(format!("Rome DEX pool {} refused: {}", pool, e)))
            }
        }
    }
}

pub struct RomeDexPriceManager {
    source: ChainSource,
}

impl RomeDexPriceManager {
    /// Returns `None` if the chain has no gas mint. `fallback` serves the rate while the
    /// pool cannot be read; with a fallback, a failed first read starts on the fallback.
    pub async fn new(
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        config: &RomeDexPoolConfig,
        fallback: Option<Fallback>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Self>> {
        let rollup_info =
            RomeEVMClient::get_rollup_info(program_id, solana_client.clone(), chain_id)?;
        let Some(gas_mint) = rollup_info.mint else {
            return Ok(None);
        };
        Self::with_fetcher(
            Arc::new(RpcFetcher(solana_client)),
            gas_mint,
            config,
            fallback,
            cancellation_token,
        )
        .await
        .map(Some)
    }

    pub(crate) async fn with_fetcher(
        fetcher: Arc<dyn AccountFetcher>,
        gas_mint: Pubkey,
        config: &RomeDexPoolConfig,
        fallback: Option<Fallback>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Self> {
        validate_config(config).map_err(Custom)?;
        let params = PoolParams {
            dex_program: config.dex_program,
            pool: config.pool,
            gas_mint,
            min_price: config.min_price,
            max_price: config.max_price,
            min_sol_lamports: min_sol_lamports(config.min_sol_reserve).map_err(Custom)?,
        };
        let reader = Arc::new(DexReader {
            fetcher,
            params,
            layout: RwLock::new(None),
        });
        let label = format!("Rome DEX pool {}", config.pool);
        let source = ChainSource::start(label, reader, fallback, cancellation_token).await?;
        Ok(Self { source })
    }
}

#[async_trait]
impl PriceManager for RomeDexPriceManager {
    async fn rate(&self) -> ProgramResult<f64> {
        self.source.rate().await
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        self.source.execute()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::price_manager::{chain::testing::MockReader, FixedPriceManager};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use futures::FutureExt;
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Mutex,
        },
        time::Duration,
    };

    // Devnet accounts recorded at one slot (finalized) with the DEX's own pool figures
    // from /api/pools?chain=200010: [pool, vault A, vault B, mint A, mint B].
    const TROME_SOL: &str = include_str!("../../tests/fixtures/rome_dex/trome_sol.json");
    const USDC_SOL: &str = include_str!("../../tests/fixtures/rome_dex/usdc_sol_030.json");

    struct Fx {
        dex_program: Pubkey,
        accounts: Vec<(Pubkey, Account)>,
        api: serde_json::Value,
    }

    fn fixture(json: &str) -> Fx {
        let j: serde_json::Value = serde_json::from_str(json).unwrap();
        let accounts = j["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                let key: Pubkey = a["address"].as_str().unwrap().parse().unwrap();
                let owner: Pubkey = a["owner"].as_str().unwrap().parse().unwrap();
                let data = STANDARD.decode(a["data"].as_str().unwrap()).unwrap();
                let acct = Account {
                    lamports: a["lamports"].as_u64().unwrap(),
                    data,
                    owner,
                    executable: false,
                    rent_epoch: 0,
                };
                (key, acct)
            })
            .collect();
        Fx {
            dex_program: j["dex_program"].as_str().unwrap().parse().unwrap(),
            accounts,
            api: j["dex_api"].clone(),
        }
    }

    impl Fx {
        fn gas_mint(&self) -> Pubkey {
            self.accounts[3].0 // side A is the non-SOL token in both fixtures
        }
        fn params(&self) -> PoolParams {
            PoolParams {
                dex_program: self.dex_program,
                pool: self.accounts[0].0,
                gas_mint: self.gas_mint(),
                min_price: None,
                max_price: None,
                min_sol_lamports: None,
            }
        }
        fn layout(&self) -> Layout {
            Layout {
                vault_a: self.accounts[1].0,
                vault_b: self.accounts[2].0,
                mint_a: self.accounts[3].0,
                mint_b: self.accounts[4].0,
            }
        }
        fn accts(&self) -> Vec<Option<Account>> {
            self.accounts.iter().map(|(_, a)| Some(a.clone())).collect()
        }
    }

    fn api_u64(fx: &Fx, k: &str) -> u64 {
        fx.api[k].as_str().unwrap().parse().unwrap()
    }

    fn check_matches_dex(json: &str) -> f64 {
        let fx = fixture(json);
        let r = read_pool(&fx.params(), &fx.layout(), &fx.accts()).unwrap();
        assert_eq!(r.gas_reserve, api_u64(&fx, "reserveA"));
        assert_eq!(r.sol_reserve, api_u64(&fx, "reserveB"));
        assert_eq!(r.gas_decimals as u64, fx.api["decimalsA"].as_u64().unwrap());
        assert_eq!(r.sol_decimals as u64, fx.api["decimalsB"].as_u64().unwrap());
        let expected = (r.gas_reserve as f64 / 10f64.powi(r.gas_decimals as i32))
            / (r.sol_reserve as f64 / 10f64.powi(r.sol_decimals as i32));
        let price = price_of(&r, None, None).unwrap();
        assert!((price - expected).abs() < 1e-6, "{} vs {}", price, expected);
        assert_eq!(price_of(&r, Some(price + 1.0), None).unwrap(), price + 1.0);
        assert_eq!(price_of(&r, None, Some(price - 1.0)).unwrap(), price - 1.0);
        price
    }

    #[test]
    fn trome_sol_pool_matches_the_dex_figures() {
        let p = check_matches_dex(TROME_SOL);
        assert!(p > 300.0 && p < 330.0, "{}", p); // tROME per SOL
    }

    #[test]
    fn usdc_sol_pool_matches_the_dex_figures() {
        let p = check_matches_dex(USDC_SOL);
        assert!(p > 59.0 && p < 60.0, "{}", p); // USDC per SOL
    }

    #[test]
    fn wrong_owner_is_refused() {
        let fx = fixture(TROME_SOL);
        let mut accts = fx.accts();
        accts[0].as_mut().unwrap().owner = Pubkey::new_unique();
        let e = read_pool(&fx.params(), &fx.layout(), &accts).unwrap_err();
        assert!(e.contains("owned by"), "{}", e);
    }

    #[test]
    fn non_canonical_address_is_refused() {
        // A genuine dex-owned pool copied to some other address.
        let fx = fixture(TROME_SOL);
        let mut params = fx.params();
        params.pool = Pubkey::new_unique();
        let e = read_pool(&params, &fx.layout(), &fx.accts()).unwrap_err();
        assert!(e.contains("canonical"), "{}", e);
    }

    #[test]
    fn low_sol_reserve_is_refused_and_the_bound_is_inclusive() {
        let fx = fixture(TROME_SOL);
        let sol = api_u64(&fx, "reserveB");
        let mut params = fx.params();
        params.min_sol_lamports = Some(sol + 1);
        let e = read_pool(&params, &fx.layout(), &fx.accts()).unwrap_err();
        assert!(e.contains("below the minimum"), "{}", e);
        params.min_sol_lamports = Some(sol);
        assert!(read_pool(&params, &fx.layout(), &fx.accts()).is_ok());
    }

    #[test]
    fn a_gas_mint_the_pool_does_not_hold_is_refused() {
        let fx = fixture(TROME_SOL);
        let mut params = fx.params();
        params.gas_mint = Pubkey::new_unique();
        let e = read_pool(&params, &fx.layout(), &fx.accts()).unwrap_err();
        assert!(e.contains("WSOL"), "{}", e);
    }

    /// A well-formed pool at its canonical address, built byte by byte, 9 decimals both sides.
    fn synth(
        mint_a: Pubkey,
        mint_b: Pubkey,
        gas_mint: Pubkey,
        amt_a: u64,
        amt_b: u64,
    ) -> (PoolParams, Layout, Vec<Option<Account>>) {
        let dex = Pubkey::new_unique();
        let fee_le = 30u16.to_le_bytes();
        let pool = Pubkey::find_program_address(
            &[
                &b"cp_pool"[..],
                mint_a.as_ref(),
                mint_b.as_ref(),
                fee_le.as_ref(),
            ],
            &dex,
        )
        .0;
        let (vault_a, vault_b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut d = vec![0u8; POOL_LEN];
        d[0] = SWAP_V2_VERSION;
        d[OFF_INITIALIZED] = 1;
        d[OFF_TOKEN_A..OFF_TOKEN_A + 32].copy_from_slice(vault_a.as_ref());
        d[OFF_TOKEN_B..OFF_TOKEN_B + 32].copy_from_slice(vault_b.as_ref());
        d[OFF_MINT_A..OFF_MINT_A + 32].copy_from_slice(mint_a.as_ref());
        d[OFF_MINT_B..OFF_MINT_B + 32].copy_from_slice(mint_b.as_ref());
        for (i, v) in [25u64, 10_000, 5, 10_000].iter().enumerate() {
            d[OFF_FEES + 8 * i..OFF_FEES + 8 * i + 8].copy_from_slice(&v.to_le_bytes());
        }
        let acct = |owner: Pubkey, data: Vec<u8>| {
            Some(Account {
                lamports: 1,
                data,
                owner,
                executable: false,
                rent_epoch: 0,
            })
        };
        let token = spl_token_interface::id();
        let vault = |mint: Pubkey, amount: u64| {
            let mut v = vec![0u8; 165];
            v[..32].copy_from_slice(mint.as_ref());
            v[64..72].copy_from_slice(&amount.to_le_bytes());
            acct(token, v)
        };
        let mint = || {
            let mut m = vec![0u8; 82];
            m[44] = 9;
            acct(token, m)
        };
        let accts = vec![
            acct(dex, d),
            vault(mint_a, amt_a),
            vault(mint_b, amt_b),
            mint(),
            mint(),
        ];
        let params = PoolParams {
            dex_program: dex,
            pool,
            gas_mint,
            min_price: None,
            max_price: None,
            min_sol_lamports: None,
        };
        (
            params,
            Layout {
                vault_a,
                vault_b,
                mint_a,
                mint_b,
            },
            accts,
        )
    }

    const E9: u64 = 1_000_000_000;

    #[test]
    fn price_is_gas_tokens_per_sol_whichever_side_is_sol() {
        let (gas, wsol) = (Pubkey::new_unique(), spl_token_interface::native_mint::id());
        let (p, l, a) = synth(gas, wsol, gas, 1000 * E9, 10 * E9);
        assert_eq!(
            price_of(&read_pool(&p, &l, &a).unwrap(), None, None).unwrap(),
            100.0
        );
        let (p, l, a) = synth(wsol, gas, gas, 10 * E9, 1000 * E9);
        assert_eq!(
            price_of(&read_pool(&p, &l, &a).unwrap(), None, None).unwrap(),
            100.0
        );
    }

    #[test]
    fn protocol_fees_are_not_part_of_the_reserves() {
        let (gas, wsol) = (Pubkey::new_unique(), spl_token_interface::native_mint::id());
        let (p, l, mut a) = synth(gas, wsol, gas, 1000 * E9, 10 * E9);
        a[0].as_mut().unwrap().data[OFF_PROTOCOL_FEES_B..OFF_PROTOCOL_FEES_B + 8]
            .copy_from_slice(&(2 * E9).to_le_bytes());
        // 1000 gas tokens over 8 SOL
        assert_eq!(
            price_of(&read_pool(&p, &l, &a).unwrap(), None, None).unwrap(),
            125.0
        );
        a[0].as_mut().unwrap().data[OFF_PROTOCOL_FEES_B..OFF_PROTOCOL_FEES_B + 8]
            .copy_from_slice(&(11 * E9).to_le_bytes());
        let e = read_pool(&p, &l, &a).unwrap_err();
        assert!(e.contains("protocol fees"), "{}", e);
    }

    #[test]
    fn a_pool_with_no_wsol_side_is_refused() {
        let (a_mint, b_mint) = (Pubkey::new_unique(), Pubkey::new_unique());
        let (p, l, a) = synth(a_mint, b_mint, a_mint, 1000 * E9, 10 * E9);
        let e = read_pool(&p, &l, &a).unwrap_err();
        assert!(e.contains("WSOL"), "{}", e);
    }

    #[test]
    fn a_pool_state_that_is_not_a_live_constant_product_v2_is_refused() {
        let (gas, wsol) = (Pubkey::new_unique(), spl_token_interface::native_mint::id());
        for (offset, value, expect) in [
            (0, 1u8, "version"),
            (OFF_INITIALIZED, 0, "not initialized"),
            (OFF_CURVE_TYPE, 1, "constant-product"),
        ] {
            let (p, l, mut a) = synth(gas, wsol, gas, 1000 * E9, 10 * E9);
            a[0].as_mut().unwrap().data[offset] = value;
            let e = read_pool(&p, &l, &a).unwrap_err();
            assert!(e.contains(expect), "{}", e);
        }
    }

    #[test]
    fn vaults_that_are_not_the_pools_own_or_an_empty_side_are_refused() {
        let (gas, wsol) = (Pubkey::new_unique(), spl_token_interface::native_mint::id());
        let (p, mut l, a) = synth(gas, wsol, gas, 1000 * E9, 10 * E9);
        l.vault_a = Pubkey::new_unique();
        assert!(read_pool(&p, &l, &a)
            .unwrap_err()
            .contains("not the pool's own"));
        let (p, l, a) = synth(gas, wsol, gas, 1000 * E9, 0);
        assert!(read_pool(&p, &l, &a).unwrap_err().contains("empty side"));
    }

    // ---- manager: fallback, retry and hand-back, with paused time and no network ----

    struct MockFetcher {
        accounts: Mutex<HashMap<Pubkey, Account>>,
        down: AtomicBool,
        calls: Mutex<Vec<usize>>,
    }

    #[async_trait]
    impl AccountFetcher for MockFetcher {
        async fn get_accounts(&self, keys: &[Pubkey]) -> Result<Vec<Option<Account>>, String> {
            self.calls.lock().unwrap().push(keys.len());
            if self.down.load(Ordering::SeqCst) {
                return Err("rpc down".to_string());
            }
            let accounts = self.accounts.lock().unwrap();
            Ok(keys.iter().map(|k| accounts.get(k).cloned()).collect())
        }
    }

    struct Setup {
        dex_program: Pubkey,
        pool: Pubkey,
        gas_mint: Pubkey,
        layout: Layout,
        fetcher: Arc<MockFetcher>,
        token: CancellationToken,
        expected: f64,
    }

    /// The recorded tROME/SOL pool.
    fn setup(down: bool) -> Setup {
        let fx = fixture(TROME_SOL);
        let expected = price_of(
            &read_pool(&fx.params(), &fx.layout(), &fx.accts()).unwrap(),
            None,
            None,
        )
        .unwrap();
        Setup {
            dex_program: fx.dex_program,
            pool: fx.accounts[0].0,
            gas_mint: fx.gas_mint(),
            layout: fx.layout(),
            fetcher: Arc::new(MockFetcher {
                accounts: Mutex::new(fx.accounts.iter().cloned().collect()),
                down: AtomicBool::new(down),
                calls: Mutex::new(vec![]),
            }),
            token: CancellationToken::new(),
            expected,
        }
    }

    /// A built pool holding `gas` gas-token units against `sol` lamports.
    fn setup_synth(gas: u64, sol: u64) -> Setup {
        let (gas_mint, wsol) = (Pubkey::new_unique(), spl_token_interface::native_mint::id());
        let (p, layout, accts) = synth(gas_mint, wsol, gas_mint, gas, sol);
        let keys = [p.pool, layout.vault_a, layout.vault_b, gas_mint, wsol];
        let accounts = keys
            .iter()
            .copied()
            .zip(accts.into_iter().map(|a| a.unwrap()));
        Setup {
            dex_program: p.dex_program,
            pool: p.pool,
            gas_mint,
            layout,
            fetcher: Arc::new(MockFetcher {
                accounts: Mutex::new(accounts.collect()),
                down: AtomicBool::new(false),
                calls: Mutex::new(vec![]),
            }),
            token: CancellationToken::new(),
            expected: 0.0,
        }
    }

    impl Setup {
        async fn manager_with_fallback(
            &self,
            fallback: Option<Fallback>,
        ) -> ProgramResult<RomeDexPriceManager> {
            let config = RomeDexPoolConfig {
                dex_program: self.dex_program,
                pool: self.pool,
                min_price: None,
                max_price: None,
                min_sol_reserve: None,
                fallback: None,
            };
            RomeDexPriceManager::with_fetcher(
                self.fetcher.clone(),
                self.gas_mint,
                &config,
                fallback,
                self.token.clone(),
            )
            .await
        }

        async fn manager_with(
            &self,
            fallback: Option<Arc<dyn PriceManager>>,
        ) -> ProgramResult<RomeDexPriceManager> {
            self.manager_with_fallback(fallback.map(|f| Fallback::started("fallback", f)))
                .await
        }

        async fn manager(&self, fallback: bool) -> ProgramResult<RomeDexPriceManager> {
            let fb = fallback.then(|| {
                Arc::new(FixedPriceManager::new(99.0, self.token.clone())) as Arc<dyn PriceManager>
            });
            self.manager_with(fb).await
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[tokio::test(start_paused = true)]
    async fn each_poll_is_one_five_account_call() {
        let s = setup(false);
        let m = s.manager(false).await.unwrap();
        assert_eq!(m.rate().await.unwrap(), s.expected);
        // one call to learn the layout, then one call for the five accounts
        assert_eq!(*s.fetcher.calls.lock().unwrap(), vec![1, 5]);
        let h = m.execute();
        tokio::time::sleep(secs(16)).await;
        assert_eq!(*s.fetcher.calls.lock().unwrap(), vec![1, 5, 5, 5]);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_takes_over_after_the_interval_and_hands_back() {
        let s = setup(false);
        let m = s.manager(true).await.unwrap();
        // Reads fail from now on; the last good price (t=0) is the startup read.
        s.fetcher.down.store(true, Ordering::SeqCst);
        let h = m.execute();
        tokio::time::sleep(secs(10)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected); // 10 s old: kept
        tokio::time::sleep(secs(7)).await; // t=17: older than one interval, reads failing
        assert_eq!(m.rate().await.unwrap(), 99.0);
        s.fetcher.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await; // the 1 s retry has read the pool again
        assert_eq!(m.rate().await.unwrap(), s.expected);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_fallback_the_last_good_price_is_kept() {
        let s = setup(false);
        let m = s.manager(false).await.unwrap();
        let h = m.execute();
        tokio::time::sleep(secs(1)).await;
        s.fetcher.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(120)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected);
        // failed reads retry every second, not in a tight loop: 1 s apart over 120 s
        assert!(s.fetcher.calls.lock().unwrap().len() < 140);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn startup_failure_uses_the_fallback_or_returns_the_error() {
        let s = setup(true);
        assert!(s.manager(false).await.is_err());
        let m = s.manager(true).await.unwrap();
        assert_eq!(m.rate().await.unwrap(), 99.0);
        let h = m.execute();
        s.fetcher.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_read_learns_the_vaults_again() {
        let s = setup_synth(1000 * E9, 10 * E9);
        let m = s.manager(false).await.unwrap();
        let h = m.execute();
        tokio::time::sleep(secs(1)).await;
        {
            // The pool now names another vault A holding the same tokens.
            let new_vault = Pubkey::new_unique();
            let mut accounts = s.fetcher.accounts.lock().unwrap();
            let vault = accounts[&s.layout.vault_a].clone();
            accounts.insert(new_vault, vault);
            let pool = accounts.get_mut(&s.pool).unwrap();
            pool.data[OFF_TOKEN_A..OFF_TOKEN_A + 32].copy_from_slice(new_vault.as_ref());
        }
        tokio::time::sleep(secs(16)).await; // t=15 refused, t=16 learns the new vault
        assert_eq!(m.rate().await.unwrap(), 100.0);
        assert_eq!(*s.fetcher.calls.lock().unwrap(), vec![1, 5, 5, 5, 1, 5]);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[test]
    fn a_ratio_that_rounds_to_zero_is_not_a_price() {
        let r = Reading {
            gas_reserve: 1,
            sol_reserve: 10 * E9,
            gas_decimals: 9,
            sol_decimals: 9,
        };
        assert!(price_of(&r, None, None).unwrap_err().contains("not usable"));
        assert_eq!(price_of(&r, Some(0.5), None).unwrap(), 0.5); // the clamp is applied first
    }

    #[test]
    fn a_price_outside_the_gas_price_range_is_not_a_price() {
        let at = |gas_reserve: u64| Reading {
            gas_reserve,
            sol_reserve: 1,
            gas_decimals: 0,
            sol_decimals: 0,
        };
        // The bounds are exclusive: 1e9 and 1e-9 are refused, one step inside is kept.
        assert!(price_of(&at(1_000_000_000), None, None)
            .unwrap_err()
            .contains("not usable"));
        assert_eq!(
            price_of(&at(999_999_999), None, None).unwrap(),
            999_999_999.0
        );
        assert!(price_of(&at(1), None, None).is_ok());
        // A clamp that lands on a bound is checked too.
        assert!(price_of(&at(5), Some(1e9), None).is_err());
        assert!(price_of(&at(5), None, Some(1e-9)).is_err());
        assert_eq!(price_of(&at(5), None, Some(2e-9)).unwrap(), 2e-9);
        assert_eq!(price_of(&at(1), Some(1e-6), Some(2e-6)).unwrap(), 2e-6);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unusable_price_starts_on_the_fallback() {
        let s = setup_synth(1, 10 * E9);
        assert!(s.manager(false).await.is_err());
        assert_eq!(s.manager(true).await.unwrap().rate().await.unwrap(), 99.0);
    }

    #[test]
    fn bad_bounds_are_refused() {
        let cfg = |min_price, max_price, min_sol_reserve| RomeDexPoolConfig {
            dex_program: Pubkey::new_unique(),
            pool: Pubkey::new_unique(),
            min_price,
            max_price,
            min_sol_reserve,
            fallback: None,
        };
        assert!(validate_config(&cfg(None, None, None)).is_ok());
        assert!(validate_config(&cfg(Some(1.0), Some(2.0), Some(5.0))).is_ok());
        for bad in [
            cfg(Some(0.0), None, None),
            cfg(Some(-1.0), None, None),
            cfg(Some(f64::NAN), None, None),
            cfg(None, Some(f64::INFINITY), None),
            cfg(Some(10.0), Some(5.0), None),
            cfg(None, None, Some(-1.0)),
            cfg(None, None, Some(-1e-10)),
            cfg(None, None, Some(f64::NAN)),
            cfg(None, None, Some(f64::INFINITY)),
            cfg(None, None, Some(1e20)),
        ] {
            assert!(validate_config(&bad).is_err(), "{:?}", bad);
        }
    }

    struct ExitingFallback;

    #[async_trait]
    impl PriceManager for ExitingFallback {
        async fn rate(&self) -> ProgramResult<f64> {
            Ok(99.0)
        }
        fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async {
                tokio::time::sleep(secs(5)).await;
                Ok(())
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_fallback_that_stops_stops_the_manager() {
        let s = setup(false);
        let m = s
            .manager_with(Some(Arc::new(ExitingFallback)))
            .await
            .unwrap();
        let h = m.execute();
        tokio::time::sleep(secs(6)).await;
        let e = h.await.unwrap().unwrap_err().to_string();
        assert!(e.contains("fallback price manager exited"), "{}", e);

        let m = s.manager(true).await.unwrap(); // a fallback that keeps running does not
        let h = m.execute();
        tokio::time::sleep(secs(100)).await;
        assert!(!h.is_finished());
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    /// rome_dex -> meteora -> fixed, the meteora link read through a mock.
    #[tokio::test(start_paused = true)]
    async fn a_three_level_chain_falls_through_and_hands_back() {
        let s = setup(false);
        let meteora = MockReader::new(250.0, false);
        let below = ChainSource::start(
            "Meteora pool",
            meteora.clone(),
            Some(Fallback::started(
                "fixed",
                Arc::new(FixedPriceManager::new(99.0, s.token.clone())),
            )),
            s.token.clone(),
        )
        .await
        .unwrap();
        let m = s
            .manager_with_fallback(Some(Fallback::started("meteora", Arc::new(below))))
            .await
            .unwrap();
        let h = m.execute();
        assert_eq!(m.rate().await.unwrap(), s.expected);
        s.fetcher.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(10)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected); // 10 s old: kept
        tokio::time::sleep(secs(7)).await; // t=17: one interval gone, pool unreadable
        assert_eq!(m.rate().await.unwrap(), 250.0); // meteora serves
        meteora.set_down(true);
        tokio::time::sleep(secs(20)).await; // meteora's last good read (t=15) is now stale
        assert_eq!(m.rate().await.unwrap(), 99.0); // fixed serves
        meteora.set_down(false);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), 250.0); // meteora reads again
        s.fetcher.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected); // the pool reads again
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    /// A fallback that cannot start: the pool serves, the start is retried, then it is used.
    #[tokio::test(start_paused = true)]
    async fn a_fallback_that_cannot_start_leaves_the_pool_serving_until_it_starts() {
        let s = setup(false);
        let (ok, tries) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let starter: crate::price_manager::chain::Starter = {
            let (ok, tries, token) = (ok.clone(), tries.clone(), s.token.clone());
            Arc::new(move || {
                let (ok, tries, token) = (ok.clone(), tries.clone(), token.clone());
                async move {
                    tries.fetch_add(1, Ordering::SeqCst);
                    if !ok.load(Ordering::SeqCst) {
                        return Err(Custom("rpc down".to_string()));
                    }
                    Ok(Some(
                        Arc::new(FixedPriceManager::new(99.0, token)) as Arc<dyn PriceManager>
                    ))
                }
                .boxed()
            })
        };
        let fb = Fallback::start("fixed", starter).await.unwrap();
        let m = s.manager_with_fallback(Some(fb)).await.unwrap(); // boots fine
        assert_eq!(m.rate().await.unwrap(), s.expected);
        let h = m.execute();
        s.fetcher.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(20)).await;
        assert_eq!(m.rate().await.unwrap(), s.expected); // nothing below it yet
        assert!(tries.load(Ordering::SeqCst) > 10);
        ok.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), 99.0);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }
}
