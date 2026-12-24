pub mod layouts;

use {
    base64::Engine,
    bigdecimal::{num_traits::pow, BigDecimal, FromPrimitive, Zero},
    layouts::{Pool, SwapAccounts, SwapEvent, SwapIx, Vault},
    serde::{Deserialize, Serialize},
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_program_pack::Pack,
    solana_sdk::{instruction::Instruction, pubkey::Pubkey},
    solana_transaction_status::{
        option_serializer::OptionSerializer, EncodedConfirmedTransactionWithStatusMeta,
    },
    spl_associated_token_account_interface::{
        address::get_associated_token_address, instruction::create_associated_token_account,
    },
    spl_token_interface::state::{Account as SplAccount, Mint as SplMint},
    std::{ops::Div, sync::Arc},
    tokio::sync::RwLock,
};

pub type MeteoraResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn decode_swap_from_log(data_b64: &str) -> MeteoraResult<Option<SwapEvent>> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(data_b64)?;
    SwapEvent::decode(&bytes)
}

async fn get_vault(vault_address: &Pubkey, client: &RpcClient) -> MeteoraResult<Vault> {
    let vault = client.get_account(vault_address).await?;
    Vault::decode(&vault.data)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolToken {
    TokenA = 0,
    TokenB = 1,
}

impl PoolToken {
    pub fn opposite(&self) -> Self {
        match self {
            PoolToken::TokenA => PoolToken::TokenB,
            PoolToken::TokenB => PoolToken::TokenA,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MeteoraConfig {
    pub prog_dynamic_amm_address: Pubkey,
    pub prog_dynamic_vault_address: Pubkey,
}

#[derive(Debug, Clone)]
pub struct DammV1Pool {
    pool_address: Pubkey,
    pub pool_state: Pool,
    reserves: Arc<RwLock<[u128; 2]>>,
    tokens: [SplMint; 2],
    config: MeteoraConfig,
    a_vault_lp_mint: Pubkey,
    b_vault_lp_mint: Pubkey,
    a_token_vault: Pubkey,
    b_token_vault: Pubkey,
}

impl DammV1Pool {
    pub async fn new(
        client: &RpcClient,
        pool_address: &Pubkey,
        config: MeteoraConfig,
    ) -> MeteoraResult<Self> {
        let pool = client.get_account(pool_address).await?;
        let pool_state = Pool::decode(&pool.data)?;

        let accounts = client
            .get_multiple_accounts(&[
                pool_state.token_a_mint,
                pool_state.token_b_mint,
                pool_state.a_vault,
                pool_state.b_vault,
            ])
            .await?
            .iter()
            .filter_map(|a| a.clone())
            .collect::<Vec<_>>();

        if accounts.len() != 4 {
            return Err(format!(
                "Failed to initialize DammV1Pool {:?} - can not read pool accounts",
                pool_address
            )
            .into());
        }

        let token_a = SplMint::unpack(&accounts[0].data)?;
        let token_b = SplMint::unpack(&accounts[1].data)?;
        let a_vault_state = Vault::decode(&accounts[2].data)?;
        let b_vault_state = Vault::decode(&accounts[3].data)?;

        Ok(Self {
            pool_address: *pool_address,
            pool_state,
            reserves: Arc::new(RwLock::new([0u128, 0u128])),
            tokens: [token_a, token_b],
            config,
            a_vault_lp_mint: a_vault_state.lp_mint,
            b_vault_lp_mint: b_vault_state.lp_mint,
            a_token_vault: a_vault_state.token_vault,
            b_token_vault: b_vault_state.token_vault,
        })
    }

    pub fn address(&self) -> Pubkey {
        self.pool_address
    }

    pub async fn update_reserves(&self, client: &RpcClient) -> MeteoraResult<[u128; 2]> {
        let a_vault = get_vault(&self.pool_state.a_vault, client).await?;
        let b_vault = get_vault(&self.pool_state.b_vault, client).await?;

        let accounts = client
            .get_multiple_accounts(&[
                a_vault.lp_mint,
                b_vault.lp_mint,
                self.pool_state.a_vault_lp,
                self.pool_state.b_vault_lp,
            ])
            .await?
            .iter()
            .filter_map(|a| a.clone())
            .collect::<Vec<_>>();

        if accounts.len() != 4 {
            return Err("Some accounts not found for DAMMv1 pool".into());
        }

        let a_lp_mint = SplMint::unpack(&accounts[0].data)?;
        let b_lp_mint = SplMint::unpack(&accounts[1].data)?;
        let pool_lp_a = SplAccount::unpack(&accounts[2].data)?.amount as u128;
        let pool_lp_b = SplAccount::unpack(&accounts[3].data)?.amount as u128;

        let a_reserve = if a_lp_mint.supply == 0 {
            0
        } else {
            pool_lp_a.saturating_mul(a_vault.total_amount as u128) / (a_lp_mint.supply as u128)
        };

        let b_reserve = if b_lp_mint.supply == 0 {
            0
        } else {
            pool_lp_b.saturating_mul(b_vault.total_amount as u128) / (b_lp_mint.supply as u128)
        };

        let mut lock = self.reserves.write().await;
        lock[0] = a_reserve;
        lock[1] = b_reserve;

        Ok([a_reserve, b_reserve])
    }

    pub fn token_a(&self) -> Pubkey {
        self.pool_state.token_a_mint
    }

    pub fn token_b(&self) -> Pubkey {
        self.pool_state.token_b_mint
    }

    pub async fn get_price(&self, token: PoolToken) -> MeteoraResult<BigDecimal> {
        let reserves_lock = self.reserves.read().await;
        let token_a_reserve: BigDecimal = BigDecimal::from_u128(reserves_lock[0])
            .ok_or_else(|| "Failed to convert token_a reserve")?
            .div(pow(10, self.tokens[0].decimals as usize));
        let token_b_reserve: BigDecimal = BigDecimal::from_u128(reserves_lock[1])
            .ok_or_else(|| "Failed to convert token_b reserve")?
            .div(pow(10, self.tokens[1].decimals as usize));

        price_of_reserves(token, token_a_reserve, token_b_reserve)
    }

    pub async fn prepare_swap_ix(
        &self,
        client: &Arc<RpcClient>,
        in_token: PoolToken,
        in_amount: u64,
        minimum_out_amount: u64,
        source_wallet: &Pubkey,
        destination_wallet: &Pubkey,
        payer_wallet: &Pubkey,
    ) -> MeteoraResult<Vec<Instruction>> {
        let source_token = match in_token {
            PoolToken::TokenA => self.pool_state.token_a_mint,
            PoolToken::TokenB => self.pool_state.token_b_mint,
        };

        let (user_destination_token, protocol_token_fee, destination_mint) =
            if source_token == self.pool_state.token_a_mint {
                (
                    get_associated_token_address(destination_wallet, &self.pool_state.token_b_mint),
                    self.pool_state.protocol_token_a_fee,
                    self.pool_state.token_b_mint,
                )
            } else {
                (
                    get_associated_token_address(destination_wallet, &self.pool_state.token_a_mint),
                    self.pool_state.protocol_token_b_fee,
                    self.pool_state.token_a_mint,
                )
            };

        let mut ixs = vec![];

        if client.get_account(&user_destination_token).await.is_err() {
            ixs.push(create_associated_token_account(
                payer_wallet,
                destination_wallet,
                &destination_mint,
                &spl_token::ID,
            ));
        }

        let accounts = SwapAccounts {
            pool: self.pool_address,
            user_source_token: get_associated_token_address(source_wallet, &source_token),
            user_destination_token,
            a_vault_lp: self.pool_state.a_vault_lp,
            b_vault_lp: self.pool_state.b_vault_lp,
            a_vault: self.pool_state.a_vault,
            b_vault: self.pool_state.b_vault,
            a_vault_lp_mint: self.a_vault_lp_mint,
            b_vault_lp_mint: self.b_vault_lp_mint,
            a_token_vault: self.a_token_vault,
            b_token_vault: self.b_token_vault,
            user: *source_wallet,
            vault_program: self.config.prog_dynamic_vault_address,
            token_program: spl_token::ID,
            protocol_token_fee,
        };

        ixs.push(Instruction {
            program_id: self.config.prog_dynamic_amm_address,
            accounts: accounts.to_account_metas(),
            data: SwapIx {
                in_amount,
                minimum_out_amount,
            }
            .data(),
        });

        Ok(ixs)
    }

    pub async fn parse_swap_tx(
        &self,
        tx: &EncodedConfirmedTransactionWithStatusMeta,
    ) -> MeteoraResult<Option<SwapEvent>> {
        let Some(meta) = &tx.transaction.meta else {
            return Err("Meta is absent in provided transaction".into());
        };

        let OptionSerializer::Some(log_messages) = &meta.log_messages else {
            return Err("No log messages for transaction".into());
        };

        let mut parsing_started = false;
        for log in log_messages {
            if log.contains(&self.config.prog_dynamic_amm_address.to_string()) {
                if log.contains("invoke") {
                    parsing_started = true
                } else if log.contains("success") {
                    parsing_started = false
                }
            }

            if !parsing_started {
                continue;
            }

            let Some(data_b64) = log.strip_prefix("Program data: ") else {
                continue;
            };

            return decode_swap_from_log(data_b64);
        }

        Err("Transaction does not contain Meteora swap events".into())
    }

    pub fn get_fees(&self) -> f64 {
        let lp_fee = (self.pool_state.fees.trade_fee_numerator as f64)
            / (self.pool_state.fees.trade_fee_denominator as f64);
        let protocol_fee = (self.pool_state.fees.protocol_trade_fee_numerator as f64)
            / (self.pool_state.fees.protocol_trade_fee_denominator as f64);
        lp_fee * (1.0 + protocol_fee)
    }
}

/// Price of `token` in the other token, from the pool's decimal-adjusted reserves. An empty
/// divisor side is an error, never a division by zero (a panic).
fn price_of_reserves(
    token: PoolToken,
    token_a_reserve: BigDecimal,
    token_b_reserve: BigDecimal,
) -> MeteoraResult<BigDecimal> {
    if token == PoolToken::TokenA {
        if token_a_reserve.is_zero() {
            return Err("Token A reserve is 0".into());
        }
        Ok(token_b_reserve.div(token_a_reserve))
    } else {
        // Either side empty is an error: token B is the divisor here.
        if token_a_reserve.is_zero() || token_b_reserve.is_zero() {
            return Err("Token B reserve is 0".into());
        }
        Ok(token_a_reserve.div(token_b_reserve))
    }
}

#[cfg(test)]
mod price_of_reserves_tests {
    use super::*;

    fn d(v: &str) -> BigDecimal {
        v.parse().unwrap()
    }

    #[test]
    fn prices_each_side() {
        // 100 USDC (A) against 2 SOL (B): one A costs 0.02 B, one B costs 50 A.
        assert_eq!(
            price_of_reserves(PoolToken::TokenA, d("100"), d("2")).unwrap(),
            d("0.02")
        );
        assert_eq!(
            price_of_reserves(PoolToken::TokenB, d("100"), d("2")).unwrap(),
            d("50")
        );
    }

    #[test]
    fn empty_divisor_side_is_an_error_not_a_panic() {
        assert!(price_of_reserves(PoolToken::TokenA, d("0"), d("2")).is_err());
        assert!(price_of_reserves(PoolToken::TokenB, d("100"), d("0")).is_err());
    }

    #[test]
    fn other_empty_side_keeps_the_old_results() {
        // Token A priced with an empty B side is 0; token B priced with an empty A side is an
        // error.
        assert_eq!(
            price_of_reserves(PoolToken::TokenA, d("100"), d("0")).unwrap(),
            d("0")
        );
        assert!(price_of_reserves(PoolToken::TokenB, d("0"), d("2")).is_err());
    }
}
