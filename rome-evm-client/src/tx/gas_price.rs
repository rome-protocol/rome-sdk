use {
    super::{Token, TxBuilder},
    crate::{
        error::{
            ProgramResult,
            RomeEvmError::{InvalidGasPrice, InvalidSplTokenRate},
        },
        resources::Resource,
        RomeEVMClient,
    },
    ethers::{
        prelude::{transaction::eip2718::TypedTransaction, U256},
    },
    rome_evm::{RSOL_DECIMALS, SOL_DECIMALS},
    std::sync::Arc,
};

/// The one test for a gas-token rate the gas price accepts; price managers check
/// a rate with it before they cache it.
pub(crate) fn spl_rate_usable(rate: f64) -> bool {
    rate.is_sign_positive()
        && rate.is_normal()
        && rate < 1_000_000_000_f64
        && rate > 0.000_000_001_f64
}

pub const PRICE_RESERVE: f64 = 1.02; // applies for rollups that uses spl token;
                                     // eth_getGasPrice returns calculated_gas_price1 * PRICE_RESERVE;
                                     // signed tx must have tx.gas_price >= calculated_gas_price2;
                                     // the calculated_gas_price1 and calculated_gas_price2 may vary
                                     // because they are calculated at different times.
impl TxBuilder {
    pub async fn validate_gas_price(
        &self,
        tx_typed: &TypedTransaction,
        resources: Arc<Resource>,
    ) -> ProgramResult<()> {
        if resources.fee_recipient_address().is_none() {
            return Ok(());
        }

        let price = tx_typed.gas_price().unwrap_or(U256::zero());
        let min = self.gas_price_(1.0).await?;

        if price < min {
            return Err(InvalidGasPrice(price, min));
        }

        Ok(())
    }

    pub async fn gas_price(&self) -> ProgramResult<U256> {
        self.gas_price_(PRICE_RESERVE).await
    }

    async fn gas_price_(&self, reserve: f64) -> ProgramResult<U256> {
        let token = self.get_token().await?;

        let rate = match token {
            Token::SOL => 1.0,
            Token::SPL { mint } => {
                let rate = self
                    .price_mgr
                    .as_ref()
                    .expect("price_feed_manager expected")
                    .rate()
                    .await?;

                if !spl_rate_usable(rate) {
                    return Err(InvalidSplTokenRate(mint, rate));
                }

                rate * reserve
            }
        };

        let decimals_mul = 10_f64.powf((RSOL_DECIMALS - SOL_DECIMALS) as f64);
        let price = (rate * decimals_mul * self.gas_price_mul).ceil();

        assert!(price < u64::MAX as f64);

        Ok((price as u64).into())
    }

    async fn get_token(&self) -> ProgramResult<Token> {
        if let Some(token) = self.token.read().await.clone() {
            return Ok(token);
        }

        let rollup = RomeEVMClient::get_rollup_info(
            self.program_id(),
            self.rpc_client.clone(),
            self.chain_id,
        )?;

        let token = if let Some(key) = rollup.mint {
            Token::SPL { mint: key }
        } else {
            Token::SOL
        };
        *self.token.write().await = Some(token.clone());

        Ok(token)
    }
}
