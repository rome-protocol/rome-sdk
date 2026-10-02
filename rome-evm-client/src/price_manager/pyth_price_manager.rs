#[allow(unused_imports)]
use crate::price_manager::error::PriceError::*;
use {crate::price_manager::PriceManager, async_trait::async_trait};
#[allow(unused_imports)]
use {
    crate::{
        error::{ProgramResult, RomeEvmError},
        RomeEVMClient,
    },
    mpl_token_metadata::{accounts::Metadata, ID as MPL_TOKEN_METADATA_ID},
    pyth_hermes_client::{AssetType, Error, PriceFeedMetadata, PythClient},
    rome_solana::types::AsyncAtomicRpcClient,
    solana_sdk::pubkey::Pubkey,
    spl_token_2022_interface::{
        extension::{BaseStateWithExtensions, StateWithExtensionsOwned},
        state::Mint,
    },
    spl_token_metadata_interface::state::TokenMetadata,
    std::{cmp::Ordering::*, sync::Arc},
    tokio::{
        select,
        sync::RwLock,
        task::JoinHandle,
        time::{interval, Duration},
    },
    tokio_util::sync::CancellationToken,
};

const USD: &str = "USD";
const SOL: &str = "SOL";
const PERIOD_SECS: u64 = 10;

#[derive(Clone)]
pub struct PythPriceManager {
    program_id: Pubkey,
    chain_id: u64,
    pyth: PythClient,
    cli: AsyncAtomicRpcClient,
    token: CancellationToken,
    rate: Arc<RwLock<Option<f64>>>,
}

enum Steps {
    WaitRegRollup,
    FetchFeeds(Pubkey),
    FetchPrices(String, String),
    DoNothing,
}

impl PythPriceManager {
    pub fn new(
        program_id: Pubkey,
        chain_id: u64,
        cli: AsyncAtomicRpcClient,
        url: String,
        token: CancellationToken,
    ) -> Self {
        let url = url.parse().expect("Failed to parse Hermes URL");
        let pyth = PythClient::new(url);

        Self {
            program_id,
            chain_id,
            pyth,
            cli,
            token,
            rate: Arc::new(RwLock::new(None)),
        }
    }

    async fn spawned(
        program_id: Pubkey,
        chain_id: u64,
        cli: AsyncAtomicRpcClient,
        token: CancellationToken,
        pyth: PythClient,
        rate: Arc<RwLock<Option<f64>>>,
    ) -> anyhow::Result<()> {
        let mut tick = interval(Duration::from_secs(1));
        let mut step = Steps::WaitRegRollup;
        let mut err_cnt = 0_u8;

        loop {
            select! {
            _ = token.cancelled() => {
                    tracing::info!("PriceManager shutdown..");
                    break
                },
            _ = tick.tick() => {
                match &step {
                        Steps::WaitRegRollup => step = Self::fetch_rollup(program_id, chain_id, cli.clone())?,
                        Steps::FetchFeeds(mint) => {
                            if let Some((spl_id, sol_id))  = Self::fetch_feeds(*mint, &pyth, cli.clone())
                        .await? {
                                step = Steps::FetchPrices(spl_id, sol_id);
                                // slow down
                                tick = interval(Duration::from_secs(PERIOD_SECS));
                            }
                        },
                        Steps::FetchPrices(spl_id, sol_id) => {
                            if let Some((spl, sol)) = Self::fetch_prices(&pyth, spl_id, sol_id)
                        .await {
                                *rate.write().await = Some(sol/spl);
                                err_cnt = 0;
                            } else {
                                err_cnt += 1;
                                if err_cnt >= 3 {
                                    *rate.write().await = None;
                                }
                            }
                        },
                        Steps::DoNothing => {},
                    }
                }
            }
        }

        Ok(())
    }

    fn fetch_rollup(
        program_id: Pubkey,
        chain_id: u64,
        cli: AsyncAtomicRpcClient,
    ) -> anyhow::Result<Steps> {
        match RomeEVMClient::get_rollup_info(&program_id, cli, chain_id) {
            Ok(info) => {
                if let Some(mint) = info.mint {
                    Ok(Steps::FetchFeeds(mint))
                } else {
                    tracing::warn!(
                        "rollup {} uses SOL as token, price_manager is not needed",
                        chain_id
                    );
                    Ok(Steps::DoNothing)
                }
            }
            Err(RomeEvmError::RollupNotRegistered(_)) => Ok(Steps::WaitRegRollup),
            Err(e) => anyhow::bail!(e.to_string()),
        }
    }

    async fn fetch_feeds(
        mint: Pubkey,
        pyth: &PythClient,
        cli: AsyncAtomicRpcClient,
    ) -> anyhow::Result<Option<(String, String)>> {
        let sym = Self::token_symbol(&mint, cli).await?;

        let q1 = [sym.clone(), USD.to_string()].join("/");
        let q2 = [SOL.to_string(), USD.to_string()].join("/");

        let f1 = pyth.price_feeds(q1, Some(AssetType::Crypto));
        let f2 = pyth.price_feeds(q2, Some(AssetType::Crypto));

        let reply = futures_util::future::join_all(vec![f1, f2])
            .await
            .into_iter()
            .collect::<Result<Vec<_>, Error>>();

        let vec = match reply {
            Ok(v) => v.into_iter().flatten().collect::<Vec<_>>(),
            Err(e) => {
                tracing::warn!("error to fetch PythNetwork feed_id: {:?}", e);
                return Ok(None);
            }
        };

        let spl_id = Self::find_feed(&sym, &vec)?;
        let sol_id = Self::find_feed(SOL, &vec)?;

        Ok(Some((spl_id, sol_id)))
    }

    fn find_feed(sym: &str, vec: &Vec<PriceFeedMetadata>) -> anyhow::Result<String> {
        let found = vec
            .iter()
            .filter(|f| {
                matches!(f.attributes.get("base"), Some(base) if base == sym)
                    && matches!(f.attributes.get("quote_currency"), Some(qc) if qc == USD)
            })
            .map(|f| f.id.clone())
            .collect::<Vec<_>>();

        match found.len().cmp(&1) {
            Greater => return Err(TooManyFeedId(sym.to_string()).into()),
            Less => return Err(FeedIdNotFound(sym.to_string()).into()),
            _ => {}
        }
        Ok(found.first().cloned().unwrap())
    }

    async fn token_symbol(mint: &Pubkey, cli: AsyncAtomicRpcClient) -> anyhow::Result<String> {
        let acc = cli.get_account(mint).await?;

        let sym = match acc.owner {
            spl_token_2022_interface::ID => {
                let state = StateWithExtensionsOwned::<Mint>::unpack(acc.data)?;
                let metadata = state.get_variable_len_extension::<TokenMetadata>()?;
                metadata.symbol
            }
            spl_token_2022_interface::inline_spl_token::ID => Self::mpl_symbol(mint, cli).await?,
            _ => return Err(UnknownSplMintOwner(*mint, acc.owner).into()),
        };

        Ok(sym.to_uppercase())
    }

    async fn mpl_symbol(mint: &Pubkey, cli: AsyncAtomicRpcClient) -> anyhow::Result<String> {
        let metaplex = Pubkey::from(MPL_TOKEN_METADATA_ID.to_bytes());
        let (key, _) = Pubkey::find_program_address(
            &[b"metadata", metaplex.as_ref(), mint.as_ref()],
            &metaplex,
        );

        let data = cli.get_account_data(&key).await?;
        let meta = Metadata::safe_deserialize(&data).map_err(|_| FeedAccountNotFound(key))?;
        let symbol = meta.symbol.trim_matches(char::from(0)).to_string();

        Ok(symbol)
    }

    async fn fetch_prices(
        pyth: &PythClient,
        spl_id: &String,
        sol_id: &String,
    ) -> Option<(f64, f64)> {
        let vec = vec![spl_id.clone(), sol_id.clone()];
        let prices = match pyth.latest_price_update(vec, None, Some(true)).await {
            Ok(x) => {
                if x.parsed.is_none() {
                    tracing::warn!("found unparsed PythNetwork price: {:?} ", x);
                    return None;
                }
                x.parsed.unwrap()
            }
            Err(e) => {
                tracing::warn!("error to fetch PythNetwork prices: {:?}", e);
                return None;
            }
        };

        let f = |feed: &String| -> Option<f64> {
            let x = if let Some(a) = prices.iter().find(|a| a.id == *feed) {
                a
            } else {
                tracing::warn!("PythNetwork parsed price not found, feed_id {}", feed);
                return None;
            };

            let v = (x.price.price as f64) * 10f64.powi(x.price.expo);
            if v <= 0.0 || !v.is_normal() {
                tracing::warn!("invalid pyth-network price: {}", v);
                return None;
            }

            Some(v)
        };

        let spl = f(spl_id);
        let sol = f(sol_id);

        if spl.is_none() || sol.is_none() {
            None
        } else {
            Some((spl.unwrap(), sol.unwrap()))
        }
    }
}

#[async_trait]
impl PriceManager for PythPriceManager {
    async fn rate(&self) -> ProgramResult<f64> {
        self.rate
            .read()
            .await
            .ok_or(SplTokenToSolRateNotFound.into())
    }

    fn execute(&self) -> JoinHandle<anyhow::Result<()>> {
        tokio::spawn(Self::spawned(
            self.program_id,
            self.chain_id,
            self.cli.clone(),
            self.token.clone(),
            self.pyth.clone(),
            self.rate.clone(),
        ))
    }
}
