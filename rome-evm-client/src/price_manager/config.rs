use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        indexer::config::deserialize_pubkey_from_string,
        price_manager::{
            chain::Starter,
            meteora_price_manager::{start_in_chain, MeteoraPriceManager, PoolKind},
            AtlasBookPriceManager, Fallback, FixedPriceManager, PriceManager, PythPriceManager,
            RomeDexPriceManager,
        },
    },
    futures::{future::BoxFuture, FutureExt},
    rome_meteora::MeteoraPool,
    rome_solana::types::AsyncAtomicRpcClient,
    solana_client::rpc_request::Address as Pubkey,
    std::sync::Arc,
    tokio_util::sync::CancellationToken,
};

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct HermesApiConfig {
    url: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct MeteoraDAMMv1PoolConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pool_address: Pubkey,
    /// Optional clamp on the derived gas-token price (manipulation guard).
    #[serde(default)]
    min_price: Option<f64>,
    #[serde(default)]
    max_price: Option<f64>,
    /// Source served while the pool cannot be read: any price source, nested to any depth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fallback: Option<Box<PriceManagerConfig>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct MeteoraDAMMv2PoolConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pool_address: Pubkey,
    /// Optional clamp on the derived gas-token price (manipulation guard).
    #[serde(default)]
    min_price: Option<f64>,
    #[serde(default)]
    max_price: Option<f64>,
    /// Source served while the pool cannot be read: any price source, nested to any depth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fallback: Option<Box<PriceManagerConfig>>,
}

/// Gas price from a Rome DEX pool (the constant-product `rome-dex` program).
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct RomeDexPoolConfig {
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pub(crate) dex_program: Pubkey,
    /// The pool's swap-state account (must sit at its canonical address).
    #[serde(deserialize_with = "deserialize_pubkey_from_string")]
    pub(crate) pool: Pubkey,
    /// Optional clamp on the derived gas-token price, same units as the Meteora variants.
    #[serde(default)]
    pub(crate) min_price: Option<f64>,
    #[serde(default)]
    pub(crate) max_price: Option<f64>,
    /// Refuse a read when the pool holds less SOL than this (SOL, decimal).
    #[serde(default)]
    pub(crate) min_sol_reserve: Option<f64>,
    /// Source served while the pool cannot be read.
    #[serde(default)]
    pub(crate) fallback: Option<Box<PriceManagerConfig>>,
}

/// Gas price from an `AtlasBook` contract on this chain, read from its storage accounts on
/// Solana (never through an `eth_call` of this chain): `base_feed / quote_feed`.
/// An unknown key (a typo) fails at parse, so a guard cannot be silently left off.
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct AtlasBookConfig {
    /// The book's EVM address on this chain (0x, 20 bytes).
    pub(crate) book_address: String,
    /// SOL/USD feed id (bytes4, 0x hex).
    pub(crate) base_feed: String,
    /// The chain's gas token / USD feed id (bytes4, 0x hex).
    pub(crate) quote_feed: String,
    /// Oldest accepted age in seconds, applied to each feed separately.
    pub(crate) max_age_s: u64,
    /// Optional clamp on the derived gas-token price, same units as the other sources.
    #[serde(default)]
    pub(crate) min_price: Option<f64>,
    #[serde(default)]
    pub(crate) max_price: Option<f64>,
    /// Source served while the book cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fallback: Option<Box<PriceManagerConfig>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PriceManagerConfig {
    HermesApi(HermesApiConfig),
    MeteoraDammV1Pool(MeteoraDAMMv1PoolConfig),
    MeteoraDammV2Pool(MeteoraDAMMv2PoolConfig),
    RomeDexPool(RomeDexPoolConfig),
    AtlasBook(AtlasBookConfig),
    /// Constant gas-token price — no pool, no RPC. `price` is in the same units as
    /// the pool managers' `min_price`/`max_price` (gas-token per SOL).
    Fixed { price: f64 },
}

impl PriceManagerConfig {
    pub async fn init(
        self,
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Arc<dyn PriceManager>>> {
        // A mistake in a nested fallback fails here, at boot, not in a background retry.
        self.validate().map_err(Custom)?;
        self.init_inner(
            solana_client,
            program_id,
            chain_id,
            cancellation_token,
            false,
        )
        .await
    }

    /// `is_fallback`: this source is the fallback of another one.
    async fn init_inner(
        self,
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
        is_fallback: bool,
    ) -> ProgramResult<Option<Arc<dyn PriceManager>>> {
        match self {
            PriceManagerConfig::HermesApi(config) => Ok(Some(Arc::new(PythPriceManager::new(
                *program_id,
                chain_id,
                solana_client,
                config.url,
                cancellation_token,
            )))),
            PriceManagerConfig::MeteoraDammV1Pool(config) => {
                let fallback = Self::start_fallback(
                    config.fallback.as_deref(),
                    &solana_client,
                    program_id,
                    chain_id,
                    &cancellation_token,
                )
                .await;
                Self::build_meteora(
                    PoolKind::V1(config.pool_address),
                    config.min_price,
                    config.max_price,
                    fallback,
                    is_fallback,
                    solana_client,
                    program_id,
                    chain_id,
                    cancellation_token,
                )
                .await
            }
            PriceManagerConfig::MeteoraDammV2Pool(config) => {
                let fallback = Self::start_fallback(
                    config.fallback.as_deref(),
                    &solana_client,
                    program_id,
                    chain_id,
                    &cancellation_token,
                )
                .await;
                Self::build_meteora(
                    PoolKind::V2(config.pool_address),
                    config.min_price,
                    config.max_price,
                    fallback,
                    is_fallback,
                    solana_client,
                    program_id,
                    chain_id,
                    cancellation_token,
                )
                .await
            }
            PriceManagerConfig::RomeDexPool(config) => {
                super::rome_dex_price_manager::validate_config(&config).map_err(Custom)?;
                let fallback = Self::start_fallback(
                    config.fallback.as_deref(),
                    &solana_client,
                    program_id,
                    chain_id,
                    &cancellation_token,
                )
                .await;
                Ok(RomeDexPriceManager::new(
                    solana_client,
                    program_id,
                    chain_id,
                    &config,
                    fallback,
                    cancellation_token,
                )
                .await?
                .map(|pm| Arc::new(pm) as Arc<dyn PriceManager>))
            }
            PriceManagerConfig::AtlasBook(config) => {
                super::atlas_book_price_manager::validate_config(&config).map_err(Custom)?;
                let fallback = Self::start_fallback(
                    config.fallback.as_deref(),
                    &solana_client,
                    program_id,
                    chain_id,
                    &cancellation_token,
                )
                .await;
                Ok(Some(Arc::new(
                    AtlasBookPriceManager::new(
                        solana_client,
                        program_id,
                        chain_id,
                        &config,
                        fallback,
                        cancellation_token,
                    )
                    .await?,
                )))
            }
            PriceManagerConfig::Fixed { price } => Ok(Some(Arc::new(FixedPriceManager::new(
                price,
                cancellation_token,
            )))),
        }
    }

    /// `init` behind a box, so a `fallback` can be any variant.
    fn init_boxed<'a>(
        self,
        solana_client: AsyncAtomicRpcClient,
        program_id: &'a Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
    ) -> BoxFuture<'a, ProgramResult<Option<Arc<dyn PriceManager>>>> {
        Box::pin(self.init_inner(
            solana_client,
            program_id,
            chain_id,
            cancellation_token,
            true,
        ))
    }

    /// Refuses settings that would silently switch a guard off or invert it, in this source
    /// and in every fallback below it.
    fn validate(&self) -> Result<(), String> {
        match self {
            PriceManagerConfig::RomeDexPool(c) => {
                super::rome_dex_price_manager::validate_config(c)?;
                c.fallback.as_deref().map_or(Ok(()), Self::validate)
            }
            PriceManagerConfig::AtlasBook(c) => {
                super::atlas_book_price_manager::validate_config(c)?;
                c.fallback.as_deref().map_or(Ok(()), Self::validate)
            }
            PriceManagerConfig::MeteoraDammV1Pool(c) => {
                c.fallback.as_deref().map_or(Ok(()), Self::validate)
            }
            PriceManagerConfig::MeteoraDammV2Pool(c) => {
                c.fallback.as_deref().map_or(Ok(()), Self::validate)
            }
            PriceManagerConfig::HermesApi(_) | PriceManagerConfig::Fixed { .. } => Ok(()),
        }
    }

    /// Short name for logs: the source's type and pool.
    fn describe(&self) -> String {
        match self {
            PriceManagerConfig::HermesApi(_) => "hermes_api".to_string(),
            PriceManagerConfig::MeteoraDammV1Pool(c) => {
                format!("meteora_damm_v1_pool {}", c.pool_address)
            }
            PriceManagerConfig::MeteoraDammV2Pool(c) => {
                format!("meteora_damm_v2_pool {}", c.pool_address)
            }
            PriceManagerConfig::RomeDexPool(c) => format!("rome_dex_pool {}", c.pool),
            PriceManagerConfig::AtlasBook(c) => format!("atlas_book {}", c.book_address),
            PriceManagerConfig::Fixed { price } => format!("fixed {}", price),
        }
    }

    /// Starts the source below another one. If it cannot start now, the proxy still starts:
    /// the source above serves and the start is retried in the background.
    async fn start_fallback(
        fallback: Option<&PriceManagerConfig>,
        solana_client: &AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: &CancellationToken,
    ) -> Option<Fallback> {
        let config = fallback?.clone();
        let name = config.describe();
        let (client, program_id, token) = (
            solana_client.clone(),
            *program_id,
            cancellation_token.clone(),
        );
        let starter: Starter = Arc::new(move || {
            let (config, client, token) = (config.clone(), client.clone(), token.clone());
            async move {
                config
                    .init_boxed(client, &program_id, chain_id, token)
                    .await
            }
            .boxed()
        });
        Fallback::start(name, starter).await
    }

    /// A Meteora source with no fallback that is not a fallback itself is built exactly as it
    /// always was; one that has a fallback or is one reads through the shared chain rule.
    #[allow(clippy::too_many_arguments)]
    async fn build_meteora(
        kind: PoolKind,
        min_price: Option<f64>,
        max_price: Option<f64>,
        fallback: Option<Fallback>,
        is_fallback: bool,
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Option<Arc<dyn PriceManager>>> {
        if reads_through_chain(fallback.is_some(), is_fallback) {
            return Ok(start_in_chain(
                solana_client,
                program_id,
                chain_id,
                kind,
                min_price,
                max_price,
                fallback,
                cancellation_token,
            )
            .await?
            .map(|pm| Arc::new(pm) as Arc<dyn PriceManager>));
        }
        let pool: MeteoraPool = kind.build(&solana_client).await?;
        Ok(MeteoraPriceManager::new(
            solana_client,
            program_id,
            chain_id,
            pool,
            min_price,
            max_price,
            cancellation_token,
        )
        .await?
        .map(|pm| Arc::new(pm) as Arc<dyn PriceManager>))
    }
}

/// A Meteora source reads through the shared chain rule only when it has a fallback or is
/// one; with neither it keeps its original construction, serving and retry behaviour.
fn reads_through_chain(has_fallback: bool, is_fallback: bool) -> bool {
    has_fallback || is_fallback
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::price_manager::FixedPriceManager;

    #[test]
    fn fixed_variant_deserializes_from_type_tag() {
        // Parse the way the proxy loads a .yml config (serde_yaml).
        let cfg: PriceManagerConfig = serde_yaml::from_str("type: fixed\nprice: 0.045\n").unwrap();
        match cfg {
            PriceManagerConfig::Fixed { price } => assert_eq!(price, 0.045),
            other => panic!("expected Fixed, got {:?}", other),
        }
    }

    #[test]
    fn rome_dex_pool_variant_parses_with_nested_fallback() {
        let yaml = "type: rome_dex_pool\n\
            dex_program: 6uGAEN6UJgJUcDoUNHtGQoGwcSRSx4nEBtsYtfkhyaey\n\
            pool: 9zjtmCx1YUC2QRbhL9RGFiEEoChZTbiiYzhJTT7Xr2ky\n\
            min_price: 50.0\n\
            max_price: 900.0\n\
            min_sol_reserve: 12.5\n\
            fallback:\n  type: fixed\n  price: 300.0\n";
        let cfg: PriceManagerConfig = serde_yaml::from_str(yaml).unwrap();
        let PriceManagerConfig::RomeDexPool(c) = cfg else {
            panic!("expected RomeDexPool")
        };
        assert_eq!(
            c.pool.to_string(),
            "9zjtmCx1YUC2QRbhL9RGFiEEoChZTbiiYzhJTT7Xr2ky"
        );
        assert_eq!(
            c.dex_program.to_string(),
            "6uGAEN6UJgJUcDoUNHtGQoGwcSRSx4nEBtsYtfkhyaey"
        );
        assert_eq!(
            (c.min_price, c.max_price, c.min_sol_reserve),
            (Some(50.0), Some(900.0), Some(12.5))
        );
        match c.fallback.as_deref() {
            Some(PriceManagerConfig::Fixed { price }) => assert_eq!(*price, 300.0),
            other => panic!("expected a fixed fallback, got {:?}", other),
        }
    }

    #[test]
    fn rome_dex_pool_optional_fields_default_to_none() {
        let yaml = "type: rome_dex_pool\n\
            dex_program: 6uGAEN6UJgJUcDoUNHtGQoGwcSRSx4nEBtsYtfkhyaey\n\
            pool: 9zjtmCx1YUC2QRbhL9RGFiEEoChZTbiiYzhJTT7Xr2ky\n";
        let PriceManagerConfig::RomeDexPool(c) = serde_yaml::from_str(yaml).unwrap() else {
            panic!("expected RomeDexPool")
        };
        assert!(c.min_price.is_none() && c.max_price.is_none());
        assert!(c.min_sol_reserve.is_none() && c.fallback.is_none());
    }

    #[test]
    fn rome_dex_pool_refuses_a_bound_that_would_switch_a_guard_off() {
        let yaml = "type: rome_dex_pool\n\
            dex_program: 6uGAEN6UJgJUcDoUNHtGQoGwcSRSx4nEBtsYtfkhyaey\n\
            pool: 9zjtmCx1YUC2QRbhL9RGFiEEoChZTbiiYzhJTT7Xr2ky\n";
        for bad in [
            "min_sol_reserve: -1",
            "min_price: .nan",
            "min_price: 9\nmax_price: 3",
        ] {
            let PriceManagerConfig::RomeDexPool(c) =
                serde_yaml::from_str(&format!("{}{}\n", yaml, bad)).unwrap()
            else {
                panic!("expected RomeDexPool")
            };
            assert!(
                super::super::rome_dex_price_manager::validate_config(&c).is_err(),
                "{}",
                bad
            );
        }
    }

    #[tokio::test]
    async fn fixed_price_manager_serves_configured_rate() {
        let pm = FixedPriceManager::new(0.045, CancellationToken::new());
        assert_eq!(pm.rate().await.unwrap(), 0.045);
    }

    const POOL_A: &str = "9zjtmCx1YUC2QRbhL9RGFiEEoChZTbiiYzhJTT7Xr2ky";
    const POOL_B: &str = "6uGAEN6UJgJUcDoUNHtGQoGwcSRSx4nEBtsYtfkhyaey";

    #[test]
    fn a_three_level_chain_parses_the_way_the_proxy_loads_it() {
        let yaml = format!(
            "type: rome_dex_pool\n\
             dex_program: {B}\n\
             pool: {A}\n\
             fallback:\n\
             \x20 type: meteora_damm_v1_pool\n\
             \x20 pool_address: {A}\n\
             \x20 min_price: 50.0\n\
             \x20 fallback:\n\
             \x20   type: meteora_damm_v2_pool\n\
             \x20   pool_address: {B}\n\
             \x20   fallback:\n\
             \x20     type: fixed\n\
             \x20     price: 10\n",
            A = POOL_A,
            B = POOL_B
        );
        let PriceManagerConfig::RomeDexPool(top) = serde_yaml::from_str(&yaml).unwrap() else {
            panic!("expected RomeDexPool")
        };
        let Some(PriceManagerConfig::MeteoraDammV1Pool(v1)) = top.fallback.as_deref() else {
            panic!("expected a meteora v1 fallback")
        };
        assert_eq!(v1.pool_address.to_string(), POOL_A);
        assert_eq!(v1.min_price, Some(50.0));
        let Some(PriceManagerConfig::MeteoraDammV2Pool(v2)) = v1.fallback.as_deref() else {
            panic!("expected a meteora v2 fallback")
        };
        assert_eq!(v2.pool_address.to_string(), POOL_B);
        match v2.fallback.as_deref() {
            Some(PriceManagerConfig::Fixed { price }) => assert_eq!(*price, 10.0),
            other => panic!("expected a fixed fallback, got {:?}", other),
        }
    }

    #[test]
    fn every_config_shape_valid_before_parses_unchanged() {
        for (yaml, v) in [
            ("type: meteora_damm_v1_pool\npool_address: P\n", 1),
            (
                "type: meteora_damm_v1_pool\npool_address: P\nmin_price: 1.5\nmax_price: 9\n",
                1,
            ),
            ("type: meteora_damm_v2_pool\npool_address: P\n", 2),
            (
                "type: meteora_damm_v2_pool\npool_address: P\nmax_price: 9\n",
                2,
            ),
        ] {
            let yaml = yaml.replace('P', POOL_A);
            match serde_yaml::from_str::<PriceManagerConfig>(&yaml).unwrap() {
                PriceManagerConfig::MeteoraDammV1Pool(c) if v == 1 => {
                    assert!(c.fallback.is_none() && c.pool_address.to_string() == POOL_A)
                }
                PriceManagerConfig::MeteoraDammV2Pool(c) if v == 2 => {
                    assert!(c.fallback.is_none() && c.pool_address.to_string() == POOL_A)
                }
                other => panic!("unexpected {:?}", other),
            }
        }
        assert!(matches!(
            serde_yaml::from_str::<PriceManagerConfig>("type: hermes_api\nurl: http://h\n")
                .unwrap(),
            PriceManagerConfig::HermesApi(_)
        ));
        // A config without a fallback serializes without a `fallback` key, as it always did.
        let c: PriceManagerConfig = serde_yaml::from_str(&format!(
            "type: meteora_damm_v1_pool\npool_address: {}\n",
            POOL_A
        ))
        .unwrap();
        assert!(!serde_yaml::to_string(&c).unwrap().contains("fallback"));
    }

    #[test]
    fn only_a_source_in_a_chain_reads_through_the_chain_rule() {
        assert!(!reads_through_chain(false, false)); // today's top-level Meteora
        assert!(reads_through_chain(true, false));
        assert!(reads_through_chain(false, true));
        assert!(reads_through_chain(true, true));
    }

    #[test]
    fn a_bad_setting_in_a_nested_fallback_is_refused_before_anything_starts() {
        let yaml = |nested: &str| {
            format!(
                "type: rome_dex_pool\ndex_program: {B}\npool: {A}\nfallback:\n  \
                 type: meteora_damm_v1_pool\n  pool_address: {A}\n  fallback:\n    \
                 type: rome_dex_pool\n    dex_program: {B}\n    pool: {A}\n{nested}",
                A = POOL_A,
                B = POOL_B,
                nested = nested
            )
        };
        let parse = |y: String| serde_yaml::from_str::<PriceManagerConfig>(&y).unwrap();
        assert!(parse(yaml("")).validate().is_ok());
        assert!(parse(yaml("    min_price: 3\n    max_price: 9\n"))
            .validate()
            .is_ok());
        for bad in [
            "    min_price: 9\n    max_price: 3\n",
            "    min_sol_reserve: -1\n",
            "    min_price: .nan\n",
        ] {
            assert!(parse(yaml(bad)).validate().is_err(), "{}", bad);
        }
    }

    const ATLAS_YAML: &str = "type: atlas_book\n\
        book_address: \"0xfc20cff825b76d97eeb5c3b2f5b0a1a34e6381b1\"\n\
        base_feed: \"0x0000027b\"\n\
        quote_feed: \"0x0000028a\"\n\
        max_age_s: 300\n";

    #[test]
    fn atlas_book_parses_with_a_nested_fallback_and_defaults_the_rest() {
        let PriceManagerConfig::AtlasBook(c) = serde_yaml::from_str(ATLAS_YAML).unwrap() else {
            panic!("expected AtlasBook")
        };
        assert_eq!(c.book_address, "0xfc20cff825b76d97eeb5c3b2f5b0a1a34e6381b1");
        assert_eq!(
            (c.base_feed.as_str(), c.quote_feed.as_str()),
            ("0x0000027b", "0x0000028a")
        );
        assert_eq!(c.max_age_s, 300);
        assert!(c.min_price.is_none() && c.max_price.is_none() && c.fallback.is_none());

        let yaml = format!(
            "{}min_price: 20.0\nmax_price: 900.0\nfallback:\n  type: rome_dex_pool\n  \
             dex_program: {}\n  pool: {}\n  fallback:\n    type: fixed\n    price: 80.0\n",
            ATLAS_YAML, POOL_B, POOL_A
        );
        let PriceManagerConfig::AtlasBook(c) = serde_yaml::from_str(&yaml).unwrap() else {
            panic!("expected AtlasBook")
        };
        assert_eq!((c.min_price, c.max_price), (Some(20.0), Some(900.0)));
        let Some(PriceManagerConfig::RomeDexPool(dex)) = c.fallback.as_deref() else {
            panic!("expected a rome dex fallback")
        };
        assert!(matches!(
            dex.fallback.as_deref(),
            Some(PriceManagerConfig::Fixed { .. })
        ));
        assert!(serde_yaml::from_str::<PriceManagerConfig>(&yaml)
            .unwrap()
            .validate()
            .is_ok());
    }

    #[test]
    fn atlas_book_needs_its_required_keys() {
        for key in ["book_address", "base_feed", "quote_feed", "max_age_s"] {
            let yaml: String = ATLAS_YAML
                .lines()
                .filter(|l| !l.trim_start().starts_with(key))
                .map(|l| format!("{}\n", l))
                .collect();
            assert!(
                serde_yaml::from_str::<PriceManagerConfig>(&yaml).is_err(),
                "{}",
                key
            );
        }
    }

    #[test]
    fn a_bad_atlas_book_is_refused_at_boot_alone_or_nested() {
        let parse = |y: &str| serde_yaml::from_str::<PriceManagerConfig>(y).unwrap();
        assert!(parse(ATLAS_YAML).validate().is_ok());
        let bad = ATLAS_YAML.replace("max_age_s: 300", "max_age_s: 0");
        assert!(parse(&bad).validate().is_err());
        let nested = |inner: &str| {
            let inner: String = inner.lines().map(|l| format!("  {}\n", l)).collect();
            format!(
                "type: rome_dex_pool\ndex_program: {}\npool: {}\nfallback:\n{}",
                POOL_B, POOL_A, inner
            )
        };
        assert!(parse(&nested(ATLAS_YAML)).validate().is_ok());
        for bad in [
            ATLAS_YAML.replace("max_age_s: 300", "max_age_s: 0"),
            ATLAS_YAML.replace("0x0000028a", "0x0000027b"),
            ATLAS_YAML.replace("0xfc20", "0xzz"),
            format!("{}min_price: 9\nmax_price: 9\n", ATLAS_YAML),
        ] {
            assert!(parse(&nested(&bad)).validate().is_err(), "{}", bad);
        }
        // and below an atlas_book
        let below = format!(
            "{}fallback:\n  type: rome_dex_pool\n  dex_program: {}\n  pool: {}\n  min_price: 9\n  max_price: 3\n",
            ATLAS_YAML, POOL_B, POOL_A
        );
        assert!(parse(&below).validate().is_err());
    }

    #[test]
    fn atlas_book_is_named_by_its_book_in_logs() {
        let c: PriceManagerConfig = serde_yaml::from_str(ATLAS_YAML).unwrap();
        assert_eq!(
            c.describe(),
            "atlas_book 0xfc20cff825b76d97eeb5c3b2f5b0a1a34e6381b1"
        );
    }

    fn atlas_err(yaml: &str) -> String {
        serde_yaml::from_str::<PriceManagerConfig>(yaml)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn atlas_book_refuses_a_misspelt_setting_at_parse() {
        assert!(serde_yaml::from_str::<PriceManagerConfig>(ATLAS_YAML).is_ok());
        for (from, to, key) in [
            ("max_age_s: 300", "max_age: 300", "max_age"),
            (
                "max_age_s: 300",
                "max_age_s: 300\nmin_pric: 1.0",
                "min_pric",
            ),
            (
                "max_age_s: 300",
                "max_age_s: 300\nmax_pricee: 2.0",
                "max_pricee",
            ),
            (
                "max_age_s: 300",
                "max_age_s: 300\nfallbak:\n  type: fixed\n  price: 1.0",
                "fallbak",
            ),
            ("book_address", "book_adress", "book_adress"),
        ] {
            let e = atlas_err(&ATLAS_YAML.replace(from, to));
            assert!(
                e.contains("unknown field") && e.contains(key),
                "{}: {}",
                key,
                e
            );
        }
    }

    #[test]
    fn atlas_book_typo_is_refused_in_a_nested_fallback_too() {
        let typo = ATLAS_YAML.replace("max_age_s: 300", "max_age: 300");
        let indented: String = typo.lines().map(|l| format!("  {}\n", l)).collect();
        let below_dex = format!(
            "type: rome_dex_pool\ndex_program: {}\npool: {}\nfallback:\n{}",
            POOL_B, POOL_A, indented
        );
        assert!(atlas_err(&below_dex).contains("unknown field `max_age`"));
        let below_atlas = format!(
            "{}fallback:\n  type: atlas_book\n  book_address: \"0xfc20cff825b76d97eeb5c3b2f5b0a1a34e6381b1\"\n  base_feed: \"0x0000027b\"\n  quote_feed: \"0x0000028a\"\n  max_age_s: 300\n  fallbak:\n    type: fixed\n    price: 1.0\n",
            ATLAS_YAML
        );
        assert!(atlas_err(&below_atlas).contains("unknown field `fallbak`"));
    }

    #[test]
    fn other_variants_keep_ignoring_unknown_settings() {
        let dex = format!(
            "type: rome_dex_pool\ndex_program: {}\npool: {}\nextra_setting: 1\n",
            POOL_B, POOL_A
        );
        assert!(serde_yaml::from_str::<PriceManagerConfig>(&dex).is_ok());
        assert!(serde_yaml::from_str::<PriceManagerConfig>(
            "type: fixed\nprice: 1.0\nextra_setting: 1\n"
        )
        .is_ok());
    }
}
