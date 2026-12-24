//! Gas-token price read from an `AtlasBook` contract on the chain's own Rome EVM.
//!
//! The book keeps one `Entry` per feed in `_entries` (a `mapping(bytes4 => Entry)` at
//! storage slot 4). The reader never calls the chain: it derives the rome-evm storage
//! account of each feed once, and every poll reads both accounts and the Clock sysvar in
//! ONE `getMultipleAccounts`. The price is `base_feed / quote_feed` (both 18 decimals),
//! in gas tokens per SOL like the other sources.
//!
//! A rome-evm storage account is `[type=2, ver, lock(41), len u16 LE]` followed by `len`
//! unsorted records of 33 bytes `{ix u8, value[32] BE}`. `Entry` is one packed word:
//! price uint80 [22..32], timestamp uint48 [16..22], cachedAt uint64 [8..16], status [7].

use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        price_manager::{
            chain::{ChainSource, Reader},
            rome_dex_price_manager::{AccountFetcher, RpcFetcher},
            AtlasBookConfig, Fallback, PriceManager,
        },
        tx::spl_rate_usable,
    },
    async_trait::async_trait,
    bigdecimal::{BigDecimal, RoundingMode, ToPrimitive},
    ethers::utils::keccak256,
    rome_evm::{state::pda::Pda, H160, U256},
    rome_meteora::clamp_price,
    rome_solana::types::AsyncAtomicRpcClient,
    solana_sdk::{account::Account, pubkey::Pubkey, sysvar},
    std::{str::FromStr, sync::Arc},
    tokio::task::JoinHandle,
    tokio_util::sync::CancellationToken,
};

/// `_entries` in `AtlasBook` (`forge inspect AtlasBook storageLayout`).
const ENTRIES_SLOT: u8 = 4;
const STORAGE_TYPE: u8 = 2;
const OFF_LEN: usize = 43;
const OFF_RECORDS: usize = 45;
const RECORD_LEN: usize = 33;
const STATUS_LIVE: u8 = 1;
const CLOCK_LEN: usize = 40;
const OFF_CLOCK_TIME: usize = 32;

/// The decoded `Entry` word of one feed.
#[derive(Debug, PartialEq)]
struct Entry {
    price: u128,
    timestamp: u64,
    cached_at: u64,
    status: u8,
}

/// The rome-evm storage account holding `_entries[feed]` of `book`, and the record index in it.
fn entry_location(program_id: &Pubkey, chain_id: u64, book: &H160, feed: [u8; 4]) -> (Pubkey, u8) {
    // A bytes4 key is right-padded; the slot is keccak256(key ++ uint256(ENTRIES_SLOT)).
    let mut preimage = [0u8; 64];
    preimage[..4].copy_from_slice(&feed);
    preimage[63] = ENTRIES_SLOT;
    let slot = U256::from_big_endian(&keccak256(preimage));
    let (index, sub_ix) = Pda::storage_index(&slot);
    let pda = Pda::new_(program_id, chain_id);
    let (balance, _) = pda.balance_key(book);
    (pda.storage_key(&balance, index).0, sub_ix)
}

fn word_u128(w: &[u8]) -> u128 {
    w.iter().fold(0, |acc, b| (acc << 8) | u128::from(*b))
}

/// Decodes the `Entry` of record `sub_ix`. A missing account or record was never written.
fn decode_entry(program_id: &Pubkey, sub_ix: u8, acct: &Option<Account>) -> Result<Entry, String> {
    let acct = acct
        .as_ref()
        .ok_or("storage account not found (never written)")?;
    if acct.owner != *program_id {
        return Err(format!(
            "storage account is owned by {}, not by the Rome program {}",
            acct.owner, program_id
        ));
    }
    let d = &acct.data;
    if d.len() < OFF_RECORDS {
        return Err(format!("storage account is too short ({} bytes)", d.len()));
    }
    if d[0] != STORAGE_TYPE {
        return Err(format!(
            "account type is {}, expected {}",
            d[0], STORAGE_TYPE
        ));
    }
    let len = usize::from(u16::from_le_bytes([d[OFF_LEN], d[OFF_LEN + 1]]));
    if d.len() < OFF_RECORDS + len * RECORD_LEN {
        return Err(format!(
            "storage account is too short for its {} records ({} bytes)",
            len,
            d.len()
        ));
    }
    let record = (0..len)
        .map(|i| &d[OFF_RECORDS + i * RECORD_LEN..][..RECORD_LEN])
        .find(|r| r[0] == sub_ix)
        .ok_or("entry never written (no record in its storage account)")?;
    let w = &record[1..];
    Ok(Entry {
        price: word_u128(&w[22..32]),
        timestamp: word_u128(&w[16..22]) as u64,
        cached_at: word_u128(&w[8..16]) as u64,
        status: w[7],
    })
}

fn clock_seconds(acct: &Option<Account>) -> Result<i64, String> {
    let a = acct.as_ref().ok_or("clock sysvar not found")?;
    if a.owner != solana_sdk_ids::sysvar::id() || a.data.len() < CLOCK_LEN {
        return Err("clock sysvar account is not a clock".to_string());
    }
    let t = i64::from_le_bytes(
        a.data[OFF_CLOCK_TIME..CLOCK_LEN]
            .try_into()
            .expect("8 bytes"),
    );
    if t <= 0 {
        return Err(format!("clock reads {}", t));
    }
    Ok(t)
}

/// The feed's price when it is live and no older than `max_age_s` at `now`.
fn live_price(e: &Entry, now: i64, max_age_s: u64) -> Result<u128, String> {
    if e.status != STATUS_LIVE {
        return Err(format!("status is {}, not live", e.status));
    }
    if e.price == 0 {
        return Err("price is zero".to_string());
    }
    let ts = i64::try_from(e.timestamp).map_err(|_| "timestamp out of range".to_string())?;
    if ts > now {
        return Err(format!("timestamp {} is after the clock {}", ts, now));
    }
    let age = (now - ts) as u64;
    if age > max_age_s {
        return Err(format!(
            "price is {} s old, above the limit {} s",
            age, max_age_s
        ));
    }
    Ok(e.price)
}

fn parse_hex<const N: usize>(what: &str, s: &str) -> Result<[u8; N], String> {
    let t = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = hex::decode(t).map_err(|e| format!("{} {:?} is not hex: {}", what, s, e))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} {:?} is not {} bytes", what, s, N))
}

/// The parsed address and feed ids of a config, refusing what cannot be a book or a feed.
fn parse_ids(c: &AtlasBookConfig) -> Result<(H160, [u8; 4], [u8; 4]), String> {
    let book = H160::from(parse_hex::<20>("book_address", &c.book_address)?);
    let base = parse_hex::<4>("base_feed", &c.base_feed)?;
    let quote = parse_hex::<4>("quote_feed", &c.quote_feed)?;
    if base == [0; 4] || quote == [0; 4] {
        return Err("a feed id is zero".to_string());
    }
    if base == quote {
        return Err(format!("base_feed and quote_feed are both {}", c.base_feed));
    }
    Ok((book, base, quote))
}

/// Refuses settings that would silently switch a guard off or invert it.
pub(crate) fn validate_config(c: &AtlasBookConfig) -> Result<(), String> {
    parse_ids(c)?;
    if c.max_age_s == 0 {
        return Err("max_age_s must be above zero".to_string());
    }
    for (name, v) in [("min_price", c.min_price), ("max_price", c.max_price)] {
        if let Some(v) = v {
            if !(v.is_finite() && v > 0.0) {
                return Err(format!("{} must be finite and positive, got {}", name, v));
            }
        }
    }
    if let (Some(min), Some(max)) = (c.min_price, c.max_price) {
        if min >= max {
            return Err(format!("min_price {} is not below max_price {}", min, max));
        }
    }
    Ok(())
}

#[derive(Clone)]
struct Params {
    program_id: Pubkey,
    /// Storage accounts of [base, quote].
    keys: [Pubkey; 2],
    ixs: [u8; 2],
    labels: [String; 2],
    max_age_s: u64,
    min_price: Option<f64>,
    max_price: Option<f64>,
}

impl Params {
    fn new(program_id: &Pubkey, chain_id: u64, c: &AtlasBookConfig) -> Result<Self, String> {
        validate_config(c)?;
        let (book, base, quote) = parse_ids(c)?;
        let (base_key, base_ix) = entry_location(program_id, chain_id, &book, base);
        let (quote_key, quote_ix) = entry_location(program_id, chain_id, &book, quote);
        Ok(Self {
            program_id: *program_id,
            keys: [base_key, quote_key],
            ixs: [base_ix, quote_ix],
            labels: [
                format!("base feed 0x{}", hex::encode(base)),
                format!("quote feed 0x{}", hex::encode(quote)),
            ],
            max_age_s: c.max_age_s,
            min_price: c.min_price,
            max_price: c.max_price,
        })
    }

    /// The accounts one poll reads.
    fn poll_keys(&self) -> [Pubkey; 3] {
        [self.keys[0], self.keys[1], sysvar::clock::id()]
    }
}

/// Every check that refuses a read, then gas tokens per SOL: 6 decimals HalfUp, clamped,
/// and refused when the gas price would refuse it. `accts` is [base, quote, clock].
fn read_rate(p: &Params, accts: &[Option<Account>]) -> Result<f64, String> {
    let [base, quote, clock] = accts else {
        return Err(format!("expected 3 accounts, got {}", accts.len()));
    };
    let now = clock_seconds(clock)?;
    let mut prices = [0u128; 2];
    for (i, acct) in [base, quote].into_iter().enumerate() {
        prices[i] = decode_entry(&p.program_id, p.ixs[i], acct)
            .and_then(|e| live_price(&e, now, p.max_age_s))
            .map_err(|e| format!("{}: {}", p.labels[i], e))?;
    }
    let dec = |v: u128| BigDecimal::from_str(&v.to_string()).map_err(|e| e.to_string());
    let price = (dec(prices[0])? / dec(prices[1])?)
        .with_scale_round(6, RoundingMode::HalfUp)
        .to_f64()
        .ok_or_else(|| "Unable to estimate gas token price".to_string())?;
    let price = clamp_price(price, p.min_price, p.max_price);
    if !spl_rate_usable(price) {
        return Err(format!("price {} is not usable", price));
    }
    Ok(price)
}

struct AtlasReader {
    fetcher: Arc<dyn AccountFetcher>,
    params: Params,
    label: String,
}

#[async_trait]
impl Reader for AtlasReader {
    async fn read(&self) -> ProgramResult<f64> {
        let accts = self
            .fetcher
            .get_accounts(&self.params.poll_keys())
            .await
            .map_err(|e| Custom(format!("Failed to read {}: {}", self.label, e)))?;
        read_rate(&self.params, &accts)
            .map_err(|e| Custom(format!("{} refused: {}", self.label, e)))
    }
}

pub struct AtlasBookPriceManager {
    source: ChainSource,
}

impl AtlasBookPriceManager {
    /// `fallback` serves the rate while the book cannot be read; with a fallback, a failed
    /// first read starts on the fallback.
    pub async fn new(
        solana_client: AsyncAtomicRpcClient,
        program_id: &Pubkey,
        chain_id: u64,
        config: &AtlasBookConfig,
        fallback: Option<Fallback>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Self> {
        Self::with_fetcher(
            Arc::new(RpcFetcher(solana_client)),
            program_id,
            chain_id,
            config,
            fallback,
            cancellation_token,
        )
        .await
    }

    pub(crate) async fn with_fetcher(
        fetcher: Arc<dyn AccountFetcher>,
        program_id: &Pubkey,
        chain_id: u64,
        config: &AtlasBookConfig,
        fallback: Option<Fallback>,
        cancellation_token: CancellationToken,
    ) -> ProgramResult<Self> {
        let params = Params::new(program_id, chain_id, config).map_err(Custom)?;
        let label = format!("Atlas book {}", config.book_address);
        let reader = Arc::new(AtlasReader {
            fetcher,
            params,
            label: label.clone(),
        });
        let source = ChainSource::start(label, reader, fallback, cancellation_token).await?;
        Ok(Self { source })
    }
}

#[async_trait]
impl PriceManager for AtlasBookPriceManager {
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
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Recorded on Hadrian (chain 200010) with the book's own `entryOf` figures.
    const PROGRAM: &str = "RPTWwELXAY4KC9ZPHhaxp7Sq1hHtU3HNEgLbSegCcWf";
    const CHAIN: u64 = 200010;
    const BOOK: &str = "0xfc20cff825b76d97eeb5c3b2f5b0a1a34e6381b1";
    const BOOK_BALANCE_PDA: &str = "CAW8JZvDZuvZjSPhhoxWpebbU3BcRLnfmAM5QkBCaETp";
    const SOL_FEED: [u8; 4] = [0, 0, 0x02, 0x7b];
    const USDC_FEED: [u8; 4] = [0, 0, 0x02, 0x8a];
    const SOL_PDA: &str = "5kSeuTMrNTZhVNYbSKZ6Fk6392FxULx3tbxWBzaREYyB";
    const USDC_PDA: &str = "HBYKzY8Pj3mPNpUEvRbvsm8JtgA8Z1cjJ7F6d44pVWss";
    const SOL_DATA: &str = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAkQAAAAAAAAABAAAAAGsGDecAAGsGDeEAA8U+AV5klpG3";
    const USDC_DATA: &str = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEApAAAAAAAAAABAAAAAGsGDecAAGsGDeEAAA3gJphyjt0J";
    const CLOCK_DATA: &str = "ZS9ZHwAAAACaVwVrAAAAAMEEAAAAAAAAwgQAAAAAAAA3DgZrAAAAAA==";
    const SOL_PRICE: u128 = 69_553_031_200_082_661_815;
    const USDC_PRICE: u128 = 999_841_553_475_099_913;
    const TS: u64 = 1_795_558_881;
    const CACHED_AT: u64 = 1_795_558_887;
    const CLOCK: i64 = 1_795_558_967;
    const E18: u128 = 1_000_000_000_000_000_000;

    fn program() -> Pubkey {
        PROGRAM.parse().unwrap()
    }
    fn book() -> H160 {
        BOOK.parse().unwrap()
    }
    fn acct(owner: Pubkey, data: Vec<u8>) -> Option<Account> {
        Some(Account {
            lamports: 1_046_480,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        })
    }
    fn recorded(b64: &str) -> Option<Account> {
        acct(program(), STANDARD.decode(b64).unwrap())
    }
    fn recorded_clock() -> Option<Account> {
        acct(
            solana_sdk_ids::sysvar::id(),
            STANDARD.decode(CLOCK_DATA).unwrap(),
        )
    }
    fn clock_acct(unix: i64) -> Option<Account> {
        let mut data = vec![0u8; CLOCK_LEN];
        data[OFF_CLOCK_TIME..].copy_from_slice(&unix.to_le_bytes());
        acct(solana_sdk_ids::sysvar::id(), data)
    }

    /// The packed `Entry` word, big-endian.
    fn word(price: u128, ts: u64, cached_at: u64, status: u8) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[7] = status;
        w[8..16].copy_from_slice(&cached_at.to_be_bytes());
        w[16..22].copy_from_slice(&ts.to_be_bytes()[2..]);
        w[22..32].copy_from_slice(&price.to_be_bytes()[6..]);
        w
    }
    /// A storage account holding the given records, in the given order.
    fn storage(records: &[(u8, [u8; 32])]) -> Option<Account> {
        let mut data = vec![STORAGE_TYPE, 0];
        data.extend_from_slice(&[0u8; 41]);
        data.extend_from_slice(&(records.len() as u16).to_le_bytes());
        for (ix, w) in records {
            data.push(*ix);
            data.extend_from_slice(w);
        }
        acct(program(), data)
    }
    fn live(ix: u8, price: u128, ts: u64) -> Option<Account> {
        storage(&[(ix, word(price, ts, CACHED_AT, 1))])
    }

    fn params(max_age_s: u64) -> Params {
        let cfg = config(max_age_s);
        Params::new(&program(), CHAIN, &cfg).unwrap()
    }
    fn config(max_age_s: u64) -> AtlasBookConfig {
        AtlasBookConfig {
            book_address: BOOK.to_string(),
            base_feed: "0x0000027b".to_string(),
            quote_feed: "0x0000028a".to_string(),
            max_age_s,
            min_price: None,
            max_price: None,
            fallback: None,
        }
    }
    fn recorded_accts() -> Vec<Option<Account>> {
        vec![recorded(SOL_DATA), recorded(USDC_DATA), recorded_clock()]
    }

    #[test]
    fn storage_accounts_derive_to_the_recorded_pdas() {
        let (sol, sol_ix) = entry_location(&program(), CHAIN, &book(), SOL_FEED);
        let (usdc, usdc_ix) = entry_location(&program(), CHAIN, &book(), USDC_FEED);
        assert_eq!(sol.to_string(), SOL_PDA);
        assert_eq!(usdc.to_string(), USDC_PDA);
        assert_eq!((sol_ix, usdc_ix), (145, 164));
        let program = program();
        let pda = Pda::new_(&program, CHAIN);
        assert_eq!(pda.balance_key(&book()).0.to_string(), BOOK_BALANCE_PDA);
    }

    #[test]
    fn the_recorded_entries_decode_to_the_books_own_figures() {
        let sol = decode_entry(&program(), 145, &recorded(SOL_DATA)).unwrap();
        assert_eq!(
            sol,
            Entry {
                price: SOL_PRICE,
                timestamp: TS,
                cached_at: CACHED_AT,
                status: 1
            }
        );
        let usdc = decode_entry(&program(), 164, &recorded(USDC_DATA)).unwrap();
        assert_eq!(
            usdc,
            Entry {
                price: USDC_PRICE,
                timestamp: TS,
                cached_at: CACHED_AT,
                status: 1
            }
        );
        // The test encoder writes the same word the chain stored.
        let rec = STANDARD.decode(SOL_DATA).unwrap();
        assert_eq!(&rec[46..78], &word(SOL_PRICE, TS, CACHED_AT, 1));
    }

    #[test]
    fn the_recorded_clock_reads_as_the_fixture_time() {
        assert_eq!(clock_seconds(&recorded_clock()).unwrap(), CLOCK);
    }

    #[test]
    fn the_recorded_book_gives_usdc_per_sol() {
        let rate = read_rate(&params(300), &recorded_accts()).unwrap();
        assert_eq!(rate, 69.564053);
    }

    #[test]
    fn records_are_found_wherever_they_sit() {
        let other = (7u8, [9u8; 32]);
        let a = storage(&[other, (145, word(SOL_PRICE, TS, CACHED_AT, 1))]);
        assert_eq!(decode_entry(&program(), 145, &a).unwrap().price, SOL_PRICE);
        let a = storage(&[(145, word(SOL_PRICE, TS, CACHED_AT, 1)), other]);
        assert_eq!(decode_entry(&program(), 145, &a).unwrap().price, SOL_PRICE);
    }

    #[test]
    fn a_storage_account_that_is_not_the_programs_is_refused() {
        let mut a = recorded(SOL_DATA);
        a.as_mut().unwrap().owner = Pubkey::new_unique();
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("owned by"));
        assert!(decode_entry(&program(), 145, &None)
            .unwrap_err()
            .contains("not found"));
        let mut a = recorded(SOL_DATA);
        a.as_mut().unwrap().data[0] = 1;
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("type"));
        // Fewer bytes than the record count claims.
        let mut a = recorded(SOL_DATA);
        a.as_mut().unwrap().data.truncate(60);
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("short"));
        let mut a = recorded(SOL_DATA);
        a.as_mut().unwrap().data.truncate(40);
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("short"));
    }

    #[test]
    fn a_feed_never_written_is_refused() {
        // The account exists (another mapping key shares it) but holds no record for the feed.
        let a = storage(&[(7, word(SOL_PRICE, TS, CACHED_AT, 1))]);
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("never written"));
        let a = storage(&[]);
        assert!(decode_entry(&program(), 145, &a)
            .unwrap_err()
            .contains("never written"));
    }

    fn refusal(base: Option<Account>, quote: Option<Account>, clock: Option<Account>) -> String {
        read_rate(&params(300), &[base, quote, clock]).unwrap_err()
    }
    fn sol_live() -> Option<Account> {
        live(145, SOL_PRICE, TS)
    }
    fn usdc_live() -> Option<Account> {
        live(164, USDC_PRICE, TS)
    }

    #[test]
    fn a_feed_that_is_not_live_is_refused() {
        for status in [0u8, 2, 3] {
            let a = storage(&[(145, word(SOL_PRICE, TS, CACHED_AT, status))]);
            let e = refusal(a, usdc_live(), clock_acct(CLOCK));
            assert!(e.contains("status"), "{}", e);
            assert!(e.contains("0x0000027b"), "{}", e);
            let a = storage(&[(164, word(USDC_PRICE, TS, CACHED_AT, status))]);
            let e = refusal(sol_live(), a, clock_acct(CLOCK));
            assert!(e.contains("status") && e.contains("0x0000028a"), "{}", e);
        }
    }

    #[test]
    fn a_zero_price_is_refused() {
        let a = live(145, 0, TS);
        assert!(refusal(a, usdc_live(), clock_acct(CLOCK)).contains("price"));
        let a = live(164, 0, TS);
        assert!(refusal(sol_live(), a, clock_acct(CLOCK)).contains("price"));
    }

    #[test]
    fn a_timestamp_after_the_clock_is_refused() {
        let clock = TS as i64 - 1;
        let e = refusal(sol_live(), usdc_live(), clock_acct(clock));
        assert!(e.contains("after the clock"), "{}", e);
        // equal to the clock is fine
        assert!(read_rate(
            &params(300),
            &[sol_live(), usdc_live(), clock_acct(TS as i64)]
        )
        .is_ok());
    }

    #[test]
    fn the_age_limit_is_inclusive() {
        let at = |age: i64| clock_acct(TS as i64 + age);
        let p = params(300);
        let accts = |c| [sol_live(), usdc_live(), c];
        assert!(read_rate(&p, &accts(at(300))).is_ok());
        let e = read_rate(&p, &accts(at(301))).unwrap_err();
        assert!(e.contains("old"), "{}", e);
    }

    #[test]
    fn each_feed_is_judged_by_its_own_age() {
        let fresh = TS + 200;
        let clock = clock_acct(TS as i64 + 301);
        // SOL is 301 s old, USDC 101 s: refused, and it names the stale one.
        let e = read_rate(
            &params(300),
            &[sol_live(), live(164, USDC_PRICE, fresh), clock.clone()],
        )
        .unwrap_err();
        assert!(e.contains("0x0000027b") && e.contains("old"), "{}", e);
        let e = read_rate(
            &params(300),
            &[live(145, SOL_PRICE, fresh), usdc_live(), clock],
        )
        .unwrap_err();
        assert!(e.contains("0x0000028a") && e.contains("old"), "{}", e);
    }

    #[test]
    fn a_missing_or_wrong_clock_is_refused() {
        assert!(refusal(sol_live(), usdc_live(), None).contains("clock"));
        let mut c = clock_acct(CLOCK);
        c.as_mut().unwrap().owner = Pubkey::new_unique();
        assert!(refusal(sol_live(), usdc_live(), c).contains("clock"));
        let mut c = clock_acct(CLOCK);
        c.as_mut().unwrap().data.truncate(39);
        assert!(refusal(sol_live(), usdc_live(), c).contains("clock"));
        assert!(refusal(sol_live(), usdc_live(), clock_acct(-5)).contains("clock"));
        assert!(read_rate(&params(300), &[sol_live(), usdc_live()]).is_err());
    }

    #[test]
    fn the_quote_can_be_any_gas_token() {
        // SOL at $100, a gas token at $2 -> 50 tokens per SOL; at $0.5 -> 200.
        let rate = |quote: u128| {
            read_rate(
                &params(300),
                &[
                    live(145, 100 * E18, TS),
                    live(164, quote, TS),
                    clock_acct(CLOCK),
                ],
            )
            .unwrap()
        };
        assert_eq!(rate(2 * E18), 50.0);
        assert_eq!(rate(E18 / 2), 200.0);
    }

    #[test]
    fn the_rate_is_rounded_to_six_decimals_and_clamped() {
        let accts = |sol| [live(145, sol, TS), usdc_live(), clock_acct(CLOCK)];
        // 70 / 0.999841553475099913 = 70.011093...
        assert_eq!(
            read_rate(&params(300), &accts(70 * E18)).unwrap(),
            70.011093
        );
        let mut p = params(300);
        p.min_price = Some(80.0);
        assert_eq!(read_rate(&p, &accts(70 * E18)).unwrap(), 80.0);
        p.min_price = None;
        p.max_price = Some(60.0);
        assert_eq!(read_rate(&p, &accts(70 * E18)).unwrap(), 60.0);
    }

    #[test]
    fn a_rate_the_gas_price_would_refuse_is_no_price() {
        // 1e-18 SOL per USDC rounds to zero at 6 decimals.
        let tiny = [live(145, 1, TS), usdc_live(), clock_acct(CLOCK)];
        assert!(read_rate(&params(300), &tiny)
            .unwrap_err()
            .contains("not usable"));
        // a quote of 1e-18 USD against $100 gives 1e20 per SOL
        let huge = [
            live(145, 100 * E18, TS),
            live(164, 1, TS),
            clock_acct(CLOCK),
        ];
        assert!(read_rate(&params(300), &huge)
            .unwrap_err()
            .contains("not usable"));
    }

    #[test]
    fn settings_that_would_switch_a_guard_off_are_refused() {
        assert!(validate_config(&config(300)).is_ok());
        let mut c = config(300);
        c.min_price = Some(1.0);
        c.max_price = Some(2.0);
        assert!(validate_config(&c).is_ok());
        type Edit = Box<dyn Fn(&mut AtlasBookConfig)>;
        let bad: Vec<(&str, Edit)> = vec![
            ("age 0", Box::new(|c| c.max_age_s = 0)),
            (
                "short address",
                Box::new(|c| c.book_address = "0x12".into()),
            ),
            ("not hex", Box::new(|c| c.book_address = "0xzz".repeat(10))),
            ("empty address", Box::new(|c| c.book_address = "".into())),
            ("bad base", Box::new(|c| c.base_feed = "0x27b".into())),
            ("bad quote", Box::new(|c| c.quote_feed = "not-hex".into())),
            (
                "long quote",
                Box::new(|c| c.quote_feed = "0x0000028a00".into()),
            ),
            ("zero base", Box::new(|c| c.base_feed = "0x00000000".into())),
            (
                "zero quote",
                Box::new(|c| c.quote_feed = "0x00000000".into()),
            ),
            (
                "same feeds",
                Box::new(|c| c.quote_feed = c.base_feed.clone()),
            ),
            (
                "same feeds case",
                Box::new(|c| c.quote_feed = "0x0000027B".into()),
            ),
            (
                "min = max",
                Box::new(|c| {
                    c.min_price = Some(5.0);
                    c.max_price = Some(5.0)
                }),
            ),
            (
                "min > max",
                Box::new(|c| {
                    c.min_price = Some(9.0);
                    c.max_price = Some(5.0)
                }),
            ),
            ("nan", Box::new(|c| c.min_price = Some(f64::NAN))),
            ("negative", Box::new(|c| c.max_price = Some(-1.0))),
            ("zero min", Box::new(|c| c.min_price = Some(0.0))),
            ("inf", Box::new(|c| c.max_price = Some(f64::INFINITY))),
        ];
        for (name, f) in bad {
            let mut c = config(300);
            f(&mut c);
            assert!(validate_config(&c).is_err(), "{}", name);
        }
    }

    #[test]
    fn feed_ids_and_the_address_parse_with_or_without_the_prefix() {
        let mut c = config(300);
        c.base_feed = "0000027B".into();
        c.book_address = BOOK.trim_start_matches("0x").to_string();
        let p = Params::new(&program(), CHAIN, &c).unwrap();
        assert_eq!(p.keys[0].to_string(), SOL_PDA);
    }

    use crate::price_manager::FixedPriceManager;
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        time::Duration,
    };

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The fetcher the manager reads through: accounts by key, every call's key count kept.
    struct MockFetcher {
        accounts: Mutex<HashMap<Pubkey, Account>>,
        calls: Mutex<Vec<usize>>,
        down: AtomicBool,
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
        fetcher: Arc<MockFetcher>,
        token: CancellationToken,
        sol_key: Pubkey,
    }

    fn setup() -> Setup {
        let p = params(300);
        let mut accounts = HashMap::new();
        accounts.insert(p.keys[0], recorded(SOL_DATA).unwrap());
        accounts.insert(p.keys[1], recorded(USDC_DATA).unwrap());
        accounts.insert(sysvar::clock::id(), clock_acct(CLOCK).unwrap());
        Setup {
            fetcher: Arc::new(MockFetcher {
                accounts: Mutex::new(accounts),
                calls: Mutex::new(vec![]),
                down: AtomicBool::new(false),
            }),
            token: CancellationToken::new(),
            sol_key: p.keys[0],
        }
    }

    impl Setup {
        async fn manager(&self, fallback: bool) -> ProgramResult<AtlasBookPriceManager> {
            let fb = fallback.then(|| {
                Fallback::started(
                    "fixed",
                    Arc::new(FixedPriceManager::new(99.0, self.token.clone())),
                )
            });
            AtlasBookPriceManager::with_fetcher(
                self.fetcher.clone(),
                &program(),
                CHAIN,
                &config(300),
                fb,
                self.token.clone(),
            )
            .await
        }
        /// Writes SOL's entry with the given status.
        fn set_sol_status(&self, status: u8) {
            let a = storage(&[(145, word(SOL_PRICE, TS, CACHED_AT, status))]).unwrap();
            self.fetcher
                .accounts
                .lock()
                .unwrap()
                .insert(self.sol_key, a);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_poll_is_one_call_for_both_feeds_and_the_clock() {
        let s = setup();
        let m = s.manager(false).await.unwrap();
        assert_eq!(m.rate().await.unwrap(), 69.564053);
        let h = m.execute();
        tokio::time::sleep(secs(40)).await; // polls at t=0, 15, 30
        assert_eq!(*s.fetcher.calls.lock().unwrap(), vec![3, 3, 3, 3]);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_book_that_is_not_live_falls_back_after_the_interval_and_hands_back() {
        let s = setup();
        let m = s.manager(true).await.unwrap();
        let h = m.execute();
        s.set_sol_status(0);
        tokio::time::sleep(secs(10)).await;
        assert_eq!(m.rate().await.unwrap(), 69.564053); // 10 s old: kept
        tokio::time::sleep(secs(7)).await; // t=17: past one interval, reads refused
        assert_eq!(m.rate().await.unwrap(), 99.0);
        s.set_sol_status(1);
        tokio::time::sleep(secs(2)).await; // the 1 s retry reads the live entry
        assert_eq!(m.rate().await.unwrap(), 69.564053);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_first_read_is_the_error_or_starts_on_the_fallback() {
        let s = setup();
        s.set_sol_status(2);
        assert!(s.manager(false).await.is_err());
        let m = s.manager(true).await.unwrap();
        assert_eq!(m.rate().await.unwrap(), 99.0);
        let h = m.execute();
        s.set_sol_status(1);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), 69.564053);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_node_is_a_failed_read_too() {
        let s = setup();
        let m = s.manager(true).await.unwrap();
        let h = m.execute();
        s.fetcher.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(secs(20)).await;
        assert_eq!(m.rate().await.unwrap(), 99.0);
        s.fetcher.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(secs(2)).await;
        assert_eq!(m.rate().await.unwrap(), 69.564053);
        s.token.cancel();
        h.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_bad_setting_stops_the_manager_from_starting() {
        let s = setup();
        let mut c = config(0);
        c.max_age_s = 0;
        let r = AtlasBookPriceManager::with_fetcher(
            s.fetcher.clone(),
            &program(),
            CHAIN,
            &c,
            None,
            s.token.clone(),
        )
        .await;
        assert!(r.is_err());
        assert!(s.fetcher.calls.lock().unwrap().is_empty());
    }
}
