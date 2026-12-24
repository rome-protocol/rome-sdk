/// Prices (`*_microlamports`) are µlamports per compute unit, the unit
/// `getRecentPrioritizationFees` returns. TxV1 carries the charge as a flat
/// lamport total, `ceil(cu_limit x price / 1e6)`.
#[derive(Debug, Clone, Copy)]
pub struct PriFeeCfg {
    pub cu_price_percentile: u8,
    pub max_microlamports: u64,
    pub min_microlamports: u64,
    /// Price each transaction from the accounts it writes (off: the cluster p90 poll only).
    pub per_account: bool,
    /// How long one per-account price is reused, in milliseconds.
    pub account_cache_ms: u64,
    /// Longest wait for the per-account lookup, in milliseconds, before the cluster price is used.
    pub account_timeout_ms: u64,
}

impl Default for PriFeeCfg {
    fn default() -> Self {
        Self {
            cu_price_percentile: 90,
            max_microlamports: 0,
            min_microlamports: 1,
            per_account: false,
            account_cache_ms: 2_000,
            account_timeout_ms: 250,
        }
    }
}

impl PriFeeCfg {
    pub fn cap(&self, v: u64) -> u64 {
        if self.max_microlamports == 0 {
            v
        } else {
            v.min(self.max_microlamports)
        }
    }
    pub fn cu_price(&self, samples: Vec<u64>) -> u64 {
        let zeros = samples.iter().all(|a| *a == 0);
        if samples.is_empty() || zeros {
            return self.cap(self.min_microlamports);
        }
        self.cap(percentile(samples, self.cu_price_percentile))
    }
    /// Per-account bid in µlamports per CU: the percentile of the accounts' samples,
    /// raised to `min_microlamports` (a quiet account bids the floor, never 0) and capped.
    pub fn account_cu_price(&self, samples: Vec<u64>) -> u64 {
        self.cap(percentile(samples, self.cu_price_percentile).max(self.min_microlamports))
    }
}

/// The largest price (µlamports per CU) at or below `price` whose total charge,
/// `legs` x ceil(`cu` x price / 1e6) lamports, fits in `budget_lamports`, but never below
/// `min(floor_microlamports, price)`. It only lowers a bid and never refuses one: when even
/// that lowest price does not fit, it is returned anyway (the floor is the price the send
/// would bid with per-account pricing off, so settlement decides, as it does today).
pub fn clamp_price_to_budget(price: u64, floor_microlamports: u64, cu: u32, legs: u64, budget_lamports: u64) -> u64 {
    if cu == 0 || priority_charge_lamports(price, cu as u64, legs) <= budget_lamports {
        return price;
    }
    let per_leg_lamports = budget_lamports / legs.max(1);
    let fit = (per_leg_lamports as u128 * 1_000_000 / cu as u128).min(price as u128) as u64;
    fit.max(floor_microlamports.min(price))
}

pub fn percentile(mut samples: Vec<u64>, pct: u8) -> u64 {
    if samples.is_empty() {
        return 0;
    }

    samples.sort_unstable();

    let pct = pct.min(100) as usize;
    let rank = (pct * samples.len()).div_ceil(100);
    let idx = rank.saturating_sub(1).min(samples.len() - 1);

    samples[idx]
}

pub fn priority_charge_lamports(cu_price: u64, per_leg_cu: u64, legs: u64) -> u64 {
    let per_leg_micro = (cu_price as u128).saturating_mul(per_leg_cu as u128);
    let per_leg_lamports = per_leg_micro.div_ceil(1_000_000);
    u64::try_from(per_leg_lamports.saturating_mul(legs.max(1) as u128)).unwrap_or(u64::MAX)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(min: u64, max: u64) -> PriFeeCfg {
        PriFeeCfg { min_microlamports: min, max_microlamports: max, ..PriFeeCfg::default() }
    }

    #[test]
    fn per_account_defaults_keep_todays_behaviour() {
        let c = PriFeeCfg::default();
        assert!(!c.per_account);
        assert_eq!((c.account_cache_ms, c.account_timeout_ms), (2_000, 250));
    }

    #[test]
    fn account_price_is_the_p90_of_the_samples() {
        let samples: Vec<u64> = (1..=10).map(|i| i * 100).collect();
        assert_eq!(cfg(1, 0).account_cu_price(samples), 900);
    }

    #[test]
    fn account_price_of_a_mostly_zero_window_is_the_floor() {
        let mut samples = vec![0; 9];
        samples.push(50_000);
        assert_eq!(cfg(7, 0).account_cu_price(samples), 7);
        assert_eq!(cfg(7, 0).account_cu_price(vec![0; 10]), 7);
    }

    #[test]
    fn account_price_is_capped_and_floored() {
        let samples = vec![500_000; 10];
        assert_eq!(cfg(1, 200_000).account_cu_price(samples), 200_000);
        assert_eq!(cfg(1_000, 0).account_cu_price(vec![5; 10]), 1_000);
    }

    #[test]
    fn clamp_keeps_a_price_that_fits() {
        // 100_000 CU at 2_000 µlamports/CU = 200 lamports a leg, 3 legs = 600
        assert_eq!(clamp_price_to_budget(2_000, 1, 100_000, 3, 600), 2_000);
    }

    #[test]
    fn clamp_lowers_to_the_largest_price_that_fits() {
        let (cu, legs, budget) = (133_241_u32, 4_u64, 500_u64);
        let fit = clamp_price_to_budget(50_000, 1, cu, legs, budget);
        assert!(fit < 50_000);
        assert!(priority_charge_lamports(fit, cu as u64, legs) <= budget);
        assert!(priority_charge_lamports(fit + 1, cu as u64, legs) > budget, "one more µlamport/CU would not fit");
    }

    #[test]
    fn clamp_stops_at_the_floor_when_even_that_does_not_fit() {
        // 1_000_000 CU at the floor (3) is 3 lamports a leg, 6 over 2 legs: 5 lamports do not cover it
        assert_eq!(clamp_price_to_budget(50_000, 3, 1_000_000, 2, 5), 3);
        assert_eq!(clamp_price_to_budget(50_000, 3, 1_000_000, 2, 0), 3, "no budget at all");
        assert_eq!(clamp_price_to_budget(50_000, 3, 1_000_000, 2, 6), 3, "the floor just fits");
        assert_eq!(clamp_price_to_budget(50_000, 0, 1_000_000, 2, 0), 0, "a zero floor goes to zero");
    }

    #[test]
    fn clamp_never_raises_a_bid() {
        assert_eq!(clamp_price_to_budget(2, 3, 1_000_000, 2, 100), 2, "fits: kept below the floor");
        assert_eq!(clamp_price_to_budget(2, 3, 1_000_000, 2, 1), 2, "a bid below the floor stays as it is");
    }
}
