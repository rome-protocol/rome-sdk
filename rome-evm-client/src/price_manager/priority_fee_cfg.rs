#[derive(Debug, Clone, Copy)]
pub struct PriFeeCfg {
    pub cu_price_percentile: u8,
    pub max_microlamports: u64,
    pub min_microlamports: u64,
}

impl Default for PriFeeCfg {
    fn default() -> Self {
        Self {
            cu_price_percentile: 90,
            max_microlamports: 0,
            min_microlamports: 1,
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

