//! Compute-unit padding policy for the compute-budget `SetComputeUnitLimit`
//! ix.
//!
//! Two lanes need two different pad shapes:
//! - **Estimate / `eth_call`** (`CuPad::Flat`) — a fixed, measured-independent
//!   pad. Must stay flat so `estimate >= charge` always holds: tightening the
//!   estimate pad to track measured CU would let a tx quoted from the estimate
//!   path under-quote what the SENT path actually requests.
//! - **SENT tx** (`CuPad::Bounded`) — a proportional pad (`pct`%) capped at
//!   `cap` CU. Solana's upcoming requested-CU billing charges for the
//!   requested budget, not just consumed CU, so the SENT path pads bounded
//!   instead of flat to avoid over-requesting (and over-paying) on large txs.
//!
//! # `apply()` convention
//!
//! `apply(measured)` returns the **total** CU to request, i.e. `measured +
//! pad` — never the pad alone. Every call site reads as `cu =
//! pad.apply(consumed)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuPad {
    /// Fixed CU pad, independent of the measured CU value.
    Flat(u32),
    /// Proportional CU pad: `ceil(measured * pct / 100)`, capped at `cap`.
    Bounded { pct: u32, cap: u32 },
}

impl CuPad {
    /// Total CU to request: `measured + pad(measured)`.
    pub fn apply(&self, measured: u32) -> u32 {
        match self {
            CuPad::Flat(flat) => measured.saturating_add(*flat),
            CuPad::Bounded { pct, cap } => {
                let pad = (measured as u64 * *pct as u64)
                    .div_ceil(100)
                    .min(*cap as u64) as u32;
                measured.saturating_add(pad)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The standard SENT-tx policy: 10%, capped at 10,000 CU. Pad component
    // isolated as `apply(m) - m` (review follow-up: the previous
    // standalone `bounded_pad()` helper duplicated this exact formula and was
    // production-unused — deleted in favor of asserting `apply()` directly,
    // no drift between a tested helper and the real `CuPad::apply` path).
    #[test]
    fn bounded_pad_is_ten_percent_capped_at_10k() {
        let pad = CuPad::Bounded { pct: 10, cap: 10_000 };
        assert_eq!(pad.apply(1_000) - 1_000, 100);
        assert_eq!(pad.apply(83_241) - 83_241, 8_325);
        assert_eq!(pad.apply(100_000) - 100_000, 10_000);
        assert_eq!(pad.apply(1_000_000) - 1_000_000, 10_000);
        assert_eq!(pad.apply(1_400_000) - 1_400_000, 10_000);

        assert_eq!(pad.apply(83_241), 91_566);
    }

    #[test]
    fn flat_apply_adds_the_flat_amount_regardless_of_measured() {
        assert_eq!(CuPad::Flat(150_000).apply(83_241), 83_241 + 150_000);
        assert_eq!(CuPad::Flat(150_000).apply(1_000), 1_000 + 150_000);
    }

    // Partial-percent rounding: div_ceil must round UP on any remainder, not
    // truncate — 9/10 = 0.9 -> ceil to 1, not 0.
    #[test]
    fn bounded_pad_rounds_up_on_partial_percent() {
        let pad = CuPad::Bounded { pct: 10, cap: 10_000 };
        assert_eq!(pad.apply(9) - 9, 1);
        assert_eq!(pad.apply(10) - 10, 1);
        assert_eq!(pad.apply(11) - 11, 2);
    }

    // Bounded pad must never overflow/panic near u32::MAX — saturating_add caps
    // the total at u32::MAX rather than wrapping.
    #[test]
    fn bounded_apply_saturates_near_u32_max() {
        let pad = CuPad::Bounded { pct: 10, cap: 10_000 };
        assert_eq!(pad.apply(u32::MAX), u32::MAX);
        assert_eq!(pad.apply(u32::MAX - 1), u32::MAX);
    }

    // Flat pad must likewise saturate rather than wrap on overflow.
    #[test]
    fn flat_apply_saturates_near_u32_max() {
        assert_eq!(CuPad::Flat(150_000).apply(u32::MAX), u32::MAX);
    }

    // Regression: the SENT-tx pad's cap must absorb the ~5-7% gap between
    // the inline-Mollusk estimate and real on-chain CU on heavy deploys.
    // Exercises the actual `atomic::SENT_CU_PAD` constant, not a re-declared
    // literal, so this fails if the cap ever regresses back down.
    #[test]
    fn sent_cu_pad_caps_at_50k() {
        use crate::tx::atomic::SENT_CU_PAD;

        // 10% of 1,000,000 = 100,000 > 50,000 cap -> capped.
        assert_eq!(SENT_CU_PAD.apply(1_000_000), 1_000_000 + 50_000);
        // 10% of 100,000 = 10,000 < 50,000 cap -> uncapped proportional pad.
        assert_eq!(SENT_CU_PAD.apply(100_000), 100_000 + 10_000);
    }
}
