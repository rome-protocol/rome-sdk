//! Solana priority-fee (compute-unit price) source for Rome.
//!
//! `getRecentPrioritizationFees` returns raw per-slot `prioritizationFee` samples
//! over a recent window (no percentile is computed by the RPC). Rome targets a
//! **percentile band** of those samples rather than the max: the p90 by default,
//! with p50/p90 exposed as the configurable lever. Targeting a percentile (not the
//! tail) keeps Rome out of the MEV / hot-spot priority-auction: we bid enough to
//! land under normal contention without chasing the extreme top-of-block tail.


/// Value at `pct` (0..=100) of `samples`, nearest-rank method. Returns 0 for an
/// empty slice. Does not mutate the caller's slice.
pub fn percentile(samples: &[u64], pct: u8) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let pct = pct.min(100) as usize;
    // nearest-rank: rank = ceil(pct/100 * n), 1-based; index = rank-1, clamped.
    let rank = (pct * sorted.len()).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// cu_price (µlamports/CU) source config.
///
/// `cu_price` is the **Solana CU-price market**: a percentile *distribution* over
/// the cluster's recent prioritization fees. Three points matter:
/// - **bid** = `cu_price_percentile` (default p90) — what a tx bids by default
///   (land under normal contention without chasing the tail).
/// - **floor** = `floor_percentile` (default p50) — the *hard lower bound*: a tx
///   must never bid below the cluster's median, which protects the operator on the
///   iterative make-whole path (per-leg charge can't undershoot the market median).
/// - **cap** = `max_cap_microlamports` (default 0 = uncapped, today's behavior) —
///   an absolute upper clamp (circuit-breaker) so a cluster spike or a user tip
///   can't drain the operator. `cap_percentile` (default p95) is surfaced in
///   `eth_feeHistory` for visibility but is NOT the enforced cap unless an operator
///   wires it; the enforced cap is `max_cap_microlamports`.
///
/// `min_floor_microlamports` is the **fallback for an unobservable market** — an
/// empty window / RPC-down case where no samples exist — NOT a `.max()` clamp on an
/// observed window. When the cluster genuinely reports 0 contention, the observed 0
/// passes (EVM-equivalent: no contention ⇒ no priority).
///
/// It is **not** derived from the EVM `maxPriorityFeePerGas` (a different
/// unit/market — gas-token wei/gas). The priority is computed in lamports
/// (`cu_price × CU / 1e6`) and converted to the chain's gas token at settlement via
/// the per-chain `gas_price`, so it is correct for whatever gas token a chain uses.
#[derive(Debug, Clone, Copy)]
pub struct PriorityFeeConfig {
    /// Percentile of the recent prioritization-fee window used as the default cu_price
    /// bid (default 90).
    pub cu_price_percentile: u8,
    /// Percentile used as the **hard lower bound** a tx may bid (default 50 = p50).
    /// A user-supplied tip is clamped up to this; protects the operator's iterative
    /// make-whole (the per-leg charge can't fall under the cluster median).
    pub floor_percentile: u8,
    /// Percentile surfaced as the "top of band" in `eth_feeHistory` (default 95 = p95).
    /// Informational; the *enforced* cap is `max_cap_microlamports`.
    pub cap_percentile: u8,
    /// Absolute upper clamp on cu_price (µlamports/CU). `0` ⇒ uncapped (today's
    /// behavior). When `> 0`, the bid, the floor, and any user-tip lift are all
    /// clamped to this — a circuit-breaker against a cluster spike or an abusive tip.
    pub max_cap_microlamports: u64,
    /// Fallback cu_price (µlamports/CU) for an **unobservable** market (empty window /
    /// RPC down) — never 0 (a zero bid defeats the feature). NOT a clamp on an
    /// observed window.
    pub min_floor_microlamports: u64,
}

impl Default for PriorityFeeConfig {
    fn default() -> Self {
        Self {
            cu_price_percentile: 90,
            floor_percentile: 50,
            cap_percentile: 95,
            max_cap_microlamports: 0,
            min_floor_microlamports: 1,
        }
    }
}

impl PriorityFeeConfig {
    /// Apply the absolute cap when one is configured (`max_cap_microlamports > 0`).
    /// `0` ⇒ uncapped (returns `v` unchanged — today's behavior).
    pub fn cap(&self, v: u64) -> u64 {
        if self.max_cap_microlamports == 0 {
            v
        } else {
            v.min(self.max_cap_microlamports)
        }
    }

    /// The default **bid** cu_price (µlamports/CU) for a sample window: the bid
    /// percentile (p90), capped. An empty window / RPC-down case has no observable
    /// market ⇒ fall back to `min_floor_microlamports` (never 0). An observed window
    /// — including a genuine 0 (no contention) — governs as-is (then capped).
    pub fn cu_price(&self, samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return self.cap(self.min_floor_microlamports);
        }
        self.cap(percentile(samples, self.cu_price_percentile))
    }

    /// The **hard floor** cu_price (µlamports/CU): the floor percentile (p50) of the
    /// window, capped. Empty window ⇒ the unobservable-market fallback (so the floor
    /// never collapses to 0 when the RPC is down). This is the lower bound a tx must
    /// bid; it is `≤ cu_price()` for the same window (p50 ≤ p90).
    pub fn cu_price_floor(&self, samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return self.cap(self.min_floor_microlamports);
        }
        self.cap(percentile(samples, self.floor_percentile))
    }

    /// The **top-of-band** cu_price (µlamports/CU) surfaced for visibility (e.g.
    /// `eth_feeHistory`): the cap percentile (p95) of the window, capped. Empty
    /// window ⇒ the unobservable-market fallback. Informational — the enforced clamp
    /// is [`Self::cap`] / `max_cap_microlamports`.
    pub fn cu_price_top(&self, samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return self.cap(self.min_floor_microlamports);
        }
        self.cap(percentile(samples, self.cap_percentile))
    }

}

/// Convert an EVM `maxPriorityFeePerGas` tip into the Solana cu_price unit
/// (µlamports/CU) — the unit bridge between the two markets, kept in ONE place.
///
/// The two are different markets in different units: the tip is **gas-token wei per
/// gas**, cu_price is **µlamports per CU**. On Rome the gas unit is the lamport, and
/// the chain's `gas_price` (wei/lamport) is the only conversion factor needed:
///
/// 1. The tx's total priority in wei the user is willing to pay = `tip × gas_used`.
/// 2. wei → lamports via `gas_price`: `priority_lamports = tip × gas_used / gas_price`.
/// 3. lamports → µlamports/CU over the tx's CU: `× 1e6 / cu`.
///
/// So `cu_price = tip × gas_used × 1e6 / (gas_price × cu)`. Saturating throughout; a
/// `0` `gas_price` or `cu` (nothing to price against) yields `0` (no lift — the
/// market bid stands). This is the inverse of [`priority_charge_lamports`]'s
/// `cu_price × cu / 1e6` lamports, re-expressed through `gas_price` so it is correct
/// for whatever gas token the chain uses. It intentionally does NOT conflate the two
/// units (guards the `cu_price_is_not_the_evm_priority_fee` regression).
pub fn cu_price_from_tip(
    tip_wei_per_gas: u128,
    gas_price_wei_per_lamport: u128,
    gas_used: u64,
    cu: u64,
) -> u64 {
    if gas_price_wei_per_lamport == 0 || cu == 0 {
        return 0;
    }
    // Implements the documented general formula above:
    //   cu_price = tip × gas_used × 1e6 / (gas_price × cu)
    // so `priority_charge_lamports(cu_price, cu, 1)` recovers exactly `tip × gas_used
    // / gas_price` — the EIP-1559 amount. Two cautions:
    //  1. `gas_used` here is the PRE-priority base (`emulation.gas`, measured at
    //     cu_price=0); the final GAS_VALUE = base + this priority. The total is never
    //     fed back in — measure base → derive cu_price → add priority. No circularity.
    //  2. `gas_used` is NOT the Solana `cu`: the gas floor decouples them (a swap is
    //     ~10_000 gas vs ~1.28M cu, 128× apart), so `cu` is only the vehicle here and
    //     cancels — priority tracks gas, not cu. The prior form folded `gas_used == cu`
    //     and over-charged light txs by `cu/gas_used`. Worked example: docs/PRIORITY_FEE.md.
    // Compute in u128 (numerator ≤ ~1e25 for realistic inputs), then saturate to u64.
    let numer = tip_wei_per_gas
        .saturating_mul(gas_used as u128)
        .saturating_mul(1_000_000);
    let denom = gas_price_wei_per_lamport.saturating_mul(cu as u128);
    u64::try_from(numer / denom).unwrap_or(u64::MAX)
}

/// Convert a cu_price (µlamports/CU) into an EVM `maxPriorityFeePerGas` suggestion
/// (gas-token wei/gas) for surfacing on `eth_maxPriorityFeePerGas` / `eth_feeHistory`.
///
/// The exact inverse of [`cu_price_from_tip`] (with `gas_used == cu` cancelling):
/// `tip_wei_per_gas = cu_price × gas_price / 1e6`. `cu_price` is µlamports/CU; ÷1e6
/// gives lamports/CU; × `gas_price` (wei/lamport) gives wei/gas. A wallet that reads
/// this gets a sane non-zero suggested tip in its own unit. Saturating; `0` cu_price
/// (priority off) ⇒ `0` (no suggestion).
pub fn tip_from_cu_price(cu_price: u64, gas_price_wei_per_lamport: u128) -> u128 {
    (cu_price as u128)
        .saturating_mul(gas_price_wei_per_lamport)
        / 1_000_000
}

/// Lamports of Solana priority for `legs` legs each PINNING `per_leg_cu` CU as
/// their compute-unit limit, at `cu_price` µlamports/CU.
///
/// This is the SINGLE place the µlamports/CU → lamports conversion (÷ 1e6) lives.
/// Both the submit-side charge (folded into the `pay_fee == 2` header at tx build)
/// and the estimate reservation derive their lamports through this one function —
/// so the charge can never out-unit the reservation. `per_leg_cu` is the pinned
/// `SetComputeUnitLimit`, NOT the consumed CU: Solana meters the priority fee on
/// each landed tx's requested limit (un-refunded, success or failure), so
/// `legs × ⌈cu_price × limit / 1e6⌉` is what the operator actually pays — Agave
/// rounds each landed tx's fee UP to the next lamport — and therefore what the
/// user is charged (the operator never eats the limit-vs-consumed gap, nor the
/// rounding dust). `cu_price` is microlamports/CU because that is the unit
/// Solana's `SetComputeUnitPrice` takes. `legs` is clamped to ≥1 (an atomic tx is
/// one leg). Saturating throughout.
pub fn priority_charge_lamports(cu_price: u64, per_leg_cu: u64, legs: u64) -> u64 {
    // Per-leg CEILING, exactly like Solana: Agave bills each landed tx
    // ⌈price × limit / 1e6⌉ lamports (solana-compute-budget
    // compute_budget_limits.rs::get_prioritization_fee — the `+ 1e6 − 1` before
    // the divide). Charging the same way per leg keeps the invariant "the user
    // never pays less than the operator paid" exact: flooring the whole product
    // under-billed by up to 1 lamport per landed leg on any non-divisible
    // price × limit. u128 internally — price × limit alone can graze u64::MAX.
    let per_leg_micro = (cu_price as u128).saturating_mul(per_leg_cu as u128);
    let per_leg_lamports = per_leg_micro.div_ceil(1_000_000);
    u64::try_from(per_leg_lamports.saturating_mul(legs.max(1) as u128)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ROUNDING PARITY WITH SOLANA: Agave bills each landed tx
    /// `(price × limit + 1e6 − 1) / 1e6` lamports (compute_budget_limits.rs
    /// get_prioritization_fee — a per-tx CEILING). The charge must be
    /// `legs × ⌈per-leg⌉`, or the user underpays the operator by up to 1 lamport
    /// per leg. Floor-across-the-product was that bug.
    #[test]
    fn charge_rounds_up_per_leg_exactly_like_solana() {
        // Agave's formula, replicated VERBATIM for the assertion — deliberately
        // not div_ceil, so this test stays independent of how the production
        // code rounds.
        #[allow(clippy::manual_div_ceil)]
        let agave_per_tx =
            |price: u64, limit: u64| ((price as u128 * limit as u128) + 999_999) / 1_000_000;

        // Non-divisible per-leg product: 3 µlam × 333_333 CU = 999_999 µlam →
        // Agave bills 1 lamport per leg; 7 legs → operator pays 7.
        assert_eq!(agave_per_tx(3, 333_333), 1);
        assert_eq!(priority_charge_lamports(3, 333_333, 7), 7);
        // The floored-product figure (6_999_993 µlam → 6 lamports) under-billed by 1.
        assert_eq!((3u128 * 333_333 * 7 / 1_000_000) as u64, 6);

        // A grid of odd values: charge == legs × Agave per-tx fee, exactly.
        for price in [1u64, 7, 999, 50_001, 1_234_567] {
            for limit in [1u64, 199_999, 333_333, 1_310_001, 1_399_999] {
                for legs in [1u64, 2, 19] {
                    assert_eq!(
                        priority_charge_lamports(price, limit, legs),
                        agave_per_tx(price, limit) as u64 * legs,
                        "parity broken at price={price} limit={limit} legs={legs}"
                    );
                }
            }
        }

        // Exact divisions are unchanged by the ceiling.
        assert_eq!(priority_charge_lamports(50_000, 1_310_000, 1), 65_500);
    }

    #[test]
    fn charge_converts_microlamports_to_lamports() {
        // 50_000 µlam/CU × 1.31M CU (one swap leg) / 1e6 = 65_500 lamports — a
        // sane priority, NOT 1e6× that. Guards the missing-÷1e6 regression
        // (the bug that made the submit-side charge over-bill by 1e6 → revert).
        assert_eq!(priority_charge_lamports(50_000, 1_310_000, 1), 65_500);
        // atomic = 1 leg; legs clamped to ≥1
        assert_eq!(
            priority_charge_lamports(50_000, 1_310_000, 0),
            priority_charge_lamports(50_000, 1_310_000, 1)
        );
        // scales linearly in legs
        assert_eq!(
            priority_charge_lamports(50_000, 1_310_000, 4),
            priority_charge_lamports(50_000, 1_310_000, 1) * 4
        );
    }

    #[test]
    fn charge_bills_pinned_limit_times_legs_operator_parity() {
        // Realistic iterative swap: 4 legs with DIFFERENT consumed CU; one heavy
        // peak leg. The submit path pins ONE limit on every leg (heaviest + 50k
        // headroom), and Solana meters the priority fee on that pinned limit —
        // un-refunded — so the operator's spend is `cu_price × limit × legs / 1e6`.
        let cu_price = 50_000u64; // µlam/CU (the OZ floor)
        let per_leg_consumed = [180_000u64, 220_000, 150_000, 1_300_000];
        let consumed_sum: u64 = per_leg_consumed.iter().sum(); // 1_850_000
        let pinned_limit = per_leg_consumed.iter().max().unwrap() + 50_000; // 1_350_000
        let legs = per_leg_consumed.len() as u64;

        // CORRECT: cu_price × pinned_limit × legs / 1e6 — the operator's actual
        // Solana spend, billed to the user (operator parity).
        let correct = priority_charge_lamports(cu_price, pinned_limit, legs);
        assert_eq!(correct, 50_000u64 * 1_350_000 * 4 / 1_000_000); // 270_000 lamports

        // WRONG-1 (Σ consumed): under-recovers — Solana does NOT refund the
        // limit-vs-consumed gap, so billing consumed CU makes the operator eat it
        // (~2.9× on this profile: 270_000 paid vs 92_500 charged).
        let consumed_based = priority_charge_lamports(cu_price, consumed_sum, 1);
        assert_eq!(consumed_based, 92_500);
        assert!(consumed_based < correct, "consumed-sum billing under-recovers the operator");

        // WRONG-2 (the bug that drained the payer): no /1e6 → 1e6× too big = ~92 SOL.
        let no_div = cu_price.saturating_mul(consumed_sum); // 92_500_000_000 = 92.5 SOL
        assert_eq!(no_div, consumed_based * 1_000_000);
        assert!(no_div > 90_000_000_000, "no-/1e6 is the 6-SOL-class drain bug");

        // Sanity: the correct charge is sub-millilamport-SOL, never SOL-scale.
        assert!(correct < 1_000_000, "correct priority charge must be << 1 SOL");
    }

    #[test]
    fn percentile_nearest_rank() {
        let s: Vec<u64> = (1..=10).collect(); // 1..10
        assert_eq!(percentile(&s, 50), 5);
        assert_eq!(percentile(&s, 90), 9);
        assert_eq!(percentile(&s, 100), 10);
        assert_eq!(percentile(&s, 0), 1); // rank 0 -> clamped to first
    }

    #[test]
    fn percentile_empty_is_zero() {
        assert_eq!(percentile(&[], 90), 0);
    }

    #[test]
    fn percentile_is_order_independent() {
        let a = [9u64, 1, 5, 3, 7];
        let b = [1u64, 3, 5, 7, 9];
        assert_eq!(percentile(&a, 90), percentile(&b, 90));
    }

    #[test]
    fn cu_price_is_market_percentile() {
        let cfg = PriorityFeeConfig::default(); // p90 bid, uncapped, min_floor 1
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(cfg.cu_price(&s), 90); // p90 of 1..100
    }

    #[test]
    fn cu_price_falls_back_only_when_window_unobservable() {
        // min_floor is the EMPTY-window / RPC-down fallback, NOT a clamp on an
        // observed window (operator-locked v2: don't charge priority when the
        // cluster genuinely reports none).
        let cfg = PriorityFeeConfig { min_floor_microlamports: 50_000, ..Default::default() };
        assert_eq!(cfg.cu_price(&[]), 50_000); // empty → fallback floor, never 0
        // observed low window GOVERNS (p90 of [1,2,3] = 3) — NOT lifted to 50_000.
        assert_eq!(cfg.cu_price(&[1, 2, 3]), 3);
        // an observed genuine 0 (no contention) passes through.
        assert_eq!(cfg.cu_price(&[0, 0, 0, 0, 0]), 0);
        // a normal window: p90 wins.
        assert_eq!(cfg.cu_price(&[60_000, 70_000, 80_000, 90_000, 100_000]), 100_000);
    }

    #[test]
    fn distribution_p50_p90_p95_on_known_window() {
        // Window 1..=100: p50=50, p90=90, p95=95 (nearest-rank). The three config
        // accessors must read the three distinct percentiles.
        let cfg = PriorityFeeConfig::default(); // floor 50, bid 90, top 95
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(cfg.cu_price_floor(&s), 50, "floor = p50");
        assert_eq!(cfg.cu_price(&s), 90, "bid = p90");
        assert_eq!(cfg.cu_price_top(&s), 95, "top = p95");
        // ordering invariant for any window: floor ≤ bid ≤ top.
        assert!(cfg.cu_price_floor(&s) <= cfg.cu_price(&s));
        assert!(cfg.cu_price(&s) <= cfg.cu_price_top(&s));
    }

    #[test]
    fn cap_clamps_bid_floor_and_top_when_set() {
        // max_cap 80 clamps every percentile point of a high window down to 80.
        let cfg = PriorityFeeConfig { max_cap_microlamports: 80, ..Default::default() };
        let s: Vec<u64> = (1..=100).collect(); // p50=50, p90=90, p95=95
        assert_eq!(cfg.cap(1000), 80, "cap clamps an arbitrary value");
        assert_eq!(cfg.cu_price_floor(&s), 50, "p50 < cap → unaffected");
        assert_eq!(cfg.cu_price(&s), 80, "p90 > cap → clamped to cap");
        assert_eq!(cfg.cu_price_top(&s), 80, "p95 > cap → clamped to cap");
    }

    #[test]
    fn cap_zero_is_uncapped_today_behavior() {
        let cfg = PriorityFeeConfig::default(); // max_cap 0
        assert_eq!(cfg.max_cap_microlamports, 0);
        assert_eq!(cfg.cap(u64::MAX), u64::MAX, "cap 0 ⇒ uncapped, identity");
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(cfg.cu_price(&s), 90, "uncapped bid = raw p90");
    }

    #[test]
    fn tip_to_cu_price_roundtrip_is_unit_correct() {
        // gas_price = 1e9 wei/lamport (1 gwei per gas). A user tip of 2 gwei/gas:
        //   cu_price = tip × 1e6 / gas_price = 2e9 × 1e6 / 1e9 = 2_000_000 µlam/CU.
        let gas_price = 1_000_000_000u128; // wei/lamport
        let tip = 2_000_000_000u128; // 2 gwei/gas
        // Round-trip with tip_from_cu_price holds exactly when gas_used == cu (the
        // market-suggestion case); pass them equal here.
        let cu_price = cu_price_from_tip(tip, gas_price, 1_310_000, 1_310_000);
        assert_eq!(cu_price, 2_000_000);
        // inverse: cu_price → suggested tip = cu_price × gas_price / 1e6 = tip.
        assert_eq!(tip_from_cu_price(cu_price, gas_price), tip);
        // degenerate inputs (nothing to price against) ⇒ no lift / no suggestion.
        assert_eq!(cu_price_from_tip(tip, 0, 1_310_000, 1_310_000), 0);
        assert_eq!(cu_price_from_tip(tip, gas_price, 1_310_000, 0), 0);
        assert_eq!(tip_from_cu_price(0, gas_price), 0);
    }

    #[test]
    fn tip_conversion_does_not_conflate_units() {
        // A sane µlam/CU cu_price (Solana market, ≤ a few thousand) converts to a
        // gwei-scale wei/gas tip — and a gwei-scale tip converts back to a µlam/CU
        // cu_price in the Solana range. The two markets stay in their own units;
        // never is a gwei figure used directly as a µlam/CU cu_price (the κ bug).
        let gas_price = 1_000_000_000u128; // 1 gwei/lamport
        let market_cu_price = 1_000u64; // µlam/CU (Solana market band)
        // tip = cu_price × gas_price / 1e6 = 1000 × 1e9 / 1e6 = 1e6 wei/gas.
        let suggested_tip = tip_from_cu_price(market_cu_price, gas_price); // wei/gas
        assert_eq!(suggested_tip, 1_000_000); // 1e6 wei/gas — EVM unit, not µlam/CU
        // round the tip back: returns to the µlam/CU market band, not a 1e9+ figure.
        let back = cu_price_from_tip(suggested_tip, gas_price, 1_310_000, 1_310_000);
        assert_eq!(back, market_cu_price);
        assert!(back < 1_000_000, "cu_price stays in the Solana µlam/CU range");
    }

    #[test]
    fn cu_price_is_not_the_evm_priority_fee() {
        // Regression guard for the κ unit-bug: cu_price comes from the Solana
        // prioritization-fee MARKET (samples), NOT from a gwei-scale EVM
        // maxPriorityFeePerGas. A realistic Solana sample window stays in the
        // µlam/CU range (here ≤ 100), never the 1e9 (gwei) range that the old
        // `maxPriorityFeePerGas / κ` path produced.
        let cfg = PriorityFeeConfig::default();
        let market: Vec<u64> = (1..=100).collect();
        assert!(cfg.cu_price(&market) < 1_000, "cu_price must track the Solana market, not gwei");
    }

    #[test]
    fn user_tip_charged_per_gas_used_not_per_cu() {
        // maxPriorityFeePerGas is per EVM gas ⇒ total priority owed = tip × gas_used.
        // On Rome gas_used (GAS_VALUE) is floored and is NOT the Solana CU (a swap is
        // gas_used 10_000 vs cu ~1.28M, 128× apart). cu_price_from_tip must make
        // priority_charge_lamports(cu_price, cu, 1) == tip × gas_used / gas_price —
        // regardless of the cu/gas_used gap. (Guards the gas_used==cu over-charge.)
        let (tip, gas_price, gas_used, cu) = (2_000u128, 1_000u128, 5_000u64, 1_000_000u64);
        let intended = (tip * gas_used as u128 / gas_price) as u64; // 10_000 lamports
        let cu_price = cu_price_from_tip(tip, gas_price, gas_used, cu);
        assert_eq!(priority_charge_lamports(cu_price, cu, 1), intended);
        // degenerate inputs ⇒ 0 (no lift)
        assert_eq!(cu_price_from_tip(tip, 0, gas_used, cu), 0);
        assert_eq!(cu_price_from_tip(tip, gas_price, gas_used, 0), 0);
        // gas_used == cu collapses to the old market-suggestion form tip×1e6/gas_price.
        assert_eq!(cu_price_from_tip(tip, gas_price, cu, cu), (tip * 1_000_000 / gas_price) as u64);
    }

}
