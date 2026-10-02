//! EVM `maxPriorityFeePerGas` → Jito tip helper.
//!
//! Pure math + clamp. Maps an EVM-side priority-fee-per-gas signal into a
//! Jito tip in lamports, scaled by the chain-token-per-SOL price ratio and
//! clamped to operator-configured bounds.
//!
//! Lives in `rome-sdk` (NOT `rome-jito-bundler`) so the bundler crate stays
//! pure-Solana with no `ethers`/EVM types in its dependency graph.
//!
//! The math derivation and operator-economics rationale are documented on
//! [`evm_priority_fee_to_jito_tip`] below.

use ethers::types::U256;

/// Operator-configured clamp for the Jito tip in lamports.
///
/// `min_lamports` is a floor (so the bundle is still appealing to leaders
/// even on near-zero priority fees); `max_lamports` is a ceiling that
/// prevents a malicious user from setting `maxPriorityFeePerGas = U256::MAX`
/// and draining the operator's SOL float.
#[derive(Clone, Debug)]
pub struct TipClamp {
    pub min_lamports: u64,
    pub max_lamports: u64,
}

/// Convert an EVM-side priority-fee-per-gas signal into a Jito tip in lamports.
///
/// Math:
/// ```text
///   priority_budget_in_chain_token_wei = max_priority_fee_per_gas * gas_limit
///   priority_budget_in_chain_token     = priority_budget_in_chain_token_wei / 1e18
///   priority_budget_in_sol             = priority_budget_in_chain_token / chain_token_per_sol
///   priority_budget_in_lamports        = priority_budget_in_sol * 1e9
///   tip                                 = clamp(priority_budget_in_lamports, clamp.min, clamp.max)
/// ```
///
/// `chain_token_per_sol` is the price ratio sourced from the chain's price
/// manager (PythPriceManager / MeteoraPriceManager). If the chain's gas
/// token IS SOL, `chain_token_per_sol = 1.0`.
///
/// Saturation behavior:
/// - `max_priority_fee_per_gas * gas_limit` uses `U256::saturating_mul`.
/// - When the wei product exceeds 2^128 (i.e. would lose precision casting
///   to `u128`), the f64 amount saturates to `f64::INFINITY`, which then
///   propagates through the divide and multiply into `u64::MAX`, which is
///   clamped to `clamp.max_lamports`.
/// - Non-finite or out-of-range f64s are pinned to `u64::MAX` before clamp.
pub fn evm_priority_fee_to_jito_tip(
    max_priority_fee_per_gas: U256,
    gas_limit: u64,
    chain_token_per_sol: f64,
    clamp: &TipClamp,
) -> u64 {
    let priority_budget_wei = max_priority_fee_per_gas.saturating_mul(U256::from(gas_limit));
    // U256 → f64 via saturating cast at 2^128 (avoid lossy at the low end).
    let chain_token_amount: f64 = if priority_budget_wei.bits() > 128 {
        f64::INFINITY
    } else {
        priority_budget_wei.as_u128() as f64 / 1e18
    };
    let sol_amount = chain_token_amount / chain_token_per_sol;
    let lamports_f = sol_amount * 1e9;
    let lamports = if !lamports_f.is_finite() || lamports_f >= u64::MAX as f64 {
        u64::MAX
    } else {
        lamports_f as u64
    };
    lamports.clamp(clamp.min_lamports, clamp.max_lamports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethers::types::U256;

    fn clamp() -> TipClamp {
        TipClamp { min_lamports: 1_000, max_lamports: 10_000_000 }
    }

    #[test]
    fn tiny_priority_fee_clamps_to_min() {
        // 100 wei/gas × 21_000 gas × 1.0 token/SOL = 2_100_000 wei
        // = 2.1e-15 SOL = 2.1e-6 lamports → clamped to 1_000
        let lamports = evm_priority_fee_to_jito_tip(U256::from(100u64), 21_000, 1.0, &clamp());
        assert_eq!(lamports, 1_000);
    }

    #[test]
    fn moderate_priority_fee_lands_in_range() {
        // 1 gwei/gas × 100_000 gas × 1.0 token/SOL = 1e14 wei
        // = 1e-4 SOL = 100_000 lamports
        let lamports = evm_priority_fee_to_jito_tip(U256::exp10(9), 100_000, 1.0, &clamp());
        assert!((90_000..=110_000).contains(&lamports), "got {}", lamports);
    }

    #[test]
    fn huge_priority_fee_clamps_to_max() {
        // U256::MAX × 1_400_000 gas → trillions of lamports → clamped
        let lamports = evm_priority_fee_to_jito_tip(U256::MAX, 1_400_000, 1.0, &clamp());
        assert_eq!(lamports, 10_000_000);
    }

    #[test]
    fn non_sol_chain_token_halves_lamports() {
        // 1 gwei × 100_000 gas × 0.5 token/SOL → 200_000 lamports
        // (chain token worth half a SOL ⇒ each chain-token-wei buys 2× the
        // lamports it would at parity)
        let lamports = evm_priority_fee_to_jito_tip(U256::exp10(9), 100_000, 0.5, &clamp());
        assert!((180_000..=220_000).contains(&lamports), "got {}", lamports);
    }
}
