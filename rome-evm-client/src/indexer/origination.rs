/// Whether an indexed EVM transaction entered via the EVM gate (ECDSA-signed,
/// recovered sender — e.g. MetaMask) or the Solana gate (a `DoTxUnsigned`,
/// synthetic sender). Stored on the parsed-tx record and persisted to the DB
/// as a string column; `as_str` / `from_str` are the canonical DB/wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Origination {
    #[default]
    Ecdsa,
    SolanaUnsigned,
}

impl Origination {
    pub fn as_str(&self) -> &'static str {
        match self {
            Origination::Ecdsa => "ecdsa",
            Origination::SolanaUnsigned => "solana_unsigned",
        }
    }

    // Inherent, infallible codec for the trusted DB column (unknown -> default
    // Ecdsa). We deliberately do NOT implement `std::str::FromStr` here.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s {
            "solana_unsigned" => Origination::SolanaUnsigned,
            _ => Origination::Ecdsa,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        assert_eq!(Origination::SolanaUnsigned.as_str(), "solana_unsigned");
        assert_eq!(Origination::Ecdsa.as_str(), "ecdsa");

        assert_eq!(
            Origination::from_str("solana_unsigned"),
            Origination::SolanaUnsigned
        );
        assert_eq!(Origination::from_str("ecdsa"), Origination::Ecdsa);
        assert_eq!(Origination::from_str("anything_else"), Origination::Ecdsa);

        assert_eq!(Origination::default(), Origination::Ecdsa);
    }
}
