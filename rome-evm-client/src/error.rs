use {
    crate::price_manager::error::PriceError,
    ethers::types::{
        transaction::{eip2718::TypedTransactionError, request::RequestError},
        SignatureError, U256,
    },
    pyth_hermes_client::Error as PythError,
    rlp::DecoderError,
    rome_evm::error::RomeProgramError,
    rome_solana::failover::{no_answer_from_node, no_answer_text},
    solana_client::client_error::ClientError,
    solana_sdk::{
        clock::Slot, instruction::InstructionError, program_error::ProgramError, pubkey::Pubkey,
        signature::Signature, signer::SignerError,
    },
    std::sync::PoisonError,
    thiserror::Error,
};

pub type ProgramResult<T> = std::result::Result<T, RomeEvmError>;

#[derive(Debug, Error)]
pub enum RomeEvmError {
    #[error("rpc client error {0:?}")]
    RpcClientError(ClientError),

    #[error("RomeEvmError: {0}")]
    RomeProgramError(RomeProgramError),

    #[error("RequestError error: {0}")]
    RequestError(#[from] RequestError),

    #[error("mutex lock error: {0}")]
    MutexLockError(String),

    #[error("base64 error: {0}")]
    Base64DecodeError(#[from] base64::DecodeError),

    #[error("log parser error: {0}")]
    LogParserError(String),

    #[error("Internal error")]
    InternalError,

    #[error("Emulation reverted: {0}, data: {1:?})")]
    EmulationRevert(String, String),

    #[error("Emulation error: {0:?}")]
    EmulationError(String),

    #[error("There are no unlocked holders left")]
    NoFreeHolders,

    #[error("Too many accounts: {0}, maximum allowed is 63")]
    TooManyAccounts(usize),

    #[error("bincode error {0:?}")]
    BincodeError(bincode::Error),

    #[error("custom error: {0}")]
    Custom(String),

    /// A send that failed because the Solana node gave no answer. It prints like
    /// [`RomeEvmError::Custom`], so the message is the same for a caller that does
    /// not tell them apart.
    #[error("custom error: {0}")]
    SolanaTransport(String),

    /// The error of work during which an account read got no answer from the node:
    /// a precompile turns such a read into a revert. It prints like the error it holds.
    #[error("{0}")]
    ReadUnanswered(Box<RomeEvmError>),

    #[error("Transaction must include chainId")]
    NoChainId,

    #[error("Unsupported chain Id: {0}")]
    UnsupportedChainId(u64),

    #[error("Tokio send error")]
    TokioSendError,

    #[error("Tokio Join error: {0}")]
    JoinError(tokio::task::JoinError),

    #[error("Diesel error: {0}")]
    DieselError(diesel::result::Error),

    #[error("Connection pool error: {0}")]
    ConnectionPoolError(r2d2::Error),

    #[error("RLP Decoder error: {0}")]
    TxDecodeError(DecoderError),

    #[error("SignatureError: {0}")]
    SignatureError(SignatureError),

    #[error("serde_json Error: {0}")]
    SerdeJsonError(serde_json::Error),

    #[error("Ethers provider error: {0}")]
    EthersProviderError(ethers::providers::ProviderError),

    #[error("Error converting slot: {0}")]
    InvalidSlot(std::num::TryFromIntError),

    #[error("SignerError: {0}")]
    SignerError(#[from] SignerError),

    #[error("InstructionError: {0}")]
    InstructionError(#[from] InstructionError),

    #[error("Error to compose SVM-composite transaction: {0}")]
    SvmCompositeTxError(String),

    #[error("TypedTransactionError: {0}")]
    TypedTransactionError(#[from] TypedTransactionError),

    #[error("Gas_price is less than the minimum value: {0} < {1}")]
    InvalidGasPrice(U256, U256),

    #[error("SPL mint account not found: {0}")]
    SplMintAccountNotFound(Pubkey),

    #[error("An solana program error: {0}")]
    ProgramError(ProgramError),

    #[error("Invalid SOL/SPL-token rate: {0}, {1}")]
    InvalidSplTokenRate(Pubkey, f64),

    #[error("Price feed error: {0}")]
    PriceFeed(PriceError),

    #[error("chain_id is not registered: {0}")]
    RollupNotRegistered(u64),

    #[error("Gap in solana blocks history. Slot {0} is referencing to non-existing parent {1}")]
    BlocksGap(Slot, Slot),

    #[error("Transaction {0} has empty log_messages")]
    EmptyLogMessages(Signature),

    #[error("Pyth hermes client error: {0}")]
    PythError(#[from] PythError),

    #[error("Unknown chain_id {0}, expected {1}")]
    UnknownChainId(u64, u64),

    #[error("Calculation overflow")]
    CalculationOverflow,

    #[error("Too many CU for atomic transaction are needed: {0}")]
    TooManyComputeUnitsInAtomicTx(u32),

    #[error("Heap exhausted: {0}")]
    HeapExhausted(u32),

    #[error("SBF account list mismatch: {0}")]
    SbfAccountListMismatch(Pubkey),

    #[error("Incorrect request")]
    InvalidRequest,
}

impl RomeEvmError {
    /// The Solana node could not be reached or gave no usable answer (see
    /// [`no_answer_from_node`]), whichever variant carries the failure.
    pub fn is_no_answer_from_node(&self) -> bool {
        match self {
            Self::RpcClientError(e) => no_answer_from_node(e),
            Self::RomeProgramError(RomeProgramError::RpcClientError(e)) => no_answer_from_node(e),
            Self::SolanaTransport(_) | Self::ReadUnanswered(_) => true,
            Self::EmulationError(text) | Self::Custom(text) => no_answer_text(text),
            // A panic on the blocking pool: its message holds the read error.
            Self::JoinError(e) => no_answer_text(&e.to_string()),
            _ => false,
        }
    }

    /// `self`, marked when an account read of the work that failed got no answer
    /// (`unanswered`, see `ReadWatch`) and the error does not say so itself.
    pub fn after_reads(self, unanswered: bool) -> Self {
        if unanswered && !self.is_no_answer_from_node() {
            Self::ReadUnanswered(Box::new(self))
        } else {
            self
        }
    }
}

impl From<ClientError> for RomeEvmError {
    fn from(e: ClientError) -> RomeEvmError {
        // Every `?` on a Solana RPC call lands here, and the error is logged and
        // returned to the JSON-RPC caller: drop provider URLs (API keys ride in the
        // path/query) but keep the kind, so classifiers still work.
        RomeEvmError::RpcClientError(rome_solana::redact::sanitize_client_error(e))
    }
}

impl From<RomeProgramError> for RomeEvmError {
    fn from(e: RomeProgramError) -> RomeEvmError {
        // Same scrub for the `ClientError` the program crate carries.
        let e = match e {
            RomeProgramError::RpcClientError(ce) => {
                RomeProgramError::RpcClientError(rome_solana::redact::sanitize_client_error(ce))
            }
            other => other,
        };
        RomeEvmError::RomeProgramError(e)
    }
}

impl From<mollusk::error::MolluskError> for RomeEvmError {
    fn from(e: mollusk::error::MolluskError) -> RomeEvmError {
        // Through `From<RomeProgramError>` so the ClientError scrub applies.
        RomeProgramError::from(e).into()
    }
}

impl From<bincode::Error> for RomeEvmError {
    fn from(e: bincode::Error) -> RomeEvmError {
        RomeEvmError::BincodeError(e)
    }
}

impl<T> From<PoisonError<T>> for RomeEvmError {
    fn from(err: PoisonError<T>) -> RomeEvmError {
        RomeEvmError::MutexLockError(err.to_string())
    }
}

impl From<tokio::task::JoinError> for RomeEvmError {
    fn from(e: tokio::task::JoinError) -> RomeEvmError {
        RomeEvmError::JoinError(e)
    }
}

impl From<diesel::result::Error> for RomeEvmError {
    fn from(e: diesel::result::Error) -> RomeEvmError {
        RomeEvmError::DieselError(e)
    }
}

impl From<r2d2::Error> for RomeEvmError {
    fn from(e: r2d2::Error) -> RomeEvmError {
        RomeEvmError::ConnectionPoolError(e)
    }
}

impl From<DecoderError> for RomeEvmError {
    fn from(e: DecoderError) -> RomeEvmError {
        RomeEvmError::TxDecodeError(e)
    }
}

impl From<SignatureError> for RomeEvmError {
    fn from(e: SignatureError) -> RomeEvmError {
        RomeEvmError::SignatureError(e)
    }
}

impl From<serde_json::Error> for RomeEvmError {
    fn from(e: serde_json::Error) -> RomeEvmError {
        RomeEvmError::SerdeJsonError(e)
    }
}

impl From<ethers::providers::ProviderError> for RomeEvmError {
    fn from(e: ethers::providers::ProviderError) -> RomeEvmError {
        RomeEvmError::EthersProviderError(e)
    }
}

impl From<ProgramError> for RomeEvmError {
    fn from(e: ProgramError) -> Self {
        RomeEvmError::ProgramError(e)
    }
}

impl From<PriceError> for RomeEvmError {
    fn from(e: PriceError) -> Self {
        RomeEvmError::PriceFeed(e)
    }
}

impl From<crate::emulator_backend::EmulatorBackendError> for RomeEvmError {
    fn from(e: crate::emulator_backend::EmulatorBackendError) -> Self {
        use crate::emulator_backend::EmulatorBackendError;

        match e {
            #[cfg(feature = "emulator-inproc")]
            // `.into()` goes through `From<RomeProgramError>` (URL scrub).
            EmulatorBackendError::Rome(inner) => inner.into(),
            EmulatorBackendError::ReadUnanswered(inner) => {
                RomeEvmError::from(*inner).after_reads(true)
            }
            #[cfg(any(feature = "emulator-inproc", feature = "emulator-rpc"))]
            EmulatorBackendError::Revert(mes, hex) => RomeEvmError::EmulationRevert(mes, hex),
            other => RomeEvmError::EmulationError(rome_solana::redact::redact_urls_in(
                &other.to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;
    use solana_client::client_error::ClientErrorKind;

    fn client_error(kind: ClientErrorKind) -> ClientError {
        ClientError::from(kind)
    }

    /// A node that gave no answer is told apart in every variant that carries it;
    /// reverts, emulation errors and program errors are not.
    #[test]
    fn no_answer_from_node_is_found_in_every_carrier() {
        let io = || {
            client_error(ClientErrorKind::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            )))
        };
        assert!(RomeEvmError::from(io()).is_no_answer_from_node());
        assert!(RomeEvmError::from(RomeProgramError::RpcClientError(io())).is_no_answer_from_node());
        assert!(RomeEvmError::SolanaTransport("x".into()).is_no_answer_from_node());
        let panic_text = format!(
            "task 1 panicked with message \"error to get balance: {:?}\"",
            RomeProgramError::RpcClientError(io())
        );
        assert!(RomeEvmError::EmulationError(panic_text.clone()).is_no_answer_from_node());
        assert!(RomeEvmError::Custom(panic_text).is_no_answer_from_node());

        let answered = client_error(ClientErrorKind::Custom("preflight".into()));
        assert!(!RomeEvmError::from(answered).is_no_answer_from_node());
        for e in [
            RomeEvmError::EmulationRevert("RpcClientError(".into(), "0x".into()),
            RomeEvmError::EmulationError("StepLimitReached".into()),
            RomeEvmError::Custom("confirm abc: InstructionError(0, Custom(1))".into()),
            RomeEvmError::RomeProgramError(RomeProgramError::InsufficientLamports(
                Default::default(),
                1,
            )),
        ] {
            assert!(!e.is_no_answer_from_node(), "{e:?}");
        }
        assert_eq!(
            RomeEvmError::SolanaTransport("m".into()).to_string(),
            RomeEvmError::Custom("m".into()).to_string(),
        );
    }

    fn leaky() -> ClientError {
        ClientError::from(ClientErrorKind::Custom(
            "boom for url (https://x.quiknode.pro/FAKE-KEY1/)".into(),
        ))
    }

    /// `?` on a Solana RPC call must not carry the provider URL into the error
    /// the proxy logs and returns, and the kind must survive.
    #[test]
    fn from_client_error_drops_provider_url() {
        let e: RomeEvmError = leaky().into();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("FAKE-KEY1"), "got: {text}");
        assert!(matches!(
            e,
            RomeEvmError::RpcClientError(ref ce) if matches!(*ce.kind, ClientErrorKind::Custom(_))
        ));
    }

    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn from_emulator_backend_rome_arm_drops_provider_url() {
        let e: RomeEvmError = crate::emulator_backend::EmulatorBackendError::Rome(
            RomeProgramError::RpcClientError(leaky()),
        )
        .into();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("FAKE-KEY1"), "got: {text}");
        assert!(matches!(
            e,
            RomeEvmError::RomeProgramError(RomeProgramError::RpcClientError(_))
        ));
    }

    #[test]
    fn from_emulator_backend_string_arm_drops_provider_url() {
        let e: RomeEvmError = crate::emulator_backend::EmulatorBackendError::Inproc(
            "fetch failed for url (https://x.quiknode.pro/FAKE-KEY1/)".into(),
        )
        .into();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("FAKE-KEY1"), "got: {text}");
    }

    #[test]
    fn from_program_error_drops_provider_url() {
        let e: RomeEvmError = RomeProgramError::RpcClientError(leaky()).into();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("FAKE-KEY1"), "got: {text}");
        assert!(matches!(
            e,
            RomeEvmError::RomeProgramError(RomeProgramError::RpcClientError(_))
        ));
    }
}
