use {
    crate::price_manager::error::PriceError,
    ethers::types::{
        transaction::{eip2718::TypedTransactionError, request::RequestError},
        SignatureError, U256,
    },
    pyth_hermes_client::Error as PythError,
    rlp::DecoderError,
    rome_evm::error::RomeProgramError,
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

impl From<ClientError> for RomeEvmError {
    fn from(e: ClientError) -> RomeEvmError {
        RomeEvmError::RpcClientError(e)
    }
}

impl From<RomeProgramError> for RomeEvmError {
    fn from(e: RomeProgramError) -> RomeEvmError {
        RomeEvmError::RomeProgramError(e)
    }
}

impl From<mollusk::error::MolluskError> for RomeEvmError {
    fn from(e: mollusk::error::MolluskError) -> RomeEvmError {
        RomeEvmError::RomeProgramError(e.into())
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
            EmulatorBackendError::Rome(inner) => RomeEvmError::RomeProgramError(inner),
            #[cfg(any(feature = "emulator-inproc", feature = "emulator-rpc"))]
            EmulatorBackendError::Revert(mes, hex) => RomeEvmError::EmulationRevert(mes, hex),
            other => RomeEvmError::EmulationError(other.to_string()),
        }
    }
}
