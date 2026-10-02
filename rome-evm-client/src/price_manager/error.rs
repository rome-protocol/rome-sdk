use {solana_client::rpc_request::Address as Pubkey, thiserror::Error};

#[derive(Debug, Error)]
pub enum PriceError {
    #[error("Feed account not found: {0}")]
    FeedAccountNotFound(Pubkey),

    #[error("FeedId not found: {0}")]
    FeedIdNotFound(String),

    #[error("Too many FeedId: {0}")]
    TooManyFeedId(String),

    #[error("unexpected error: {0}")]
    UnexpectedError(String),

    #[error("spl_token/SOL rate not found")]
    SplTokenToSolRateNotFound,

    #[error("unknown spl-mint owner: {0} {1}")]
    UnknownSplMintOwner(Pubkey, Pubkey),
}
