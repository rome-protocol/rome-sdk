mod remus;
mod rhea;
mod romulus;
mod tx_tuple;

use rome_evm_client::error::RomeEvmError;
pub use {remus::*, rhea::*, romulus::*, tx_tuple::*};

/// Rome Tx
pub type RomeTx<'a> = Box<dyn rome_solana::batch::AdvanceTx<'static, Error = RomeEvmError>>;
