use {
    crate::AccountStorage,
    crossbeam_channel as cb,
    rome_evm::error::{Result, RomeProgramError::Custom},
    solana_sdk::{account::Account, pubkey::Pubkey},
};

pub enum Cmd {
    GetAccount {
        key: Pubkey,
        rsp: cb::Sender<Result<Option<Account>>>,
    },
    GetMultipleAccounts {
        keys: Vec<Pubkey>,
        rsp: cb::Sender<Result<Vec<Option<Account>>>>,
    },
}

pub struct AccountStorageAsyncAdapter {
    tx: cb::Sender<Cmd>,
}

impl AccountStorageAsyncAdapter {
    pub fn new(tx: cb::Sender<Cmd>) -> Self {
        Self { tx }
    }
}

impl AccountStorage for AccountStorageAsyncAdapter {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        let (rsp_tx, rsp_rx) = cb::bounded(1);
        self.tx
            .send(Cmd::GetAccount {
                key: *pubkey,
                rsp: rsp_tx,
            })
            .map_err(|e| Custom(format!("engine send failed: {e}")))?;
        let r = rsp_rx
            .recv()
            .map_err(|e| Custom(format!("engine recv failed: {e}")))?;
        r.map_err(Into::into)
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        let (rsp_tx, rsp_rx) = cb::bounded(1);
        self.tx
            .send(Cmd::GetMultipleAccounts {
                keys: pubkeys.to_vec(),
                rsp: rsp_tx,
            })
            .map_err(|e| Custom(format!("engine send failed: {e}")))?;
        let r = rsp_rx
            .recv()
            .map_err(|e| Custom(format!("engine recv failed: {e}")))?;
        r.map_err(Into::into)
    }
}
