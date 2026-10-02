use {
    crate::AccountStorage,
    rome_evm::{error::Result, },
    solana_sdk::{account::Account, pubkey::Pubkey},
    solana_sdk_ids::system_program,
    std::sync::Arc,
};

const ESTIMATE_AUTH_LAMPORTS: u64 = 1_000_000_000_000;

pub struct EstimateAS {
    inner: Arc<dyn AccountStorage>,
    authority: Pubkey,
}

impl EstimateAS {
    pub fn new(inner: Arc<dyn AccountStorage>, authority: Pubkey) -> Arc<Self> {
        Arc::new(Self { inner, authority })
    }
    fn synthetic(&self) -> Account {
        Account {
            lamports: ESTIMATE_AUTH_LAMPORTS,
            data: vec![],
            owner: system_program::ID,
            executable: false,
            rent_epoch: 0,
        }
    }
}

impl AccountStorage for EstimateAS {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        if pubkey == &self.authority {
            return Ok(Some(self.synthetic()));
        }
        self.inner.get_account(pubkey)
    }
    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        let mut out = self.inner.get_multiple_accounts(pubkeys)?;
        for (i, key) in pubkeys.iter().enumerate() {
            if key == &self.authority {
                out[i] = Some(self.synthetic());
            }
        }
        Ok(out)
    }
}
