//! Whether an account read of one piece of work got no answer from the Solana node.
//!
//! A non-EVM precompile turns a failed read into a revert, so the result of an
//! emulation does not always say that the node failed. Its reads do.

use {
    crate::AccountStorage,
    rome_evm::error::{Result, RomeProgramError},
    rome_solana::failover::no_answer_from_node,
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// Passes every read to `base` and remembers one the node did not answer. Make one
/// per piece of work: `base` is shared by the whole process.
pub struct ReadWatch {
    base: Arc<dyn AccountStorage>,
    unanswered: AtomicBool,
}

impl ReadWatch {
    pub fn new(base: Arc<dyn AccountStorage>) -> Arc<Self> {
        Arc::new(Self {
            base,
            unanswered: AtomicBool::new(false),
        })
    }

    /// True once a read got no answer. It stays true when the work then panics.
    pub fn unanswered(&self) -> bool {
        self.unanswered.load(Ordering::SeqCst)
    }

    fn note<T>(&self, read: Result<T>) -> Result<T> {
        if let Err(RomeProgramError::RpcClientError(e)) = &read {
            if no_answer_from_node(e) {
                self.unanswered.store(true, Ordering::SeqCst);
            }
        }
        read
    }
}

impl AccountStorage for ReadWatch {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        self.note(self.base.get_account(pubkey))
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        self.note(self.base.get_multiple_accounts(pubkeys))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::error::RomeEvmError,
        solana_client::client_error::{ClientError, ClientErrorKind},
    };

    /// A node that fails every read: with no answer (`true`) or with an answer.
    struct Fails(bool);

    impl Fails {
        fn error(&self) -> RomeProgramError {
            let kind = if self.0 {
                ClientErrorKind::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            } else {
                ClientErrorKind::Custom("answered".to_string())
            };
            RomeProgramError::RpcClientError(ClientError::from(kind))
        }
    }

    impl AccountStorage for Fails {
        fn get_account(&self, _: &Pubkey) -> Result<Option<Account>> {
            Err(self.error())
        }

        fn get_multiple_accounts(&self, _: &[Pubkey]) -> Result<Vec<Option<Account>>> {
            Err(self.error())
        }
    }

    fn revert() -> RomeEvmError {
        RomeEvmError::EmulationRevert("execution reverted: x".to_string(), "0x01".to_string())
    }

    /// The revert a precompile makes of a failed read is marked, and prints as before.
    #[test]
    fn a_revert_after_an_unanswered_read_is_a_node_failure() {
        let single = ReadWatch::new(Arc::new(Fails(true)));
        assert!(!single.unanswered());
        assert!(single.get_account(&Pubkey::default()).is_err());
        assert!(single.unanswered());

        let many = ReadWatch::new(Arc::new(Fails(true)));
        assert!(many.get_multiple_accounts(&[Pubkey::default()]).is_err());
        assert!(many.unanswered());

        let marked = revert().after_reads(true);
        assert!(marked.is_no_answer_from_node());
        assert_eq!(marked.to_string(), revert().to_string());
    }

    #[test]
    fn a_revert_after_answered_reads_is_left_alone() {
        let watch = ReadWatch::new(Arc::new(Fails(false)));
        assert!(watch.get_account(&Pubkey::default()).is_err());
        assert!(!watch.unanswered());
        let same = revert().after_reads(watch.unanswered());
        assert!(matches!(same, RomeEvmError::EmulationRevert(..)));
        assert!(!same.is_no_answer_from_node());
    }
}
