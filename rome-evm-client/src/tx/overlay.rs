//! Ordered overlay emulation primitive.
//!
//! When the proxy packs N independent `DoTx` instructions into one Solana tx,
//! the on-chain program runs them **sequentially** — tx_{i+1} executes against
//! tx_i's post-state. Emulating each tx independently against the live base
//! state mispredicts whenever two packed txs touch shared account state (most
//! importantly the same sender's nonce), and the conflicting tx then reverts —
//! failing the whole atomic pack.
//!
//! [`OverlayStore`] wraps a base [`AccountStorage`] with an in-memory write
//! overlay. Reads resolve `overlay ?? base`; after emulating tx_i, the caller
//! merges tx_i's resulting accounts (Mollusk `resulting_accounts`) into the
//! overlay via [`OverlayStore::merge_writes`], so tx_{i+1}'s emulation reads
//! tx_i's writes. This is the same post-state threading the iterative VM driver
//! already does between iterations (`tx/iterative.rs`), applied per-pack.

//! TODO(emulator-rpc): `OverlayStore` implements the `AccountStorage` trait,
//! which has no `emulator-rpc` counterpart (see the `crate::AccountStorage`
//! alias doc in `lib.rs`) — this whole module stays `emulator-inproc`-only
//! until the pack path (`tx/pack.rs`) grows an RPC-backed overlay equivalent.

use {
    crate::AccountStorage,
    rome_evm::error::Result,
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::{
        collections::HashMap,
        sync::{Arc, RwLock},
    },
};

/// Overlay-first account storage: reads resolve the accumulating write overlay
/// before falling back to the base storage. Cheap to clone (all state is
/// behind `Arc`).
#[derive(Clone)]
pub struct OverlayStore {
    base: Arc<dyn AccountStorage>,
    overlay: Arc<RwLock<HashMap<Pubkey, Account>>>,
}

impl OverlayStore {
    /// Create an empty overlay over `base`.
    pub fn new(base: Arc<dyn AccountStorage>) -> Self {
        Self {
            base,
            overlay: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Merge a tx's resulting account states into the overlay (last-write-wins
    /// per pubkey, so a later tx's write of the same account supersedes an
    /// earlier one — modelling sequential execution).
    pub fn merge_writes<I>(&self, writes: I)
    where
        I: IntoIterator<Item = (Pubkey, Account)>,
    {
        let mut overlay = self.overlay.write().unwrap();
        for (pubkey, account) in writes {
            overlay.insert(pubkey, account);
        }
    }
}

impl AccountStorage for OverlayStore {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        if let Some(account) = self.overlay.read().unwrap().get(pubkey) {
            return Ok(Some(account.clone()));
        }
        self.base.get_account(pubkey)
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        // Resolve overlay hits in place; batch only the misses to the base in a
        // single call, preserving the requested order.
        let mut result: Vec<Option<Account>> = Vec::with_capacity(pubkeys.len());
        let mut miss_keys: Vec<Pubkey> = Vec::new();
        let mut miss_slots: Vec<usize> = Vec::new();
        {
            let overlay = self.overlay.read().unwrap();
            for (i, pubkey) in pubkeys.iter().enumerate() {
                match overlay.get(pubkey) {
                    Some(account) => result.push(Some(account.clone())),
                    None => {
                        result.push(None);
                        miss_keys.push(*pubkey);
                        miss_slots.push(i);
                    }
                }
            }
        }
        if !miss_keys.is_empty() {
            let fetched = self.base.get_multiple_accounts(&miss_keys)?;
            for (slot, account) in miss_slots.into_iter().zip(fetched) {
                result[slot] = account;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
    };

    /// In-memory `AccountStorage` that records how often it is queried, so tests
    /// can assert that overlay hits never reach the base.
    struct MockStore {
        accounts: HashMap<Pubkey, Account>,
        get_account_calls: AtomicUsize,
        multi_batches: Mutex<Vec<Vec<Pubkey>>>,
    }

    impl MockStore {
        fn new(accounts: Vec<(Pubkey, Account)>) -> Self {
            Self {
                accounts: accounts.into_iter().collect(),
                get_account_calls: AtomicUsize::new(0),
                multi_batches: Mutex::new(Vec::new()),
            }
        }
        fn get_account_calls(&self) -> usize {
            self.get_account_calls.load(Ordering::SeqCst)
        }
        fn last_multi_batch(&self) -> Option<Vec<Pubkey>> {
            self.multi_batches.lock().unwrap().last().cloned()
        }
    }

    impl AccountStorage for MockStore {
        fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
            self.get_account_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.accounts.get(pubkey).cloned())
        }
        fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
            self.multi_batches.lock().unwrap().push(pubkeys.to_vec());
            Ok(pubkeys.iter().map(|p| self.accounts.get(p).cloned()).collect())
        }
    }

    fn acct(lamports: u64) -> Account {
        Account {
            lamports,
            ..Default::default()
        }
    }

    #[test]
    fn overlay_hit_short_circuits_base() {
        let pk = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![(pk, acct(100))]));
        let store = OverlayStore::new(base.clone());

        store.merge_writes([(pk, acct(200))]);

        let got = store.get_account(&pk).unwrap().expect("present");
        assert_eq!(got.lamports, 200, "overlay value must win over base");
        assert_eq!(
            base.get_account_calls(),
            0,
            "an overlay hit must not query the base storage"
        );
    }

    #[test]
    fn overlay_miss_falls_through_to_base() {
        let pk = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![(pk, acct(100))]));
        let store = OverlayStore::new(base.clone());

        let got = store.get_account(&pk).unwrap().expect("present");
        assert_eq!(got.lamports, 100, "base value returned on overlay miss");
        assert_eq!(base.get_account_calls(), 1, "miss queries base exactly once");
    }

    #[test]
    fn merge_writes_accumulates_and_overwrites() {
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let base = Arc::new(MockStore::new(vec![]));
        let store = OverlayStore::new(base.clone());

        store.merge_writes([(a, acct(1)), (b, acct(2))]);
        // A later tx re-writes `a` (e.g. nonce bumped again); `b` is untouched.
        store.merge_writes([(a, acct(9))]);

        assert_eq!(
            store.get_account(&a).unwrap().unwrap().lamports,
            9,
            "last write of a key wins (sequential post-state)"
        );
        assert_eq!(
            store.get_account(&b).unwrap().unwrap().lamports,
            2,
            "an earlier write to a different key is retained"
        );
        assert_eq!(base.get_account_calls(), 0);
    }

    #[test]
    fn get_multiple_overlay_first_only_misses_hit_base() {
        let a = Pubkey::new_unique(); // in overlay
        let b = Pubkey::new_unique(); // in base
        let d = Pubkey::new_unique(); // missing everywhere
        let base = Arc::new(MockStore::new(vec![(b, acct(20))]));
        let store = OverlayStore::new(base.clone());
        store.merge_writes([(a, acct(10))]);

        let res = store.get_multiple_accounts(&[a, b, d]).unwrap();

        assert_eq!(res.len(), 3, "one result slot per requested key");
        assert_eq!(res[0].as_ref().unwrap().lamports, 10, "a resolved from overlay");
        assert_eq!(res[1].as_ref().unwrap().lamports, 20, "b resolved from base");
        assert!(res[2].is_none(), "d missing everywhere");

        let batch = base.last_multi_batch().expect("base queried for the misses");
        assert_eq!(
            batch,
            vec![b, d],
            "only overlay-misses are batched to base, in request order"
        );
    }
}
