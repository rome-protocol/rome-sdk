//! Single-account reads that keep the transport error.
//!
//! `solana-rpc-client`'s `get_account_with_commitment` wraps EVERY error of a
//! `getAccountInfo` call (a 502/503/504, a connect error, a JSON-RPC error) as
//! `RpcError::ForUser("AccountNotFound: pubkey=..: ..")`. The emulator's
//! `AccountStorage for RpcClient` goes through it, so a node 503 on a
//! single-account read shows up as "AccountNotFound" and the retry of the pack
//! path (`is_transient_read_error`) cannot classify it.
//!
//! [`MultiReadStorage`] reads one account with `getMultipleAccounts` for that
//! single key, which does not wrap errors: a 503 stays `ClientErrorKind::Reqwest`
//! with its status, and a missing account is still `Ok(None)`.
//!
//! Opt-in: [`crate::config::SolanaConfig::single_account_reads_via_multiple`]
//! (default `false`). Unset, `get_account_storage` is exactly what it was.

use {
    emulator::account_storage::AccountStorage,
    rome_evm::error::Result,
    solana_client::rpc_client::RpcClient,
    solana_commitment_config::CommitmentConfig,
    solana_sdk::{account::Account, pubkey::Pubkey},
    std::{
        collections::HashSet,
        sync::{OnceLock, RwLock},
    },
};

/// `AccountStorage` over a blocking `RpcClient` whose single-account read goes
/// through `getMultipleAccounts` (see the module docs).
pub struct MultiReadStorage {
    client: RpcClient,
    commitment: CommitmentConfig,
}

impl MultiReadStorage {
    pub fn new(client: RpcClient, commitment: CommitmentConfig) -> Self {
        Self { client, commitment }
    }
}

impl AccountStorage for MultiReadStorage {
    fn get_account(&self, pubkey: &Pubkey) -> Result<Option<Account>> {
        let response = self
            .client
            .get_multiple_accounts_with_commitment(&[*pubkey], self.commitment)?;
        Ok(response.value.into_iter().next().flatten())
    }

    fn get_multiple_accounts(&self, pubkeys: &[Pubkey]) -> Result<Vec<Option<Account>>> {
        Ok(RpcClient::get_multiple_accounts(&self.client, pubkeys)?)
    }
}

/// RPC URLs (as passed to the client, `Url::to_string()`) whose account storage
/// reads a single account through `getMultipleAccounts`. Filled from
/// configuration when a client is built; empty by default.
fn registry() -> &'static RwLock<HashSet<String>> {
    static URLS: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();
    URLS.get_or_init(|| RwLock::new(HashSet::new()))
}

/// Mark `url`: its account storage keeps the transport error on a
/// single-account read. Called when a client is built from a
/// [`crate::config::SolanaConfig`] with `single_account_reads_via_multiple` on.
pub fn enable_for_url(url: &str) {
    if let Ok(mut urls) = registry().write() {
        urls.insert(url.to_string());
    }
}

/// True when `enable_for_url` was called for `url`.
pub fn is_enabled_for_url(url: &str) -> bool {
    registry().read().map(|urls| urls.contains(url)).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{config::SolanaConfig, solana_rpc_client::SolanaRpcClient},
        rome_evm::error::RomeProgramError,
        solana_client::{
            client_error::ClientErrorKind, nonblocking::rpc_client::RpcClient as AsyncRpcClient,
        },
        std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{Arc, Mutex},
        },
    };

    const SERVICE_UNAVAILABLE: &str =
        "HTTP/1.1 503 Service Temporarily Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn json_ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn account_json(lamports: u64) -> String {
        format!(
            r#"{{"data":["","base64"],"executable":false,"lamports":{lamports},"owner":"11111111111111111111111111111111","rentEpoch":0,"space":0}}"#
        )
    }

    /// `getMultipleAccounts` result with one entry per element (`null` = missing).
    fn multiple_ok(entries: &[Option<u64>]) -> String {
        let values: Vec<String> = entries
            .iter()
            .map(|e| e.map(account_json).unwrap_or_else(|| "null".to_string()))
            .collect();
        json_ok(&format!(
            r#"{{"jsonrpc":"2.0","result":{{"context":{{"slot":1}},"value":[{}]}},"id":1}}"#,
            values.join(",")
        ))
    }

    /// A one-thread HTTP stub on loopback: connection N is answered with
    /// `responses[N]` (the last one repeats). Returns the URL and the request
    /// bodies it saw. The thread ends with the process.
    fn stub(responses: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut n = 0usize;
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let body_start = loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..read]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(at + 4);
                    }
                };
                let Some(start) = body_start else { continue };
                let head = String::from_utf8_lossy(&buf[..start]).to_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() < start + length {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..read]);
                }
                seen_in
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[start..]).to_string());
                let response = &responses[n.min(responses.len() - 1)];
                n += 1;
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (url, seen)
    }

    fn storage(url: &str) -> MultiReadStorage {
        let commitment = CommitmentConfig::confirmed();
        MultiReadStorage::new(
            RpcClient::new_with_commitment(url.to_string(), commitment),
            commitment,
        )
    }

    fn transport_status(err: &RomeProgramError) -> Option<u16> {
        let RomeProgramError::RpcClientError(client_err) = err else {
            return None;
        };
        match client_err.kind() {
            ClientErrorKind::Reqwest(e) => e.status().map(|s| s.as_u16()),
            _ => None,
        }
    }

    #[test]
    fn a_503_on_a_single_read_keeps_the_transport_error() {
        let (url, seen) = stub(vec![SERVICE_UNAVAILABLE.to_string()]);
        let err = storage(&url)
            .get_account(&Pubkey::new_unique())
            .expect_err("the node answered 503");
        assert_eq!(transport_status(&err), Some(503), "{err:?}");
        assert!(!err.to_string().contains("AccountNotFound"), "{err}");
        assert!(seen.lock().unwrap()[0].contains("getMultipleAccounts"));
    }

    #[test]
    fn the_plain_client_still_reports_a_503_as_account_not_found() {
        // What this wrapper exists to avoid (and what the default keeps).
        let (url, _) = stub(vec![SERVICE_UNAVAILABLE.to_string()]);
        let plain = RpcClient::new_with_commitment(url, CommitmentConfig::confirmed());
        let err = AccountStorage::get_account(&plain, &Pubkey::new_unique()).unwrap_err();
        assert_eq!(transport_status(&err), None);
        assert!(err.to_string().contains("AccountNotFound"), "{err}");
    }

    #[test]
    fn a_missing_account_is_ok_none_and_a_found_one_is_returned() {
        let (url, _) = stub(vec![multiple_ok(&[None]), multiple_ok(&[Some(7)])]);
        let storage = storage(&url);
        assert!(storage.get_account(&Pubkey::new_unique()).unwrap().is_none());
        let found = storage.get_account(&Pubkey::new_unique()).unwrap().unwrap();
        assert_eq!(found.lamports, 7);
    }

    #[test]
    fn get_multiple_accounts_passes_through() {
        let (url, seen) = stub(vec![multiple_ok(&[Some(1), None])]);
        let keys = [Pubkey::new_unique(), Pubkey::new_unique()];
        let got = storage(&url).get_multiple_accounts(&keys).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].as_ref().unwrap().lamports, 1);
        assert!(got[1].is_none());
        let body = seen.lock().unwrap()[0].clone();
        assert!(body.contains(&keys[0].to_string()) && body.contains(&keys[1].to_string()));
    }

    #[test]
    fn the_setting_selects_the_storage_and_unset_is_the_old_path() {
        // Setting on: the client built from the config reads through
        // getMultipleAccounts and keeps the 503.
        let (url_on, seen_on) = stub(vec![SERVICE_UNAVAILABLE.to_string()]);
        let cfg_on: SolanaConfig = serde_json::from_str(&format!(
            r#"{{"rpc_url":"{url_on}","single_account_reads_via_multiple":true}}"#
        ))
        .unwrap();
        let client_on: AsyncRpcClient = cfg_on.into();
        let err = client_on
            .get_account_storage()
            .get_account(&Pubkey::new_unique())
            .unwrap_err();
        assert_eq!(transport_status(&err), Some(503), "{err:?}");
        assert!(seen_on.lock().unwrap()[0].contains("getMultipleAccounts"));

        // Setting unset: exactly today's path (getAccountInfo, error wrapped).
        let (url_off, seen_off) = stub(vec![SERVICE_UNAVAILABLE.to_string()]);
        let cfg_off: SolanaConfig =
            serde_json::from_str(&format!(r#"{{"rpc_url":"{url_off}"}}"#)).unwrap();
        assert!(!cfg_off.single_account_reads_via_multiple);
        let client_off: AsyncRpcClient = cfg_off.into();
        let err = client_off
            .get_account_storage()
            .get_account(&Pubkey::new_unique())
            .unwrap_err();
        assert_eq!(transport_status(&err), None);
        assert!(err.to_string().contains("AccountNotFound"), "{err}");
        assert!(seen_off.lock().unwrap()[0].contains("getAccountInfo"));
    }
}
