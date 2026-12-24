use {
    crate::{
        failover::FailoverClient, load_split_client::LoadSplitClient,
        solana_rpc_client::SolanaRpcClient,
    },
    solana_client::nonblocking::rpc_client::RpcClient as AsyncRpcClient,
    solana_commitment_config::{CommitmentConfig, CommitmentLevel},
    std::{str::FromStr, sync::Arc},
    url::Url,
};

/// Config to be used for solana rpc client.
#[derive(clap::Args, Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SolanaConfig {
    /// The RPC URL of the solana node. Serves all reads + confirmation, and is
    /// the first submit target.
    #[clap(long, default_value_t = default_rpc_url())]
    #[serde(default = "default_rpc_url")]
    pub rpc_url: Url,
    /// Additional Solana RPC node URLs to round-robin transaction *submission*
    /// across (one beefy proxy → N nodes, lifting the single-node ingest floor).
    /// Config-file only. Empty (default) ⇒ behavior identical to today: all
    /// submission goes to `rpc_url`. Reads/confirmation always stay on `rpc_url`.
    #[clap(skip)]
    #[serde(default)]
    pub rpc_urls: Vec<Url>,
    /// The commitment level of the data.
    #[clap(long, default_value_t = default_commitment())]
    #[serde(default = "default_commitment")]
    pub commitment: CommitmentLevel,
    /// Confirmation backend selection + tuning (config-file only). Omitted => poll @ 200ms.
    #[clap(skip)]
    #[serde(default)]
    pub confirm: crate::confirm::ConfirmConfig,
    /// Read a single account (emulation account storage) with `getMultipleAccounts`
    /// for that one key instead of `getAccountInfo`.
    /// `solana-rpc-client` wraps every `getAccountInfo` error as
    /// `AccountNotFound`, so a node 503 is reported as a missing account and the
    /// read retry cannot classify it; with this on the transport error (and its
    /// HTTP status) is kept, and a missing account is still "not found".
    /// Config-file only. Default `false` ⇒ today's reads, byte for byte.
    #[clap(skip)]
    #[serde(default)]
    pub single_account_reads_via_multiple: bool,
    /// Primary / fallback failover (config-file only). `rpc_url` stays the
    /// primary and takes all traffic while healthy; `failover.urls` are used
    /// only while it fails, and the client returns to the primary as soon as
    /// it is healthy and caught up. Absent or `enabled: false` => no wrapper,
    /// the client is returned unchanged. See [`crate::failover`].
    #[clap(skip)]
    #[serde(default)]
    pub failover: crate::failover::FailoverConfig,
}

fn default_rpc_url() -> Url {
    Url::from_str("http://localhost:8899").unwrap()
}

fn default_commitment() -> CommitmentLevel {
    CommitmentLevel::Confirmed
}

impl SolanaConfig {
    /// Into Sync RPC Client
    pub fn into_sync_client(self) -> solana_client::rpc_client::RpcClient {
        self.into()
    }

    /// Into Async RPC Client
    pub fn into_async_client(self) -> solana_client::nonblocking::rpc_client::RpcClient {
        self.into()
    }

    /// Build one async RPC client per entry in [`Self::rpc_urls`] (the extra
    /// submit nodes). Empty when `rpc_urls` is unset. Clients are lazy — no
    /// connection is opened until first use.
    pub fn extra_submit_clients(&self) -> Vec<Arc<dyn SolanaRpcClient>> {
        self.register_single_account_reads();
        let commitment = CommitmentConfig {
            commitment: self.commitment,
        };
        self.rpc_urls
            .iter()
            .map(|url| {
                Arc::new(AsyncRpcClient::new_with_commitment(
                    url.to_string(),
                    commitment,
                )) as Arc<dyn SolanaRpcClient>
            })
            .collect()
    }

    /// With `single_account_reads_via_multiple` on, mark the node URLs this
    /// config builds clients for (`rpc_url` and `rpc_urls`) so their account
    /// storage keeps the transport error on a single-account read. Off (the
    /// default): does nothing.
    #[cfg(feature = "emulator-inproc")]
    fn register_single_account_reads(&self) {
        if self.single_account_reads_via_multiple {
            crate::account_reads::enable_for_url(&self.rpc_url.to_string());
            for url in &self.rpc_urls {
                crate::account_reads::enable_for_url(&url.to_string());
            }
        }
    }

    #[cfg(not(feature = "emulator-inproc"))]
    fn register_single_account_reads(&self) {}

    /// Wrap `primary` in a [`LoadSplitClient`] that round-robins submission
    /// across `primary` + [`Self::extra_submit_clients`]. When no extra nodes
    /// are configured, returns `primary` unchanged (zero-overhead passthrough).
    /// With `failover.enabled` and at least one fallback URL the result is
    /// wrapped once more in a [`FailoverClient`] (and its probe task is
    /// started when a tokio runtime is running).
    pub fn build_submit_client(
        &self,
        primary: Arc<dyn SolanaRpcClient>,
    ) -> Arc<dyn SolanaRpcClient> {
        let extra = self.extra_submit_clients();
        let base: Arc<dyn SolanaRpcClient> = if extra.is_empty() {
            primary
        } else {
            Arc::new(LoadSplitClient::new(primary, extra))
        };
        self.with_failover(base)
    }

    /// Wrap `base` in a [`FailoverClient`] when the setting is on; otherwise
    /// return `base` unchanged (same `Arc`).
    fn with_failover(&self, base: Arc<dyn SolanaRpcClient>) -> Arc<dyn SolanaRpcClient> {
        if !self.failover.enabled {
            return base;
        }
        let mut cfg = self.failover.clone();
        // A fallback equal to the primary is no fallback.
        cfg.urls.retain(|u| u != &self.rpc_url);
        if cfg.urls.is_empty() {
            tracing::warn!("solana.failover.enabled is set but no fallback url differs from rpc_url; failover stays off");
            return base;
        }
        let client = FailoverClient::new(&cfg, base);
        client.start_probe();
        Arc::new(client)
    }
}

impl Default for SolanaConfig {
    fn default() -> Self {
        Self {
            rpc_url: Url::from_str("http://localhost:8899").unwrap(),
            rpc_urls: Vec::new(),
            commitment: CommitmentLevel::Confirmed,
            confirm: crate::confirm::ConfirmConfig::default(),
            single_account_reads_via_multiple: false,
            failover: crate::failover::FailoverConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confirm::ConfirmMode;

    #[test]
    fn solana_config_defaults_confirm_to_poll() {
        let cfg: SolanaConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.confirm.mode, ConfirmMode::Poll);
        assert_eq!(cfg.confirm.poll_interval_ms, 200);
    }

    #[test]
    fn solana_config_parses_nested_confirm() {
        let cfg: SolanaConfig = serde_json::from_str(r#"{"confirm":{"mode":"ws"}}"#).unwrap();
        assert_eq!(cfg.confirm.mode, ConfirmMode::Ws);
    }

    #[test]
    fn rpc_urls_defaults_empty() {
        let cfg: SolanaConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.rpc_urls.is_empty(), "absent rpc_urls ⇒ default-off");
    }

    #[test]
    fn rpc_urls_parses_list() {
        let cfg: SolanaConfig =
            serde_json::from_str(r#"{"rpc_urls":["http://a.test:8899/","http://b.test:8899/"]}"#)
                .unwrap();
        assert_eq!(cfg.rpc_urls.len(), 2);
    }

    #[test]
    fn extra_submit_clients_count_matches_rpc_urls() {
        let cfg = SolanaConfig::default();
        assert_eq!(cfg.extra_submit_clients().len(), 0, "no rpc_urls ⇒ no extra");

        let cfg2: SolanaConfig =
            serde_json::from_str(r#"{"rpc_urls":["http://a.test:8899/","http://b.test:8899/"]}"#)
                .unwrap();
        assert_eq!(
            cfg2.extra_submit_clients().len(),
            2,
            "one extra client per rpc_urls entry"
        );
    }

    #[test]
    fn build_submit_client_passthrough_when_no_extra() {
        let cfg = SolanaConfig::default();
        let primary: Arc<dyn SolanaRpcClient> =
            Arc::new(AsyncRpcClient::new("http://localhost:8899".to_string()));
        let client = cfg.build_submit_client(primary.clone());
        assert!(
            Arc::ptr_eq(&primary, &client),
            "no rpc_urls ⇒ primary passthrough (zero overhead)"
        );
    }

    #[test]
    fn failover_absent_or_disabled_is_a_passthrough() {
        for json in [
            "{}",
            r#"{"failover":{"enabled":false,"urls":["http://fb.test:8899/"]}}"#,
            r#"{"failover":{}}"#,
        ] {
            let cfg: SolanaConfig = serde_json::from_str(json).unwrap();
            assert!(!cfg.failover.enabled, "{json}");
            let primary: Arc<dyn SolanaRpcClient> =
                Arc::new(AsyncRpcClient::new("http://localhost:8899".to_string()));
            let client = cfg.build_submit_client(primary.clone());
            assert!(Arc::ptr_eq(&primary, &client), "{json}: same Arc, no wrapper");
        }
    }

    #[test]
    fn unknown_keys_are_tolerated_so_an_older_image_can_read_the_file() {
        let cfg: SolanaConfig = serde_json::from_str(
            r#"{"some_future_key":1,"failover":{"enabled":false,"some_future_key":2},"confirm":{"poll_on_ws_drop":true}}"#,
        )
        .unwrap();
        assert!(!cfg.failover.enabled);
        assert!(cfg.confirm.poll_on_ws_drop);
    }

    #[test]
    fn failover_enabled_without_a_usable_url_is_a_passthrough() {
        let cfg: SolanaConfig = serde_json::from_str(
            r#"{"rpc_url":"http://localhost:8899/","failover":{"enabled":true,"urls":["http://localhost:8899/"]}}"#,
        )
        .unwrap();
        let primary: Arc<dyn SolanaRpcClient> =
            Arc::new(AsyncRpcClient::new("http://localhost:8899/".to_string()));
        assert!(Arc::ptr_eq(&primary, &cfg.build_submit_client(primary.clone())));
        let cfg: SolanaConfig =
            serde_json::from_str(r#"{"failover":{"enabled":true}}"#).unwrap();
        assert!(Arc::ptr_eq(&primary, &cfg.build_submit_client(primary.clone())));
    }

    #[test]
    fn failover_enabled_wraps_and_keeps_the_primary_url() {
        let cfg: SolanaConfig = serde_json::from_str(
            r#"{"failover":{"enabled":true,"urls":["http://fb.test:8899/"]}}"#,
        )
        .unwrap();
        let primary: Arc<dyn SolanaRpcClient> =
            Arc::new(AsyncRpcClient::new("http://primary.test:8899/".to_string()));
        let client = cfg.build_submit_client(primary.clone());
        assert!(!Arc::ptr_eq(&primary, &client));
        assert_eq!(client.url(), primary.url(), "url() is the primary's");
    }

    #[test]
    fn failover_urls_are_in_the_serialized_config() {
        // The proxy's upstream URL redaction walks the serialized config for
        // every `scheme://` string, so the fallback URL must be in it.
        let canary = format!("canary{}", 5);
        let url = format!("https://fb.test/?{}={}", "api-key", canary);
        let json = format!(r#"{{"failover":{{"enabled":true,"urls":["{url}"]}}}}"#);
        let cfg: SolanaConfig = serde_json::from_str(&json).unwrap();
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(text.contains(&canary), "{text}");
        assert!(text.contains("https://fb.test/"));
        // Debug of the whole config prints hosts only.
        assert!(!format!("{cfg:?}").contains(&canary));
    }

    #[test]
    fn build_submit_client_wraps_when_extra_present() {
        let cfg: SolanaConfig =
            serde_json::from_str(r#"{"rpc_urls":["http://b.test:8899/"]}"#).unwrap();
        let primary: Arc<dyn SolanaRpcClient> =
            Arc::new(AsyncRpcClient::new("http://primary.test:8899/".to_string()));
        let client = cfg.build_submit_client(primary.clone());
        assert!(
            !Arc::ptr_eq(&primary, &client),
            "rpc_urls set ⇒ wrapped in a load splitter"
        );
        assert_eq!(
            client.url(),
            primary.url(),
            "splitter still delegates reads/url to the primary"
        );
    }
}

impl From<SolanaConfig> for solana_client::nonblocking::rpc_client::RpcClient {
    fn from(val: SolanaConfig) -> Self {
        val.register_single_account_reads();
        solana_client::nonblocking::rpc_client::RpcClient::new_with_commitment(
            val.rpc_url.to_string(),
            CommitmentConfig {
                commitment: val.commitment,
            },
        )
    }
}

impl From<SolanaConfig> for solana_client::rpc_client::RpcClient {
    fn from(val: SolanaConfig) -> Self {
        solana_client::rpc_client::RpcClient::new_with_commitment(
            val.rpc_url.to_string(),
            CommitmentConfig {
                commitment: val.commitment,
            },
        )
    }
}
