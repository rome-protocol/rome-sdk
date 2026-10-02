use {
    crate::{load_split_client::LoadSplitClient, solana_rpc_client::SolanaRpcClient},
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

    /// Wrap `primary` in a [`LoadSplitClient`] that round-robins submission
    /// across `primary` + [`Self::extra_submit_clients`]. When no extra nodes
    /// are configured, returns `primary` unchanged (zero-overhead passthrough).
    pub fn build_submit_client(
        &self,
        primary: Arc<dyn SolanaRpcClient>,
    ) -> Arc<dyn SolanaRpcClient> {
        let extra = self.extra_submit_clients();
        if extra.is_empty() {
            primary
        } else {
            Arc::new(LoadSplitClient::new(primary, extra))
        }
    }
}

impl Default for SolanaConfig {
    fn default() -> Self {
        Self {
            rpc_url: Url::from_str("http://localhost:8899").unwrap(),
            rpc_urls: Vec::new(),
            commitment: CommitmentLevel::Confirmed,
            confirm: crate::confirm::ConfirmConfig::default(),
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
