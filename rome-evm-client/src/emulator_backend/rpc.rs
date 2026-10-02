//! `EmulatorBackend` over the standalone emulator RPC service
//! (JSON-RPC). HTTP client wiring + wire encode/decode against
//! `crate::emulator_wire`, dispatched via `jsonrpsee-http-client`.
//!
//! Gating lives one level up (`emulator_backend/mod.rs`'s
//! `#[cfg(feature = "emulator-rpc")] pub mod rpc;`) — no inner `#![cfg(...)]`
//! here, to avoid a `clippy::duplicated_attributes` warning.

use {
    crate::{
        emulator_backend::{
            EmulationLike, EmulatorBackend, EmulatorBackendError, ExitReasonLike, FlowLike,
            ItemLike, RollupInfoLocal, RomeAccountLike, VmLike,
        },
        emulator_wire::{
            Base58Pubkey, BaseRequest, ConfirmTxRequest, ConfirmTxResponse, EmulateRequest,
            EmulateResponse, EmulationWire, EthAccountMeta, EthAddrRequest, EthCallRequest,
            EthCallResponse, EthIxWire, EthStorageRequest, ExitReasonWire, FlowWire,
            ItemWire, RentRequest, RollupInfo, RomeAccountWire, U256Wire, VmWire,
        },
    },
    async_trait::async_trait,
    ethers::types::{H160, H256, U256},
    jsonrpsee_core::{client::ClientT, rpc_params},
    jsonrpsee_http_client::{HttpClient, HttpClientBuilder},
    serde::{de::DeserializeOwned, Serialize},
    solana_sdk::{account::Account, instruction::Instruction, pubkey::Pubkey},
};

/// `EmulatorBackend` implemented as an HTTP JSON-RPC client against the
/// standalone `emulator-rpc` service.
///
/// The `program_id` is sent on every request's `BaseRequest`: the emulator
/// no longer resolves it from `chain_id` via a registry (that path
/// was removed). One `RomeEVMClient` (and therefore one `RpcEmulator`)
/// is single-chain/single-program scoped, so the id is fixed at construction
/// rather than taken per-call — the `program_id` argument on the trait
/// methods always matches this stored one.
pub struct RpcEmulator {
    client: HttpClient,
    endpoint: String,
    program_id: Pubkey,
    chain_id: u64,
    solana_url: String,
}

impl std::fmt::Debug for RpcEmulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcEmulator")
            .field("endpoint", &self.endpoint)
            .field("program_id", &self.program_id)
            .field("chain_id", &self.chain_id)
            .field("solana_url", &self.solana_url)
            .finish()
    }
}

impl RpcEmulator {
    pub fn new(
        endpoint: impl Into<String>,
        program_id: Pubkey,
        chain_id: u64,
        solana_url: impl Into<String>,
    ) -> Result<Self, EmulatorBackendError> {
        let endpoint = endpoint.into();
        let solana_url = solana_url.into();
        let client = HttpClientBuilder::default()
            .build(&endpoint)
            .map_err(|e| EmulatorBackendError::Rpc(format!("http client build: {e}")))?;

        Ok(Self {
            client,
            endpoint,
            program_id,
            chain_id,
            solana_url,
        })
    }

    /// `BaseRequest` for the given `chain_id` (explicit for methods where
    /// the trait takes `chain_id` as an argument; `self.chain_id` for the
    /// ones that don't), with `account_overrides` encoded onto the wire.
    fn base_request(
        &self,
        chain_id: u64,
        account_overrides: Vec<(Pubkey, Account)>,
    ) -> BaseRequest {
        BaseRequest {
            chain_id,
            solana_url: self.solana_url.clone(),
            program_id: self.program_id.into(),
            account_overrides: wire_overrides(account_overrides),
        }
    }

    async fn call<Req, Resp>(
        &self,
        method: &'static str,
        req: Req,
    ) -> Result<Resp, EmulatorBackendError>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        self.client
            .request(method, rpc_params![req])
            .await
            .map_err(|e| EmulatorBackendError::Rpc(format!("{method}: {e}")))
    }

    async fn call_no_params<Resp>(&self, method: &'static str) -> Result<Resp, EmulatorBackendError>
    where
        Resp: DeserializeOwned,
    {
        self.client
            .request(method, rpc_params![])
            .await
            .map_err(|e| EmulatorBackendError::Rpc(format!("{method}: {e}")))
    }
}

fn wire_overrides(
    overrides: Vec<(Pubkey, Account)>,
) -> Vec<(Base58Pubkey, crate::emulator_wire::WireAccount)> {
    overrides
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
}

fn instruction_to_wire(ix: Instruction) -> EthIxWire {
    EthIxWire {
        program_id: ix.program_id.into(),
        accounts: ix
            .accounts
            .into_iter()
            .map(|am| EthAccountMeta {
                pubkey: am.pubkey.into(),
                is_signer: am.is_signer,
                is_writable: am.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

/// Wire is little-endian (`U256Wire` doc comment, `emulator_wire.rs`); this
/// is a *different* convention from `InprocEmulator::cast_u256_from_rome`,
/// which bridges `rome_evm::U256` (big-endian `to_big_endian`/
/// `from_big_endian`) — do not reuse that helper here, it would silently
/// byte-reverse every value.
fn u256_from_wire_le(w: &U256Wire) -> U256 {
    U256::from_little_endian(&w.0)
}

fn u256_to_wire_le(v: U256) -> U256Wire {
    let mut buf = [0u8; 32];
    v.to_little_endian(&mut buf);
    U256Wire(buf.to_vec())
}

/// Map a jsonrpsee error from `emulator_eth_call` into an `EmulatorBackendError`.
///
/// The emulator emits a reverted `eth_call` as JSON-RPC **code 3** with the
/// `0x`-prefixed revert bytes in `data`. Reconstruct the typed
/// `Revert(message, data)` so `From<EmulatorBackendError> for RomeEvmError`
/// yields `EmulationRevert` and the proxy surfaces the same structured revert
/// the in-process backend does — instead of an opaque string that ethers /
/// hardhat cannot decode into a reason.
fn eth_call_error(e: jsonrpsee_core::ClientError) -> EmulatorBackendError {
    if let jsonrpsee_core::ClientError::Call(obj) = &e {
        if obj.code() == 3 {
            let message = obj.message().to_string();
            // `data` is a JSON string ("0x…"); decode back to the raw hex.
            let data = obj
                .data()
                .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok())
                .unwrap_or_default();
            return EmulatorBackendError::Revert(message, data);
        }
    }
    EmulatorBackendError::Rpc(format!("emulator_eth_call: {e}"))
}

#[async_trait]
impl EmulatorBackend for RpcEmulator {
    async fn emulate(
        &self,
        _program_id: Pubkey,
        data: Vec<u8>,
        payer: Pubkey,
        account_overrides: Vec<(Pubkey, Account)>,
        ed25519_ix: Option<Instruction>,
    ) -> Result<EmulationLike, EmulatorBackendError> {
        let req = EmulateRequest {
            base: self.base_request(self.chain_id, account_overrides),
            data,
            payer: payer.into(),
            eth_ix: ed25519_ix.map(instruction_to_wire),
        };
        let resp: EmulateResponse = self.call("emulator_emulate", req).await?;
        EmulationLike::try_from(resp.emulation).map_err(EmulatorBackendError::BadInput)
    }

    #[allow(clippy::too_many_arguments)]
    async fn eth_call(
        &self,
        _program_id: Pubkey,
        signer: Pubkey,
        from: H160,
        to: H160,
        data: Vec<u8>,
        value: U256,
        gas_limit: u64,
        chain_id: u64,
        account_overrides: Vec<(Pubkey, Account)>,
    ) -> Result<Vec<u8>, EmulatorBackendError> {
        let req = EthCallRequest {
            base: self.base_request(chain_id, account_overrides),
            signer: signer.into(),
            from: from.0,
            to: to.0,
            data,
            value: u256_to_wire_le(value),
            gas_limit,
        };
        // Not `self.call(...)`: a reverted call must reconstruct the typed
        // `Revert` (see `eth_call_error`) rather than collapse to an opaque
        // `Rpc` string, so the proxy surfaces a structured eth revert.
        let resp: EthCallResponse = self
            .client
            .request("emulator_eth_call", rpc_params![req])
            .await
            .map_err(eth_call_error)?;
        Ok(resp.return_data)
    }

    async fn eth_get_balance(
        &self,
        _program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError> {
        let req = EthAddrRequest {
            base: self.base_request(chain_id, vec![]),
            address: address.0,
        };
        let resp: U256Wire = self.call("emulator_eth_get_balance", req).await?;
        Ok(u256_from_wire_le(&resp))
    }

    async fn eth_get_code(
        &self,
        _program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<Vec<u8>, EmulatorBackendError> {
        let req = EthAddrRequest {
            base: self.base_request(chain_id, vec![]),
            address: address.0,
        };
        self.call("emulator_eth_get_code", req).await
    }

    async fn eth_get_storage_at(
        &self,
        _program_id: Pubkey,
        address: H160,
        slot: U256,
        chain_id: u64,
    ) -> Result<U256, EmulatorBackendError> {
        let req = EthStorageRequest {
            base: self.base_request(chain_id, vec![]),
            address: address.0,
            slot: u256_to_wire_le(slot),
        };
        let resp: U256Wire = self.call("emulator_eth_get_storage_at", req).await?;
        Ok(u256_from_wire_le(&resp))
    }

    async fn eth_get_tx_count(
        &self,
        _program_id: Pubkey,
        address: H160,
        chain_id: u64,
    ) -> Result<u64, EmulatorBackendError> {
        let req = EthAddrRequest {
            base: self.base_request(chain_id, vec![]),
            address: address.0,
        };
        self.call("emulator_eth_get_tx_count", req).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative(
        &self,
        _program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<bool, EmulatorBackendError> {
        let req = ConfirmTxRequest {
            base: self.base_request(chain_id, vec![]),
            signer: signer.into(),
            holder,
            hash: hash.0,
            session,
        };
        let resp: ConfirmTxResponse = self.call("emulator_confirm_tx_iterative", req).await?;
        Ok(resp.done)
    }

    #[allow(clippy::too_many_arguments)]
    async fn confirm_tx_iterative_opt(
        &self,
        _program_id: Pubkey,
        signer: Pubkey,
        holder: u64,
        hash: H256,
        chain_id: u64,
        session: u64,
    ) -> Result<Option<bool>, EmulatorBackendError> {
        let req = ConfirmTxRequest {
            base: self.base_request(chain_id, vec![]),
            signer: signer.into(),
            holder,
            hash: hash.0,
            session,
        };
        let resp: Option<ConfirmTxResponse> =
            self.call("emulator_confirm_tx_iterative_opt", req).await?;
        Ok(resp.map(|r| r.done))
    }

    async fn get_rollups(
        &self,
        _program_id: Pubkey,
    ) -> Result<Vec<RollupInfoLocal>, EmulatorBackendError> {
        let req = self.base_request(self.chain_id, vec![]);
        let resp: Vec<RollupInfo> = self.call("emulator_get_rollups", req).await?;
        resp.into_iter()
            .map(RollupInfoLocal::try_from)
            .collect::<Result<Vec<_>, String>>()
            .map_err(EmulatorBackendError::BadInput)
    }

    async fn upgrade_auth_key(&self, _program_id: Pubkey) -> Result<Pubkey, EmulatorBackendError> {
        let req = self.base_request(self.chain_id, vec![]);
        let resp: Base58Pubkey = self.call("emulator_upgrade_auth_key", req).await?;
        Pubkey::try_from(&resp).map_err(EmulatorBackendError::BadInput)
    }

    async fn rent_exempt(&self, data_len: usize) -> Result<u64, EmulatorBackendError> {
        let req = RentRequest {
            base: self.base_request(self.chain_id, vec![]),
            data_len: data_len as u64,
        };
        self.call("emulator_rent_exempt", req).await
    }

    async fn version(&self) -> Result<String, EmulatorBackendError> {
        self.call_no_params("emulator_version").await
    }
}

impl TryFrom<RomeAccountWire> for RomeAccountLike {
    type Error = String;
    fn try_from(w: RomeAccountWire) -> Result<Self, Self::Error> {
        Ok(Self {
            lamports: w.lamports,
            data: w.data,
            owner: Pubkey::try_from(&w.owner)?,
            executable: w.executable,
            writable: w.writable,
            signer: w.signer,
        })
    }
}

impl TryFrom<ItemWire> for ItemLike {
    type Error = String;
    fn try_from(w: ItemWire) -> Result<Self, Self::Error> {
        Ok(Self {
            account: w.account.try_into()?,
            address: w.address.map(H160::from),
        })
    }
}

impl From<ExitReasonWire> for ExitReasonLike {
    fn from(w: ExitReasonWire) -> Self {
        match w {
            ExitReasonWire::StepLimitReached => ExitReasonLike::StepLimitReached,
            ExitReasonWire::Succeed(s) => ExitReasonLike::Succeed(s),
            ExitReasonWire::Error(s) => ExitReasonLike::Error(s),
            ExitReasonWire::Revert(s) => ExitReasonLike::Revert(s),
            ExitReasonWire::Fatal(s) => ExitReasonLike::Fatal(s),
        }
    }
}

impl From<VmWire> for VmLike {
    fn from(w: VmWire) -> Self {
        Self {
            exit_reason: w.exit_reason.into(),
            return_value: w.return_value.map(|r| r.0),
            steps_executed: w.steps_executed,
            iteration_count: w.iteration_count,
            exec_iteration_count: w.exec_iteration_count,
        }
    }
}

impl From<FlowWire> for FlowLike {
    fn from(w: FlowWire) -> Self {
        match w {
            FlowWire::Atomic => FlowLike::Atomic,
            FlowWire::Iterative => FlowLike::Iterative,
            FlowWire::Unknown => FlowLike::Unknown,
        }
    }
}

impl TryFrom<EmulationWire> for EmulationLike {
    type Error = String;
    fn try_from(w: EmulationWire) -> Result<Self, Self::Error> {
        let accounts: Vec<(Pubkey, ItemLike)> = w
            .accounts
            .into_iter()
            .map(|(k, v)| -> Result<(Pubkey, ItemLike), String> {
                Ok((Pubkey::try_from(&k)?, ItemLike::try_from(v)?))
            })
            .collect::<Result<_, _>>()?;

        let original: Vec<(Pubkey, Account)> = w
            .original
            .into_iter()
            .map(|(k, v)| -> Result<(Pubkey, Account), String> {
                Ok((Pubkey::try_from(&k)?, Account::try_from(v)?))
            })
            .collect::<Result<_, _>>()?;

        let upgradeable_elf: Vec<(Pubkey, Account)> = w
            .upgradeable_elf
            .into_iter()
            .map(|(k, v)| -> Result<(Pubkey, Account), String> {
                Ok((Pubkey::try_from(&k)?, Account::try_from(v)?))
            })
            .collect::<Result<_, _>>()?;

        let storage: Vec<(H160, Vec<(U256, bool)>)> = w
            .storage
            .into_iter()
            .map(|(h, slots)| {
                (
                    H160::from(h),
                    slots
                        .into_iter()
                        .map(|s| (u256_from_wire_le(&s.slot), s.is_original))
                        .collect(),
                )
            })
            .collect();

        Ok(Self {
            accounts,
            original,
            upgradeable_elf,
            storage,
            vm: w.vm.map(Into::into),
            alloc: w.alloc,
            dealloc: w.dealloc,
            alloc_payed: w.alloc_payed,
            dealloc_payed: w.dealloc_payed,
            gas: w.gas,
            syscalls: w.syscalls,
            flow: w.flow.into(),
        })
    }
}

impl TryFrom<RollupInfo> for RollupInfoLocal {
    type Error = String;
    fn try_from(r: RollupInfo) -> Result<Self, Self::Error> {
        let mint = r.mint.as_ref().map(Pubkey::try_from).transpose()?;
        Ok(Self {
            chain: r.chain,
            mint,
            slot: r.slot,
            single_state: r.single_state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee_types::ErrorObject;

    #[test]
    fn code_3_maps_to_revert_with_data() {
        let e = jsonrpsee_core::ClientError::Call(ErrorObject::owned(
            3,
            "execution reverted: LS",
            Some("0x08c379a0".to_string()),
        ));
        match eth_call_error(e) {
            EmulatorBackendError::Revert(msg, data) => {
                assert_eq!(msg, "execution reverted: LS");
                assert_eq!(data, "0x08c379a0");
            }
            other => panic!("expected Revert, got {other:?}"),
        }
    }

    #[test]
    fn non_revert_error_stays_rpc() {
        let e = jsonrpsee_core::ClientError::Call(ErrorObject::owned(
            -32003,
            "registry error",
            None::<()>,
        ));
        assert!(matches!(eth_call_error(e), EmulatorBackendError::Rpc(_)));
    }
}
