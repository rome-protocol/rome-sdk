use {
    crate::{
        batch::{AtomicIxBatch, Context, IxExecStepBatch},
        solana_rpc_client::SolanaRpcClient,
    },
    ethers::types::{Address, TxHash, U256},
    rome_evm::{
        accounts::{AccountType, Data},
        pda::Pda,
        H160, SIG_VERIFY_COST, TREASURE_LAMPORTS,
    },
    rome_obs::{meter::OtelMeter, KeyValue, Value},
    solana_sdk::{
        account::Account, account_info::IntoAccountInfo, pubkey::Pubkey, rent::Rent, sysvar::Sysvar,
    },
    std::{collections::HashMap, sync::Arc},
};

type Result<T> = anyhow::Result<T>;

#[derive(Debug, Clone)]
enum Step {
    Init,
    InProgress,
    End,
}
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    wei: HashMap<Address, U256>,
    accs: HashMap<Pubkey, Account>,
}
#[derive(Debug, Clone, Default)]
pub struct State {
    iter_cnt: usize,
    init: Snapshot,
    present: Snapshot,
}
impl State {
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub struct Tracker {
    state: State,
    ctx: Context,
    step: Step,
    client: Arc<dyn SolanaRpcClient>,
}

impl Tracker {
    /// Reuses the provided (pooled) RPC client instead of constructing a new
    /// `RpcClient` per transaction. Previously this built a fresh client (and
    /// connection pool) on every tx, and `sync_rpc_client()` built another per
    /// balance read — both opening + dropping TLS connections to the Solana RPC.
    pub fn new(client: Arc<dyn SolanaRpcClient>, ctx: Context) -> Self {
        Tracker {
            state: State::default(),
            ctx,
            step: Step::Init,
            client,
        }
    }

    pub fn hash(&self) -> TxHash {
        self.ctx.hash
    }

    fn fee_wei(&self) -> Result<Option<U256>> {
        if let Some(addr) = self.ctx.fee_recipient {
            let init = self
                .state
                .init
                .wei
                .get(&addr)
                .ok_or(anyhow::anyhow!("fee_recipient balance not found: {}", addr))?;
            let present = self
                .state
                .present
                .wei
                .get(&addr)
                .ok_or(anyhow::anyhow!("fee_recipient balance not found: {}", addr))?;

            if present >= init {
                Ok(Some(present.checked_sub(*init).unwrap()))
            } else {
                Err(anyhow::anyhow!("fee_recipient wei-balance decreased"))
            }
        } else {
            Ok(None)
        }
    }

    pub async fn advance<'a>(&mut self, batch: &'a IxExecStepBatch<'a>) -> Result<()> {
        let (ixs, len) = match batch {
            IxExecStepBatch::Single(ixs, _ver) => (ixs, 1),
            IxExecStepBatch::Parallel(vec, _ver) => (vec.last().unwrap(), vec.len()),
            IxExecStepBatch::ParallelUnchecked(vec, _ver) => (vec.last().unwrap(), vec.len()),
            IxExecStepBatch::End => {
                self.step = Step::End;
                return self.eval_gas().await;
            }
            _ => return Ok(()),
        };

        self.state.iter_cnt += len;

        match &self.step {
            Step::Init => {
                if let Some(addr) = self.ctx.fee_recipient {
                    self.state.init.wei.insert(addr, self.wei(addr)?);
                }
            }
            Step::End => unreachable!(),
            _ => {}
        }
        self.step = Step::InProgress;

        let keys = self.filter_keys(ixs)?;
        let dump = self.dump(keys.iter()).await?;
        self.state.init.accs.extend(dump.into_iter());

        Ok(())
    }

    fn filter_keys(&self, ixs: &AtomicIxBatch) -> Result<Vec<Pubkey>> {
        let pda = Pda::new_(&self.ctx.program_id, self.ctx.chain_id);
        let (tx_holder, _) = pda.tx_holder_key(&self.ctx.payer, self.ctx.holder);
        let (state_holder, _) = pda.state_holder_key(&self.ctx.payer, self.ctx.holder);

        let keys = ixs
            .iter()
            .find(|ix| ix.program_id == self.ctx.program_id)
            .ok_or(anyhow::anyhow!("rome-evm instruction not found"))?
            .accounts
            .iter()
            .filter(|meta| {
                !self.state.init.accs.contains_key(&meta.pubkey)
                && meta.pubkey != tx_holder         // these accounts do not affect the gas consumption
                && meta.pubkey != state_holder
            })
            .map(|m| m.pubkey)
            .collect::<Vec<_>>();

        Ok(keys)
    }
    pub async fn dump<'a, I: Iterator<Item = &'a Pubkey> + Clone>(
        &self,
        iter: I,
    ) -> Result<HashMap<Pubkey, Account>> {
        let futs = iter.clone().map(|k| self.get(k)).collect::<Vec<_>>();

        let accs = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .collect::<Result<Vec<_>>>()?;

        let map = iter
            .zip(accs.into_iter())
            .map(|(key, acc)| (key.clone(), acc))
            .collect::<HashMap<Pubkey, Account>>();

        Ok(map)
    }

    fn rent_fee_recipient(&self) -> Result<u64> {
        let Some(addr) = self.ctx.fee_recipient else {
            return Ok(0);
        };

        let addr = H160::from_slice(addr.as_bytes());

        let pda = Pda::new_(&self.ctx.program_id, self.ctx.chain_id);
        let (key, _) = pda.balance_key(&addr);

        let init = self
            .state
            .init
            .accs
            .get(&key)
            .ok_or(anyhow::anyhow!("pda not found {}", key))?;
        let present = &self
            .state
            .present
            .accs
            .get(&key)
            .ok_or(anyhow::anyhow!("pda not found {}", key))?;

        if init.lamports == 0 {
            if present.lamports > 0 && present.owner == self.ctx.program_id {
                return Ok(present.lamports);
            }
        }

        Ok(0)
    }

    pub async fn eval_gas(&mut self) -> Result<()> {
        if self.ctx.fee_recipient.is_none() {
            return Ok(());
        }
        let addr = self.ctx.fee_recipient.unwrap();
        self.state.present.wei.insert(addr, self.wei(addr)?);

        let iter = self.state.init.accs.keys();
        self.state.present.accs = self.dump(iter).await?;

        let paid_rent = self.paid_rent_diff()?;
        let gas_value = paid_rent.values().sum::<u64>()
            + TREASURE_LAMPORTS
            + (self.state.iter_cnt as u64) * SIG_VERIFY_COST
            - self.rent_fee_recipient()?;

        let expect = U256::from(gas_value)
            * self
                .ctx
                .gas_price
                .ok_or(anyhow::anyhow!("gas_price expected"))?;
        let actual = self.fee_wei()?.unwrap();

        if actual != expect {
            let msg = format!(
                "gas consumption discrepancy: expected {}, actual {}",
                expect, actual
            );
            self.count_err(msg);
        }

        Ok(())
    }

    pub fn paid_rent_diff(&mut self) -> Result<HashMap<Pubkey, u64>> {
        let mut map = HashMap::new();

        for (key, acc1) in self.state.init.accs.iter_mut() {
            let mut acc2 = self
                .state
                .present
                .accs
                .get(key)
                .cloned()
                .ok_or(anyhow::anyhow!("account not found {}", key))?;

            if acc2.owner == self.ctx.program_id {
                let lamports = match (acc1.data.len(), acc2.data.len()) {
                    (0, 0) => continue, // unified liquidity account
                    (0, b) => Ok(Rent::get()?.minimum_balance(b)),
                    (a, b) if a == b => Ok(0),
                    (a, b) => {
                        if a > b {
                            Err(anyhow::anyhow!("account deallocated {}", key))
                        } else {
                            Ok(Rent::get()?.minimum_balance(b) - Rent::get()?.minimum_balance(a))
                        }
                    }
                };

                let info = (key, &mut acc2).into_account_info();

                if AccountType::from_account(&info).unwrap().is_paid() {
                    map.insert(info.key.clone(), lamports?);
                }
            }
        }

        Ok(map)
    }

    #[cfg(feature = "emulator-inproc")]
    pub fn wei(&self, address: Address) -> Result<U256> {
        let value = emulator::eth_get_balance(
            &self.ctx.program_id,
            &rome_evm::H160::from(address.0),
            self.client.get_account_storage(),
            self.ctx.chain_id,
        )?;

        let mut buf = [0; 32];
        value.to_big_endian(&mut buf);

        Ok(U256::from_big_endian(&buf))
    }

    /// TODO(emulator-rpc): `emulator::eth_get_balance` has no RPC-backend
    /// counterpart yet — `advance`/`eval_gas` (both unconditional) call this,
    /// so it stays present as a stub rather than propagating the cfg further.
    #[cfg(all(feature = "emulator-rpc", not(feature = "emulator-inproc")))]
    pub fn wei(&self, _address: Address) -> Result<U256> {
        unimplemented!("emulator-rpc: Tracker::wei is not yet implemented")
    }

    pub async fn get(&self, key: &Pubkey) -> Result<Account> {
        let acc = self
            .client
            .get_account_with_commitment(key, self.client.commitment())
            .await?
            .value;

        Ok(acc.unwrap_or_default())
    }

    pub fn count_err(&self, msg: String) {
        let attr = vec![
            KeyValue::new("hash", Value::String(self.ctx.hash.to_string().into())),
            KeyValue::new("type", Value::String(self.ctx.prefix.clone().into())),
            KeyValue::new("msg", Value::String(msg.into())),
        ];

        if let Some(metrics) = OtelMeter::get() {
            metrics.count("tracker_error".into(), Some(&attr))
        }
    }
}
