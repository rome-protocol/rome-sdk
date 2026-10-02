use {
    crate::error::{ProgramResult, RomeEvmError},
    ethers::types::Address,
    rand::Rng,
    rome_solana::payer::SolanaKeyPayer,
    solana_sdk::{
        pubkey::Pubkey,
        signer::{keypair::Keypair, Signer},
    },
    std::{
        collections::BTreeMap,
        mem::size_of,
        path::PathBuf,
        sync::{Arc, Mutex},
    },
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ResourceType {
    FeeRecipients(Vec<Address>),
    Holders(u64),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PayerConfig {
    payer_keypair: PathBuf,
    fee_recipients: Option<Vec<Address>>,
    number_holders: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Payer {
    pub payer_keypair: Arc<Keypair>,
    pub resource_type: ResourceType,
}

impl PayerConfig {
    pub fn fee_recipients(&self) -> &Option<Vec<Address>> {
        &self.fee_recipients
    }
    pub fn payer_keypair(&self) -> &PathBuf {
        &self.payer_keypair
    }
}

impl Payer {
    pub async fn from_config(cfg: &PayerConfig) -> anyhow::Result<Payer> {
        let solana_payer = SolanaKeyPayer::read_from_file(&cfg.payer_keypair).await?;
        if cfg.number_holders.is_none() && cfg.fee_recipients.is_none()
            || cfg.number_holders.is_some() && cfg.fee_recipients.is_some()
        {
            return Err(anyhow::anyhow!(
                "Failed to parse payers from config: fee_recipients or holders expected"
            ));
        }

        let resource_type = if let Some(accs) = cfg.fee_recipients.as_ref() {
            ResourceType::FeeRecipients(accs.clone())
        } else {
            ResourceType::Holders(cfg.number_holders.unwrap())
        };

        Ok(Self {
            payer_keypair: Arc::new(solana_payer.payer),
            resource_type,
        })
    }

    pub async fn from_config_list(list: &[PayerConfig]) -> anyhow::Result<Vec<Payer>> {
        let mut vec = vec![];

        for cfg in list.iter() {
            vec.push(Self::from_config(cfg).await?)
        }

        Ok(vec)
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ResourceItem {
    pub payer_keypair: Arc<Keypair>,
    pub holder: u64,
    pub fee_recipient: Option<Address>,
}

impl ResourceItem {
    pub fn from_payer(payer: Payer) -> Vec<Self> {
        match payer.resource_type {
            ResourceType::FeeRecipients(fee) => fee
                .into_iter()
                .enumerate()
                .map(|(ix, recipient)| ResourceItem {
                    payer_keypair: payer.payer_keypair.clone(),
                    holder: ix as u64,
                    fee_recipient: Some(recipient),
                })
                .collect::<Vec<_>>(),
            ResourceType::Holders(number) => (0_u64..number)
                .map(|holder| Self {
                    payer_keypair: payer.payer_keypair.clone(),
                    holder,
                    fee_recipient: None,
                })
                .collect::<Vec<_>>(),
        }
    }
}

pub trait ResourceItemCollector: Send + Sync {
    fn consume(&self, item: ResourceItem);
}

#[derive(Clone, Debug)]
pub struct ResourceFactory(Arc<Mutex<Vec<ResourceItem>>>);

impl ResourceFactory {
    pub fn from_payers(payers: Vec<Payer>) -> Self {
        let items = payers
            .into_iter()
            .map(ResourceItem::from_payer)
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .rev()
            .collect::<Vec<_>>();

        Self(Arc::new(Mutex::new(items)))
    }

    pub fn from_item(item: ResourceItem) -> Self {
        Self(Arc::new(Mutex::new(vec![item])))
    }

    pub async fn get(&self) -> ProgramResult<Resource> {
        loop {
            {
                let mut lock = self.0.lock()?;

                if !lock.is_empty() {
                    let i = rand::thread_rng().gen_range(0..lock.len());
                    let item = lock.get(i).cloned().unwrap();
                    lock.drain(i..i + 1);

                    return Ok(Resource {
                        item,
                        collector: self.0.clone(),
                    });
                }
            }

            tracing::debug!("no available resourced, yielding");
            tokio::task::yield_now().await;
        }
    }

    /// A funded payer pubkey for emulation (`eth_call` / `estimateGas`) WITHOUT
    /// leasing a pool slot. `estimateGas`'s `apply_fee` debits this signer's
    /// lamports, so it must be funded — pool payers always are. Non-draining,
    /// so reads never contend for the submission lease or busy-yield on empty.
    pub fn read_signer(&self) -> ProgramResult<Pubkey> {
        let lock = self.0.lock()?;
        let item = lock
            .first()
            .ok_or_else(|| RomeEvmError::Custom("no payer available for read signer".to_string()))?;
        Ok(item.payer_keypair.pubkey())
    }

    pub fn fee_recipients(&self) -> ProgramResult<Vec<Address>> {
        let lock = self.0.lock()?;
        let vec = lock
            .iter()
            .filter_map(|a| a.fee_recipient)
            .collect::<Vec<_>>();

        Ok(vec)
    }

    pub fn get_resources(&self) -> ProgramResult<Vec<(Pubkey, Vec<Address>)>> {
        let lock = self.0.lock()?;
        let mut map = BTreeMap::<Pubkey, Vec<Address>>::new();
        for item in lock.iter() {
            let mut vec = if let Some(a) = item.fee_recipient {
                vec![a]
            } else {
                vec![]
            };
            map.entry(item.payer_keypair.pubkey())
                .and_modify(|a| a.append(&mut vec))
                .or_insert(vec);
        }
        Ok(map.into_iter().collect())
    }
}

impl ResourceItemCollector for Mutex<Vec<ResourceItem>> {
    fn consume(&self, item: ResourceItem) {
        match self.lock() {
            Ok(mut lock) => lock.push(item.clone()),
            Err(e) => tracing::error!("Resources get mutex error: {}", e),
        }
    }
}

pub struct Resource {
    pub item: ResourceItem,
    pub collector: Arc<dyn ResourceItemCollector>,
}

impl Resource {
    pub fn holder(&self) -> [u8; size_of::<u64>()] {
        self.item.holder.to_le_bytes()
    }
    pub fn holder_index(&self) -> u64 {
        self.item.holder
    }
    pub fn payer(&self) -> Arc<Keypair> {
        self.item.payer_keypair.clone()
    }
    pub fn payer_key(&self) -> Pubkey {
        self.item.payer_keypair.pubkey()
    }
    pub fn fee_recipient(&self) -> Vec<u8> {
        if self.item.fee_recipient.is_none() {
            return vec![0];
        }

        let mut data = vec![1];
        data.extend_from_slice(self.item.fee_recipient.unwrap().as_bytes());
        data
    }
    pub fn fee_recipient_address(&self) -> Option<Address> {
        self.item.fee_recipient
    }

    /// pay_fee tag | [H160 iff tag==1] | pri_fee: u64 LE — the mandatory
    /// priority-fee field DoTx-family ix data carries, read on-chain
    /// by `rome_evm::api::split_fee`. `pri_fee` is a fixed-width field so it
    /// can be re-stamped in place once (cu_limit, cu_price) are final — see
    /// [`pri_fee_offset_before_rlp`] / [`pri_fee_offset_terminal`] /
    /// [`restamp_pri_fee_at`]. Composers build with `pri_fee=0` before
    /// emulation/measurement, then restamp.
    ///
    /// NOTE: the offset of this field's 8 bytes WITHIN A FULL BUILT IX is
    /// NOT `1 + 20·has_recipient` — every `tx_data`-family fn prefixes this
    /// block with its own instruction-specific header (discriminant tag,
    /// holder index, session, hash, chain_id, ...), so that offset is only
    /// valid against a bare `fee_block()` buffer with nothing before it.
    /// Restamping the correct field in a full ix requires computing the
    /// offset from the KNOWN TAIL shape instead (see the two fns above) —
    /// this was the SDK-side re-stamp bug.
    pub fn fee_block(&self, pri_fee: u64) -> Vec<u8> {
        let mut data = self.fee_recipient();
        data.extend_from_slice(&pri_fee.to_le_bytes());
        data
    }
}

/// The pri_fee to stamp into DoTx-family ix data for a `(cu_limit, cu_price)`
/// pair — `0` when either is absent/zero (unpriced tx), single-sourced with
/// the composed batch's v1 `TransactionConfig.priority_fee` via
/// `rome_solana::batch::priority_lamports`.
pub fn pri_fee_for(cu: Option<u32>, price: Option<u64>) -> ProgramResult<u64> {
    match (cu, price.filter(|&p| p > 0)) {
        (Some(cu), Some(price)) => rome_solana::batch::priority_lamports(cu, price)
            .map_err(|e| RomeEvmError::Custom(format!("priority fee overflow: {e}"))),
        _ => Ok(0),
    }
}

/// Absolute offset of the 8-byte pri_fee LE field within a FULL built ix
/// whose fee block is immediately followed by a trailing `rlp` — the
/// `DoTx` / `DoTxIterative` shape (`tx_data`/`tx_data_tx` append `rlp` right
/// after `fee_block`). Computed from the tail so it's correct regardless of
/// whatever instruction-specific header (discriminant, holder, session,
/// limit, ...) precedes the fee block — see the note on [`Resource::fee_block`].
pub fn pri_fee_offset_before_rlp(data_len: usize, rlp_len: usize) -> usize {
    data_len - rlp_len - 8
}

/// Absolute offset of the 8-byte pri_fee LE field within a FULL built ix
/// whose fee block is TERMINAL — the `DoTxHolder` / `DoTxHolderIterative`
/// shape (no `rlp` in ix data at all; the signed tx is read on-chain from
/// the holder account). The field is simply the ix data's last 8 bytes.
pub fn pri_fee_offset_terminal(data_len: usize) -> usize {
    data_len - 8
}

/// Overwrite the 8-byte pri_fee LE field at the given ABSOLUTE offset (from
/// [`pri_fee_offset_before_rlp`] / [`pri_fee_offset_terminal`]) in place,
/// without disturbing anything else — used to stamp the operator-attested
/// priority once `cu_limit`/`cu_price` are final, after the 0-priced build
/// was already used for emulation/measurement.
pub fn restamp_pri_fee_at(data: &mut [u8], offset: usize, pri_fee: u64) {
    data[offset..offset + 8].copy_from_slice(&pri_fee.to_le_bytes());
}

impl Drop for Resource {
    fn drop(&mut self) {
        self.collector.consume(self.item.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item_with(kp: Arc<Keypair>) -> ResourceItem {
        ResourceItem {
            payer_keypair: kp,
            holder: 0,
            fee_recipient: None,
        }
    }

    #[test]
    fn read_signer_returns_funded_pubkey_without_draining() {
        let kp = Arc::new(Keypair::new());
        let expected = kp.pubkey();
        let factory = ResourceFactory::from_item(item_with(kp));

        // returns the payer pubkey
        assert_eq!(factory.read_signer().expect("read_signer"), expected);

        // repeated reads never drain the pool (no exclusive lease for reads)
        for _ in 0..10 {
            assert_eq!(factory.read_signer().unwrap(), expected);
        }
        assert_eq!(
            factory.0.lock().unwrap().len(),
            1,
            "read_signer must not drain the pool"
        );
    }

    #[test]
    fn read_signer_is_not_gated_by_pool_size() {
        // The read path must not be bounded by the submission pool's size (the
        // earlier "256" ceiling). read_signer never leases, so a 1-item pool
        // serves an unbounded number of reads — reads are gated by no number.
        let kp = Arc::new(Keypair::new());
        let expected = kp.pubkey();
        let factory = ResourceFactory::from_item(item_with(kp));

        for _ in 0..1024 {
            assert_eq!(factory.read_signer().unwrap(), expected);
        }
        assert_eq!(
            factory.0.lock().unwrap().len(),
            1,
            "1024 reads off a 1-item pool must not consume a slot (no numeric gate)"
        );
    }

    fn resource_with(item: ResourceItem) -> Resource {
        Resource {
            item,
            collector: Arc::new(Mutex::new(Vec::<ResourceItem>::new())),
        }
    }

    #[test]
    fn fee_block_appends_pri_fee_after_the_fee_recipient_header() {
        let resource = resource_with(item_with(Arc::new(Keypair::new())));

        let block = resource.fee_block(777);
        assert_eq!(&block[..1], &[0u8], "unpriced fee_recipient header (no recipient)");
        assert_eq!(
            u64::from_le_bytes(block[1..9].try_into().unwrap()),
            777,
            "pri_fee must be the 8 LE bytes right after the fee_recipient header"
        );
    }

    #[test]
    fn restamp_pri_fee_overwrites_in_place_without_disturbing_the_rest() {
        let resource = resource_with(item_with(Arc::new(Keypair::new())));

        let mut data = resource.fee_block(0);
        data.extend_from_slice(b"rlp-tail");

        let offset = pri_fee_offset_before_rlp(data.len(), b"rlp-tail".len());
        restamp_pri_fee_at(&mut data, offset, 42);

        assert_eq!(u64::from_le_bytes(data[1..9].try_into().unwrap()), 42);
        assert_eq!(&data[9..], b"rlp-tail", "restamp must not touch anything past the fixed-width field");
    }

    #[test]
    fn pri_fee_for_is_zero_when_unpriced_or_no_cu() {
        assert_eq!(pri_fee_for(Some(133_241), None).unwrap(), 0);
        assert_eq!(pri_fee_for(Some(133_241), Some(0)).unwrap(), 0);
        assert_eq!(pri_fee_for(None, Some(5)).unwrap(), 0);
    }

    #[test]
    fn pri_fee_for_matches_priority_lamports() {
        let cu = 133_241u32;
        let price = 5u64;
        assert_eq!(
            pri_fee_for(Some(cu), Some(price)).unwrap(),
            rome_solana::batch::priority_lamports(cu, price).unwrap(),
        );
    }

    // the DoTx-family ix-data pri_fee field and the composed v1
    // TransactionConfig's priority_fee must be single-sourced — both derive
    // from `priority_lamports(cu, price)`. Parses the stamped bytes with the
    // program's own `split_fee` chokepoint (rome-evm
    // `program/src/api/mod.rs`) rather than re-deriving the offset by hand.
    #[cfg(feature = "emulator-inproc")]
    #[test]
    fn stamped_ixdata_priority_equals_v1_config() {
        use rome_solana::batch::{priority_lamports, OwnedAtomicIxBatch};
        use solana_sdk::instruction::Instruction;

        let cu = 133_241u32;
        let price = 5u64;
        let pri = priority_lamports(cu, price).unwrap();

        let resource = resource_with(item_with(Arc::new(Keypair::new())));
        let mut data = resource.fee_block(0);
        data.extend_from_slice(b"rlp");
        let offset = pri_fee_offset_before_rlp(data.len(), b"rlp".len());
        restamp_pri_fee_at(&mut data, offset, pri);

        let (_, stamped_pri_fee, rest) = crate::rome_evm::api::split_fee(&data).unwrap();
        assert_eq!(rest, b"rlp");

        let ix = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![],
            data,
        };
        let batch = OwnedAtomicIxBatch::new_composible_owned(ix, None, Some(cu), None, Some(price));
        let config = batch.v1_config().unwrap();

        assert_eq!(
            stamped_pri_fee,
            config.priority_fee.unwrap_or(0),
            "stamped ix-data pri_fee must equal the composed batch's v1 priority_fee"
        );
    }

    // ---- BLOCKER regression: restamp must use a layout-aware ABSOLUTE
    // offset against the FULL built ix, not an offset relative to a bare
    // fee_block() buffer. Each of the 4 DoTx-family shapes carries an
    // instruction-specific prefix (discriminant tag + holder/session/limit/
    // hash/chain_id) BEFORE the fee block — a fee-block-relative offset
    // lands inside that prefix (or the rlp) instead, corrupting a real field
    // while leaving the true pri_fee at 0 (silent zero-priority charge).
    //
    // Each test below builds the EXACT byte layout the real `tx_data`-family
    // fn produces (tag included, since that's what `ix.data` is end to end),
    // restamps via the fixed layout-aware helpers, strips the tag (mirrors
    // the on-chain entrypoint's `&d[1..]` dispatch), and parses back with
    // the PROGRAM'S OWN `split_fee` / per-handler `args` — proving both the
    // recovered pri_fee AND every other field survive intact.
    #[cfg(feature = "emulator-inproc")]
    mod full_ix_roundtrip_tests {
        use super::*;
        use rome_evm::api::{do_tx_holder, do_tx_holder_iterative, do_tx_iterative, split_fee};

        const KNOWN_PRI_FEE: u64 = 77_777;

        fn resource_variants() -> [Resource; 2] {
            [
                resource_with(item_with(Arc::new(Keypair::new()))), // no fee_recipient
                resource_with(ResourceItem {
                    payer_keypair: Arc::new(Keypair::new()),
                    holder: 0,
                    fee_recipient: Some(Address::random()),
                }),
            ]
        }

        // DoTx: [tag] | fee_block | rlp — fee block precedes a trailing rlp.
        #[test]
        fn do_tx_layout_survives_restamp() {
            for resource in resource_variants() {
                let rlp = b"deadbeef-rlp".to_vec();

                let mut data = vec![crate::instruction::Instruction::DoTx as u8];
                data.append(&mut resource.fee_block(0));
                data.extend_from_slice(&rlp);

                let offset = pri_fee_offset_before_rlp(data.len(), rlp.len());
                restamp_pri_fee_at(&mut data, offset, KNOWN_PRI_FEE);

                let (fee_addr, pri_fee, rest) = split_fee(&data[1..]).unwrap();
                assert_eq!(pri_fee, KNOWN_PRI_FEE, "pri_fee must survive the restamp intact");
                assert_eq!(fee_addr, resource.fee_recipient_address().map(cast_addr));
                assert_eq!(rest, rlp.as_slice(), "rlp must be untouched by the restamp");
            }
        }

        // DoTxHolder: [tag] | holder(8) | hash(32) | chain_id(8) | fee_block
        // — fee block is TERMINAL (rlp lives in the on-chain holder account).
        // This is the layout the original bug corrupted the `holder` index in.
        #[test]
        fn do_tx_holder_layout_survives_restamp() {
            for resource in resource_variants() {
                let holder = 42u64;
                let hash = [0xABu8; 32];
                let chain_id = 7u64;

                let mut data = vec![crate::instruction::Instruction::DoTxHolder as u8];
                data.extend(holder.to_le_bytes());
                data.extend(hash);
                data.extend(chain_id.to_le_bytes());
                data.append(&mut resource.fee_block(0));

                let offset = pri_fee_offset_terminal(data.len());
                restamp_pri_fee_at(&mut data, offset, KNOWN_PRI_FEE);

                let (got_holder, got_hash, got_chain, fee_addr, pri_fee) =
                    do_tx_holder::args(&data[1..]).unwrap();
                assert_eq!(pri_fee, KNOWN_PRI_FEE, "pri_fee must survive the restamp intact");
                assert_eq!(got_holder, holder, "holder index must not be corrupted");
                assert_eq!(got_hash.as_bytes(), &hash);
                assert_eq!(got_chain, chain_id);
                assert_eq!(fee_addr, resource.fee_recipient_address().map(cast_addr));
            }
        }

        // DoTxIterative: [tag] | unique(8) | session(8) | holder(8) | limit(8)
        // | fee_block | rlp — THE silent-drain case: a fee-block-relative
        // offset lands inside `unique`, corrupting it while the real pri_fee
        // stays 0 (operator-drain: priced iterative txs charge nothing).
        #[test]
        fn do_tx_iterative_layout_survives_restamp() {
            for resource in resource_variants() {
                let unique = 1u64;
                let session = 2u64;
                let holder = 3u64;
                let limit = 4u64;
                let rlp = b"iterative-rlp".to_vec();

                let mut data = vec![crate::instruction::Instruction::DoTxIterative as u8];
                data.extend(unique.to_le_bytes());
                data.extend(session.to_le_bytes());
                data.extend(holder.to_le_bytes());
                data.extend(limit.to_le_bytes());
                data.append(&mut resource.fee_block(0));
                data.extend_from_slice(&rlp);

                let offset = pri_fee_offset_before_rlp(data.len(), rlp.len());
                restamp_pri_fee_at(&mut data, offset, KNOWN_PRI_FEE);

                let (got_session, got_holder, got_limit, fee_addr, pri_fee, got_rlp) =
                    do_tx_iterative::args(&data[1..]).unwrap();
                assert_eq!(
                    pri_fee, KNOWN_PRI_FEE,
                    "pri_fee must survive the restamp intact — a fee-block-relative offset \
                     leaves this at 0 (silent operator drain)"
                );
                assert_eq!(got_session, session, "session must not be corrupted");
                assert_eq!(got_holder, holder, "holder must not be corrupted");
                assert_eq!(got_limit, limit, "limit must not be corrupted");
                assert_eq!(fee_addr, resource.fee_recipient_address().map(cast_addr));
                assert_eq!(got_rlp, rlp.as_slice(), "rlp must be untouched by the restamp");
            }
        }

        // DoTxHolderIterative: [tag] | unique(8) | session(8) | holder(8) |
        // limit(8) | hash(32) | chain_id(8) | fee_block — TERMINAL, same
        // silent-drain risk as the plain iterative shape, on a longer prefix.
        #[test]
        fn do_tx_holder_iterative_layout_survives_restamp() {
            for resource in resource_variants() {
                let unique = 10u64;
                let session = 20u64;
                let holder = 30u64;
                let limit = 40u64;
                let hash = [0xCDu8; 32];
                let chain_id = 99u64;

                let mut data = vec![crate::instruction::Instruction::DoTxHolderIterative as u8];
                data.extend(unique.to_le_bytes());
                data.extend(session.to_le_bytes());
                data.extend(holder.to_le_bytes());
                data.extend(limit.to_le_bytes());
                data.extend(hash);
                data.extend(chain_id.to_le_bytes());
                data.append(&mut resource.fee_block(0));

                let offset = pri_fee_offset_terminal(data.len());
                restamp_pri_fee_at(&mut data, offset, KNOWN_PRI_FEE);

                let (got_session, got_holder, got_limit, got_hash, got_chain, fee_addr, pri_fee) =
                    do_tx_holder_iterative::args(&data[1..]).unwrap();
                assert_eq!(pri_fee, KNOWN_PRI_FEE, "pri_fee must survive the restamp intact");
                assert_eq!(got_session, session, "session must not be corrupted");
                assert_eq!(got_holder, holder, "holder must not be corrupted");
                assert_eq!(got_limit, limit, "limit must not be corrupted");
                assert_eq!(got_hash.as_bytes(), &hash);
                assert_eq!(got_chain, chain_id);
                assert_eq!(fee_addr, resource.fee_recipient_address().map(cast_addr));
            }
        }

        fn cast_addr(a: Address) -> rome_evm::H160 {
            rome_evm::H160::from_slice(a.as_bytes())
        }
    }
}
