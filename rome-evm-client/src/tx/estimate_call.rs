use {
    crate::{emulation_api::EmulationApi, price_manager::writable_keys, Emulation},
    crate::{
        error::ProgramResult,
        rome_evm::{origin::priority_lamports, SIG_VERIFY_COST},
        tx::{builder::use_holder, iterative::Request, TxBuilder},
        tx::{AtomicCall, IterativeTx},
    },
    ethers::prelude::{Eip1559TransactionRequest, TransactionRequest},
    ethers::types::transaction::eip2718::TypedTransaction,
    rome_evm::TRANSMIT_CHUNK_SIZE,
    rome_solana::batch::OwnedAtomicIxBatch,
    solana_compute_budget::compute_budget_limits::MAX_COMPUTE_UNIT_LIMIT,
    solana_sdk::signer::keypair::Keypair,
    std::time::Instant,
};

impl TxBuilder {
    pub async fn estimate_gas(&self, call: &TransactionRequest) -> ProgramResult<u64> {
        let started = Instant::now();
        let cluster_price = self.priority_mgr.as_ref().map(|a| a.cu_price());
        tracing::info!("Estimation gas");

        let mut atomic_call = AtomicCall::new(
            self.program_id,
            call.clone(),
            self.rpc_client.clone(),
            self.store.clone(),
            self.upgradeable_elf.clone(),
            cluster_price,
        )
        .with_measure_unlimited_log(self.measure_unlimited_log);
        let atomic_started = Instant::now();
        let atomic_ix = atomic_call.ix();
        match &atomic_ix {
            Ok(()) => tracing::info!(
                target: "estimate_timing",
                elapsed_ms = atomic_started.elapsed().as_millis(),
                "atomic estimate preflight"
            ),
            Err(error) => tracing::warn!(
                target: "estimate_timing",
                error = %error,
                elapsed_ms = atomic_started.elapsed().as_millis(),
                "atomic estimate preflight failed"
            ),
        }
        atomic_ix?;

        // Per-account pricing only: price from the accounts the emulation wrote, with the
        // same lookup the send uses, so the estimate reserves the price the send will bid
        // (µlamports per CU). Off, the cluster price stands.
        let cu_price = if self.per_account() {
            let keys = writable_keys(
                atomic_call.emulation.as_ref().expect("emulation expected"),
                &atomic_call.payer,
                &self.program_id,
                &self.rome_wallets,
            );
            self.price_for(&keys, cluster_price).await
        } else {
            cluster_price
        };

        let atomic = atomic_call.is_atomic()?;
        let gas = if atomic {
            let quote_started = Instant::now();
            let result = self.atomic_gas(atomic_call, cu_price).await;
            match &result {
                Ok(gas) => tracing::info!(
                    target: "estimate_timing",
                    route = "atomic",
                    gas,
                    elapsed_ms = quote_started.elapsed().as_millis(),
                    "atomic estimate quote"
                ),
                Err(error) => tracing::warn!(
                    target: "estimate_timing",
                    route = "atomic",
                    error = %error,
                    elapsed_ms = quote_started.elapsed().as_millis(),
                    "atomic estimate quote failed"
                ),
            }
            result?
        } else {
            let mut it_tx = IterativeTx::new_call(
                self.program_id,
                self.chain_id,
                self.rpc_client.clone(),
                call.clone(),
                self.store.clone(),
                self.upgradeable_elf.clone(),
                cu_price,
            )?
            .with_consolidate_high_heap(self.consolidate_high_heap)
            .with_measure_unlimited_log(self.measure_unlimited_log);
            let plan_started = Instant::now();
            let plan = it_tx.ixs();
            match &plan {
                Ok(()) => tracing::info!(
                    target: "estimate_timing",
                    route = "iterative",
                    planned_legs = ?it_tx.ixs.as_ref().map(|ixs| ixs.len()),
                    elapsed_ms = plan_started.elapsed().as_millis(),
                    "iterative estimate plan"
                ),
                Err(error) => tracing::warn!(
                    target: "estimate_timing",
                    route = "iterative",
                    error = %error,
                    elapsed_ms = plan_started.elapsed().as_millis(),
                    "iterative estimate plan failed"
                ),
            }
            plan?;
            let quote_started = Instant::now();
            let result = self.iterative_gas(it_tx, cu_price).await;
            match &result {
                Ok(gas) => tracing::info!(
                    target: "estimate_timing",
                    route = "iterative",
                    gas,
                    elapsed_ms = quote_started.elapsed().as_millis(),
                    "iterative estimate quote"
                ),
                Err(error) => tracing::warn!(
                    target: "estimate_timing",
                    route = "iterative",
                    error = %error,
                    elapsed_ms = quote_started.elapsed().as_millis(),
                    "iterative estimate quote failed"
                ),
            }
            result?
        };

        tracing::info!(target: "estimate_timing", route = if atomic { "atomic" } else { "iterative" }, gas,
            elapsed_ms = started.elapsed().as_millis(), "gas estimate complete");

        Ok(gas.max(21_000))
    }

    pub async fn atomic_gas(&self, call: AtomicCall, cu_price: Option<u64>) -> ProgramResult<u64> {
        let ix = call.ix.as_ref().unwrap();
        let emu = call.emulation.as_ref().unwrap();
        let len = call.typed_1559.rlp().len();

        let pri_lamports = Self::pri_lamports(call.cu, cu_price)?;
        let mut gas = self.holder_fee(ix, emu, len)?;
        gas += pri_lamports;

        Ok(gas)
    }
    pub async fn iterative_gas(
        &self,
        call: IterativeTx,
        cu_price: Option<u64>,
    ) -> ProgramResult<u64> {
        tracing::info!("Estimating iterative tx");

        let ix = call
            .ixs
            .as_ref()
            .unwrap()
            .last()
            .expect("no instructions in iterative Tx")
            .clone();
        let emu = call.emulation.as_ref().unwrap();
        let len = match &call.request {
            Request::Call((rlp, _)) => rlp.len(),
            _ => unreachable!(),
        };

        let pri_lamports = Self::pri_lamports(call.cu, cu_price)?;
        let mut gas = self.holder_fee(&ix, emu, len)?;
        gas += pri_lamports * call.ixs.as_ref().unwrap().len() as u64;
        gas += (SIG_VERIFY_COST + pri_lamports) * 10;

        Ok(gas)
    }
    fn holder_fee(
        &self,
        ix: &OwnedAtomicIxBatch,
        emu: &Emulation,
        rlp_len: usize,
    ) -> ProgramResult<u64> {
        let pk = Keypair::new();
        let holder = use_holder(ix, &pk)?;
        if holder {
            tracing::info!("Estimating: holder is needed");
        }

        Ok(emu.gas().saturating_add(holder_sig_fee(holder, rlp_len)))
    }
    fn pri_lamports(cu_: Option<u32>, cu_price: Option<u64>) -> ProgramResult<u64> {
        if let Some(price) = cu_price {
            let cu = cu_.unwrap_or(MAX_COMPUTE_UNIT_LIMIT);
            let fee = priority_lamports(cu, price)?;

            return Ok(fee);
        }

        Ok(0)
    }
}

/// Signature fees of the holder's transmit transactions, lamports; 0 without a holder.
pub(crate) fn holder_sig_fee(holder: bool, rlp_len: usize) -> u64 {
    if !holder {
        return 0;
    }
    let cnt = rlp_len as u64 / TRANSMIT_CHUNK_SIZE + 1 + 1; //  rlp_signed > rlp
    SIG_VERIFY_COST * cnt
}

pub fn call_to_eip1559_typed(call: TransactionRequest) -> TypedTransaction {
    let typed_tx: TypedTransaction = call.into();
    let eip1559: Eip1559TransactionRequest = typed_tx.into();
    let typed_1559: TypedTransaction = eip1559.into();

    typed_1559
}

#[cfg(test)]
mod estimate_parity_tests {
    use super::*;
    use crate::tx::{
        atomic::{EXTRA_CU, SENT_CU_PAD},
        atomic_call,
        cu_pad::CuPad,
    };

    // estimate_gas prices against the FLAT estimate pad
    // (`EXTRA_CU + atomic_call::EXTRA_CU_CALL` = flat 100K, measured-independent); the
    // SENT tx that actually lands stamps its pri_fee off the bounded
    // `SENT_CU_PAD` (≤10%, capped at 50K). The flat pad must always dominate
    // the bounded one so `eth_estimateGas` never under-quotes what the sent
    // tx charges, at any realistic measured-cu / price pair.
    #[test]
    fn estimate_covers_stamped_charge() {
        let estimate_pad = CuPad::Flat(EXTRA_CU + atomic_call::EXTRA_CU_CALL);

        for measured in [
            0u32,
            1_000,
            83_241,
            500_000,
            1_000_000,
            MAX_COMPUTE_UNIT_LIMIT,
        ] {
            for price in [1u64, 5, 1_000, 1_000_000] {
                let estimate_cu = estimate_pad.apply(measured);
                let sent_cu = SENT_CU_PAD.apply(measured);

                let estimate_pri = priority_lamports(estimate_cu, price).unwrap();
                let sent_pri = priority_lamports(sent_cu, price).unwrap();

                assert!(
                    estimate_pri >= sent_pri,
                    "estimate pri_lamports({estimate_cu}, {price})={estimate_pri} must be >= \
                     stamped pri_lamports({sent_cu}, {price})={sent_pri} (measured={measured})"
                );
            }
        }
    }
}
