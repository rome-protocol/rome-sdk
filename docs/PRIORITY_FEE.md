# Solana priority fee

How a Rome transaction bids for inclusion on Solana, and how the user pays for it.

A Rome transaction is a Solana transaction, so inclusion priority is bought with a Solana
priority fee. The price is in microlamports per compute unit (the unit
`getRecentPrioritizationFees` returns). Rome sends v1 transactions, which carry the charge as
a flat lamport total, `ceil(CU x price / 1e6)`, where `CU` is the compute-unit limit of the
transaction.

The SDK does not raise the price from a wallet's `maxPriorityFeePerGas`.

## Settings

The SDK takes a `PriFeeCfg` (`rome-evm-client/src/price_manager/priority_fee_cfg.rs`):

| Field | Default | Meaning |
|---|---|---|
| `cu_price_percentile` | 90 | Percentile of the recent fee samples that is bid. |
| `min_microlamports` | 1 | Bid when the sample window is empty or all zero. With `per_account`, also the floor of the per-account bid. |
| `max_microlamports` | 0 | Upper limit of the bid. 0 means no limit. |
| `per_account` | `false` | Price each transaction from the accounts it writes. |
| `account_cache_ms` | 2000 | How long one per-account price is reused. |
| `account_timeout_ms` | 250 | Longest wait for the per-account lookup before the cluster price is used. |

The proxy exposes these under its `priority_fee` configuration block. The bid is on by default:
with no block the proxy uses the defaults above, and `enabled: false` turns it off. See the
proxy documentation in [rome-apps](https://github.com/rome-protocol/rome-apps) for the block
and its poll interval.

## Which price a transaction bids

Atomic and iterative transactions bid the same way.

**Cluster price.** `RpcFeeMgr` polls `getRecentPrioritizationFees` in the background. The price
is `min_microlamports` when the window is empty or all zero, otherwise the configured
percentile as it is (even if that is 0), then capped at `max_microlamports`. Every leg of an
iterative transaction carries the same price and the same compute-unit limit.

**Per-account price (`per_account`, off by default).** After the first emulation the price is
looked up for the accounts the transaction writes: the percentile of their samples, raised to
`min_microlamports` and capped at `max_microlamports`. An error, a timeout or an empty reply
uses the cluster price.

The accounts used are the writable accounts of the emulation that are not signers, not the
payer and not Rome's own, sorted and de-duplicated. Accounts owned by the Rome EVM program
(balance accounts, holders, storage, state) are left out by owner. The 64 treasury wallets and
the SOL wallet are owned by the system program, so they are left out by derivation
(`rome_wallets`). Pools, mints, token accounts and other program state set the price. A
transaction with no such account (a plain EVM transfer) uses the cluster price. Accounts that
only Rome writes but does not own, for example SPL token accounts whose authority is a Rome
PDA, stay in the set.

The estimate and the send build the set from the same call and do the same lookup, so within
`account_cache_ms` they bid the same price.

**Fit at send (always).** Before sending, the bid is lowered to the largest price whose
estimated charge (legs x `ceil(CU x price / 1e6)`, including the holder surcharge when a
holder account is used) fits in what the signed gas limit leaves after the fixed charge. There
is no floor: a short quote lowers the bid, down to 0, instead of failing the transaction with
`InsufficientGas`. A lowered bid is logged as `priority bid lowered to fit the signed gas
limit`. The fit only lowers a bid. With no fee recipient the user is not charged, so the fit
is skipped.

**Baseline first (`per_account` on).** A positive price adds the 8-byte v1 priority field,
which can push a transaction that fits at the cluster price over the packet size or the
account limit, or change its route. So the send first plans the baseline exactly as with
`per_account` off. It then plans at the per-account price and uses that plan only if planning
succeeded, the composed transaction passes the account, packet and holder checks, the bid was
not fit back to the cluster price, and the route is the same (atomic stays atomic, holder
stays holder, iterative keeps the same number of legs). Otherwise the baseline is sent, with
one log line naming the reason. Nothing is transmitted before the chosen plan has been
verified.

## What the user pays

The SDK puts the priority charge of one leg, `ceil(CU limit x price / 1e6)` lamports (the
rounding Solana applies to each transaction), into the Rome instruction data, and the Rome EVM
program adds it to the gas the user pays. An atomic transaction is charged it once. An
iterative transaction is charged it with each iteration's signature fee; the commit step also
covers the two remaining transactions of the session, so it charges three.

## Estimate and charge

`eth_estimateGas` must cover the eventual charge, so the estimate reserves priority at the
price the send is expected to bid:

- atomic: the emulated gas, the holder signature fees when a holder is needed, and one leg of
  priority;
- iterative: the emulated gas, the holder signature fees, the priority of every planned leg,
  and ten spare legs (`SIG_VERIFY_COST` plus priority each) for legs a single emulation pass
  does not see.

If the market price rises between the estimate and the send, the fit at send lowers the bid to
what the signed gas limit still covers.

## Code map

- `rome-evm-client/src/price_manager/priority_fee_mgr.rs`, `priority_fee_cfg.rs`: the cluster
  poll, the per-account lookup (`writable_keys`, `cu_price_for`) and
  `clamp_price_to_budget`.
- `rome-evm-client/src/tx/builder.rs`: the fit at send and the baseline-first planning.
- `rome-evm-client/src/tx/estimate_call.rs`: the estimate.
