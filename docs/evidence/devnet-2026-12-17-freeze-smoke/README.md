# Freeze smoke run on the local devnet, 2026-12-17

The off-chain changes since the Preprod reference run ([preprod-2026-12-16](../preprod-2026-12-16/README.md)), exercised
on the local devnet before the audit freeze. These are the spec v0.5 gaps closed in [audit/plan.md](../../audit/plan.md),
*Spec and code*. Same devnet as [the 2026-12-16 runs](../devnet-2026-12-16/README.md): node 2.1.300 (`2.1.300-7de85eaf`),
indexer 4.4.101, proof server 9.0.2, with image digests in `logs/setup.txt`. Nothing ran on Preprod, and no `.compact`
source, compiled artifact or verifier key changed. `scripts/verifier-manifest.mjs --check` passed: the compiled keys
match `contracts/verifier-keys.json` (`logs/verifier-manifest-check.log`).

**Rules.** Every contract was deployed frozen (`MN_DEPLOY_AUTHORITY=frozen`), and every service required it
(`MN_REQUIRE_FROZEN=1`). All four channel contracts read back as committee 0, threshold 1, counter 0, status `frozen`
(`logs/authority-readback.txt`). The output went through the `project_id` filter, which matched nothing (local
devnet). No seed is logged; the empty facilitator's seed was random and never written.

**Code.** Branch `contract-v0.4.0` at `720d81f` ("Spec v0.5 gaps closed before the audit freeze"). `freeze-codes`
ran last, on exactly that code. M3 and m2 ran first, on that tree minus two later edits:
- the channel manager's check of chain state before it acts on a facilitator's `withdrawal_pending`;
- the `freeze-codes` fix for the empty wallet (below).

Neither run reaches the first edit: neither has an exit settled through a remote facilitator.

| Run | Exit | Seconds | Result |
|---|---|---|---|
| M3, 50 paid calls per mode, stock `@x402/fetch` and `@x402/express` (`logs/m3-50-frozen.log`) | 0 | 503 | 31 of 31 checks; 21 transactions. 5 transactions per mode: unshielded 1.818 DUST, shielded 3.094 DUST. Paid round trip p95 16.1 ms (unshielded) and 21.1 ms (shielded) |
| M2 lifecycle (a), Jubjub (`logs/m2-a-jubjub-frozen.log`) | 0 | 201 | 6 of 6 checks; 8 transactions |
| `m3/src/freeze-codes.ts`, first try (`logs/freeze-codes-try1-empty-wallet-ready.log`) | 1 | 603 | Harness failure, nothing submitted: the empty facilitator's `wallet.ready()` waits for a DUST coin, which a wallet with no DUST never gets. Fixed: the script waits 15 s for its sync and records its DUST state instead |
| `freeze-codes`, rerun (`logs/freeze-codes.log`) | 0 | 223 | 11 of 11 checks; 8 transactions (below) |

## The new codes on the wire (`freeze-codes`)

One unshielded Jubjub channel of 10,000 on a frozen deployment `0ca6bfc9…`, `withdrawDelay` 900 s (conformant). Two
facilitators run the stock facilitator wire (`facilitatorServer` over `x402Facilitator`), called through the stock
`HTTPFacilitatorClient`. The first is on a wallet with no NIGHT and no DUST (0 DUST coins, 0 Speck), the second on
the funded devnet wallet.

| Step | Request | Answer |
|---|---|---|
| Gap 2 | `POST /settle` claim of 300, facilitator with no DUST | `invalid_batch_settlement_midnight_facilitator_insufficient_balance`, after one contention retry. The wallet's own failure: `Wallet.InsufficientFunds: Insufficient Funds: could not balance dust`. `channelStates[0]`: open, nothing claimed. Nothing submitted |
| | The same voucher, funded facilitator | Success, amount 300, transaction `00a322ac…40b8`. Nobody signed again |
| | The funder's `startExit`, deadline = block time + 900 + 600 | Exiting |
| Gap 1 | `POST /verify`, `voucher` payload of 500 | `invalid_batch_settlement_midnight_withdrawal_pending`, `extra.channelState` = `{ balance 10000, totalClaimed 300, withdrawRequestedAt 1797523728, status "exiting" }` |
| | `POST /verify`, claim of 500 | `withdrawal_pending`, the same `channelState` |
| | `POST /settle`, claim of 500 | `withdrawal_pending`, `channelState` and `channelStates[0].status` "exiting" |
| | The payee gate, the same voucher | `withdrawal_pending` (the code of its 402), `exitingState` with status "exiting" |
| Close-out | `POST /settle`, close of 500, exit lane | Success, `0037e8e6…b5d5`; RefundPending |
| | The funder's own `finalizeExit` | `0084d984…074a`: Closed, claimed 500, refunded 9,500 |

`withdrawRequestedAt` is the exit deadline (1797524628) minus `withdrawDelay` (900), as the spec defines it.

## After this run: the channel manager checks the chain first

Since this run, the channel manager no longer closes on a facilitator's word alone. On `withdrawal_pending` it reads
the channel's status from chain state first, from the contract's ledger when it has a registry, else its event view.
- **Chain state shows the channel exiting:** it closes at once.
- **Otherwise:** it logs a warning naming the facilitator (`withdrawal-pending-unconfirmed`) and takes no action.

None of this folder's runs exercises that path. `services/test/spec-gaps-v05.test.ts` covers it in two tests:
- a facilitator claims `withdrawal_pending` for an Open channel: no close, a warning;
- a channel really exiting, with the event view lagging: the manager closes at once.

## Scans

`bench/src/scan-evidence.ts` over this folder, with its positive control: see `logs/scan-evidence.txt`.
