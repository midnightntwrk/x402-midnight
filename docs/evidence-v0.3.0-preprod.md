# Evidence, contract revision v0.3.0, on Preprod

Complete, 2026-11-30 (started 2026-11-24). Scope as in [preprod-plan.md](preprod-plan.md): the M2s lifecycles, the
M2 lifecycles (both voucher schemes), and M3 (1,000 paid calls per custody mode), with the leak scans and their
positive controls, the SR-09 secret scan and the audit reconciliation. No scale months and no exit drills on Preprod;
one funder exit ran in the close-out, to end a channel a stopped run left open.

Every command checked MIP-0008's instance first: the node reported `Midnight Preprod` and genesis
`0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b`. Proving used the local proof server.
Fees are the indexer's `fee` per transaction, in DUST. Transaction ids are the ledger identifiers (`identifiers`, last).

## Wallets

| Role | Unshielded address |
|---|---|
| Treasury (`MN_SEED`) | `mn_addr_preprod15722nuwf6y5wme4ng8xlx55j5e2nf9c6me3k2gsru0hlardpwqnsgnem4r` |
| Payee (`MN_PAYEE_SEED`) | `mn_addr_preprod1s38uxzf4432ms8yvkp4qzp4l490svt6w5deh2amqvhy4jcad5skqqj9mga` |
| Facilitator (`MN_FACILITATOR_SEED`) | `mn_addr_preprod1t2868et4s865u9cqd7dk56urykrp726supn0hz9ywdejyqaj4j9q8z8zql` |

Each was funded with 5,000 tNIGHT from the faucet.

## Setup

| Step (UTC) | Result |
|---|---|
| `status`, 05:03–10:47 | First sync 20,373–20,594 s per wallet (about 5.7 h). Each wallet: 5,000 tNIGHT in one UTXO, unregistered, 0 DUST. The synced state was saved (sealed); every later command resumed from it in 5–11 s |
| `register`, 10:47–10:48 | One registration per wallet, each paying its fee from the DUST its NIGHT had generated since it arrived. Treasury `0049079ed8976e73dfc454c131d7afeb0a0d9d0e087b404ae7ab85f6b34aa01870` (0.289 DUST), payee `00ead3fba99c88383d908c8f7078352383177ab847aef5ad49089b492054a5e6f3`, facilitator `0073c20babd46bc16e5d2ca314a872b30c9d79ae2b9a947ada50ff9c88166a6d90`. DUST right after: 865.6, 865.1, 846.5 |
| `split 6`, first version, 10:49–14:25 | **Setup incident** (below): 23 transactions, 8.554 DUST, ended with 2 UTXOs instead of 6 |
| `split 6`, fixed, 14:56 | One transaction, `00cbd6c83852c7c34342767f8d28a60fd7b1307b5545dc1e1094b7ea5ffd6e4e5c`, 5 outputs of 833.333333 tNIGHT; the planner predicted 6 UTXOs and the wallet showed 6, all registered, none pending |

### Setup incident: the first split looped (23 transactions)

The first `split 6` sent one self-transfer of total/6 (833.333333 tNIGHT) at a time, until the treasury held 6 NIGHT
UTXOs, waiting up to 10 minutes after each for the count to grow, with no limit on attempts. The wallet SDK's
default coin selection spends the smallest coin first (`wallet-sdk-capabilities` `chooseCoin`). After the first
transfer the treasury held 833.333333 and 4,166.666667; every later transfer spent the 833.333333 coin with no change
and created an identical one, so the count stayed at 2 and the loop sent a transfer every 10 minutes and 18 seconds
until it was stopped at about 14:27.

The run log showed 17 transfers: it was written through `sed` to a file, which buffers, and stopping the task lost
the last lines. The indexer (`bench/src/address-txs.ts`, the treasury's unshielded transactions) shows 23, the last
at 14:25:48; none was pending afterwards. All 23 sent NIGHT back to the treasury, so no tNIGHT was lost. The cost
was DUST: 8.554 in all (0.548 for the first, useful one; 8.007 for the other 22).

| # | Time (UTC) | Transaction id | Fee (DUST) | Spent (tNIGHT) | Created (tNIGHT) |
|---|---|---|---|---|---|
| 1 | 10:49:12 | `00a74202222643beab2b96c0171df0b530fec5b3764ff2e106232c62bb40684855` | 0.548 | 5,000 | 833.333333, 4,166.666667 |
| 2 | 10:49:30 | `006c4f44ee59033997f5d8d90e7428156aecd04cbee1e52bcc3bb6b6c723b5a4b7` | 0.364 | 833.333333 | 833.333333 |
| 3 | 10:59:48 | `0096500c512cde465e86e6c7f84d5d837c5b0455543f17c309f897ef6569d80aec` | 0.364 | 833.333333 | 833.333333 |
| 4 | 11:10:06 | `00f1b30e73881398ad34421a401fbaf795df59b46f3986066b755f3c015c28c021` | 0.364 | 833.333333 | 833.333333 |
| 5 | 11:20:24 | `00b774d38d2992abf0f33e3a0e700fdea6b746bd0e462772947e409939276dd972` | 0.364 | 833.333333 | 833.333333 |
| 6 | 11:30:42 | `00dcf37ebcf907a54d0ef06c95aa8e5cec6d7733b76b08dc64b5297dd3dbdb75b5` | 0.364 | 833.333333 | 833.333333 |
| 7 | 11:41:00 | `00568cc87213fdede851fcfa3dd8cf437819abf32840c27ed971cac5d29760bb0b` | 0.364 | 833.333333 | 833.333333 |
| 8 | 11:51:18 | `009301ef7bee80e318a8ce36db00b5532559a0f7cf3fe610167c87252f9f4175ea` | 0.364 | 833.333333 | 833.333333 |
| 9 | 12:01:36 | `00b4ee6e96990fd990e2e65207283cf89228c933fe52577cc6f33a3f35b3fa35b5` | 0.364 | 833.333333 | 833.333333 |
| 10 | 12:11:54 | `004bf1883c7b6f2acdfc41ef4741d616d6dbe811a6613c40169894976beed513dc` | 0.364 | 833.333333 | 833.333333 |
| 11 | 12:22:12 | `00a21749d710d7f4ca6d3ce2484d9527cbfa2a876a8c789c05797d2c92574afedf` | 0.364 | 833.333333 | 833.333333 |
| 12 | 12:32:30 | `00ea94cdb7cf40d05f1b2cb95086b618c9bfc10ae380f1b01e92a98854124ff709` | 0.364 | 833.333333 | 833.333333 |
| 13 | 12:42:48 | `00801440635f12cb2fdd101c686a33133f932f61e7df35c3c8cf51adefea6191ee` | 0.364 | 833.333333 | 833.333333 |
| 14 | 12:53:06 | `00461317752efd5b8b3274af96a5abc4c87286ed4f98ac970374ae944a6d26715c` | 0.364 | 833.333333 | 833.333333 |
| 15 | 13:03:24 | `00d43b7bc5ea541b68bf366aeba727ccf8cd539a4eb683e2144977673cdf188c8b` | 0.364 | 833.333333 | 833.333333 |
| 16 | 13:13:42 | `006e612479c2179d2f0fdca017d92cb21166397b8132ea1aede2f46fa3af3897b7` | 0.364 | 833.333333 | 833.333333 |
| 17 | 13:24:00 | `00e9e24bf9d569615e580b1d084db141b77ce9107937590ff78c314c091185b115` | 0.364 | 833.333333 | 833.333333 |
| 18 | 13:34:18 | `00bb858f84af66eaa4259173c7d5a19504e4e23fa12f82eb3509fd65218e57d051` | 0.364 | 833.333333 | 833.333333 |
| 19 | 13:44:36 | `00b0e6932c1daf5e4246aa64530f3aefcd425c271b0572c71fd71acc64ac9bb35c` | 0.364 | 833.333333 | 833.333333 |
| 20 | 13:54:54 | `00f57283bf5995e04fe95b69094a2a3696bdde4a929bdd1ec13e28e6a27499beda` | 0.364 | 833.333333 | 833.333333 |
| 21 | 14:05:12 | `0091568a781b9ca7f881b643aa07ee7eb8730c66147b4760fbcb6c163b27b81d2a` | 0.364 | 833.333333 | 833.333333 |
| 22 | 14:15:30 | `00eb111d77c12d75d90757b701503aa232f111e6f2331ed7baf5a1084ad8a19fcb` | 0.364 | 833.333333 | 833.333333 |
| 23 | 14:25:48 | `00e50e8dd66e60b9b55fbd556c9b42b20b065c0f396c3ea4be4c787e70f404461c` | 0.364 | 833.333333 | 833.333333 |

**What changed:**

- `split` sends one transaction with n−1 equal outputs (the change is the n-th UTXO). It submits only if the
  planner (`packages/chain/src/split-plan.ts`, which models smallest-first selection and is tested against the SDK's
  `chooseCoin`) predicts exactly n, then checks the count once; anything else stops it with exit 1, no retry.
- Every script that submits on Preprod has a hard transaction limit per process (`packages/chain/src/tx-limit.ts`);
  the wallet refuses to open on Preprod until the script sets one. Limits: `preprod-setup.ts` status 0, register 3,
  split 1; M2s 110, M2 90, M3 48 (about 2.5 times the submissions of each local run: 44, 36, 19); `MN_TX_LIMIT` overrides.
- Retries are bounded and only for named conditions: the 138 fee retry (3 attempts) and DUST contention or a dropped
  submit connection (8 attempts, 15 s apart). Off the local devnet, the first failed check or failed lifecycle stops
  the run: no further lifecycles start; cleanup and the read-only audit and scans still run.
- Run logs are redacted line by line (`sed -l`), so a stopped run loses nothing.

### Setup incident: the first M2s run stopped with channels it could not end

The first M2s run (2026-11-24, 23:18–23:35 UTC, contract `68f3e3757c3210f60d7f0c489c8eef6b68e97cdb79c2879f46397f0500d46d4d`)
passed lifecycles b, a and c and stopped at d, as the stop-at-first-failure rule requires: 26 transactions; leak scan
0 of 237 needles, positive controls found; SR-09 0 of 25 secrets. Lifecycles e, x and w did not start.

**What failed.** d opens two channels and settles both in the same window from the payee wallet, which held one NIGHT
UTXO and so one DUST coin. The first claim (`00a3a085cb6cb70b1df70803f87022c70d81b5603108dae49ca2a4159f57ae4b5d`)
took the coin; the second failed in the wallet's balancing for lack of a DUST coin and was not retried. The
contention retry matched only midnight-js's outer error message, which never names DUST (review finding P-1 in
[docs/audit/review-findings.md](audit/review-findings.md): it would not have fired on any network). Fixed in
c5a5aa7: the retry reads the wallet's own error from the sanitized cause (`Wallet.InsufficientFunds`, "Insufficient
Funds: could not balance dust", reproduced on the local devnet), and the cause is now logged with every settle error.
The payee was then split into 6 NIGHT UTXOs (2026-11-30 16:14, one transaction,
`00ceb3bef247b32e36b97320b3182286e8e5c242d5a80553bd6f945d49ee554f28`; 6 UTXOs, all registered).

**What it left open.** Three channels, all holding only the run's own test tokens, minted by token contracts the run
deployed. Nothing of value is locked, and no tNIGHT is in any channel.

| Channel | Token | State after the run | Since |
|---|---|---|---|
| d, `906397951525321622845872748536317708758603992866173625368767049244512827194` | the run's shielded test token | Open, nothing claimed (deposit 9,544,371,513) | Its 100 paid calls were claimed on 2026-11-30 21:11 by `bench/src/settle-stranded.ts` (voucher from the payee's receipts, opening from the payee's encrypted store): `00f564263de87c90435695f293f3c5d1343b44b5cfca2ecfdb3c73c2d9299f5052`, 1,908,874,300. Still Open |
| d, `21760276802839609967475296361750667883877433566204211618245589090696617411790` | the run's shielded test token | Open, 100 calls claimed in the run | Still Open |
| leak-scan control, contract `e93a0221a5e34dc464bf6d715bb580c432f23422c04b5877160e52002dc4a151` | the run's unshielded control token | Open, 500 × price claimed (deposit 38,177,486,011) | Ended by the funder's unilateral exit on 2026-11-30 (Close-out, below); 28,633,114,511 back to the treasury |

**Why the d channels cannot be ended.** Each has its own payee secret, and the refund keys come from a refund master;
the harness generated both at random and held them only in memory. The run's encrypted private-state stores keep
only the last private state written per party: the payee's stores hold one channel's opening each and no payee
secret, and the funder's store holds the funder secret and only the last-opened channel's refund key. So neither
channel can be closed (`closeByPayee` needs the payee secret), and a funder exit would refund to keys whose secret
keys were never kept. Decision (2026-11-30): settle what can be settled (the claim above), leave both channels open,
and record them here as unrecoverable.

**The control channel** is different: its funder secret is in the run's store (`.state-ctl-f`, checked by key name
only) and an unshielded `finalizeExit` refunds to the treasury wallet, so the treasury could still end it with
`startExit` and, after the 900 s window, `finalizeExit`. Its payout went to a random address and cannot be spent.
Decision (2026-11-30): exit it, remainder to the treasury. Done; see Close-out.

**What changed.**

- Every secret a harness needs to close, exit or spend a refund is derived from a sealed master seed
  (`MN_HARNESS_MASTER`, `.env.preprod-harness.sealed`), the run label and the channel's nonce
  (`packages/chain/src/channel-keys.ts`). Each open is journaled (`channels.jsonl`, scope and index only) before it is
  submitted. This applies to M2s, M2 and M3, including the leak-scan control channel; the harnesses refuse to start
  off the local devnet without the master.
- `bench/src/close-out.ts` ends every channel a run left open, from a fresh process holding only the master, the
  wallet seeds and the journal. `bench/src/recovery-test.ts` kills each harness (SIGKILL) right after its opens and
  closes its channels that way, on the local devnet.
- Spec v0.4, Security and Trust: each party MUST store, durably and before the channel opens, every secret it needs
  to end the channel.

## DUST before the runs

`preprod-setup.ts status`, 2026-11-30 21:24 UTC (read-only; log `bench/out/preprod-status-2026-11-30T21-22-03Z.log`).
One node WebSocket connection failed during start-up and the wallet reconnected by itself; nothing was submitted.

| Wallet | tNIGHT | NIGHT UTXOs (registered) | DUST coins | DUST |
|---|---|---|---|---|
| Treasury | 5,000 | 6 (6) | 6 | 22,357.57 |
| Payee | 5,000 | 6 (6) | 7: 6 generating (about 128 each, since the split), 1 decaying (22,328.70, from the coin before the split) | 23,094.83 |
| Facilitator | 5,000 | 1 (1) | 1 | 23,851.33 |

## Runs

All three on 2026-11-30, in order, with the four sealed files (wallets, Blockfrost, private-state password, harness
master), each under its transaction limit and the stop-at-first-failure rule. None stopped. Out dirs are under
`bench/out/` (M2s, M2) and `m3/out/` (M3). DUST below is the sum of the wallets' own fee records (the proven fee per
submitted transaction); the per-address accounting from the indexer is under Close-out.

| Run (UTC) | Scope | Transactions (limit) | Result | DUST (fee records) |
|---|---|---|---|---|
| M2s, 21:29–21:50, `m2s-preprod-2026-11-30T21-29-43-805Z` | lifecycles b, e, a, c, d, x, w | 44 (110) | every check passed. Audit viewer: 8 of 8 channels reconstructed, zero discrepancies, timeline matches the ground truth. Leak scan: 0 hits over 387 needles in 42 dumps; positive control found (23 hits). SR-09: none of 38 secrets in 79 files (16.9 MB) or the container log; positive control found | 38.331 (42 txs, funder and payee) + 0.835 (2 txs, shared facilitator) |
| M2, 21:50–22:09, `m2-preprod-2026-11-30T21-50-28-637Z` | lifecycles a, b, c, d; jubjub and p256 | 40 (90) | every check passed, both builds; audit zero discrepancies; every channel closed | jubjub 5.140 (18 txs), p256 4.186 (18 txs), plus the token deploy and mint |
| M3, 22:09–22:17, `m3-preprod-2026-11-30T22-09-01-139Z` | 1,000 paid calls per custody mode through the stock x402 client | 19 (48) | 31 checks passed: auditor reconstructs every channel with zero discrepancies and verifies all 1,000 payments per mode against the on-chain anchors; public observer finds no amount, payout key or refund key in any shielded tx, state or event (32 needles); the shielded remainder (19,088,743,011) came back at the channel's fresh refund key | per 1,000 payments: unshielded 4 txs, 1.583 DUST; shielded 5 txs, 2.787 DUST |

**DUST contention.** M2s lifecycle d settled its two channels in the same window again: the claims landed 0.8 s
apart (`00538e16470a5e16a4581ca5a8587f582e29b6fd89215955d7d4cf46b1e5ae68d0`,
`007c8af198f5d7975354785347cbe26fd02bd33c28980982be4939e4ec98d60e04`) with zero contention retries, because the
payee now held 6 DUST coins. No settle error occurred in any run, so no wallet cause was logged on Preprod; the
contention form is the one reproduced on the local devnet (P-1).

**Channels left open by design.** Only M2s's leak-scan control channel (unshielded, the run's control token; deposit
38,177,486,011, 500 × price claimed). Its secrets are derived from the harness master and journaled: a read-only
`close-out.ts --dry-run` on each run dir found it and every other channel closed (M2s 8, M2 10, M3 3). It was closed
from a fresh process in the close-out, below.

## Close-out

2026-11-30, 23:34–23:58 UTC, as a planned, manual step. Three transactions, each script under its own transaction
limit; nothing was retried and nothing stopped. Fees are the indexer's (`bench/src/tx-fee.ts`, by identifier).

**Recovery path: close-out from a fresh process.** `bench/src/close-out.ts` on the M2s run dir
(`m2s-preprod-2026-11-30T21-29-43-805Z`), holding only the harness master, the wallet seeds and the run's journal. It
re-derived the control channel's secrets, found the other 8 channels already closed, and closed the control channel
with the payee's close at the claimed total, which refunds the rest in the same transaction. Limit 2, 1 submitted.
Log `bench/out/preprod-close-out-m2s-control-2026-11-30T23-34-29Z.log`; report `close-out-2026-11-30T23-34-36-172Z.json`
in the run dir.

| Step | Transaction | Result | Fee (DUST) |
|---|---|---|---|
| `closeByPayee` (at claimed), channel `10302001341861483585113443020508203987470746169530921758146620236916872404292` | `006f19e90117fd6344e3d5ea3de89bd30493b9713ac356e3bc92ed83bc8507ee3a` | Closed: claimed 9,544,371,500, refunded 28,633,114,511 to the treasury (claimed + refunded = deposit) | 0.317 |

**The funder's unilateral exit.** `bench/src/exit-stranded.ts` on the first M2s run's control channel (contract
`e93a0221a5e34dc464bf6d715bb580c432f23422c04b5877160e52002dc4a151`, run `m2s-preprod-2026-11-24T23-17-57-480Z`). It
read the funder secret from the run's encrypted store (by key name, never printed), checked that it is the funder of
exactly one channel on the contract and that the channel refunds to the treasury, then exited without the payee.
Limit 2, 2 submitted. Log `bench/out/preprod-exit-first-control-2026-11-30T23-37-24Z.log`.

| Step | Transaction | Result | Fee (DUST) |
|---|---|---|---|
| `startExit`, channel `45956466863918656642831935835099944762464677597864634803435822282883307633229`, deadline 23:55:30 (now + 900 s window + 180 s) | `00955cc320414d85c2f6509ab771869ef1fce4c2f374000fbcbe2416623d05baa2` (block 3,651,257, 23:37:36) | Exiting | 0.247 |
| `finalizeExit`, after the deadline + 120 s | `0011f08fcc3e30853ada59ad0aa568868dad6326596cc0edf8f5a35490ffd8bfc3` (block 3,651,458, 23:57:42) | Closed: 28,633,114,511 refunded to the treasury; claimed stays 9,544,371,500 | 0.309 |

**What is still open.** Only the first M2s run's two d channels (above, *unrecoverable*): the run's shielded test
token, nothing of value. Every other channel of every Preprod run is closed. No tNIGHT was ever in a channel.

**Per-address accounting.** tNIGHT and UTXOs from `preprod-setup.ts status` (read-only, 23:58 UTC, log
`bench/out/preprod-status-2026-11-30T23-58-10Z.log`); transactions from the indexer's history of each unshielded
address (`bench/src/address-txs.ts`). That history lists only the transactions that create or spend the address's own
unshielded outputs (funding, registration, splits, test-token mints, unshielded deposits and refunds); contract calls
paid in DUST alone do not appear there, and their fees are in the runs' fee records (Runs, above). DUST balances
include generation, so their change is not the fees paid.

| Wallet | tNIGHT start → end | NIGHT UTXOs (registered) | Unshielded txs in the indexer history | Setup fees paid (DUST) | DUST 21:24 → 23:58 | DUST coins |
|---|---|---|---|---|---|---|
| Treasury | 5,000 → 5,000 | 6 (6) | 55: faucet, registration, the 23-transaction split loop, the fixed split, then test-token mints, unshielded deposits and refunds (including both close-out refunds) | 0.289 registration, 8.554 split loop, 1.297 split | 22,357.57 → 22,645.18 | 6 |
| Payee | 5,000 → 5,000 | 6 (6) | 7: faucet, registration, the 6-UTXO split, 4 unshielded payouts from M3 | 0.289 registration, 1.283 split | 23,094.83 → 23,084.66 | 7 (6 generating, 1 decaying) |
| Facilitator | 5,000 → 5,000 | 1 (1) | 2: faucet, registration | 0.289 registration | 23,851.33 → 24,230.81 | 1 |

Each wallet still holds the 5,000 tNIGHT the faucet sent; every fee on Preprod was paid in DUST. The test tokens
the runs minted with their own token contracts have no value and are not accounted here.

**Leftover funds.** Nothing to return: no tNIGHT left the wallets, and every refund from the close-out went to the
treasury.

The Preprod evidence is complete.
