# Onchain evidence, v0.3.0, local devnet (2026-11-20)

`scripts/evidence-local.sh` at `a57b7e3`, on this repository's devnet (node 2.1.101, indexer-standalone 4.4.101,
proof server 9.0.2), contracts v0.3.0 (Compact 0.36.1). Started 2026-11-20T21:53:13Z, done 2026-11-21T02:25:36Z.
Raw logs and outputs are in `bench/out/` (git-ignored).

| Step | Exit | Seconds | Result |
|---|---|---|---|
| M2s lifecycles b, e, a, c, d, x, w | 0 | 1043 | no failures; audit viewer reconstructs 8 of 8 channels and matches ground truth; leak scan 387 needles over 42 dumps, 0 hits, positive control 23 hits; SR-09 0 of 37 secrets in 79 files (15.3 MB) and 3 container logs, positive control found |
| SR-06 exit liveness A-D, key compromise E | 0 | 2104 | 12 checks ok; A-D loss 0; E kill switch immediate, loss 750000 <= bound 750000, startExit to finalizeExit 1603 s (900 s dispute window) |
| M3, 1,000 paid calls per custody mode | 0 | 462 | no failures; all 1000 payments verify against receiptHead anchors in both modes; shielded reconstruction 0 discrepancies; unshielded 4 txs 1.327 DUST, shielded 5 txs 2.675 DUST |
| M3, request binding by server id | 0 | 468 | no failures; unshielded 4 txs 1.397 DUST, shielded 5 txs 2.773 DUST |
| Scale month, shared channels | 0 | 2431 | 10 agents, 20 vendors, 30 days; 49,773 payments (51 refused over cap); 23 channels in 2 shards; 273 txs, 90.2 DUST |
| Scale month, per-agent channels | 0 | 9835 | 49,824 payments, none refused; 202 channels; 1,310 txs, 461.5 DUST |

Added 2026-11-24, after `bench/src/m2-lifecycle.ts` was imported (it had been left out of the first copy):

| Step | Exit | Result |
|---|---|---|
| M2 lifecycles a–d, unshielded, Jubjub and P-256 | 0 | 28 of 28 checks; audit zero discrepancies over 5 channels per scheme (`m2-local-2026-11-24T00-52-21-484Z`). Lifecycle b checks SR-12's close on exit; the harness had expected a `finalizeExit` since before SR-12 |
| M3 again on `@x402/*` 2.32.0 | 0 | 31 of 31 checks (`m3-local-2026-11-23T23-59-32-923Z`) |

Added 2026-11-24, after the spec v0.4 behaviour (`6170ae5`: `settlement_pending`, the retry refusals with
`channelStates[]`, `voucherManager`, `maxClaimChannels`, 128-bit nonces, the MIP-0008 instance check, CORS):

| Step | Exit | Result |
|---|---|---|
| M3, 1,000 paid calls per custody mode | 0 | 31 of 31 checks (`m3-local-2026-11-24T04-23-24-060Z`); p95 13.7 ms unshielded, 12.9 ms shielded; unshielded 4 txs 1.583 DUST, shielded 5 txs 3.093 DUST. Every wallet passed the instance check before opening (`undeployed`, unregistered, local mode) |
| Saved wallet state, devnet genesis wallet | 0 | First open synced in 4.1 s and saved a sealed snapshot (mode 600); the second resumed from it in 0.6 s with the same balances (11 token types, 5 NIGHT UTXOs, 7 DUST coins); `wallet-state.ts discard` removed it |

Added 2026-11-24, after `bench/src/shared-lifecycle.ts` was imported (shared company-vendor channels, L1–L11, Jubjub
build; local only):

| Step | Exit | Result |
|---|---|---|
| Shared-channel lifecycles, unshielded | 1 (run) | 16 of 16 checks (`shared-lifecycle-local-2026-11-24T04-59-32-243Z`): L1–L11, including the batching facilitator's two claims (one per vendor channel) in one transaction; 11 transactions, 4.131 DUST; compromise drill pause 23.6 s as the paying agents saw it, planned rotation 0 s over 128 calls |
| Shared-channel lifecycles, shielded | 1 (run) | 15 of 16 checks (same run): L1–L10 pass; compromise drill pause 52.3 s, planned rotation 0 s over 151 calls; 10 transactions, 6.668 DUST. **L11 fails:** the node refused the transaction carrying two shielded `claim` calls, "guaranteed execution would fail: ran out of gas budget". The same check passed on the pre-release ledger-9 stack before this repository's import (devnet and Stagenet, October 2026); on ledger 9.1.0.1 two shielded claims exceed the guaranteed-phase budget. One shielded claim per transaction lands (every other shielded claim in this run and in M2s/M3) |
