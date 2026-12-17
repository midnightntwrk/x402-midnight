# Preprod evidence, contract revision v0.4.0 (option A), 2026-12-16

**The reference evidence for the `v0.4.0` audit freeze and spec v0.5.** Branch `contract-v0.4.0`.
- **Lifecycles, M3 and the first SR-04c attempt:** at `67e4377`, which is `1ea261d` plus the Preprod gate for the
  item script.
- **The resumed items and the close-out:** at `f58762e`, which adds the approved SR-04c retry and diagnostic and
  `close-channel`.
- **No contract change:** contract sources and compiled artifacts are unchanged throughout.
- **Times:** 2026-12-16 22:49 UTC to 2026-12-17 00:21 UTC. Nothing on Mainnet.

**Since this run (2026-12-17).** Preprod ran at `b41f882`: its runs used `67e4377` and `f58762e`, and `b41f882` adds
only this folder and the evidence scanner. The audit freeze differs from it only by off-chain changes:
- `35dbb5c`: spec v0.5, and the wire format's amount limit (`amountFromWire` refuses amounts above 2^127 − 1);
- `720d81f`: the spec v0.5 gaps closed:
  - `withdrawal_pending`, `facilitator_insufficient_balance`, and the facilitator's request and transaction codes;
  - the channel manager checking chain state before acting on a facilitator's `withdrawal_pending`;
  - the 2^127 − 1 channel total, enforced off-chain;
  - the revision check: once for a frozen deployment, before every claim, close and deposit otherwise.

No contract source, compiled artifact or verifier key changed: `contracts/verifier-keys.json` and every `.compact`
file are identical to this run's. The local devnet
[freeze smoke run](../devnet-2026-12-17-freeze-smoke/README.md) covers these changes: M3 (50 calls per mode),
M2 lifecycle (a), and both new codes on the wire, all on frozen deployments.

**Rules.**
- **Secrets:** only from the sealed env files (`scripts/sealed-env.ts run`; the item script refuses otherwise).
- **Instance check:** every wallet checked the instance before submitting.
- **Transaction caps:** M2s 110, M2 90, M3 48, `sr04c` 11, `refusals` 4, `frozen-maintenance` 4, `close-channel` 4,
  close-out 2 per open channel.
- **Stop on the first unexpected failure.** It happened once (SR-04c, below).
- **Redaction:** every byte of output went through the `project_id` filter before it was written.
- **Frozen deployments:** every contract was deployed frozen (`MN_DEPLOY_AUTHORITY=frozen`), and every service
  required it (`MN_REQUIRE_FROZEN=1`). The only exceptions are the two one-key contracts that the refusal item
  deploys on purpose.
- **Proving:** the local proof server (9.0.2).

**Files.**
- `logs/`: every step's console output, redacted, and `run-summary.txt`.
- `scans/`:
  - the leak and secret scans, the item summaries and the close-outs;
  - `transactions.json`: every transaction resolved through the Preprod indexer, with identifier, hash, block, time,
    status and fee;
  - `deployments.json`: each contract's authority and keys, read back;
  - `wallets.json` and `preflight.json`.

**Explorer links.** Each transaction is linked by its block on Subscan
(`https://midnight-preprod.subscan.io/block/<height>`, checked on block 3,872,408). Per-transaction explorer links
could not be checked:
- Midnight Explorer returned HTTP 429.
- Subscan does not index Midnight transaction hashes.
- 1am renders client-side.

`transactions.json` holds every hash and identifier for a lookup.

## Preflight

| Check | Result |
|---|---|
| Blockfrost project id | Sealed `MN_BLOCKFROST_PROJECT_ID`; the first 8 hex characters of its SHA-256, `73cabaac`, match the hash printed when it was rotated (confirmed by the maintainer). The id is in no file here (searched, below) |
| Versions against Midnight's [Preprod support matrix](https://docs.midnight.network/relnotes/support-matrix#preprod-support-matrix) | Node `2.1.300-94333da9` (matrix 2.1.300); proof server 9.0.2 (matrix 9.0.2). The indexer is Blockfrost-hosted and does not expose its version (matrix 4.4.101) |
| Compile | Compact 0.37.0, full keys; `scripts/verifier-manifest.mjs --check` OK; sizes OK |
| Wallets before (each) | 5,000 tNIGHT and 25,000 DUST. Treasury `a794a9f1…` and payee `844fc309…` have 6 DUST coins each, facilitator `5a8fa3e5…` has 1. The run's estimated need was far below this |
| Facilitator wallet | Not split: M3's shared facilitator proves one transaction at a time, so one DUST coin is enough |

## Results

| # | Item | Result | Transactions (cap) | DUST (indexer `paidFees`) |
|---|---|---|---|---|
| 1 | Frozen deployments | Every contract this run deployed reads back from Preprod with committee 0, threshold 1, status `frozen`, and keys equal to the manifest: M2s, M2 (Jubjub, P-256), M3 (unshielded, shielded), SR-04c (×3), frozen maintenance (`scans/deployments.json`). The deploy helper also refuses to return a frozen deployment whose read-back differs, test tokens included | — | about 6.9 each (8.4 for P-256) |
| 2 | Maintenance attempt on a frozen channel contract (`19fadb66…`) | **Refused** by the node: `RpcError: 1010: Invalid Transaction: Custom error: 134` (`Malformed(KeyNotInCommittee)`). Never included. `claim`'s key is still deployed; the authority is unchanged | 1 deploy + 1 refused (4) | 6.873 (deploy) + 0 |
| 3 | M2s, shielded lifecycles b, e, a, c, d, x, w | **43 of 43 checks.** Audit viewer: 8 of 8 channels, zero discrepancies, timelines match. Leak scan: 0 hits over 387 needles in 42 dumps; positive control 23 hits. SR-09: none of 38 secrets in 66 files (15.1 MB) or the container log; positive control found | 45 (110) | 41.93 (44 resolved) |
| 4 | M2, unshielded a, b, c, d, Jubjub and P-256 | **28 of 28 checks**, including the close followed by the funder's own `finalizeExit` in its own transaction (lifecycle a, both builds) | 50 (90) | 29.86 (48 resolved) |
| 5 | M3, 1,000 paid calls per custody mode, stock `@x402/fetch` and `@x402/express` | **31 of 31 checks.** 5 on-chain transactions per mode. Public observer, shielded: 0 of 32 needles; unshielded positive control 36 hits. Auditor: both modes and the own-payee-secret channel reconstructed with zero discrepancies; all 1,000 payments per mode verify against the on-chain anchors | 21 (48) | per mode, below |
| 6 | SR-04c on-chain, option A, Jubjub | **Pass on the resumed run.** Attack (`topUp` + `startExit`, **one transaction**): `deposited − claimed` = 2^64, Exiting. The payee's close paid its **full 300**, leaving RefundPending. The funder's `finalizeExit` refunded **18446744073709551316** (2^64 − 300). Closed. The first run's attack was refused (below) | 8 (11) | 10.39 |
| 7 | SR-04c on-chain, option A, P-256 | **Pass.** Same as Jubjub: one-transaction attack at 2^64, the payee paid 300, the funder refunded 2^64 − 300 | 8 (11) | 11.94 |
| 8 | Revision refusals under `MN_REQUIRE_FROZEN=1` | **10 of 10 refused** with `ContractRevisionError`: payee gate at startup and at registration, facilitator, funder open and topUp. The 5 on the pre-option-A deployment (`ff1106b1…`) were refused for its `closeByPayee` and `finalizeExit` keys and its authority. The 5 on a current one-key deployment (`79ab0cf2…`) were refused because it is not frozen. The checks submitted nothing | 2 deploys (4) | 13.78 |
| 9 | Close-out | The first SR-04c channel (`3bcc5258…`, Open, 1,000 deposited): the payee's close at 0, then the funder's `finalizeExit` refunded 1,000. M2s's leak-scan control channel: closed by `close-out.ts` (close at the claimed total, then `finalizeExit`). Dry runs: M2 10 of 10 and M3 3 of 3 already closed | 2 + 2 | 0.551 + 0.552 |

**DUST per custody mode (M3, 1,000 calls, harness accounting over its 5 transactions per mode).**

| Mode | DUST | Treasury | Facilitator | Payee | Paid round trip p95 | 1,000 direct transfers, for comparison |
|---|---|---|---|---|---|---|
| Unshielded | 1.819 | 0.913 | 0.661 | 0.245 | 14.06 ms | 260.86 DUST (0.261 each) |
| Shielded | 3.092 | 2.200 | 0.628 | 0.264 | 13.16 ms | 308.06 DUST (0.308 each) |

**Whole run.** 135 on-chain transactions, 132.17 DUST in fees (`scans/transactions.json`); every one has status
SUCCESS. Most of the cost is the frozen deployments, about 6.9 DUST each. After the run, the payee and facilitator
were back at 25,000 DUST and the treasury at 24,886.6, regenerating. Each wallet still holds 5,000 tNIGHT.

## SR-04c: both attack runs

| Run | Attempt | Built on | Deadline margin | Node's response |
|---|---|---|---|---|
| First, `67e4377`, 23:43–23:45 UTC (channel `3bcc5258…`, open in block [3,872,085](https://midnight-preprod.subscan.io/block/3872085)) | 1 | Not recorded (the attempt logging was added after this run) | 90 s | **Refused**, never included: `RpcError: 1010: Invalid Transaction: Custom error: 104` (transcript mismatch), at 23:45:16. The run stopped, as its rules require |
| Resumed, `f58762e`, 00:10 UTC (Jubjub `167afde0…`) | 1 | indexer height 3,872,318 | 600 s | **Landed** in block [3,872,322](https://midnight-preprod.subscan.io/block/3872322), SUCCESS (`69429cb1…7825`) |
| Resumed, P-256 (`7b363f7e…`) | 1 | indexer height 3,872,350 | 600 s | **Landed** in block [3,872,355](https://midnight-preprod.subscan.io/block/3872355), SUCCESS (`d10d4746…0faf6`) |

The rebuild-on-104 and the transcript diagnostic were armed for the resumed runs but not needed: both attacks landed
on the first attempt.

**The first refusal's cause was not determined.** Preprod's node logs are not available here, and the refused
transaction was not captured.
- **What changed between the runs:** only the deadline margin (90 s → 600 s) and the attempt logging. That points to
  `startExit`'s block-time check, but does not prove it.
- **Against it:** a probe 10 minutes later measured the Blockfrost indexer 14–25 s behind the chain, and the refusal
  came 20 s after the open.
- **The other candidate**, a transaction built on state one block behind, was seen on the devnet with the same code
  (`../devnet-2026-12-16/README.md`, item 3).

Either way, the attack's shape is unchanged and it lands on both builds.

| Build | Deploy | Attack (one transaction) | Payee's close (300) | Funder's `finalizeExit` (2^64 − 300) |
|---|---|---|---|---|
| Jubjub | [3,872,312](https://midnight-preprod.subscan.io/block/3872312) `d8acc739…` | [3,872,322](https://midnight-preprod.subscan.io/block/3872322) `69429cb1…` | [3,872,327](https://midnight-preprod.subscan.io/block/3872327) `a4f97fdb…` | [3,872,330](https://midnight-preprod.subscan.io/block/3872330) `3bce7015…` |
| P-256 | [3,872,343](https://midnight-preprod.subscan.io/block/3872343) `4e1c9010…` | [3,872,355](https://midnight-preprod.subscan.io/block/3872355) `d10d4746…` | [3,872,361](https://midnight-preprod.subscan.io/block/3872361) `6d39c198…` | [3,872,365](https://midnight-preprod.subscan.io/block/3872365) `ee4417c1…` |

**Close-out transactions.**
- **First SR-04c channel:** close in [3,872,385](https://midnight-preprod.subscan.io/block/3872385) (`d59c3ec1…`),
  `finalizeExit` in [3,872,388](https://midnight-preprod.subscan.io/block/3872388) (`b87cdd39…`).
- **M2s control channel:** close in [3,872,408](https://midnight-preprod.subscan.io/block/3872408) (`55a09c14…`),
  `finalizeExit` in [3,872,412](https://midnight-preprod.subscan.io/block/3872412) (`4340ded9…`).
- **Refusal item's deployments:** pre-option-A in [3,872,369](https://midnight-preprod.subscan.io/block/3872369),
  one-key in [3,872,372](https://midnight-preprod.subscan.io/block/3872372).
- **Frozen maintenance item's deployment:** in [3,872,377](https://midnight-preprod.subscan.io/block/3872377).

## Filters

Run over this folder before committing. Each result is recorded in the commit message.
- **`bench/src/scan-evidence.ts`:** the harness master, every sealed seed and password, and the Blockfrost id, in raw,
  hex and base64 forms, plus the pattern filters. It includes a planted positive control.
- **Local gitleaks.**
- **An explicit search for every value in the sealed env:** as is, lower and upper case, and its first and last 16
  characters. The values were read into the scan's environment and never printed.
