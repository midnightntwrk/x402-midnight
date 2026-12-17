# Local devnet evidence, contract revision v0.4.0 (option A), 2026-12-16

Branch `contract-v0.4.0` at `6b6769a`, plus the harness fixes and the item script committed with this folder. A fresh
local devnet from `devnet/compose.yml` (its own Compose project, ports 19944/18088/16300; created empty with
`down -v` first). Nothing ran on Preprod. No `.compact` source changed.

**Layout.**
- `logs/`: the console output of every run, including failed tries, kept under their own names.
- `scans/`: the leak-scan and secret-scan outputs, the M3 report, and one summary per item, with every transaction
  id. gitleaks reads the M3 report's public `tokenType` fields (the test token's color) as API keys. Those seven
  findings are listed by exact fingerprint in the repository's `.gitleaksignore`, with no path or pattern exclusion.
- The raw run folders (indexer dumps, private-state stores) are in `bench/out/` and `m3/out/` (git-ignored).
- Every transaction id below is on this devnet only.

## 1. Setup

| Check | Result |
|---|---|
| Node | `system_version` = `2.1.300-7de85eaf`; image `ghcr.io/midnight-ntwrk/midnight-node:2.1.300` (`sha256:8f26d634…`); genesis protocol `V2_1(2001300)` |
| Indexer | image `ghcr.io/midnight-ntwrk/indexer-standalone:4.4.101` (`sha256:32882cec…`) |
| Proof server | `GET /version` = `9.0.2`; image `midnightntwrk/proof-server:9.0.2` (`sha256:e626d131…`); proof versions `V2`, `V3` |
| Compile | Compact 0.37.0, full keys, all six contracts (`logs/compile-0.37.0.log`) |
| `scripts/verifier-manifest.mjs --check` | OK: the compiled keys match `contracts/verifier-keys.json` (`logs/verifier-manifest-check.log`); `npm run sizes` OK (20 circuits, 3 waivers) |
| Deployments | Every harness deployment uses Midnight.js 6's one-key authority. Each item's `deployed` event reads it back from the chain: committee 1, threshold 1, counter 0 |
| Comparison builds | Pre-option-A unshielded (`3618e08`'s `channel-core.compact`, Compact 0.37.0) and the shielded contract under 0.36.1. Their verifier keys match the recorded "before" hashes (`logs/comparison-builds-verifier-keys.txt`) |

## 2. Lifecycles and M3

| Run | Exit | Seconds | Result |
|---|---|---|---|
| M2s, shielded, lifecycles b, e, a, c, d, x, w (`logs/m2s.log`) | 0 | 1047 | 43 of 43 checks; 44 transactions. Audit viewer: 8 of 8 channels, zero discrepancies, timelines match the ground truth. Leak scan: 0 hits over 387 needles in 42 dumps; positive control 23 hits. SR-09: none of 38 secrets in 81 files (15.3 MB) or 3 container logs; positive control found (`scans/m2s-*.json`) |
| M2, unshielded, a, b, c, d, Jubjub and P-256 (`logs/m2.log`) | 1 | 1182 | 24 of 28 checks; 50 transactions. The 4 failures are 2 checks in lifecycle (a) per build, both a harness timing bug (below). The funder's refunds all landed |
| M2 rerun, lifecycle (a), both builds, with the fix (`logs/m2-rerun-a.log`) | 0 | 426 | 12 of 12 checks; 16 transactions. The close paid only the payee. The funder's own `finalizeExit` refunded `deposited − claimed` in its own transaction: 5 transactions per channel |
| M3, 200 paid calls per mode, stock `@x402/fetch` and `@x402/express` (`logs/m3.log`) | 1 | 498 | 30 of 31 checks. The failure is a stale harness check: "unshielded: at most 4 on-chain transactions" (below) |
| M3 rerun with the check updated (`logs/m3-rerun.log`) | 0 | 490 | 31 of 31 checks; 21 transactions. 5 transactions per mode: unshielded 1.647 DUST, shielded 2.784 DUST. Paid round trip p95 14.0 ms (unshielded) and 14.1 ms (shielded). Public observer, shielded: 0 of 32 needles; unshielded positive control 36 hits. Auditor: both modes and the own-payee-secret channel reconstructed with zero discrepancies; all 200 payments per mode verify against the on-chain anchors (`scans/m3-*.json`) |

**Harness failures, both fixed in this commit.**
- **m2 lifecycle (a).** The check read the funder's refund record as soon as the indexer showed the channel Closed. The refund's
  transaction id reaches the harness only when the wallet returns it at finality, about one second later. The check
  now waits for it.
- **M3.** "Unshielded at most 4 transactions" predates option A. Unshielded now takes 5: open, 2 claims, the close and
  the funder's `finalizeExit`, as shielded mode already did. The check now expects 5, matching the spec v0.5 list's
  "Onchain transactions per channel".

Neither failure was a contract or service fault.

## 3. SR-04c on-chain, unshielded, both builds (`bench/src/devnet-items.ts sr04c`, `widths`)

The test token is minted past 2^64 by several mints of 2^64 − 1 each, two or four per run (`token` events; for
example 2 × (2^64 − 1) = 36893488147419103230 in the first run). In each run the payee holds a signed voucher for 300
that it never claims. The attack is `topUp(2^64 − 1000)` plus `startExit` in **one** transaction, so
`deposited − claimed = 2^64` at the exit.

| Build | Contract | Attack (one transaction) | Payee's close | Funder's `finalizeExit` | Outcome |
|---|---|---|---|---|---|
| Jubjub | option A | `00907499…a2ae07`: Exiting, `deposited − claimed` = 2^64 | `00cfb3ba…852d35`: paid 300 to the payee, 0 to the funder; RefundPending | `00622c12…162741`: paid 18446744073709551316 (2^64 − 300) | Closed; the payee got its 300 |
| P-256 | option A | `0033033a…d5e8` | `00189c6a…f6204c`: paid 300; RefundPending | `00a9524e…a47dbc`: paid 2^64 − 300 | Closed; the payee got its 300 |
| Jubjub | pre-option-A (`3618e08`) | `006cb23d…749d20`: 2^64 | Cannot be built: `closeByPayee: Error: arithmetic overflow` (the 64-bit VM add); nothing submitted | After the deadline, `006e234a…36aa`: paid all 18446744073709551616 to the funder | **Payee stranded**: 0 of its 300 |
| P-256 | pre-option-A | `005229b4…f61d3d` | `arithmetic overflow`, as above | `0095b106…2f21c`: paid all 2^64 to the funder | **Payee stranded** |

In the first P-256 pre-option-A try, the node refused the attack: "guaranteed execution would fail: mismatch between
expected …". The transaction had been built on an indexer state one block behind the `open`
(`logs/item3-sr04c-p256-preA-try1-stale-build.log`). The script now waits 12 s after every open before building on it.

**Widths, option A, close then the funder's `finalizeExit`:**

| Case | Jubjub close / refund | P-256 close / refund | Result |
|---|---|---|---|
| `deposited − claimed` = 2^64 − 1 | `00ab9666…` 300 / `0049b5ce…` 2^64 − 301 | `00d5e703…` 300 / `00834d2b…` 2^64 − 301 | Closed, exact |
| `deposited − claimed` = 2^64 (no exit) | `0047864b…` 300 / `00a4684d…` 2^64 − 300 | `00e84cf6…` 300 / `0097bf73…` 2^64 − 300 | Closed, exact |
| One payout of 2^64 + 1 | `0039a35a…`: 18446744073709551617 in **one** output / `008af060…` 999 | `008ffffc…`: one output / `0093973b…` 999 | Closed, exact |

## 4. Bundling (`devnet-items.ts bundle`, Jubjub)

| Case | Transaction | Result |
|---|---|---|
| `closeByPayee` and `finalizeExit` on one channel, one transaction | `0066ff97…52a5e0` | **Works.** One transaction pays 300 to the payee and 700 to the funder, and the channel is Closed |
| The same, with `finalizeExit` built against a stale post-close state (a close of 200 instead of 300; the close itself is valid) | `008565b1…0a0d` (submitted) | **The close rolls back.** The node rejected the whole transaction at the mempool: "guaranteed execution would fail: mismatch between expected …" (`logs/node-rejections.txt`, 19:40:48). The channel stayed Open with `claimed` 0, and nothing was indexed. The payee's own close afterwards (`002c50f2…fc26dc`) landed normally |

**Why.** The channel circuits have no `kernel.checkpoint()`, so every call is guaranteed-only, and any failing call
rejects the whole transaction. As decided in advance, the bundling MAY is removed from the spec v0.5 list
(`docs/audit/plan.md`): never bundle.

## 5. Refund race (`devnet-items.ts race`, Jubjub)

Two wallets submit `finalizeExit` at once for one RefundPending channel: the bench treasury wallet (A) and the bench
operator wallet (B), each with its own DUST.

| | Transaction | Result | DUST |
|---|---|---|---|
| A | `009d7c8e…d515` | Landed (block 1105, SUCCESS); channel Closed | 310906559386331 speck ≈ 0.311 DUST (indexer `paidFees`) |
| B | `002f6e91…d9d52` | Rejected at submission: "Transaction is invalid and was rejected by the node". Never included; not in the indexer | **0.** B's spendable DUST coin grew by exactly 198408000000000000 speck over the run, the same amount its other, fresh coin generated, so nothing was deducted |

## 6. Revision check (`devnet-items.ts revision`)

**(a) A contract of another revision.**

| Deployment | Component | Result |
|---|---|---|
| Unshielded pre-option-A (its keys are the 0.36.1 build's), `0ec652d0…6184` | payee gate at startup, payee gate at registration, facilitator, funder `topUp`, funder `open` | All 5 refused with `ContractRevisionError` ("closeByPayee: deployed d002b6c3…, expected 64d3f557…; finalizeExit: deployed e348bab9…, expected 7f36613e…"). The deposit was unchanged |
| Shielded, `4a2662a7…35ea`: deployed with 0.37.0 keys, then `open`'s key replaced with the 0.36.1 build's through the maintenance authority | payee gate, facilitator, funder `open` | Passed before the replacement. After it, all 3 refused ("open: deployed bfccd5da…, expected 44f210c8…"). The shielded keys are read through the indexer, like the unshielded ones |

Midnight.js 6 would not deploy a 0.37.0 contract with 0.36.1 keys: it checks every ZK artifact against the hashes
compiled into the contract module ("ZkArtifactIntegrityError", `logs/item6-revision-try2-shielded-artifact-integrity.log`).
So the shielded mismatch was made through the maintenance authority instead.

**(b) A live option-A channel whose `closeByPayee` key the deployer replaced** (remove `00f54c0f…9c4f`, insert the
pre-option-A key `008d72db…232d`):

| Step | Result |
|---|---|
| Check before the replacement | Passed |
| Between the replacement and the next check: the services' own (option A) `closeByPayee` | Never submitted. Midnight.js 6 refused to prove it: "ZKArtifactNotFoundError: No ZK artifact bundle matches the deployed verifier key … circuit 'closeByPayee'" |
| Between the replacement and the next check: a `closeByPayee` proved with the replaced (pre-option-A) circuit | **Landed** (`006f898e…907a71`). It ran the old circuit: one call paid 300 to the payee and 700 to the funder, and closed the channel |
| Next check; next registration | Both refused (`ContractRevisionError`: "closeByPayee: deployed d002b6c3…, expected 64d3f557…") |

So a transaction submitted between the replacement and the next check lands if it was proved for the circuit now
deployed. Midnight.js stops only the honest party's own stale proofs.

## 7. Optional: a deployment with no usable maintenance authority (`devnet-items.ts cma-empty`)

Done in about 10 minutes of the 2-hour box.
- **Build:** Midnight.js 6's deploy-transaction builder made the contract state. The script deserialized it as a
  ledger `ContractState` and set the authority to `ContractMaintenanceAuthority([], 1, 0)`. It then built the
  `ContractDeploy` → `Intent` → `Transaction` with `@midnightntwrk/ledger-v9`, and proved, balanced and submitted it
  through the providers.
- **Code:** `cmaEmpty` in `bench/src/devnet-items.ts`.

| Step | Result |
|---|---|
| Deploy | `00783208…d960` landed at `8a97cc8f…6350`. Read back from the chain: committee 0, threshold 1, counter 0; all six circuits deployed |
| open → claim → close → finalizeExit | claim `0082ca04…2dc48`, close `00f7d74c…18b48`, finalizeExit `003f0f61…de0e`; Closed, `claimed` 300 |
| Maintenance: remove `claim`'s key, signed by a key the deployer holds | Rejected at the mempool: `Malformed(KeyNotInCommittee)` |
| Maintenance: replace the authority | Rejected: `Malformed(KeyNotInCommittee)` |
| Afterwards | `claim`'s key still deployed; authority unchanged (committee 0, threshold 1) |

## Filters

`npx tsx bench/src/scan-evidence.ts docs/evidence/devnet-2026-12-16` checked 43 files, 319,787 bytes (and gitleaks, with the seven fingerprints in `.gitleaksignore`, found nothing), before
committing.
- **Secrets searched:** the harness master, the devnet genesis seed and the four bench seeds, in raw, hex and base64
  forms (SR-09's scanner).
- **Patterns searched:** Blockfrost project ids, PEM private keys, mnemonics.
- **Result:** 0 secret hits, 0 pattern hits. The positive control (a copy with the master and a project id planted)
  found both.
- **Already covered elsewhere:** the runs' own SR-09 scans covered their private-state stores and container logs
  (M2s: none of 38 secrets).
