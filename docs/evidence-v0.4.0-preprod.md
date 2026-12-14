# Evidence, contract revision v0.4.0, on Preprod

2026-12-03, branch `contract-v0.4.0` at `5b9cbf4`. Scope, as planned: the shielded lifecycles (M2s: b, e, a, c,
d, x, w) and M3. M3 ran as written, in both custody modes (the maintainer's decision, 2026-12-03): the harness has no
shielded-only mode, and its shielded leak scan uses the unshielded channel as its positive control. The unshielded
builds did not change in `v0.4.0`; their `v0.3.0` Preprod evidence is in
[evidence-v0.3.0-preprod.md](evidence-v0.3.0-preprod.md).

Rules, as for `v0.3.0` ([preprod-plan.md](preprod-plan.md)):

- **Instance check first.** Every wallet checked MIP-0008's instance before signing or submitting anything: the node
  reported `Midnight Preprod` and genesis
  `0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b`.
- **Hard transaction limits:** M2s 110, M3 48, close-out 2, read-only tools 0.
- **Stop at the first failure.** Nothing stopped.
- **Redacted logs:** every log was redacted line by line, and none holds the Blockfrost project id (a new project,
  sealed in `.env.preprod-blockfrost.sealed` on 2026-12-03).
- **Every channel closed afterwards.**

Proving used the local proof server (9.0.2). Fees are in DUST.

## Runs

| Run (UTC) | Scope | Transactions (limit) | Result | DUST |
|---|---|---|---|---|
| Wallet status, 18:06–18:10 | Read-only | 0 (0) | Instance check passed; all three wallets resumed from their sealed snapshots (synced in 236 s). Three transient `Wallet.Sync` connection errors during the resume, then a normal sync | — |
| M2s, 18:11–18:30, `m2s-preprod-2026-12-03T18-11-27-800Z` | Lifecycles b, e, a, c, d, x, w | 44 (110) | 43 of 43 checks; no failures, no WASM traps. Audit viewer: 8 of 8 channels reconstructed, zero discrepancies. Leak scan: 0 hits over 387 needles in 42 dumps; positive control 23 hits. SR-09: none of 38 secrets in 82 files (17.1 MB) or the container log; positive control found | 37.063 (42 txs, funder and payee) + 2.418 (2 txs, shared facilitator), from the wallets' fee records |
| Close-out, 18:32–18:33 | M2s's leak-scan control channel (unshielded, left open by design) | 1 (2) | Dry run first: 9 channels journaled, 8 closed, the control channel open. Then `closeByPayee` at the claimed total from a fresh process (master seed and journal): `005104b3344242923f5b52e3bb48b59a1b3e7e09b065ce996d23140d96e23e75c1`, `SucceedEntirely` | 0.317 (indexer) |
| M3, 18:33–18:41, `m3-preprod-2026-12-03T18-33-24-541Z` | 1,000 paid calls per custody mode through the stock x402 client | 19 (48) | 31 of 31 checks. Paid round trip p95 13.11 ms unshielded, 15.69 ms shielded. Public observer: no amount, payout key or refund key in any shielded tx, state or event (32 needles); unshielded positive control 28 hits. The auditor reconstructs both modes with zero discrepancies and verifies all 1,000 payments per mode against the onchain anchors. Both remainders (19,088,743,011 each) came back to the treasury, the shielded one at the channel's fresh refund key | Unshielded 4 txs, 1.583; shielded 5 txs, 2.789 |
| Final check, 18:42 | `close-out.ts --dry-run` on both run dirs | 0 (0) | M2s: 9 of 9 channels closed. M3: 3 of 3 closed. Nothing open | — |

After the runs: treasury 24,952.86 DUST, payee 23,075.42, facilitator 25,000 (at its cap). Each wallet still holds
5,000 tNIGHT.

## Against `v0.3.0` on Preprod (2026-11-30)

| | `v0.3.0` | `v0.4.0` |
|---|---|---|
| M2s checks | 43 of 43 | 43 of 43 |
| M2s fees, funder and payee (42 txs) | 38.331 | 37.063 |
| M2s fees, shared facilitator (2 txs) | 0.835 | 2.418 |
| M3 checks | 31 of 31 | 31 of 31 |
| M3, unshielded (4 txs) | 1.583 | 1.583 |
| M3, shielded (5 txs) | 2.787 | 2.789 |
| Leak scans | 0 of 387, 0 of 32; controls 23 and 28 | The same |
| M3 paid round trip, p95 | 13.3 ms unshielded, 13.2 ms shielded | 13.11 ms unshielded, 15.69 ms shielded |

**The shielded p95 (15.69 against 13.2 ms) is run-to-run variation, not a cost of the revision.**

- **No circuit on the paid path.** A paid request runs no circuit and no proof: the voucher signer signs and the
  resource server verifies each voucher offchain.
- **The code it runs did not change.** The message both sign and check comes from the unshielded Jubjub build's
  compiled `voucherDigest` (`contractModule('jubjub')`, for both custody modes), and `v0.4.0` changed only the
  shielded build's circuits.
- **The local run agrees.** The same run on the local devnet against `v0.4.0` measured 13.11 ms shielded
  ([evidence-v0.4.0-local.md](evidence-v0.4.0-local.md)).

The shared facilitator's two transactions in lifecycle x (a delegated claim and a delegated close) cost more this
time, while the other three in that lifecycle cost less.

- **Same shape and DUST spend.** Each of those transactions spent one DUST coin, the same as on 2026-11-30.
- **Where the costs differ.** Priced under identical ledger parameters (`@midnightntwrk/ledger-v9` 1.0.2,
  `Transaction.cost`, from both runs' indexer dumps), the costs differ only in the ledger's bytes-written measure:

  | Transaction | Bytes written, `v0.3.0` | Bytes written, `v0.4.0` |
  |---|---|---|
  | Delegated claim | 706 | 2,036 |
  | Delegated close | 734 | 2,572 |
  | Open | 1,399 | 734 |
  | Payee claim | 1,371 | 734 |
  | `finalizeExit` | 1,252 | 637 |

- **What that measure depends on:** where the writes land in the contract's stored state, not on the circuit.
  Lifecycle x cost 3.34 DUST on 2026-11-30 and 3.91 on 2026-12-03, and the whole M2s run 39.17 and 39.48.

## Logs and outputs

Git-ignored, under `bench/out/` and `m3/out/`:

- `preprod-status-v040-2026-12-03T18-06-55Z.log`;
- `run-m2s-preprod-v040-2026-12-03T18-11Z.log`, `preprod-close-out-dryrun-m2s-v040-*.log`,
  `preprod-close-out-m2s-control-v040-2026-12-03T18-32-02Z.log`;
- `run-m3-preprod-v040-2026-12-03T18-33Z.log`;
- `preprod-close-out-dryrun-final-*.log`, `preprod-tx-fee-v040-*.log` and `preprod-status-v040-after-*.log`.

Every close-out writes its report into its run dir.
