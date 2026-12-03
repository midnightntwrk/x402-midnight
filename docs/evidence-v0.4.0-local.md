# Onchain evidence, v0.4.0, local devnet (2026-12-03)

Contract revision `v0.4.0`: the shielded build derives its records' ephemeral scalar in-circuit (review finding
L-1; [verifier-keys-v0.4.0.md](verifier-keys-v0.4.0.md)). The runs are at commit `e7782b8` on branch
`contract-v0.4.0`, on this repository's devnet (node 2.1.101, indexer-standalone 4.4.101, proof server 9.0.2), with
Compact 0.36.1. Scope, as planned ([audit/plan.md](audit/plan.md)): the shielded lifecycles (M2s) and M3. The
unshielded builds did not change, so their `v0.3.0` evidence stands ([evidence-v0.3.0-local.md](evidence-v0.3.0-local.md)).
Raw logs and outputs are in `bench/out/` and `m3/out/` (git-ignored).

| Step | Exit | Seconds | Result |
|---|---|---|---|
| M2s lifecycles b, e, a, c, d, x, w (`m2s-local-2026-12-03T17-13-52-658Z`) | 0 | 1082 | 43 of 43 checks, no failures; 44 transactions. The audit viewer reconstructs 8 of 8 channels with zero discrepancies and matches the harness ground truth. Leak scan: 387 needles over 42 dumps, 0 hits; positive control 23 hits. SR-09: none of 38 secrets in 81 files (213.7 MB) or 3 container logs; positive control found |
| M3, 1,000 paid calls per custody mode (`m3-local-2026-12-03T17-31-55-583Z`) | 0 | 487 | 31 of 31 checks, no failures; 19 transactions. Paid round trip p95 13.57 ms unshielded, 13.11 ms shielded. Unshielded 4 transactions, 1.583 DUST; shielded 5, 2.790 DUST. Public-observer scan, shielded: 0 of 32 needles; unshielded control 28 hits. The auditor reconstructs both modes with zero discrepancies, and all 1,000 payments per mode verify against the onchain anchors |

**Against `v0.3.0`.** The comparison is with the latest `v0.3.0` run that has the same settlement behaviour,
`m3-local-2026-11-24T04-23-24-060Z`:

| Mode | `v0.3.0` (2026-11-24) | `v0.4.0` (2026-12-03) |
|---|---|---|
| Unshielded, 4 transactions | 1.583 DUST | 1.583 DUST |
| Shielded, 5 transactions | 3.093 DUST | 2.790 DUST |

- **Unshielded is identical.** Its circuits did not change, and each transaction's fee is within 0.00001 DUST.
- **Shielded came in lower.** The difference is almost all in `closeByPayee` (0.568 DUST, then 0.265). The other four
  transactions are within 0.0006 DUST of each other, `open` included (1.512 in both).
- **Why the closes differ.** Neither close settled a final voucher: each moved 0 and left the channel refund-pending.
  Each spent one DUST coin and grew the contract state by the same 1,558 bytes. Priced under identical ledger
  parameters, the two transactions' costs differ only in the ledger's bytes-written measure (1,073 against 408), which
  depends on where the writes land in the contract's stored state rather than on the circuit, so the gap is not a
  cost of `v0.4.0`. (Read from both runs' indexer dumps with `@midnightntwrk/ledger-v9` 1.0.2, `Transaction.cost`.)
- **Fees vary per run.** They depend on fee-coin selection and block conditions. These runs show no measurable fee cost
  from the added rows.
