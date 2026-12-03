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

**Against `v0.3.0`.** The same checks pass. The shielded M3 run's fees were 2.790 DUST, against 2.675 on
2026-11-20. The unshielded run, whose circuits did not change, also moved, from 1.327 to 1.583 DUST. So the
difference cannot be attributed to the added rows alone.
