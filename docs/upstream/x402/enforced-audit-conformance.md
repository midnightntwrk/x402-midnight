# `enforced-audit` conformance checklist: Midnight reference implementation

This file maps each conformance test in [`specs/extensions/enforced-audit.md`](specs/extensions/enforced-audit.md) (C1–C9) to the tests and runs that cover it in this repository, for the shielded custody mode (`contracts/src/shielded/channel-shielded-jubjub.compact`). It is our evidence file, not part of the upstream extension.

The run artifacts below are the M2s, M3 and M4.5 runs recorded in `RESULTS.md`, on the local devnet and on Stagenet.

## Legend

| Mark | Meaning |
|---|---|
| ☑ | Covered |
| ◐ | Covered in part, with the gap stated |
| ☐ | Not covered yet |

## Checklist

- ☑ **C1: every state change writes an auditor record that decrypts to ground truth (R1, R2)**
  - `contracts/test/shielded.test.ts:80`: "open records decrypt to ground truth: auditor sees amounts and full keys, the parties see state and the channel secret"
  - `contracts/test/shielded.test.ts:93`: "claim -> claim -> startExit -> finalizeExit: payouts, change continuity, records and events"
  - `contracts/test/shielded.test.ts:140`: "topUp merges the deposit into the channel coin; claims can then reach the new deposit"
  - `contracts/test/shielded.test.ts:154`: "closeByPayee pays the final delta, leaves the remainder RefundPending; the funder withdraws it with no deadline"
  - `services/test/shielded-services.test.ts:447`: "rebuilds the channel and matches the harness ground truth exactly; zero discrepancies, export verified"
  - On chain: M2s lifecycles a, b, c, d, x, w and e (`bench/src/m2s-lifecycle.ts`). Devnet 27/27 and 29/29, Stagenet 27/27 and 29/29, with audit zero discrepancies (`RESULTS.md`, M4.5 → Re-runs). On `v0.2.0`: devnet 43/43 (`m2s-local-2026-10-16T14-01-51-903Z`), Stagenet lifecycle d 11/11 (`m2s-stagenet-2026-10-16T04-31-02-781Z`).
  - These tests cover all six state-changing circuits: `open`, `topUp`, `claim`, `closeByPayee`, `startExit` and `finalizeExit`.

- ☑ **C2: no state change without the record (R1)**
  - `contracts/test/security.test.ts:416`: "every exported state-changing circuit calls writeAudit exactly once (source check)". The six circuits are `open`, `topUp`, `claim`, `closeByPayee`, `startExit` and `finalizeExit`, and the check also requires that no other exported circuit exists, so a new one must be added to the list deliberately.
  - `contracts/test/security.test.ts:421`: "the source check catches a circuit that forgets writeAudit (mutated copy)". A copy of the source with `claim`'s `writeAudit` removed is flagged.
  - `contracts/test/security.test.ts`, "every state-changing circuit writes an auditor record at the new seq that decrypts to its action (runtime)". It drives one channel through all six circuits in the simulator and reads each auditor record back with the auditor key.
  - The record is written in-circuit, in the same transaction, so a transaction without it does not verify.
  - Adversarial inputs: `contracts/test/security.test.ts`, "SR-01 / SR-05 malicious witnesses, shielded build (one value changed at a time)", covers every circuit and witness.

- ☑ **C3: submitter-chosen inputs cannot falsify a record (R2)**
  - `contracts/test/shielded.test.ts:231`: "a prover-chosen ephemeral r cannot make a record decrypt to a wrong amount"
  - `contracts/test/security.test.ts:139`: "ephemeralScalar: any value keeps every record correct (it only chooses who can read this call's records)"
  - `contracts/test/security.test.ts:196`: "ephemeralScalar = 0: R is the identity and anyone decrypts the call's records with ANY key; contents stay exact (caller-chosen, accepted: review L-1)"
  - `contracts/test/security.test.ts:213`: "ephemeralScalar = 1: the call's records become readable from public data (R = G, the recipient key is public), but their contents stay exact"

- ☑ **C4: a gap in the record sequence is reported (R3)**
  - The checks: `services/src/audit.ts` flags "record sequence" (`expected seq i, got …`) and "last record seq matches the public ledger".
  - `services/test/shielded-services.test.ts:470`: "C4 (enforced-audit): a gap in the record sequence is reported, and so is a last record behind the ledger". It withholds a record from the middle of the auditor's feed (reported as `expected seq 1, got 2`) and the last record (reported against the ledger's sequence number), with the full feed as a positive control.

- ☑ **C5: the auditor key reads every record, and no party key reads the auditor's (R4)**
  - `services/test/shielded-services.test.ts:470`: "the auditor key reads every record; a party key reads none of the auditor records"
  - `services/test/audit-viewer.test.ts:54`: "serves the page and its info without the auditor secret key (public key only)". The key stays in the audit service.

- ☑ **C6: a removed, added or reordered payment fails anchor verification (R5)**
  - `services/test/services.test.ts:51`: "rejects a gap, a reorder and an extra payment" (`verifyReceipt`)
  - `services/test/services.test.ts:59`: "rejects a chain that does not reach the anchored head"
  - `services/test/shielded-services.test.ts:457`: "flags a removed, an added and a reordered payment in an export"
  - `services/test/audit-viewer.test.ts:79`: "flags a tampered export"
  - On chain: M3, auditor 1,000/1,000 payments per mode verified (`RESULTS.md`, M3).
  - Paid, not served: `services/test/resend.test.ts`, "a lost resource server recovers: the resent links keep their agents …". The export of a restarted resource server, with four resent (paid, not served) links, verifies from the anchor it started at to the new anchor. The audit counts the links per agent with zero discrepancies; it is run in the unshielded custody mode, and in shielded mode the test checks the links' attribution. `services/test/resend.test.ts`, "restarts from the on-chain anchor …", verifies a per-agent export from its starting anchor.

- ☑ **C7: the auditor rebuilds every commitment with zero discrepancies (R1–R5)**
  - `services/test/shielded-services.test.ts:447` (as in C1)
  - On chain: audit viewer 6/6 and 3/3 channels with zero discrepancies (M4.5 re-runs); 8/8 (M4 devnet); 2/2 (Stagenet).

- ☑ **C8: invalid auditor keys are refused, and the declared key is bound (R6, R7)**
  - `contracts/test/security.test.ts`, "auditorKey = … is refused at deploy" (identity and small-order points; SR-13).
  - `services/test/audit-viewer.test.ts:90`, "SR-13: refuses a shielded contract sealed to another auditor key instead of decrypting noise".
  - **Declaration:** the reference resource server declares `enforced-audit` for its shielded option in the 402, with the deployment's sealed key (`enforcedAuditDeclaration`, `packages/x402-midnight/src/enforced-audit.ts`). This is checked in `packages/x402-midnight/test/stock-sdk.test.ts`, "the stock middleware answers 402 … in the v0.2 shape", and on chain in the M3 demo ("the shielded option declares enforced-audit with the deployment's auditor key").
  - **Client check:** the x402 client, given `sealedAuditorKey` (it reads the deployment's ledger `auditorKey`), pays a shielded option only if the declared key equals it; with `requireEnforcedAudit` it refuses an option the extension does not cover. `packages/x402-midnight/test/stock-sdk.test.ts:301`, "C8 enforced-audit: the client pays a shielded option only if the declared key is the deployment's sealed auditor key", covers a wrong key, a missing declaration, and the correct key. The M3 demo's shielded agent requires it on chain.
  - **Caveat:** the constructor check guards an honest deployer only, because constructors are not proven (review note in the contract). The audit viewer's own check is the backstop.

- ☑ **C9: public data reveals no amounts or keys, with a positive control**
  - `bench/src/leak-scan.ts`, on chain:
    - M1.5: 0 hits for 47 needles across 14 dumps; the unshielded control had 9 hits.
    - M3: 0 of 32 needles; the control had 28.
    - M2s and M4.5 re-runs: 0 of 287 and 0 of 165 needles; 0 of 380 (devnet) and 0 of 86 (Stagenet). Controls found in each run.
    - Final wire (contract revision `v0.2.0`): devnet M2s lifecycles a–w, 0 of 387 needles, control found (`m2s-local-2026-10-16T14-01-51-903Z`); M3 devnet and Stagenet, 0 of 32 needles each, controls 28 hits (`m3-local-2026-10-16T04-12-26-805Z`, `m3-stagenet-2026-10-16T04-39-47-996Z`); M2s lifecycle d on Stagenet, 0 of 87, control found (`m2s-stagenet-2026-10-16T04-31-02-781Z`).

## Before claiming the extension upstream

1. ~~Close the C2 and C4 test gaps.~~ Done (v0.2, 2026-10-15).
2. ~~Declare the extension in the 402 response, and check it on the client (C8).~~ Done (v0.2).
3. ~~Re-run the M2s lifecycles and the M3 demo on both networks, and record the run IDs here.~~ Done on the final contract revision, `v0.2.0` (circuits identical to `v0.2.0-rc2`):
   - M3 demo: devnet 26/26 `m3-local-2026-10-16T04-12-26-805Z`; Stagenet 26/26 `m3-stagenet-2026-10-16T04-39-47-996Z`.
   - M2s lifecycle d with its leak-scan positive control, Stagenet: 11/11 `m2s-stagenet-2026-10-16T04-31-02-781Z`.
   - M2s lifecycles a, b, c, d, e, x, w on devnet, on `v0.2.0` with the renamed key-derivation labels: 43/43 `m2s-local-2026-10-16T14-01-51-903Z`.
