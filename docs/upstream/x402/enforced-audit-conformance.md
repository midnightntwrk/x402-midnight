# `enforced-audit` conformance checklist: Midnight reference implementation

This file maps each conformance test in [`specs/extensions/enforced-audit.md`](specs/extensions/enforced-audit.md) (C1–C9) to the tests and runs that cover it in this repository, for the shielded custody mode (`contracts/src/shielded/channel-shielded-jubjub.compact`). It is our evidence file, not part of the upstream extension.

**Contract revision `v0.3.0`** (2026-11-20): the `v0.2.0` sources recompiled with Compact toolchain 0.36.1 (language 0.28.0, compact-runtime 0.21.0), on Midnight.js 5.0.2, wallet SDK 2.0.1 and ledger-v9 1.0.2 (the `midnight-ledger` tag `ledger-9.1.0.2`); the networks report ledger 9.1.0.1 (node 2.1.101).

- **Circuits:** byte-identical to `v0.2.0` (every `.zkir` and `.bzkir` file).
- **Verifier keys:** all 18 channel circuits' keys changed with the toolchain's prover (zkir 3.2.0); the test tokens' did not ([`docs/verifier-keys-v0.3.0.md`](../../verifier-keys-v0.3.0.md)).
- **Sizes:** 13 of 18 circuits move up one k. Three exceed the repository's 85 %-of-k build rule and are waived for `v0.3.0` (shielded `topUp` at 88.1 % of k=16 is the one in the custody mode this file covers; the waivers name the toolchain and are re-checked on every bump).

**Review.** The reference implementation has had an internal review by an AI security-review agent (Midnight Expert compact-core:security-reviewer; findings in [`docs/audit/review-findings.md`](../../audit/review-findings.md)), plus its own adversarial tests. It has had no human or external security audit and is unaudited. The reference contracts MUST NOT be deployed on Mainnet with real value until an external audit is complete; contract deployment on Mainnet is permissionless.

The evidence below is from `v0.3.0` on this repository's local devnet (node 2.1.101, indexer 4.4.101, proof server 9.0.2; [`docs/evidence-v0.3.0-local.md`](../../evidence-v0.3.0-local.md)). Preprod runs are pending. Earlier runs on `v0.2.0`, on the devnet and on Stagenet, are kept as history at the end.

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
  - On chain (`v0.3.0`, devnet): M2s lifecycles b, e, a, c, d, x and w (`bench/src/m2s-lifecycle.ts`), 43 of 43 checks, audit zero discrepancies over 8 channels (`m2s-local-2026-11-20T21-53-15-633Z`). Preprod: *pending*.
  - These tests cover all six state-changing circuits: `open`, `topUp`, `claim`, `closeByPayee`, `startExit` and `finalizeExit`.

- ☑ **C2: no state change without the record (R1)**
  - `contracts/test/security.test.ts:435`: "every exported state-changing circuit calls writeAudit exactly once (source check)". The six circuits are `open`, `topUp`, `claim`, `closeByPayee`, `startExit` and `finalizeExit`, and the check also requires that no other exported circuit exists, so a new one must be added to the list deliberately.
  - `contracts/test/security.test.ts:440`: "the source check catches a circuit that forgets writeAudit (mutated copy)". A copy of the source with `claim`'s `writeAudit` removed is flagged.
  - `contracts/test/security.test.ts:446`, "every state-changing circuit writes an auditor record at the new seq that decrypts to its action (runtime)". It drives one channel through all six circuits in the simulator and reads each auditor record back with the auditor key.
  - The record is written in-circuit, in the same transaction, so a transaction without it does not verify.
  - Adversarial inputs: `contracts/test/security.test.ts`, "SR-01 / SR-05 malicious witnesses, shielded build (one value changed at a time)", covers every circuit and witness.

- ☑ **C3: submitter-chosen inputs cannot falsify a record (R2)**
  - `contracts/test/shielded.test.ts:233`: "no prover-chosen entropy can make a record decrypt to a wrong amount"
  - `contracts/test/security.test.ts:140`: "ephemeralEntropy: any value keeps every record correct" (every circuit)
  - Since contract revision `v0.4.0` the circuit derives the encryption randomness from a checked secret, the
    sequence number and the submitter's entropy (review L-1, [`docs/audit/review-findings.md`](../../audit/review-findings.md)),
    so the submitter can no longer make a record readable to others: `contracts/test/security.test.ts:199`, "the
    caller's entropy cannot choose r: entropy 0 and 1 give neither the identity nor G, and the records decrypt only
    with the recipient key"; `:214`, "r is bound to the checked secret"; `:227`, "repeated entropy still gives a fresh
    r per call".

- ☑ **C4: a gap in the record sequence is reported (R3)**
  - The checks: `services/src/audit.ts` flags "record sequence" (`expected seq i, got …`) and "last record seq matches the public ledger".
  - `services/test/shielded-services.test.ts:470`: "C4 (enforced-audit): a gap in the record sequence is reported, and so is a last record behind the ledger". It withholds a record from the middle of the auditor's feed (reported as `expected seq 1, got 2`) and the last record (reported against the ledger's sequence number), with the full feed as a positive control.

- ☑ **C5: the auditor key reads every record, and no party key reads the auditor's (R4)**
  - `services/test/shielded-services.test.ts:484`: "the auditor key reads every record; a party key reads none of the auditor records"
  - `services/test/audit-viewer.test.ts:54`: "serves the page and its info without the auditor secret key (public key only)". The key stays in the audit service.

- ☑ **C6: a removed, added or reordered payment fails anchor verification (R5)**
  - `services/test/services.test.ts:51`: "rejects a gap, a reorder and an extra payment" (`verifyReceipt`)
  - `services/test/services.test.ts:59`: "rejects a chain that does not reach the anchored head"
  - `services/test/shielded-services.test.ts:457`: "flags a removed, an added and a reordered payment in an export"
  - `services/test/audit-viewer.test.ts:79`: "flags a tampered export"
  - On chain (`v0.3.0`, devnet): M3, the auditor verifies all 1,000 payments per mode against the onchain anchors (`m3-local-2026-11-20T22-45-42-842Z`; with request binding by server id, `m3-local-server-id-2026-11-20T22-53-23-955Z`). Preprod: *pending*.
  - Paid, not served: `services/test/resend.test.ts:96`, "a lost resource server recovers: the resent links keep their agents …". The export of a restarted resource server, with four resent (paid, not served) links, verifies from the anchor it started at to the new anchor. The audit counts the links per agent with zero discrepancies; it is run in the unshielded custody mode, and in shielded mode the test checks the links' attribution. `services/test/resend.test.ts:24`, "restarts from the on-chain anchor …", verifies a per-agent export from its starting anchor.

- ☑ **C7: the auditor rebuilds every commitment with zero discrepancies (R1–R5)**
  - `services/test/shielded-services.test.ts:447` (as in C1)
  - On chain (`v0.3.0`, devnet): the audit viewer rebuilds 8 of 8 channels with zero discrepancies, and its timeline matches the harness ground truth (`m2s-local-2026-11-20T21-53-15-633Z`); both M3 channels rebuilt with zero discrepancies (`m3-local-2026-11-20T22-45-42-842Z`). Preprod: *pending*.

- ☑ **C8: invalid auditor keys are refused, and the declared key is bound (R6, R7)**
  - `contracts/test/security.test.ts:366`, "auditorKey = … is refused at deploy" (identity and small-order points; SR-13).
  - `services/test/audit-viewer.test.ts:90`, "SR-13: refuses a shielded contract sealed to another auditor key instead of decrypting noise".
  - **Declaration:** the reference resource server declares `enforced-audit` for its shielded option in the 402, with the deployment's sealed key (`enforcedAuditDeclaration`, `packages/x402-midnight/src/enforced-audit.ts`). This is checked in `packages/x402-midnight/test/stock-sdk.test.ts:155`, "the stock middleware answers 402 … in the v0.2 shape", and on chain in the M3 demo ("the shielded option declares enforced-audit with the deployment's auditor key").
  - **Client check:** the x402 client, given `sealedAuditorKey` (it reads the deployment's ledger `auditorKey`), pays a shielded option only if the declared key equals it; with `requireEnforcedAudit` it refuses an option the extension does not cover. `packages/x402-midnight/test/stock-sdk.test.ts:488`, "C8 enforced-audit: the client pays a shielded option only if the declared key is the deployment's sealed auditor key", covers a wrong key, a missing declaration, and the correct key. The M3 demo's shielded agent requires it on chain.
  - **Caveat:** the constructor check guards an honest deployer only, because constructors are not proven (review note in the contract). The audit viewer's own check is the backstop.

- ☑ **C9: public data reveals no amounts or keys, with a positive control**
  - `bench/src/leak-scan.ts`, on chain (`v0.3.0`, devnet):
    - M2s lifecycles b, e, a, c, d, x, w: 0 of 387 needles across 42 dumps; the unshielded positive control found 23 (`m2s-local-2026-11-20T21-53-15-633Z`).
    - M3: 0 of 32 needles; the control found 28 (`m3-local-2026-11-20T22-45-42-842Z`, and the same with request binding by server id).
    - Preprod: *pending*.
  - SR-09, the companion secret scan: none of 37 run secrets in 79 files (logs, JSONL, private-state stores; 15.3 MB) or 3 container logs; its positive control found the planted secret (same M2s run).

## Binding behavior added in v0.4

Not `enforced-audit` requirements: the `batch-settlement` binding's v0.4 rules (*Voucher Management*, *POST /settle*,
*Network Identifiers*, `requestNonce`, *Request binding by server id*), each with the tests that cover it. The
binding's "Not yet in the reference implementation" list is empty.

- ☑ **B1: `settlement_pending` with the transaction id; the retry waits on the same transaction (POST /settle, Unconfirmed transactions)**
  - `packages/x402-midnight/test/settle-v04.test.ts:49`: "settlement_pending carries the transaction id; the retry waits on the same transaction and succeeds; presented again it is refused"
  - `packages/x402-midnight/test/settle-v04.test.ts:93`: "a pending settlement that then fails answers claim_transaction on the retry, and the store forgets it" (`transaction_failed` before spec v0.5's `claim_transaction` and `close_transaction`)
  - `packages/x402-midnight/test/settle-v04.test.ts:93`: "a pending settlement this process no longer follows is finished from the chain (restart, shared store)"
  - `packages/chain/test/fees.test.ts:54`: "reports each transaction id as it is sent, before the node answers (settlement_pending), the replacement too"
- ☑ **B2: the retry refusals, with `extra.channelStates[]` (POST /settle, Retries and duplicates)**
  - `packages/x402-midnight/test/settle-v04.test.ts:49`: a confirmed claim presented again is `cumulative_below_claimed`; a second redemption while one is in flight is `channel_busy`
  - `packages/x402-midnight/test/settle-v04.test.ts:108`: "close on a closed channel is channel_closed with its state, never success"
  - `packages/x402-midnight/test/settle-v04.test.ts:159`: "adopts channelStates[] only when it names exactly the submitted channels, for this network, each consistent"
  - `packages/x402-midnight/test/settle-v04.test.ts:170`: "RemoteSettlement retries only settlement_pending, once, with the identical payload"
- ☑ **B3: `extra.voucherManager: "facilitator"` refused with `invalid_batch_settlement_midnight_extra` (Voucher Management)**
  - `packages/x402-midnight/test/settle-v04.test.ts:138`: "voucherManager \"facilitator\" is refused with extra, on verify and settle; \"server\" and absent are accepted"
- ☑ **B4: batch capacity, and `maxClaimChannels` in `/supported` (POST /settle, Batch capacity; GET /supported)**
  - `packages/x402-midnight/test/settle-v04.test.ts:119`: "batch capacity: claims[] above maxClaimChannels is refused whole; /supported advertises only maxClaimChannels above 1"
- ☑ **B5: `requestNonce` of 32–64 hex characters on every path (Receipt chain)**
  - `packages/x402-midnight/test/settle-v04.test.ts:199`: "a 16-hex-character nonce is refused; 32 and 64 are accepted"
- ☑ **B6: MIP-0008 instance check before a wallet signs or submits (Network Identifiers, Instance check)**
  - `packages/chain/test/instance.test.ts:30`: "passes for the registered chain name and genesis"
  - `packages/chain/test/instance.test.ts:34`: "refuses another network, a reset or forked instance, and an unreadable genesis"
  - `packages/chain/test/instance.test.ts:41`: "an unregistered name is reported unregistered, and a wallet opens on it only in the local mode"
  - On chain (devnet): every wallet of the M3 run passed the check before opening (unregistered `undeployed`, local mode).
- ☑ **B7: `PAYMENT-REQUEST-ID` in `Access-Control-Expose-Headers` (Request binding by server id, Browsers)**
  - `packages/x402-midnight/test/stock-sdk.test.ts:337`: "PAYMENT-REQUEST-ID is listed in Access-Control-Expose-Headers, merged with what the server already exposes (spec v0.4, browsers)"

## Evidence runs

| Run | Network | Revision | Result |
|---|---|---|---|
| M2s lifecycles b, e, a, c, d, x, w, with audit, leak scan and SR-09 | devnet | `v0.3.0` | 43 of 43 checks, `m2s-local-2026-11-20T21-53-15-633Z` |
| M3, 1,000 paid calls per custody mode, stock x402 client | devnet | `v0.3.0` | 31 of 31, `m3-local-2026-11-20T22-45-42-842Z` |
| M3 with request binding by server id | devnet | `v0.3.0` | 33 of 33, `m3-local-server-id-2026-11-20T22-53-23-955Z` |
| M3 again on `@x402/*` 2.32.0 | devnet | `v0.3.0` | 31 of 31, `m3-local-2026-11-23T23-59-32-923Z` |
| M2 lifecycles a–d, unshielded, both voucher schemes (positive-control mode for C9, not covered by this file) | devnet | `v0.3.0` | 28 of 28, `m2-local-2026-11-24T00-52-21-484Z` |
| M3 after the v0.4 behavior (B1–B7) | devnet | `v0.3.0` | 31 of 31, `m3-local-2026-11-24T04-23-24-060Z` |
| M2s and M2 lifecycles, both custody modes | Preprod | `v0.3.0` | *pending* |
| M3, 1,000 paid calls per custody mode | Preprod | `v0.3.0` | *pending* |

## History: before claiming the extension upstream (`v0.2.0`, October 2026)

1. ~~Close the C2 and C4 test gaps.~~ Done (v0.2, 2026-10-15).
2. ~~Declare the extension in the 402 response, and check it on the client (C8).~~ Done (v0.2).
3. ~~Re-run the M2s lifecycles and the M3 demo on both networks, and record the run IDs here.~~ Done on the final contract revision, `v0.2.0` (circuits identical to `v0.2.0-rc2`):
   - M3 demo: devnet 26/26 `m3-local-2026-10-16T04-12-26-805Z`; Stagenet 26/26 `m3-stagenet-2026-10-16T04-39-47-996Z`.
   - M2s lifecycle d with its leak-scan positive control, Stagenet: 11/11 `m2s-stagenet-2026-10-16T04-31-02-781Z`.
   - M2s lifecycles a, b, c, d, e, x, w on devnet, on `v0.2.0` with the renamed key-derivation labels: 43/43 `m2s-local-2026-10-16T14-01-51-903Z`.

These `v0.2.0` runs also covered C1, C7 and C9 on Stagenet. Stagenet has not moved to the release set, so `v0.3.0` does not run there.
