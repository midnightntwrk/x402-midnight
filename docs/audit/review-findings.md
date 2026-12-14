# Static review findings, fixes and the M4.5 revision

> Internal review of the reference implementation, edited for publication: internal working notes and material about components outside this repository were removed. Findings and their status are unchanged.

## M4: SR-10 consolidated review (Midnight Expert `compact-core:security-reviewer`)


#### Compact Security Audit Report

**Scope:** `channel-core.compact` (via `verify-jubjub.compact`, `verify-p256.compact`),
`shielded/channel-shielded-jubjub.compact` + `shielded-core.compact` + `shielded-pure.compact`,
`test-token.compact`, `shielded/shielded-test-token.compact`; witnesses `contracts/src/witnesses.ts`,
`contracts/src/shielded.ts`. compactc 0.35.0 `--feature-zkir-v3`; all builds compiled cleanly. The reviewer
read the stdlib as compiled (`managed/.../contract/index.js`) and the ledger source mirror
(`midnight-ledger` HEAD 730dba0) for ground truth.

| Severity | Count | Confirmed | Refuted | Inconclusive | Fixed | Stands (reason below) |
|---|---|---|---|---|---|---|
| Critical | 0 | — | — | — | — | — |
| High | 1 | 1 | 0 | 0 | 1 | 0 |
| Medium | 2 | — | — | — | 1 (M-2) | 1 (M-1, redesign) |
| Low | 5 | — | — | — | 3 (L-1 partly, L-4, L-5) | 3 (L-1 rest, L-2, L-3) |
| Suggestions | 3 | — | — | — | 0 | 3 |

**Status after M4.5 (contract revision 2):** M-1 closed by SR-12 (`claim` refused while Exiting; exits
settle with `closeByPayee`); S-1 closed by SR-13; S-3 closed by SR-14; L-2 closed by SR-15 plus the
fresh-refund-key rule (SPEC rule 5). Still open: L-1 (rest: the circuit cannot force fresh randomness) and
L-3 (test-token fixture). The per-finding text below is the M4 review as written.

**L-1, 2026-12-03: understood; in-circuit hardening planned.** A caller that chooses `r` can expose only its
own call's records, whose contents it already holds, and the auditor record stays exact for every `r`, so the
auditor guarantee (FR-20) holds. Spec v0.4 now requires `r` from a CSPRNG for each call, never reused
(*Encrypted records*), and states what a chosen `r` exposes (*Security and Trust*, *Record randomness*). Before
the external audit, contract revision `v0.4.0` derives `r` in-circuit from a checked secret, the channel id, the
sequence number and caller entropy (option O4b; [plan.md](plan.md), [options](l1-ephemeral-scalar-options.md)).

**L-1, 2026-12-03: closed by contract revision `v0.4.0`.** Each shielded circuit derives
`r = transientHash(tag, secret, channelId, seq, entropy) as JubjubScalar`, with the funder secret (`open`, `topUp`,
`startExit`), the refund salt (`finalizeExit`) or the channel secret (`claim`, `closeByPayee`), each already checked
by the circuit; the caller supplies only the entropy. Tests in `security.test.ts`: entropy 0 and 1 give neither
the identity nor G and the records decrypt only with the recipient key; r is bound to each circuit's checked
secret; repeated entropy still gives a fresh r. The six shielded verifier keys changed
([verifier-keys-v0.4.0.md](../verifier-keys-v0.4.0.md)); `topUp`'s rule-9 cap rose to 58,250 rows.

**Mechanical verification.** `/midnight-verify:verify` is not installed in this environment, so the High
finding was confirmed with a simulator proof of concept in the repo (the reviewer's own scratchpad probe
reproduced it independently first): `contracts/test/security.test.ts` "SR-01 open: the deposit coin nonce
(review finding H-1)". Against the unfixed contract the test failed: `open` with nonce `0xee×32` was
**accepted** ("promise resolved instead of rejecting"); after the fix it is refused with
`non-canonical coin nonce`. Verdict basis: execution in the compact-runtime simulator. No other finding is
Critical or High.

##### 1. Witness trust boundary and access control

- **H-1 (High, Confirmed, FIXED): shielded `open` accepted a non-canonical deposit coin nonce.**
  `stateCommit` binds the full 32-byte nonce, but the party records carry it as a field
  (`degradeToTransient`), which is lossy for about 99.6 % of random 32-byte values. With such a nonce the
  payee's record can never reproduce `stateCommit`: the payee cannot claim, and its `ShieldedProjection`
  failed closed for the whole contract (sticky failure), so a malicious funder could block the payee's
  settlement of *every* channel in that deployment, then exit its real channel and recover the payee's
  unclaimed credit (T9). Fix (local contract change, no redesign):
  `assert(disclose(upgradeFromTransient(degradeToTransient(coin.nonce)) == coin.nonce), "non-canonical coin nonce")`
  in `open` (later nonces are already canonical: `sendShielded` evolves them). Cost: `open` 45,219 → 45,368
  rows (k = 16, 69.2 %). Defense in depth (off-chain): `ShieldedProjection` now quarantines a channel whose
  records contradict the ledger (`ChannelRecordError`): that channel fails closed on its own (reads throw,
  `quarantinedChannels()` lists it, a `channel-quarantined` line is logged) and every other channel keeps
  projecting; the watcher skips a channel whose read throws instead of aborting the pass. Tests:
  `security.test.ts` (refused at open; a canonical nonce reproduces `stateCommit` from the payee record),
  `shielded-services.test.ts` "one channel whose records contradict the ledger fails closed alone".
- **M-1 (Medium, design risk, STANDS: needs a contract redesign): the funder can keep invalidating the
  payee's pending claim during an exit.** The funder side holds the voucher key, so it can sign
  `claimed + 1` and land that claim ahead of the payee's claim in each block. The payee's transaction read
  the old `claimed` / `stateCommit`, so it fails, and the payee must re-prove. Repeated for the whole dispute
  window, then `finalizeExit`, this recovers most of the unclaimed credit for one unit plus fees per block.
  It needs the funder to win transaction ordering every time; not demonstrated on chain. A full fix changes
  the state machine (for example: a claim that lands while `Exiting` extends `exitDeadline` by a grace
  period, which makes the griefing self-defeating), so per the M4 rule it is reported, not fixed. Bounds
  today: the SR-06 credit cap (unclaimed ≤ 10 % of deposited), settling at once on `ExitStarted` or on the
  ledger timer, and dispute windows long relative to block time.
- **L-5 (Low, FIXED): the witness fell back to the `pending` entry for any unknown channel id.** Sound
  (the circuit rejects mismatches) but at `open` a stale `pending` entry would reuse one channel's secret
  and keys for another, linking them. `pending` is now served only when it is the private state's sole
  entry (the shape `open` is given). Test: `security.test.ts` "a stale pending entry next to real channels
  is never used".
- **L-3 (Low, STANDS: fixture):** the test tokens mint without authorization. They are test fixtures,
  deployed only on the local devnet and Stagenet by this repo's harnesses; nothing here targets another
  network (SPEC hard rule). A deployment against a real token color is out of scope for the PoC.

##### 2. Cryptographic correctness

- **L-1 (Low, PARTLY FIXED): records' privacy rests on caller-chosen randomness.** With
  `ephemeralScalar` r = 0, R is the identity and every record of that call (auditor, funder, payee,
  including `channelSecret`) decrypts with any key; r = 1 makes them readable from public data. A low-entropy
  initial coin nonce lets anyone brute-force the coin commitments. Each caller can only expose what it
  already knows, so the auditor guarantee (FR-20) holds, but the disclosure is irreversible and any caller,
  including a claim-only delegate, can make it. Fixed: the production witness `shieldedWitnesses` always
  samples r from the CSPRNG (the `fixedEphemeral` test hook moved to the simulator's own witnesses), and
  the SDK draws nonces (`canonicalNonce`) and channel secrets (`randomField`) from the CSPRNG. Stands: the
  circuit cannot force a caller to use fresh randomness (an `r ≠ 0` assert would not stop r = 1 or any
  other value the caller knows). Tests: r = 0 and r = 1 in `security.test.ts`.
- **L-2 (Low, STANDS): anyone holding the channel secret can test refund-key guesses.** `refundCommit` is
  salted with the channel secret, which the payee and a delegate hold, so they can check candidate funder
  coin keys they have seen elsewhere. The fix (salt with a funder-only value) needs the funder secret's
  hash in `finalizeExit`, whose row budget is at 83.7 % (k = 15), so it is left open for the next
  contract revision. Mitigation: a treasury uses a refund key it uses nowhere else.
- **S-1 (Suggestion, STANDS):** assert `auditorKey`, `funderEnc` and `payeeEnc` are not the identity or a
  small-order point. The auditor key is a deployment parameter the deployer checks (the audit viewer
  prints the public key it serves); a party choosing a weak record key only exposes its own records.
- **S-3 (Suggestion, STANDS):** add domain tags to the untagged Poseidon inputs (`channelIdOf`,
  `recordBase`, record-key derivation). No collision is exploitable today; changing them changes every
  channel id and record key, so it is left open for the next contract revision.

##### 3. Information leakage and disclosure

- **M-2 (Medium, FIXED off-chain): shielded `funderAuth` was one value across all of a treasury's
  channels**, so a public observer could group them (FR-19 asks that the funder's identity stay hidden;
  the M1.5 accepted-metadata list does not include it). The SDK now derives each channel's funder secret
  as `sha256("mnch/funder-secret/v1" ‖ master ‖ secretCommit)` (`channelFunderSecret`), so `funderAuth`
  differs per channel. The payee knows the channel secret but not the master, so it cannot derive it; after
  a state loss the funder re-derives it from the opening its records rebuild. No contract change. Test:
  `shielded-services.test.ts` "review M-2 / FR-19" (two channels, two `funderAuth` values, a fresh ops
  instance with the same master still exits the second channel); the M2s party-recovery test still passes.

##### 4. Token and economic security

- **S-2 (Suggestion, STANDS by design):** the contract only asserts `disputeWindow > 0`. The minimum
  dispute window is the payee's term (x402 payment-requirement extra `minDisputeWindow`), enforced when the
  payee registers a channel (`PayeeGate.register`); a funder can open a shorter window but no payee serves
  it.
- **L-4 (Low, FIXED): gaps in the SR-01 suite.** Added: non-canonical nonce (H-1), r = 0,
  `finalizeExit` from `Exiting` after the deadline (each state field, secret, refund key, before the
  deadline), `claimed − 1` after a real claim for every state-opening circuit, a stale `pending` entry.
  A wrong `coinIndex` cannot be simulated (the ledger's Merkle check binds it) and is tested on chain
  (SR-02, lifecycle `w`).

##### Positive highlights (reviewer)

No `ownPublicKey()` / `kernel.caller()`; authorization is a domain-separated `persistentHash` of a witness
secret compared with the value pinned in the channel. The shielded opening is complete (secret, state,
payout and refund keys each re-derived before use; color sealed; value derived). Checks precede every
`Uint` subtraction; `cumulative` strictly increases and stays ≤ `deposited`. Vouchers are domain-separated
by a constant, `kernel.self()` and the channel id. Payouts go only to keys committed at `open`; a
claim-only delegate cannot close or redirect. Audit records are encrypted in-circuit, so they always match
what the circuit enforced. The design relies, correctly, on ledger protections the reviewer confirmed in
source: a coin commitment can never repeat (`zswap/src/ledger.rs`, `CommitmentAlreadyPresent`) and each
contract output must be claimed exactly once (`ledger/src/verify.rs`).

### Re-run after the H-1 contract change (shielded build)

| Network | Lifecycles | Checks | Notes |
|---|---|---|---|
| Devnet (`m2s-local-2026-10-07T02-01-37-361Z`) | a, b, c, d, x, w, e | 41/42; `e` re-run alone: 10/10 (`m2s-local-2026-10-07T02-31-57-429Z`, incl. finalize at the deadline, audit, leak scan and SR-09 scan) | the one failure was a harness race in the new lifecycle `e` (it checked 1.2 s before the watcher's settle call returned; the watcher had settled through the ledger timer: `source: ledger` alert, tx `watcher:exit-ledger`); fixed and re-run. Audit viewer 8/8 channels, zero discrepancies; leak scan 0 / 380 needles, positive control found; 0 WASM traps |
| Stagenet (`m2s-stagenet-2026-10-07T01-42-24-277Z`) | w, b | **19/19** | funder recovery from records with the per-channel funder secret (M-2) on chain; audit 2/2, zero discrepancies; leak scan 0 / 86; 0 WASM traps |

Unit tests: **340** (contracts 193, chain 17, x402 9, services 121); `typecheck`, `lint:auth` and `sizes` (35
circuits) all OK.

## M4.5: contract revision 2 (closes M-1, S-1, S-3, L-2)


SR-12 to SR-15 in one revision of both builds, plus the SDK and service changes they imply. The
payee-secret check that SR-12 first specified missed rule 9 on the unshielded Jubjub `claim`
(30,845 rows, 94.1 %). Of the options measured, option 2 was chosen.

### Circuit sizes (`npm run sizes -w contracts`): every circuit within rule 9

| Build | Circuit | M4 rows | M4.5 rows | k | Fill |
|---|---|---|---|---|---|
| unshielded Jubjub | open | 20,376 | 20,397 | 15 | 62.2 % |
| | topUp | 20,072 | 20,072 | 15 | 61.2 % |
| | claim | 26,981 | 27,021 | 15 | 82.4 % |
| | closeByPayee | 37,697 | 37,738 | 16 | 57.5 % |
| | startExit | 18,791 | 18,791 | 15 | 57.3 % |
| | finalizeExit | 23,061 | 23,061 | 15 | 70.3 % |
| unshielded P-256 | open | 20,452 | 20,473 | 15 | 62.4 % |
| | topUp | 20,131 | 20,131 | 15 | 61.4 % |
| | claim | 90,019 | 90,059 | 17 | 68.7 % |
| | closeByPayee | 100,768 | 100,809 | 17 | 76.9 % |
| | startExit | 18,850 | 18,850 | 15 | 57.5 % |
| | finalizeExit | 23,120 | 23,120 | 15 | 70.5 % |
| shielded Jubjub | open | 45,368 | 46,256 | 16 | 70.5 % |
| | topUp | 43,852 | 44,702 | 16 | 68.2 % |
| | claim | 36,032 | 36,961 | 16 | 56.3 % |
| | closeByPayee | 39,864 | 40,796 | 16 | 62.2 % |
| | startExit | 19,583 | 19,893 | 15 | 60.7 % |
| | finalizeExit | 27,454 | 27,785 | 15 | **84.7 %** (67 rows spare) |

No k changed, so prover and verifier keys keep their sizes. What the extra rows pay for:
- **SR-12** (`claim` asserts Open): `claim` shrinks by the old Exiting branch.
- **SR-14** (tags): about +40 rows per hash site.
- **SR-13** (`open`'s point checks): +888 rows across the six 8P doublings.
- **SR-15** (the salted refund commitment): about the same as the commitment it replaces.

`finalizeExit` was not touched beyond SR-14 and SR-15.

### Requirements

| Req. | Implementation | Tests |
|---|---|---|
| SR-12 exit-time settlement (M-1) | `claim` asserts Open in all three builds; `closeByPayee` stays valid while Open or Exiting until `finalizeExit`. The funder has no transaction that touches a channel during an exit. Watcher (FR-08): on ExitStarted, from the event or the ledger timer, it closes at once with `closeByPayee` and the latest voucher, in the exit lane (reserved slot, reserve wallet). A manager without close permission raises `exit-needs-payee`. Exits close at once, with `closeByPayee`, even when nothing is unsettled: if nothing new was accepted since the last claim, the close settles nothing and returns the remainder early; if nothing was ever accepted, there is no voucher to close with, so the watcher leaves the channel to the funder's `finalizeExit`. `Facilitator.settle` refuses an Exiting channel with the SR-12 reason. | `channel.test.ts` "SR-12 exit-time settlement" (both unshielded builds, 6 tests); `security.test.ts` "SR-12 … shielded build" (7 tests). Covered: claim refused while Exiting for the claim-only delegate, the payee, the funder and a close-grant holder, with nothing changed; the funder cannot settle; the payee and a close-grant delegate settle with `closeByPayee`, even past the deadline; a claim-only delegate claims before an exit but cannot settle during one; the M-1 griefing scenario fails; `closeByPayee` is refused after `finalizeExit`. Services: close-on-exit, the claim-only alert (both builds), shielded claim-only alert vs close-grant close |
| Delegation check | `ShieldedDelegatedSettlement.delegate` returns a warning for a claim-only grant ("needs its own exit watcher or the close grant"). The shared facilitator returns it to the payee, and the console logs it with what covers exits. | `shielded-services.test.ts` "SR-12 delegation check"; M3 demo check (below) |
| SR-13 point validity (S-1) | identity and small-order checks on `auditorKey` (constructor) and on `funderEnc` / `payeeEnc` (`open`); the audit viewer refuses a contract sealed to another auditor key | `security.test.ts` SR-13 (13 tests): each key × identity, order 2, order 4, plus a positive control. Small-order points make the runtime's Jubjub arithmetic trap inside the 8P check; nothing is written. `audit-viewer.test.ts` |
| SR-14 domain separation (S-3) | tags on the channel id, the voucher's contract tag, the record base, record slots, the record keystream and `keyDigest` (TypeScript mirrors updated) | `security.test.ts` SR-14 (tagged forms match the ledger, untagged do not; voucher messages identical across Jubjub builds) |
| SR-15 refund-key privacy (L-2) | `refundCommit` salted with a funder-only `refundSalt` witness that the SDK derives from the treasury master | `shielded.test.ts`, `security.test.ts` (the channel secret does not open it; the payee has no salt; a wrong salt fails `bad refund key`) |
| SPEC rule 5: fresh refund key per channel (second layer) | `ShieldedOps.open` refuses a refund key already used by the treasury (`UsedRefundKeys`, optionally durable and shared across contracts), the payout key, and the opening wallet's own coin key. Fresh keys come from `refundKeyFor(master, index)`. The treasury proves a refund's receipt by decrypting the landed transaction (`shieldedReceivedBy`): each refund lands at a fresh key, not in the treasury wallet, so the harnesses apply the channel's derived secret keys to the landed transaction's shielded offers and require the exact refund value; sweeping those coins into the treasury wallet is an operational job, not built here. The refund-key registry is per ops instance unless the treasury passes a shared one (`ShieldedParty.refundKeys`, optionally durable); a production treasury would pass one durable registry to every contract's ops. | `shielded-services.test.ts` rule 5 (reuse refused, durable registry across a restart, derivation); `refund-keys.test.ts`; every M2s / M3 refund check on chain (below) |

### Re-runs after the revision

Unit tests: **381** (contracts 224, chain 19, x402 9, services 129); `typecheck`, `lint:auth`, `sizes`
(35 circuits), `npm audit` (0) all clean. SR-01 to SR-05 are in the contracts suite (`security.test.ts`
85 tests, `channel.test.ts`, `shielded.test.ts`).

| Run | Devnet | Stagenet |
|---|---|---|
| SR-06 exit liveness (A delayed, B withheld, C DUST exhausted except the reserve, D proof server killed), exit settlement = `closeByPayee` | **A–D loss 0** (`m4-liveness-local-2026-10-07T13-09-25-512Z`; A re-run `…T13-18-03-123Z` after a harness race: the harness read the watcher's result before its settle call had returned, and now waits for it, bounded) | **A–D loss 0** (`m4-liveness-stagenet-2026-10-07T13-53-13-232Z` A–C, `…T14-01-03-706Z` D) |
| SR-06 timing, exit → close landed | A 54 s, B 49 s, C 49 s, D 99 s (4 prover-down failures, then retried); deadline 861–911 s away | A 57 s, B 57 s, C 57 s, D 96 s (4 failures, then retried); deadline 864–903 s away |
| M2s lifecycles a, b, c, d, x + w (SR-02 on chain) + e (SR-06 shielded) | **27/27** for b, c, d, e, audit, leak and secret scans (`m2s-local-2026-10-07T13-25-45-428Z`); a, x, w **29/29** (`…T13-42-07-805Z`) | **27/27** (`m2s-stagenet-2026-10-07T13-24-31-649Z`); a, x, w **29/29** (`…T13-42-07-817Z`) |
| … SR-12 on chain | (b) revoke → exit → the watcher closed at once with `closeByPayee` (RefundPending); the refund was withdrawn before the deadline; (e) the ledger timer saw a withheld exit and the payee closed | same |
| … rule 5 on chain | every channel on its own refund key; every refund (b, a, c, d × 2, e, x, w) read back exactly at that key by decryption | same |
| … decision 4 (payee-built `finalizeExit`) | refused locally before proving, with and without the refund key (the salt is funder-only) | same |
| … audit / leak / secret scans | 6/6 + 3/3 channels, zero discrepancies; leak 0 / 287 and 0 / 165 needles, controls found; 0 of 29 and 0 of 17 secrets | same counts |
| M3 demo (stock x402, both modes, 1,000 payments each) | **24/24** (`demo/out/m3-local-2026-10-07T13-52-28-939Z`): the claim-only delegation warning, the shielded refund at its fresh key, 4 / 5 txs per 1,000 payments, DUST 1.47 / 2.95, auditor 1,000/1,000 per mode, leak 0 / 32 (control 28) | **24/24** (`demo/out/m3-stagenet-2026-10-07T14-14-42-932Z`; treasury and payee roles swapped: the treasury's single DUST coin was still held by its previous transaction): same checks; 4 / 5 txs, DUST 1.47 / 2.96 per 1,000 payments |

Issues found during the re-runs, all fixed and re-run (none in the contracts):
- **The refund-receipt helper** read `pendingOutputs`, but outputs that a key decrypts arrive as `receivedCoins`
  (`applyWithChanges`). The devnet run caught it (refund check "got 0"). Both M2s runs were stopped and restarted on
  the fixed helper, which now has a unit test with a ledger-built output.
- **The devnet private-state password:** the random per-process password could contain a sequence that
  midnight-js's validator rejects ("abcd", "1234"). It is now drawn until the validator accepts it, with
  a unit test; `@midnight-ntwrk/midnight-js-utils` 5.0.0-rc.2 is now a direct dependency of
  `packages/chain`.
- **The shielded test-token mint in the M2s harness** was too small once refunds stopped returning to
  the funder wallet (rule 5): raised from 100 G to 400 G.
- **The decision-4 checks** now accept midnight-js's wrapped refusal ("Error executing circuit
  'finalizeExit'", raised during local execution, before proving); the exact assert is tested in the
  simulator.

## v0.3.0 Preprod runs (2026-11)

### P-1 (Medium, Confirmed, FIXED): the DUST-contention retry matched the outer error message only, so it never fired on any network

**What was wrong.** The facilitator retries a settlement (bounded: 8 attempts, 15 s apart) when the wallet cannot
pay the fee because its DUST is held by another in-flight transaction. It recognized that case by finding
"could not balance dust" in the error message (`TxFailedError.kind`, `services/src/facilitator.ts`). Since
midnight-js 5, a wallet `balanceTx` failure arrives as a `ProviderFailedError` whose own message is only
"balanceTx rejected the transaction (circuit 'claim')"; the wallet's failure is on its `cause`, sanitized to class
and message. `TxFailedError` copied only the outer message, so the check could not match, the retry never ran,
and the cause was not logged. The existing unit test faked contention with a plain `Error('could not balance dust')`,
which is why it passed. Earlier devnet and Stagenet runs passed because their payees held several DUST coins, so
nothing collided.

**How it was found.** The first v0.3.0 M2s run on Preprod (2026-11-24, `run-m2s-preprod-2026-11-24T23-18Z.log`):
in lifecycle d the payee, holding one NIGHT UTXO and so one DUST coin, settled two channels at once. One claim
failed with the outer message only (`kind: other`), was not retried, and the run stopped (evidence-v0.3.0-preprod.md).

**Confirmed form.** Reproduced on the local devnet (2026-11-30) with a payee funded with a single registered NIGHT
UTXO (`bench/src/repro-one-dust-coin.ts`, then `m2s-lifecycle.ts d` with that payee): cause class
`Wallet.InsufficientFunds` (behind `(FiberFailure)`), message "Insufficient Funds: could not balance dust", no code.

**Fix.** `TxFailedError` carries the sanitized cause chain (`causes`: class, message, code; read only from a
`ProviderFailedError`, whose cause midnight-js has already redacted) and appends it to its message; `kind` and the
facilitator's check match the class `Wallet.InsufficientFunds` with a DUST message, with "could not balance dust"
as the fallback. Every `settle-error` log line now carries the cause, and settle results record why each retry
happened (`retryReasons`). The node error code is also read from the cause. The retry stays bounded as before.

**Tests.** `packages/chain/test/dust-contention.test.ts` (4 tests: the outer message alone never names DUST; the
cause is carried and classified; class first, message fallback, other failures not contention; a cause is copied
only from a `ProviderFailedError`). `services/test/services.test.ts` "DUST contention as midnight-js delivers it"
(retried once then landed, with the reason recorded; bounded failure carries the cause). Re-run on the devnet with
the one-coin payee: lifecycle d passed, the second settlement retried on the recorded contention and landed.
