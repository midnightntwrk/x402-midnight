# Threat model, security requirements and coverage

> Internal review of the reference implementation, edited for publication: internal working notes and material about components outside this repository were removed. Findings and their status are unchanged.

## From SPEC.md

### Threat model

| # | Threat | Who loses | Required protection | Requirement |
| --- | --- | --- | --- | --- |
| T1 | Forged, replayed or cross-channel voucher | Funder | Signature check, strictly increasing `cumulative`, domain separation | Tested since M1 |
| T2 | Coin substitution: another contract-held coin (another channel's, another color, wrong `mt_index`) fed as the channel coin | Other channels' funders | Channel coin bound to the channel's state commitment | SR-02 |
| T3 | Value not conserved: payout + change ≠ coin value, or change not returned to the contract under the new commitment | Funder or payee | Circuit enforces conservation | SR-03 |
| T4 | Amount wraparound in `Field` arithmetic or `Uint` underflow | Funder | Bounded `Uint` amounts, checks before subtraction, no amount arithmetic in `Field` | SR-04 |
| T5 | A state field left out of the commitment, altered by anyone holding the opening | Funder or payee | Every state field bound by `stateCommit` | SR-05 |
| T6 | Underconstrained circuit: any witness accepted that it should reject | Anyone | Every witness constrained | SR-01 |
| T7 | Refund redirected | Funder | Refund only to the committed refund key | Tested since M1 |
| T8 | Delegate abuse: redirect, or close without a close grant | Payee | Claim-only default grant | Pre-M3 tests |
| T9 | Payee misses the exit window: offline, indexer delays or withholds events, DUST exhausted, proof server down | Payee: unclaimed revenue | Watcher cross-checks state on a timer, unclaimed-credit cap, DUST reserve for exits | SR-06 |
| T10 | Concurrent requests accept the same voucher step | Payee: unpaid service | Per-channel serialization in the payee middleware | SR-07 |
| T11 | Voucher key stolen, possibly with a colluding payee | Funder, up to remaining headroom | Drip funding bounds headroom; KMS in the P-256 build; kill switch and exit | SR-08 |
| T12 | Payee loses its voucher store | Payee | Durable store, claims at the credit cap | SR-06 cap |
| T13 | Stranded funds: `transientHash` change on a ledger upgrade, `mt_index` lookup failure, funder never withdraws | Both | Party recovery from records; production caveat in rule 5 | Party-recovery test (M2s) |
| T14 | Secrets at rest or in logs: `.env`, private-state stores, record keys, logs | Both | Encrypted at rest, no secrets in logs, no `--verbose` proof server | SR-09 |
| T15 | Auditor key compromise | Privacy of every channel, permanently | Key held only by the audit viewer; rotation out of scope in version 1 (R8) | Accepted for PoC |
| T16 | Pre-release or compromised dependency | Both | Pinned lockfile, audited dependencies | SR-11 |
| T17 | The contract's maintenance authority replaces its circuits after deployment (ledger 9 contract maintenance); a transaction proved for the replaced circuit lands before the services' next check (devnet, item 6(b)) | Both: every deposit | A frozen deployment (no usable authority) removes it; otherwise a trusted deployer (see *Trust assumption: the deployer* below). The revision check limits honest services' exposure (refuses another revision's keys, an authority open to anyone, and, when required, anything not frozen) but does not protect against the deployer | Trust assumption, or frozen deployment; revision check |

### Trust assumption: the deployer (contract maintenance authority; recorded 2026-12-16)

Ledger 9 gives every contract a maintenance authority: a committee of signature keys, a threshold and an update
counter. A maintenance update signed by at least `threshold` distinct committee members can insert, remove and
replace any circuit's verifier key (and its IR), add new entry points, and replace the authority itself
(`ledger/src/structure.rs`, `SingleUpdate`; `ledger/src/verify.rs`, `MaintenanceUpdate::well_formed`, ledger-9.1.0.2).
New circuits run against the contract's existing state and balances, so the authority can change every rule of every
channel, including where deposits are paid. Nothing in the channel contracts can limit it.

**How this repository deploys.** Every deployment, on the local devnet and on Preprod, goes through Midnight.js 6
`deployContract` from the evidence harnesses (`bench/src/m2-lifecycle.ts`, `m2s-lifecycle.ts`, `m4-liveness.ts`,
`scale-month.ts`, `shared-lifecycle.ts`, `m3/src/run.ts`): both unshielded builds, the shielded build and both test
tokens, each with `signingKey: sampleSigningKey()`. Midnight.js 6 (with compact-js 6.1.0) always registers a
one-key authority at threshold 1 (`DEFAULT_CMA_THRESHOLD = 1`) from that key, and stores the key in the deployer's
private-state store (`setSigningKey`, the harness's `.state-*` directory under its ignored `out/` folder, encrypted
with the private-state password). The holder is whoever ran the harness (the treasury wallet's operator). With that
key the holder can replace every circuit of that contract. The services never call the maintenance functions
(`submitReplaceVerifierKeyTx`, `submitInsertVerifierKeyTx`, `submitRemoveVerifierKeyTx`, `submitReplaceAuthorityTx`);
only the devnet evidence script does, to show what a key holder can do. Since 2026-12-16 every harness deployment can
instead be frozen (`MN_DEPLOY_AUTHORITY=frozen`, `packages/chain/src/deploy.ts`; below). One-key stays the default
for now.

**Frozen deployment (supported mode, 2026-12-16).** The ledger allows a contract no one can maintain: a deployment
is well formed whatever its committee (only the counter must be 0), and an authority whose threshold exceeds its
committee size, for example an empty committee at threshold 1, can never sign an update. Midnight.js 6 and
compact-js 6.1.0 offer no option for it (`deployContract` always builds the one-key authority, and
`submitReplaceAuthorityTx` replaces it only with another single key). So `deployContractWith` builds it by hand.
- **How it is built:** Midnight.js's deploy-transaction builder makes the contract state. The helper decodes it as a
  ledger `ContractState`, gives it the empty authority, and deploys it through a `ContractDeploy` built with the ledger
  API. It then reads the authority back from the chain and fails unless it is committee 0, threshold 1.
- **Devnet (item 7 of [the 2026-12-16 run](../evidence/devnet-2026-12-16/README.md)):** such a deployment ran open,
  claim, close and `finalizeExit`, and the node refused both maintenance attempts as `Malformed(KeyNotInCommittee)`.
- **In process:** `packages/chain/test/deploy.test.ts` checks the same ledger rules.

It is a supported mode for every contract the harnesses deploy (`MN_DEPLOY_AUTHORITY=frozen`). The one-key deployment
stays the default for now (option b, with frozen available).

**What the services check.** The revision check reads the authority with the verifier keys, through the indexer, in
both custody modes. It reports the authority's status and acts on it:

| Status | Meaning | The check |
|---|---|---|
| `frozen` | threshold above the committee size | passes |
| `one-key` | one key at threshold 1 | passes, with one warning-level log per contract |
| `other` | any other authority | passes |
| (any status) | threshold 0 | refused: anyone can update the contract with no signature (the ledger's own test, `ledger/tests/maintenance.rs`, `schnorr_validity`) |

A setting that requires frozen (`requireFrozen` on a revision source, `requireFrozenDeployment` on the payee gate, or
`MN_REQUIRE_FROZEN=1`; off by default) refuses anything not frozen. The check cannot tell whether a one-key
authority's key was destroyed. Because the keys are read again at every check (startup, every payee registration,
before every funder deposit), a replacement made after deployment is refused from the next check on.

**What the devnet showed (item 6(b), [evidence](../evidence/devnet-2026-12-16/README.md)).** The deployer replaced a
live channel's `closeByPayee` key with the pre-option-A circuit's.
- **Before the services' next check:** a close proved for the replaced circuit landed (`006f898e…907a71`). It ran the
  old payout-plus-refund: one call paid 300 to the payee and 700 to the funder, and closed the channel.
- **The services' own close:** Midnight.js 6 refused to prove it ("No ZK artifact bundle matches the deployed verifier
  key"). Midnight.js 6 only refuses the honest party's own stale proofs. It does not stop anyone else's proof for the
  circuit now deployed.
- **The next check and the next registration:** both refused.

So the revision check limits honest services' exposure: they stop serving, settling and depositing once they see the
change. It does not protect against the deployer, whose replaced circuit governs the channel's funds from the moment
it lands. A frozen deployment removes this risk, because no circuit can be replaced.

**What a funder and a payee must trust.** For a one-key deployment: that the deployer (the maintenance authority's
key holder) does not replace the circuits, or that they deploy the contract themselves. For a frozen deployment:
nothing about the deployer, beyond the checked verifier keys. A deployment for real value should be frozen, and a
party that requires it sets `MN_REQUIRE_FROZEN=1` (spec v0.5 list, *audit/plan.md*).

### Security requirements (M4)

| ID | Requirement |
| --- | --- |
| SR-01 | **Malicious-witness suite.** For every exported circuit in both custody modes and every witness it reads (state opening, coin info, `mt_index`, encryption randomness `r`, secrets), an adversarial witness implementation that changes one value at a time. Every perturbation must be rejected, or be shown harmless with a written reason. Coverage table per circuit and witness in `RESULTS.md`. |
| SR-02 | **Coin binding.** Shielded `claim`, `topUp`, `closeByPayee` and `finalizeExit` reject another channel's coin, a coin of another color, and the right coin at a wrong `mt_index`. |
| SR-03 | **Value conservation.** Payout + change = coin value, and change returns to the contract under the updated commitment. Tests with unbalanced payout and change through malicious witnesses. |
| SR-04 | **Range and wraparound.** All amounts are bounded `Uint`s before any arithmetic; no amount arithmetic in `Field`. Tests at 0, 1, max − 1, max, and inputs at or above the field modulus. |
| SR-05 | **Commitment completeness.** Changing any single field of the state opening (each amount, salt, coin info, key commitment) is rejected. One test per field. |
| SR-06 | **Exit liveness.** The watcher confirms channel status from contract state on a timer as well as from events. The payee settles whenever unclaimed credit (`cumulative − claimed`) exceeds a cap (default 10% of `deposited`). The settling wallet keeps one DUST-generating NIGHT UTXO reserved for exit claims. Tests on devnet: `ExitStarted` delayed by half the dispute window; `ExitStarted` withheld entirely (the timer must catch it); DUST exhausted except the reserve; proof server killed and restarted mid-exit. Report the payee's loss in each: zero inside the window, otherwise bounded by the cap. |
| SR-07 | **Middleware concurrency.** 50 parallel requests carrying the same voucher step: exactly one is accepted. |
| SR-08 | **Key-compromise drill.** Mid-run, an attacker holding the voucher key bypasses the policy signer and a colluding payee claims the maximum. Assert the loss ≤ `deposited − latestSignedCumulative` at the moment of compromise. Document the kill switch → `startExit` → `finalizeExit` response and its time to completion. |
| SR-09 | **Secrets at rest and in logs.** Record keys, channel secrets, funder and payee secrets and the auditor key are encrypted at rest (passphrase- or KMS-wrapped), private-state stores included. A log scan, like the leak scan, finds no known secret in any service or container log. |
| SR-10 | **Static review.** Run Midnight Expert's Compact security review and verification over every contract build. Record each finding, its severity and the fix or the reason it stands. |
| SR-11 | **Dependencies.** Lockfile pinned; `npm audit` report in `RESULTS.md`; list of every pre-release package with its pinned version. |
| SR-12 | Exit-time claim authorization (review M-1, M4.5). claim is refused while a channel is Exiting, in both custody modes; during an exit the payee settles with closeByPayee, which already requires that channel's payee secret. The funder then has no transaction that touches the channel during an exit (claim refused, topUp and startExit need Open, finalizeExit waits for the deadline), so it cannot keep invalidating the payee's settlement. closeByPayee is valid while Open or Exiting, until finalizeExit. **Weakened in contract revision v0.4.0 (option A, 2026-12-15).** In unshielded mode, closeByPayee no longer refunds the funder in the same transaction. It pays only the payee and leaves the remainder RefundPending. finalizeExit then pays it to the committed refund address in a separate transaction, which anyone may submit and which has no deadline from RefundPending. Why: a close that sent both the payout and the refund in one call was capped by the Impact VM's 64-bit add, and the funder could exploit that cap (SR-04c, below). What is weaker is only the funder's side: its refund now needs one more transaction, and the funder is responsible for it: its channel manager (`FunderChannels`) submits `finalizeExit` from the funder's wallet when chain state shows RefundPending, with exponential backoff, an attempt cap and an alert-level log on giving up. The payee does not pay for it by default: a close's settlement covers only the close, and the payee side submits `finalizeExit` only with the opt-in `payeeRefunds`, never from the SR-06 exit reserve or on the exit lane, and never ahead of exit closes (review of 42eec3e, 2026-12-16). A channel can sit in RefundPending indefinitely without loss: RefundPending admits only `finalizeExit`, which anyone may submit and which pays only the committed refund address. Revision check: every service component (payee gate and server, facilitator, channel manager, funder before each deposit) refuses a contract whose verifier keys are not this build's (`contracts/verifier-keys.json`), in both custody modes, so services of this revision never serve a contract from before option A. The payee's guarantee is stronger: its close now lands at any amount up to the ledger's 2^127 − 1. Shielded mode already worked this way. Never bundle: the close and `finalizeExit` are separate transactions. On the devnet a bundle of the two whose `finalizeExit` failed was refused whole by the node ("guaranteed execution would fail"), and the close rolled back (item 4 of [the 2026-12-16 run](../evidence/devnet-2026-12-16/README.md); the circuits have no `kernel.checkpoint()`, so every call is guaranteed-only). The spec v0.5 list says the same (*audit/plan.md*). No deadline extension (a payee could land stored vouchers one at a time and push the deadline out indefinitely). A payee-secret check inside claim was measured and rejected: it put the unshielded Jubjub claim at 94.1% of k=15. Tests: claim is refused while Exiting in every build and mode; the funder cannot settle during an exit; the payee and a close-grant delegate can, via closeByPayee; a claim-only delegate can claim before an exit but not settle during one; the M-1 griefing scenario fails; SR-06 exit scenarios still lose 0 with closeByPayee as the exit settlement. |
| SR-13 | Point validity (review S-1, M4.5). Reject the identity and small-order points for auditorKey in the constructor and for funderEnc and payeeEnc at open. Tests for each key and each bad point. |
| SR-14 | Domain separation (review S-3, M4.5). Distinct domain tags on every Poseidon input that lacks one, including channelIdOf, recordBase and record-key derivation. Deployments are throwaway, so changed channel ids and record keys are acceptable. |
| SR-15 | Refund-key privacy (review L-2, M4.5). Salt refundCommit with a funder-only value so channel-secret holders cannot test refund-key guesses. If finalizeExit cannot absorb it within rule 9, leave the contract as is and rely on the operational rule in rule 5 (a fresh refund key per channel, enforced by the SDK and tested). |

## Coverage (RESULTS.md)

### Coverage (threat → requirement → test → result), updated after M4.5

| Threat | Req. | Tests (simulator / unit) | On chain | Result |
|---|---|---|---|---|
| T1 forged, replayed, cross-channel voucher | M1 | `channel.test.ts`, `shielded.test.ts` (forged sig, wrong key, identity key, replay, other channel / deployment) | M1/M2 lifecycles | pass (since M1) |
| T2 coin substitution | SR-02 | `security.test.ts` SR-02 (another channel's coin and secret, another color) | lifecycle `w`: wrong `mt_index` refused, devnet and Stagenet | pass |
| T3 value not conserved | SR-03 | `security.test.ts` SR-03 (full lifecycle, per call: held + received = paid + kept, outputs only to committed keys) | M2s lifecycles (wallet balances) | pass |
| T4 wraparound / underflow | SR-04 | `security.test.ts` SR-04 (0, 1, max − 1, max; 2^128 and the field modulus refused; shielded coin cap 2^128 − 1, the contract's `Uint<128>` cast; SR-04b and the services' amount-width tests at 2^64 − 1, 2^64 and 2^128 − 1, end to end; open: the ledger's `i128` limit and unshielded `closeByPayee`'s 64-bit VM add, which the funder can exploit to void the payee's unclaimed vouchers (SR-04c; fix proposed in [unshielded-close-split.md](unshielded-close-split.md)), [amount-width.md](amount-width.md)) | — | pass |
| T5 state field outside the commitment | SR-05 | `security.test.ts` SR-01/05 (each field, the salt secret, each key; non-canonical nonce) | — | pass (after H-1 fix) |
| T6 underconstrained circuit | SR-01, SR-10 | `security.test.ts` (85 tests after M4.5; coverage table below); static review | — | pass; review: 0 Critical, 1 High fixed; every other finding fixed in M4.5 except L-1 (rest) and L-3 |
| T7 refund redirected | M1, SR-15 | `security.test.ts` (another refund key, the payee's key, a wrong refund salt) | Decision 4 runs (M2s); every refund checked at its fresh key | pass |
| T8 delegate abuse | pre-M3 | `shielded-services.test.ts` FR-23 (claim-only cannot close, cannot redirect, per-channel close grant) | M2s (x) | pass |
| T9 payee misses the exit window | SR-06 | `services.test.ts` / `shielded-services.test.ts` SR-06 (withheld, delayed, credit cap, reserve slot, DUST reserve); since M4.5 the exit settlement is `closeByPayee` | A–D unshielded on devnet and Stagenet; `e` shielded on devnet and Stagenet | loss 0 in every scenario, both custody modes |
| SR-04c: the funder tops up to `deposited − claimed ≥ 2^64` and starts an exit, so the unshielded close overflows the VM's 64-bit add and the payee cannot settle | SR-12, SR-04 | `security.test.ts` SR-04c (10 per unshielded build): under the attack the payee gets its 300 and the funder exactly the rest. From RefundPending, topUp, startExit, claim and a second close are refused. finalizeExit from RefundPending works for any caller with no deadline, pays exactly `deposited − cumulative` to the committed address, and only once. A close with no remainder is Closed at once. A payout of 2^64 or more is one send. 2^127 − 1 works end to end. Services: `amount-width.test.ts`; the funder's own refund with backoff, cap and alert (`funder-refunds.test.ts`); the opt-in payee refund on the ordinary wallet and lane, outside the tick (`audit-42eec3e.services.test.ts`); `POST /settle` reports only the close (`audit-42eec3e.x402.test.ts`); the revision check (`revision-check.test.ts`) | — (simulator only; devnet pending) | pass since contract revision v0.4.0, option A ([unshielded-close-split.md](unshielded-close-split.md)); exploitable before |
| Review M-1: the funder invalidates the payee's exit settlement until the deadline | SR-12 | `channel.test.ts` (7 per unshielded build), `security.test.ts` (7, shielded): claim refused while Exiting for everyone; only the payee or a close-grant delegate settles (`closeByPayee`); the M-1 scenario fails. Services: close-on-exit, claim-only alert, delegation warning | M2s (b), (e); SR-06 A–D; M3 demo delegation warning | pass: during an exit the funder has no transaction that touches the channel |
| Review S-1: a weak (identity / small-order) auditor or record key | SR-13 | `security.test.ts` SR-13 (each key × each bad point); audit viewer refuses a contract sealed to another key | every deploy and open in the re-runs | pass |
| Review S-3: a Poseidon input shared across purposes | SR-14 | `security.test.ts` SR-14 | every re-run (tagged ids, records, vouchers) | pass |
| Review L-2: channel-secret holders test refund-key guesses | SR-15, rule 5 | `shielded.test.ts`, `security.test.ts` (funder-only salt); rule 5 tests (reuse refused, durable registry); `refund-keys.test.ts` | every channel on a fresh refund key; receipt read by decryption | pass |
| T10 concurrent acceptance | SR-07 | `services.test.ts`, `stock-sdk.test.ts` (50 parallel) | — | pass |
| T11 voucher key stolen | SR-08 | `services.test.ts`, `shielded-services.test.ts` SR-08 | devnet E | pass: loss = the bound `deposited − L` exactly, never above; response 1,007 s end to end |
| T12 payee loses its voucher store | SR-06 cap | group-commit fsync before serving; a failed write fails closed; credit cap | — | pass |
| T13 stranded funds | M2s | party recovery (funder rebuilds from records, M2s (b)); exact `mt_index` with a logged fallback; per-channel quarantine (H-1) | M2s (b) devnet + Stagenet | pass; ledger-upgrade `transientHash` caveat stands (rule 5) |
| T14 secrets at rest / in logs | SR-09 | `sealed.test.ts`; secret scan with positive control | m2s runs: devnet 0 of 36 secrets (92 files, 21.1 MB, 4 container logs), Stagenet 0 of 12 (84 files, 2 container logs); positive control found | pass |
| T15 auditor key compromise | — | key only in the audit viewer process, sealed at rest; never sent to the browser (`audit-viewer.test.ts`) | — | accepted for the PoC (rotation: out of scope in version 1, R8) |
| T16 compromised dependency | SR-11 | lockfile pinned, `npm audit` 0 | — | pass; pre-release list below |

**Open threats and why.**
- **T15 auditor key compromise:** accepted for the PoC (SPEC); rotation is out of scope in version 1 (R8).
- **T13 `transientHash` across ledger upgrades:** a production caveat (rule 5), unchanged.
- **Review L-1 (caller-chosen record randomness):** closed in contract revision `v0.4.0` (option O4b): the
  circuit derives r from a checked secret, the channel id, seq and the caller's entropy, so a caller can no longer
  make r zero, one or any publicly known value, nor reuse it ([plan.md](plan.md);
  [l1-ephemeral-scalar-options.md](l1-ephemeral-scalar-options.md); spec v0.5, *Encrypted records*,
  *Record randomness*). Under `v0.3.0` it was understood and accepted: a caller could expose only its own
  call's records, and the auditor record was exact for every r.
- **Review L-3 (test-token fixture):** open; reasons in SR-10. M-1, L-2, S-1 and S-3 were closed in M4.5.
- **Refund coins at fresh keys** must be swept into the treasury wallet (or the treasury must watch those
  keys): an operational job this PoC does not build (M4.5 decision 2).
- **The PoC is unaudited:** an external ZK-circuit review is still required before any real value
  (SPEC).

## Malicious-witness coverage per circuit and witness (RESULTS.md, M4)

### SR-01 / SR-05 Malicious-witness coverage (per circuit and witness)

A malicious witness implementation is a private state with one value changed (witnesses return what the
caller's private state holds). `contracts/test/security.test.ts`, simulator, 66 tests. ✔ = rejected with
the named check and the ledger unchanged; ○ = not read by that circuit.

| Witness (value changed) | open | topUp | claim | closeByPayee | startExit | finalizeExit |
|---|---|---|---|---|---|---|
| `channelSecret` + 1 | free choice ¹ | ✔ bad channel secret | ✔ | ✔ | ✔ | ✔ (both paths) |
| `channelState.deposited` ± 1 | from the coin ² | ✔ bad state opening | ✔ | ✔ | ✔ | ✔ (+ 1) |
| `channelState.claimed` + 1, − 1 (after a claim) | ○ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `channelState.receiptHead` + 1 | ○ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `channelState.coinNonce` (one bit) | must round-trip ³ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `payoutKey` (one bit) | free choice ¹ | ○ | ✔ bad payout key | ✔ | ○ | ○ |
| `refundKey` (one bit, or the payout key) | free choice ¹ | ○ | ○ | ○ | ○ | ✔ bad refund key |
| `funderSecret` (one bit) | free choice ¹ | ✔ not the funder | ○ | ○ | ✔ | ○ ⁴ |
| `payeeSecret` (one bit) | ○ | ○ | ○ | ✔ not the payee | ○ | ○ |
| `coinIndex` (wrong mt_index) | ○ | on chain ⁵ | on chain ⁵ | on chain ⁵ | ○ | on chain ⁵ |
| `ephemeralEntropy` (any, 0, 1) | harmless ⁶ | harmless ⁶ | harmless ⁶ | harmless ⁶ | harmless ⁶ | harmless ⁶ |
| honest call after every rejected one | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |

Unshielded build: the only witnesses are `funderSecret` (`open`: free choice; `topUp`, `startExit`: another
secret → `not the funder`; a missing one cannot be supplied) and `payeeSecret` (`closeByPayee`: another
secret → `not the payee`); `claim` and `finalizeExit` read no witness. SR-02 (another channel's coin and
secret, another color), SR-03 (conservation over open → topUp → claim → claim → closeByPayee →
finalizeExit, every output to a committed key) and SR-04 (shielded 0, 1, max − 1, max = 2^128 − 1 per coin since Compact runtime 0.22.0, which dropped a defective 64-bit check;
unshielded U128 max, no wrap, 2^128 and the field modulus refused by the type checks) are in the same file.

1. `open` defines the channel: the funder's choices of channel secret, keys and funder secret are what the
   commitments then bind; another choice is another (valid) channel, never a change to an existing one.
   The funder secret fixes `funderAuth` and the channel id, which bind every later funder call.
2. `open` reads no state witness: the state is built from the received coin (`deposited` = coin value).
3. Since review H-1, `open` refuses a nonce that does not survive `degradeToTransient` → `upgradeFromTransient`.
4. `finalizeExit` checks no funder auth (row budget); the payout goes only to the committed refund key, so
   whoever builds it, the refund cannot be redirected (tested with the payee building it).
5. The ledger's Merkle-path check binds `coinIndex`; the simulator has no Merkle tree. Tested on chain:
   SR-02 lifecycle `w` (`bench/src/m2s-lifecycle.ts`).
6. Since contract revision `v0.4.0` the circuit derives r from a checked secret, the channel id, seq and the
   caller's entropy (review L-1, option O4b). Contents stay exact for any entropy (asserted for 123456789, 0, 1);
   entropy 0 and 1 give neither the identity nor G, r is bound to each circuit's checked secret, and repeated
   entropy still gives a fresh r per call. Before v0.4.0 the caller chose r itself, and r = 0 or 1 made the
   call's records public.

Since M4.5 the suite also covers SR-12 (claim refused while Exiting; settlement by `closeByPayee`), SR-13 (point validity), SR-14 (domain tags) and SR-15 (refund salt): see `review-findings.md` → M4.5, and `contracts/test/security.test.ts` (85 tests) and `contracts/test/channel.test.ts`.
