# Audit plan

The steps between today's state (`binding-v0.4`, contract revision `v0.3.0`) and the commit the external audit
reviews. Scope and line counts are in [audit-scope.md](../audit-scope.md).

## What the audit covers

An external audit is required before any Mainnet use with real value; the proposed scope is in [audit-scope.md](../audit-scope.md).
It covers:

- the Compact contracts;
- the cryptographic design;
- the protocol in the binding spec;
- the Tier 1 code: the contracts' TypeScript witnesses and bindings, voucher signing and verification, and the
  receipt chain.

The services, and the chain and scheme packages they run on, are reference code: an operator audits its own
deployment. A deployment should use the audited contract build byte for byte. The verifier-key hashes of the audited
build are published at the freeze, so anyone can check a deployment against them.

## Steps

### 1. L-1 in the spec (done, 2026-12-03)

Spec v0.4 requires the records' ephemeral scalar to come from a CSPRNG for each call and never be reused
(*Encrypted records*). It also states what a caller can expose by choosing it and why the auditor guarantee holds
(*Security and Trust*, *Record randomness*). The threat model and the review findings record L-1 as understood,
with the hardening below planned.

### 2. Contract revision `v0.4.0`: L-1 hardened in-circuit (option O4b)

**Status (2026-12-03):** implemented on branch `contract-v0.4.0`, not merged. Measured: +459 to +531 rows,
no k change, `topUp` 58,250 rows under the raised cap; verifier keys in
[verifier-keys-v0.4.0.md](../verifier-keys-v0.4.0.md). As built, the funder secret enters the hash as `Bytes<32>`
under its own tag (`x402:midnight:batch:eph-funder`); the channel secret and the refund salt use
`x402:midnight:batch:ephemeral`.

The shielded build derives `r` in-circuit instead of taking it as a witness:
`r = transientHash([domainOf("x402:midnight:batch:ephemeral"), secret, channelId, seq, entropy]) as JubjubScalar`.
`entropy` is a new witness. `secret` is a value the circuit has already checked:

| Circuit | `secret` |
|---|---|
| `open`, `topUp`, `startExit` | The funder secret (read once and also used for the funder-auth check) |
| `finalizeExit` | The funder-only refund salt (read once and also used to open the refund commitment) |
| `claim`, `closeByPayee` | The channel secret |

The reasoning and the alternatives are in [l1-ephemeral-scalar-options.md](l1-ephemeral-scalar-options.md).

**Measured cost** (Compact 0.36.1, `zkir-v3 mock-compile`, 2026-12-03): +458 to +530 rows per shielded circuit. No
circuit moves to a larger k.

**Work in the revision:**

- **Contract.** `channel-shielded-jubjub.compact` changes as above. The unshielded builds, the test tokens and
  `shielded-pure.compact` do not change.
- **Rule 9.** `topUp` grows from 57,719 to 58,249 rows (88.9 % of k = 16). Raise its waiver cap in
  `scripts/size-waivers.txt` from 57,719 to the new count, as a recorded waiver for toolchain 0.36.1. The other
  shielded circuits stay within 85 %.
- **Verifier keys.** All six shielded channel circuits change. Record them in `docs/verifier-keys-v0.4.0.md`, with
  the reason; the unshielded and test-token keys stay as in `v0.3.0`.
- **Witnesses and tests.**
  - `contracts/src/shielded.ts`: `ephemeralEntropy` from the CSPRNG replaces `ephemeralScalar`.
  - The simulator: a fixed-entropy hook replaces the fixed-scalar one.
  - `security.test.ts`: the r = 0 and r = 1 tests become tests that a caller's entropy cannot produce those values,
    or any value that does not depend on the checked secret.
  - New tests: `r` differs per call when the entropy repeats.
- **Spec.**
  - *Encrypted records*: how `r` is formed (replacing the witness rule).
  - *Security and Trust*, *Record randomness*: rewritten for the derived `r`.
  - A version-history entry.
- **Test vectors.** The records section lists each step's entropy instead of a fixed scalar, with regenerated
  ciphertexts. The voucher, request-hash and receipt-chain vectors do not change.
- **Independent checkers.** The Python and Rust checkers derive `r` from the step's inputs.
- **Evidence.** Re-run the shielded lifecycles (M2s) and the M3 run on the local devnet against `v0.4.0`. Repeat the
  shielded Preprod runs only when the maintainer decides to: they spend Preprod DUST.
- **Docs.** README versions, `reference-implementation.md`, `audit-scope.md` counts, the threat model and the
  review findings (L-1 closed by the revision).

### Spec v0.5: what else it aligns (listed 2026-12-15, not started)

Spec v0.5 carries the L-1 change above. It also aligns with three upstream changes merged since `binding-v0.4`
was written, all to the EVM binding or the core spec: x402-foundation/x402 PR 4571 (pending withdrawals, unclaimable
channels; merged 2026-12-03), PR 4636 (delegated caller binding; merged 2026-12-09) and PR 4745 (facilitator
insufficient balance; merged 2026-12-15). None changes the wire format; each adds or narrows an error code.

**Error codes.**

- **`withdrawal_pending` (PR 4571).** EVM now rejects `voucher` and `deposit` payloads with
  `invalid_batch_settlement_evm_withdrawal_pending` while onchain `withdrawRequestedAt` is non-zero, and returns
  the channel snapshot with it. Our counterpart of a pending withdrawal is status Exiting, which *POST /verify*
  step 2 now folds into `channel_closed` ("Exiting, refund-pending or Closed"). Add
  `invalid_batch_settlement_midnight_withdrawal_pending` for Exiting and keep `channel_closed` for refund-pending
  and Closed. The two call for different actions: Exiting means the server should `close` before the deadline,
  Closed means there is nothing left to settle.
- **`facilitator_insufficient_balance` (PR 4745, documenting PR 4605).** The core spec's section 9 now lists
  `invalid_exact_evm_facilitator_insufficient_balance`: the facilitator cannot pay the gas, the payment is valid,
  and the client SHOULD NOT re-sign. Our counterpart is a submitter without enough DUST for the fee, which today
  surfaces as `claim_transaction`, `close_transaction` or `transaction_failed`. Add
  `invalid_batch_settlement_midnight_facilitator_insufficient_balance`, with the same rule: the voucher stays
  valid and is kept, nobody re-signs, and the server retries later or through another facilitator. Keep it
  distinct from `channel_busy` (no free fee coin for a concurrent settlement, retryable at once). Do not shorten
  it to `insufficient_balance`: EVM's batch-settlement binding uses that name for the client's token balance.
- **`delegated_settle_unauthenticated` (PR 4636).** EVM and SVM facilitators with caller authentication now
  compare the caller with the channel's stored binding at every delegated step, not only at open, and reject with
  `invalid_batch_settlement_evm_delegated_settle_unauthenticated`. In shielded mode our facilitator settles only
  channels a resource server delegated to it out of band (*Facilitator Interface*, *Shielded mode*). State that a
  facilitator serving more than one resource server checks the caller against that delegation on every
  `/verify` and `/settle`, before taking the channel lock, and add
  `invalid_batch_settlement_midnight_delegated_settle_unauthenticated` for a missing or mismatched caller.
- **Unclaimable channels in a batch (PR 4571).** EVM now returns `extra.channelState` when a single-entry claim
  fails simulation, and self-managed servers split a failing batch until one claim isolates the bad channel. Our
  `claim_transaction` refusals already carry `extra.channelStates[]`, one entry per claim (*POST /settle*, *State
  with the refusal*). Check that this covers a multi-channel claim that fails on one channel, and add the
  split-and-isolate guidance to *Claim & Settlement Strategy* if it does not follow from the text.
- **Balance re-check at commit (PR 4571).** EVM now re-checks `cumulative_exceeds_balance` when the charge
  commits, because a refund can lower the balance between verify and commit. On Midnight `deposited` only grows
  while a channel is Open (no partial refunds), so the race should not arise. Confirm that, and say so in one
  sentence rather than adding a check.

**Pending-withdrawal handling (PR 4571).** EVM servers mirror `withdrawRequestedAt` on `afterVerify` and on
settle failure, return the snapshot with the rejection, and a cached fast path must not admit a payload while
the mirrored value is non-zero. For Midnight:

- the `withdrawal_pending` rejection carries `extra.channelState` with `status: "exiting"` and the exit deadline;
- a server mirrors the status and deadline from every `/verify` and `/settle` answer, including failures;
- a cached fast path MUST NOT admit a voucher while the mirrored status is `exiting`;
- on `withdrawal_pending`, the server submits `close` with its latest voucher before the deadline. This links
  to the watcher's existing 25 % alert and the fee-wallet DUST reserve.

**Facilitator balance.** Beyond the code above: *Facilitator Interface*, *What it holds*, says what a facilitator returns
when its DUST runs short. *Security and Trust* says that this refusal never invalidates the voucher.

**Reviewer's wording fixes.** I could not find the review text: it is not on PRs 4571, 4636 or 4745, on issue
4041, or on PRs 1, 7 or 8 here. The three items below are read from the spec lines named. Check them against the
reviewer's note before editing. Line numbers are from `binding-v0.4`.

1. **Line 181 (`startExit`).** "The deadline must be later than `disputeWindow` and at least `disputeWindow`
   after the current block time" compares a time with a duration. The circuit checks
   `deadline > disputeWindow` only to keep the subtraction from underflowing, then
   `blockTime ≤ deadline − disputeWindow`. Proposed: "The deadline must be at least `disputeWindow` after the
   current block time."
2. **Line 720 (tool name).** The *Status* paragraph names the reviewing agent as "Midnight Expert
   compact-core:security-reviewer", a plugin-internal identifier. Proposed: "an AI security-review agent". The
   link to `review-findings.md` already identifies it.
3. **Error-code form (*Error Codes*).** The section gives the prefix `invalid_batch_settlement_midnight_` once,
   then bare suffixes in grouped rows. Some codes elsewhere in the text are also written bare (for example
   `channel_closed` in *POST /verify*). EVM (a table) and SVM (a list) give every code in full with its meaning,
   and the core spec writes them in full. Proposed: one row per full code with its meaning (the new codes above
   included), and full codes wherever the text names one.

### 3. Audit freeze

- CI green on Node 22 and 24 for the commit.
- A signed tag on that commit, `audit-freeze-v0.4.0`, marks the code under audit. The maintainer pushes it when the
  audit starts.
- The verifier-key hashes of every circuit of the frozen build are published with the tag.
- After the freeze, contract and Tier 1 changes happen only in answer to audit findings, each in its own commit.

## Decisions (2026-12-03)

- **Upstream PR timing.** The PR opens on `binding-v0.4`; `v0.4.0`'s spec change (spec v0.5) follows as a
  revision during review. `binding-v0.4` does not move for `v0.4.0`; on release day it moves once, to the
  release commit on `main`.
- **The freeze tag's name:** `audit-freeze-v0.4.0`.
- **Preprod re-runs for `v0.4.0`:** the shielded runs only (M2s, and M3's shielded mode), once
  `v0.4.0` passes locally, with a new Blockfrost project created and sealed for them.
