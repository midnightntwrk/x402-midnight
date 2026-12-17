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
[verifier-keys-v0.4.0.md](../verifier-keys-v0.4.0.md). **Stack upgrade (2026-12-15):** rebuilt with Compact
0.37.0 (runtime 0.22.0, Midnight.js 6.0.0); five shielded circuits gain 6 to 30 rows, `topUp` 58,280 under its
re-recorded cap; the unshielded builds are byte-identical. Same document, *Toolchain 0.37.0*.
**Unshielded close split (2026-12-15, option A, SR-04c):** `closeByPayee` pays only the payee and
`finalizeExit` pays the remainder from RefundPending. Four unshielded verifier keys change (`closeByPayee` and
`finalizeExit` in each build); everything else is byte-identical. Same document, *Option A*. As built, the funder secret enters the hash as `Bytes<32>`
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

### Spec v0.5: what else it aligns (listed 2026-12-15; written 2026-12-16)

**Status (2026-12-16):** every item below is in the spec file
(`docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md`, v0.5). **2026-12-17:** the
reference implementation now emits the new codes except `delegated_settle_unauthenticated`; every gap between the
text and the code is either fixed or a known deviation (*Spec and code* at the end of this list).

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

**Maximum amount (added 2026-12-15; [amount-width.md](amount-width.md)).** *Encoding* says amounts are "at most 128
bits". The ledger allows less: each transfer and each coin must be at most 2^127 − 1. Ledger 9 balances transactions
in `i128`, and Zswap saturates larger coin values. Proposed: *Encoding* says amounts are at most 2^127 − 1, and
`amountFromWire` refuses larger values.

**The unshielded close split (SR-04c; implemented 2026-12-15 as option A, [unshielded-close-split.md](unshielded-close-split.md)).**
Before the change, unshielded `closeByPayee` sent the payout and the refund in one call, and the Impact VM's 64-bit
`add` capped their sum below 2^64. The funder could top up past that and start an exit, which voided the payee's
unclaimed vouchers. Now `closeByPayee` pays only the payee and leaves the remainder RefundPending, and `finalizeExit`
pays it. The spec v0.5 wording:

- *Channel lifecycle*, `closeByPayee` row: "Valid while Open or Exiting. Settles a final voucher (or none, when
  `cumulative = claimed`) with the same checks and pays the payout. It then leaves the remainder
  (`deposited − cumulative`) refund-pending, in both custody modes, or closes the channel if there is no remainder."
- *Channel lifecycle*, `finalizeExit` row: "Exiting after the deadline, or refund-pending with no deadline. Pays
  `deposited − claimed` only to the committed refund destination, then closes." Unshielded: anyone; shielded: the
  holder of the refund key, as now.
- *Custody modes*: the rows "Refund on `closeByPayee`" and "Onchain transactions per channel" become the same for both
  modes: the remainder is left pending, and `finalizeExit` withdraws it with no deadline. Unshielded adds: "Anyone may
  submit `finalizeExit`, which pays only the committed refund destination."
- *Lifecycle*, step 5: "The resource server submits `closeByPayee` with its latest voucher. The unused funds are
  refund-pending until `finalizeExit`. The funder SHOULD submit `finalizeExit` after a close that leaves a
  remainder; the resource server MAY. A resource server that does MAY submit it right after its close, without
  waiting for the funder: if the funder's lands first, the resource server's is refused at submission and costs no
  fee." (Devnet, 2026-12-16, item 5: the losing `finalizeExit` was rejected by the node, never included, and paid
  0 DUST.) (Revised 2026-12-16 after the review of 42eec3e: the refund is the funder's,
  and a resource server that submits it pays for it.) No bundling (devnet, 2026-12-16; below): "`closeByPayee` and
  `finalizeExit` are separate transactions. A party MUST NOT submit `finalizeExit` in the same transaction as
  `closeByPayee`: a failing `finalizeExit` would undo the close."
- *POST /settle*: `status` is `refund_pending` after `close` in both modes (today "shielded, after `close`").
- *Mapping to the base scheme*, the `close` row: "`closeByPayee` settles a final voucher and ends the channel's
  payments; the remainder leaves through `finalizeExit`."
- *Events* (reference implementation, not the spec text): `ChannelClosed` close kind 3 means closed by the payee,
  refund pending.
- *Security and Trust*: the resource server's guarantee ("can redeem any voucher it holds … through `close` until
  `finalizeExit` lands") stays as written, and now holds at every amount. The funder's refund after a close takes a
  separate transaction, which the funder SHOULD submit itself (the resource server MAY). A channel can stay
  refund-pending indefinitely without loss: only `finalizeExit` is accepted, and it pays only the committed refund
  destination.
- *Version history*: contract revision `v0.4.0`'s unshielded builds split the close, because the one-call close could
  be blocked by the funder above 2^64 (SR-04c).

**Contract maintenance authority (added 2026-12-16; threat model, *Trust assumption: the deployer*).** Ledger 9 lets
a contract's maintenance authority replace its verifier keys, so it can change every circuit after deployment, and
Midnight.js 6 deploys every contract with a one-key authority the deployer holds. Proposed wording for v0.5:

- *Security and Trust*: "A deployment's maintenance authority can replace the contract's circuits. Funders and
  resource servers trust the party that holds it, unless the contract was deployed with no usable authority (a
  committee that can never reach its threshold). A deployment SHOULD have no usable authority; an authority with
  threshold 0 MUST NOT be used, since anyone can update it."
- *Facilitator Interface* and *Resource server*: "Before serving or settling a deployment, and before depositing into
  it, a party MUST check that the contract's verifier keys are those of the binding revision it implements, and
  SHOULD check again periodically."
- Reference implementation (not the spec text): a frozen deployment (empty committee, threshold 1) is a supported
  mode for every contract (`MN_DEPLOY_AUTHORITY=frozen`, `packages/chain/src/deploy.ts`; devnet item 7), and the
  one-key deployment stays the default for now. The revision check refuses threshold 0, reports the authority as
  frozen, one-key (with a warning) or other, and refuses anything not frozen when `MN_REQUIRE_FROZEN=1`.

**Extra protection, kept:** *Security and Trust*: "In unshielded mode, a resource server SHOULD claim while the
channel is Open often enough that what it has served but not claimed stays within what it is prepared to lose."
This no longer has to keep `deposited − claimed` below 2^64. It stays because it limits every loss that depends on
the close landing.

**Devnet item (before any bundling, and before the audit freeze).** Submit `closeByPayee` and `finalizeExit` as two
calls in one transaction on the local devnet, with `finalizeExit` made to fail (for example, a stale channel state
in its transcript). Does the failure roll back the close?

- If it does, never bundle. The payee's settlement must not depend on the funder's refund. The MAY above is then
  removed, and the spec says the two are separate transactions.
- If it does not, the MAY stands.

**Result (local devnet, 2026-12-16; [../evidence/devnet-2026-12-16/README.md](../evidence/devnet-2026-12-16/README.md),
item 4): the close rolls back.** A bundle of the two calls lands when both are valid (one transaction pays the payout
and the refund). With `finalizeExit` built against a stale post-close state, the node refused the whole transaction at
the mempool ("guaranteed execution would fail: mismatch between expected …"); the close did not land, the channel
stayed Open, and nothing was indexed. The circuits have no `kernel.checkpoint()`, so every call is guaranteed-only and
any failing call rejects the whole transaction. The bundling MAY is removed from the list above: never bundle.

The services never bundle. Since 2026-12-16 the funder submits `finalizeExit` itself (`FunderChannels`), and the
payee side only with the opt-in `payeeRefunds`, each as a separate transaction.

**Devnet item: a lost refund race.** Two parties submit `finalizeExit` for the same RefundPending channel (the funder
and an opted-in payee, or two funder replicas). The second fails at the contract (`channel not exiting`). Does the
losing transaction still cost DUST (fees paid by a transaction that fails in its fallible part), or is it refused
before fees are taken? The answer decides whether an opted-in payee should wait before submitting, to give the
funder's own refund time to land.

**Result (local devnet, 2026-12-16, item 5): the loser pays nothing.** Two `finalizeExit` transactions from two
wallets for one RefundPending channel: one landed (0.311 DUST); the node refused the other at submission ("Transaction
is invalid and was rejected by the node"), it was never included or indexed, and its wallet's DUST was not charged.

Amount width and the close split are explicit items in the audit scope (section 3, *Amount width*).

**Reviewer's wording fixes (confirmed by the reviewer, 2026-12-15).** Line numbers are from `binding-v0.4`.

1. **Line 181 (`startExit`), confirmed.** The rule "the deadline must be later than `disputeWindow`" is only an
   underflow guard in the contract: `startExit` asserts `deadline > disputeWindow` so that
   `deadline − disputeWindow` cannot wrap, then requires `blockTime ≤ deadline − disputeWindow`. Either the spec
   says that, or the contract enforces a real rule. Recommended: the spec says it, for example "The deadline must
   be at least `disputeWindow` after the current block time (the circuit also requires
   `deadline > disputeWindow`, which only guards the subtraction)." A contract change would also change the
   unshielded verifier keys, which `v0.4.0` otherwise leaves as in `v0.3.0`.
2. **Line 720 (tool name), confirmed.** The *Status* paragraph names the internal tool "Midnight Expert
   compact-core:security-reviewer". Remove the tool name and say "an AI-assisted internal review". The link to
   `review-findings.md` stays.
3. **Error-code form, confirmed.** The prose mixes full `invalid_batch_settlement_midnight_*` names with short
   ones (for example `channel_closed` in *POST /verify*, and the prefix-plus-suffix rows of *Error Codes*). Use the
   full names everywhere: in *Error Codes*, one row per full code with its meaning (the new codes above included),
   as EVM's binding does, and the full name wherever the text names a code.

**Privacy: the public auth hashes (added 2026-12-16).** In shielded mode `funderAuth` and `payeeAuth` are public
channel state, but *Privacy Considerations* listed only the voucher key, dispute window, exit deadline and record keys
as fresh per channel.

- *What stays public* adds `funderAuth`, with the rule: in shielded mode a funder MUST use a fresh funder secret for
  every channel. RECOMMENDED: derive it from a master secret with a domain-separated hash, as `channelFunderSecret`
  does (review M-2). A reused secret gives every channel the same public `funderAuth`, so anyone can link a buyer's
  channels across sellers.
- *What stays public* adds `payeeAuth`: by default a server's `receiverAuthorizer` is shared across its channels, so
  anyone can group a seller's channels. Acceptable for a seller that doesn't need unlinkability; a server that does
  SHOULD use a per-channel payee secret (the MAY under *Client: Payment Construction*).
- *Periodic line rotation* unlinks only with a fresh funder secret as well as a fresh salt, plus a per-channel payee
  secret where the pair's relationship is itself sensitive.
- The MUST is scoped to shielded mode (decided 2026-12-17). *Unshielded mode* says that unshielded channels are
  linkable through their public refund and payout addresses whatever the funder secret, so the per-channel rule does
  not apply there.

**Reference implementation check (2026-12-16).** Shielded: every open derives the channel's funder secret from the
treasury's master and the channel's fresh secret (`channelFunderSecret`, `packages/chain/src/shielded.ts`, used by
both the network and the simulator ops), so the treasury, M2s, M3's shielded mode and the shared-channel harness all
open with a fresh `funderAuth`. `services/test/funder-auth-fresh.test.ts` opens two channels from one shielded
treasury and checks that their `funderAuth` differ. Unshielded reuses one funder secret per treasury, by design:
`unshieldedFunderBackend` holds one `ChannelOps`, so every channel a treasury opens shares its `funderAuth` (and its
refund address). The same holds in M2 (one secret per build, the same across runs), M3's unshielded mode (one per
mode, the same across runs), the shared-channel harness and the month-scale run (one per run). The SR-04c and
revision items draw a fresh secret per channel. Not changed: the unshielded spec makes no unlinkability claim, and
per-channel unshielded secrets would change `ChannelOps` after the reference evidence.

**Spec and code (2026-12-16; closed 2026-12-17).** Each place the v0.5 text and the reference implementation differed,
and what became of it. Tests: `services/test/spec-gaps-v05.test.ts` and `packages/x402-midnight/test/spec-gaps-v05.test.ts`;
on the devnet, [devnet-2026-12-17-freeze-smoke](../evidence/devnet-2026-12-17-freeze-smoke/README.md).

1. **`withdrawal_pending`: fixed.** The payee gate, `/verify` (voucher and claim payloads) and `/settle` (claim)
   refuse an Exiting channel with `invalid_batch_settlement_midnight_withdrawal_pending`, carrying `channelState` with
   `status: "exiting"` and `withdrawRequestedAt` (the server's 402 in the matching `accepts[].extra`). Refund-pending
   and Closed stay `channel_closed`. The channel manager never acts on a facilitator's `withdrawal_pending` alone: it
   reads the channel's status from chain state (the ledger when it has a registry) and closes at once only if the
   chain shows the channel exiting; otherwise it logs a warning naming the facilitator and does nothing.
2. **`facilitator_insufficient_balance`: fixed.** A DUST failure that outlasts the facilitator's contention retries is
   `FacilitatorInsufficientBalance` (`services/src/facilitator.ts`), answered with
   `invalid_batch_settlement_midnight_facilitator_insufficient_balance`. The payee keeps the voucher.
3. **`delegated_settle_unauthenticated`: known limitation, not implemented.** The reference facilitator is meant to be
   a trusted local component, run by or for one resource server, and has no caller authentication. The spec now says
   the code applies to facilitators that authenticate their callers, and that the reference one does not
   ([audit-scope.md](../audit-scope.md), *Known limitations and deviations*).
4. **Codes the reference never emitted.**
   - `scheme` and `network_mismatch`: **fixed at the facilitator**, which compares `accepted.scheme` and
     `accepted.network` with the requirement (the stock core picks the scheme from the requirement alone). **Known
     deviation at the resource server:** the stock core refuses an `accepted` that matches none of the server's
     requirements before the scheme runs, with its own error. The instance-check half of `network_mismatch` runs at
     startup and before a wallet signs or submits, not per request.
   - `custody_mismatch` and `voucher_scheme_mismatch`: **fixed at the facilitator**, against the deployment's
     revision source (its manifest entry names the custody mode and build). Same server-side deviation as above.
   - `withdraw_delay_out_of_range`: **fixed at the facilitator** (the existing `checkWithdrawDelay`, now mapped). A
     resource server's own requirement is checked when its gate is built.
   - `receipt_head_mismatch`: **known deviation, by design.** The reference answers a receipt-chain mismatch with the
     corrective 402, which the spec says uses `cumulative_amount_mismatch` instead.
   - `claim_transaction` and `close_transaction`: **fixed** (the mapping). `transaction_failed` is left for a pending
     settlement found, after a restart, neither landed nor failed.
5. **Channel total of 2^127 − 1: enforced off-chain.** The funder SDK's chain ops refuse an open above it and a
   shielded top-up past it; the treasury backends refuse every open and top-up past it, counting their own deposits
   before the chain state reports them; the payee gate and `/verify` refuse to serve a channel past it
   (`channel_config`). **Known deviation:** the contract accepts top-ups up to 2^128 − 1, and the raw unshielded
   `ChannelOps.topUp`, which holds no channel state, does not check. Past the limit only the funder's own refund is at
   risk: the payee's vouchers stay below it, so each claim and close pays at most 2^127 − 1, while the refund becomes a
   single send of `deposited − claimed`, which the ledger refuses above 2^127 − 1.
6. **Rechecking the deployment: fixed.** `revisionGuard` (`contracts/src/verifier-keys.ts`): a frozen deployment is
   checked once per component, since its keys and authority cannot change; any other is checked again by the
   facilitator before every claim and close it submits, and by the treasury before every deposit. The spec's SHOULD
   now says this.

**Reference evidence (2026-12-16).** [Preprod, 2026-12-16](../evidence/preprod-2026-12-16/README.md) is the
reference evidence for `v0.4.0` and spec v0.5. It ran at `67e4377` and `f58762e`, which differ from `1ea261d` only in
the evidence harnesses. Every contract was deployed frozen and every service required it.
- **Passed:** M2s, M2 and M3 (1,000 calls per mode) without a failed check; SR-04c on-chain on both builds; the
  revision refusals; a refused maintenance attempt on a frozen contract; the close-out.
- **The first SR-04c attempt was refused** (node code 104); its cause is not determined. The rerun, with a 600 s
  deadline margin, landed on both builds.
- **Local backing:** the [local devnet evidence](../evidence/devnet-2026-12-16/README.md) covers what Preprod does
  not run (the circuit-key replacement and the bundling and race checks).

Nothing in it blocks the freeze.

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
