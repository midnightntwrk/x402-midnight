# Unshielded close: the funder exploit of the 64-bit limit, and how to split the close

Status: **option A implemented, 2026-12-15**, in `contracts/src/channel-core.compact` (the shielded contract is
unchanged). The built contract matches the prototype's rows below exactly, and its keys are in
[../verifier-keys-v0.4.0.md](../verifier-keys-v0.4.0.md), *Option A*. Option B's bundling is rejected: never bundle. On the
local devnet (item 4 of [the 2026-12-16 run](../evidence/devnet-2026-12-16/README.md)), a bundle whose `finalizeExit`
failed was refused whole by the node ("guaranteed execution would fail"), and the close rolled back. The circuits
have no `kernel.checkpoint()`, so every call is guaranteed-only. The spec v0.5 list says the close and `finalizeExit`
are separate transactions ([plan.md](plan.md), *Spec v0.5*).
Off-chain, revised 2026-12-16 after a review of 42eec3e: the funder submits its own refund (`FunderChannels`, with
backoff and a cap); the payee side submits none unless it opts in (`payeeRefunds`), and then never from the SR-06
reserve wallet or on the exit lane; a close's settlement reports only the close; and the payee gate refuses a
contract whose verifier keys are not this revision's ([threat-model-and-coverage.md](threat-model-and-coverage.md),
SR-12). Options B and C below are the record of what was weighed. Background: [amount-width.md](amount-width.md).

## The exploit (confirmed in the simulator)

Unshielded `closeByPayee` sends the payout and the refund in one call. The second send is added to the call's
per-token output total with the Impact VM's `add`, which is a checked `u64`. So the close fails whenever
`payout + refund = deposited − claimed ≥ 2^64` and both are non-zero.

**The attack.** The funder holds enough of the channel's token. While the resource server holds unclaimed
vouchers, the funder:

1. tops up so that `deposited − claimed ≥ 2^64`;
2. calls `startExit`. Both calls can share one transaction, so the server has no chance to claim in between.

**What the payee can try** (`contracts/test/security.test.ts`, SR-04c, both unshielded builds):

| Path | Result |
|---|---|
| `claim` with its latest voucher | Refused: `claim` needs status Open |
| `closeByPayee` with its latest voucher, or any older one | Fails: payout + refund ≥ 2^64 overflows the VM's `add` |
| `closeByPayee` after the deadline, before `finalizeExit` | Fails the same way |
| `closeByPayee` with `cumulative = claimed` | Lands, but pays the payee nothing and refunds everything |
| Top up, or anything else | No circuit lets the payee add funds or move the refund |

After the deadline, `finalizeExit`, which anyone may call, pays `deposited − claimed` to the funder in one send.

- **The cost to the funder:** fees, plus `2^64 − (deposited − claimed)` of the token locked for the dispute window
  and returned at the end.
- **The gain:** everything the payee served since its last claim.
- **The threshold:** a top-up one unit smaller leaves the payee able to settle.

**Who is exposed.** Unshielded channels on a token of which the funder can hold about 2^64 atomic units. NIGHT
cannot reach that: its whole supply is below 2^55. An 18-decimal token can, at about 18.4 whole tokens. Shielded
channels are not affected.

**What it breaks.** Spec v0.4 promises, in *Security and Trust*: "The resource server can redeem any voucher it holds
while the channel is Open, and through `close` until `finalizeExit` lands." Under this attack it cannot.

**What already limits the loss.** The loss is bounded by what the server let go unclaimed. A server that claims
while Open loses nothing: SR-04c shows that a claim before the top-up keeps it whole. That is why "claim while Open"
stays in the spec v0.5 list as extra protection. It is not a fix: a server would have to claim after every payment
to be safe.

## The options

Each option changes only the unshielded builds (`channel-core.compact`, shared by the Jubjub and P-256 builds).
Rows are from `zkir-v3 mock-compile` with 0.37.0's prover. The cap is 85 % of 2^k (rule 9), or the waiver.

### Option A: `closeByPayee` pays only the payee; the refund leaves in `finalizeExit`

**State machine.** It gains one status, `RefundPending`, appended to the enum (Open = 0, Exiting = 1 and Closed = 2
keep their encodings). It is the shielded build's model.

| Circuit | Today | Option A |
|---|---|---|
| `closeByPayee` | From Open or Exiting (any status but Closed). Pays the payout, refunds the remainder, then Closed | From Open or Exiting only. Pays the payout (one send). With a remainder, the status becomes RefundPending; with none, Closed |
| `finalizeExit` | From Exiting after the deadline. Anyone may call it; it pays only the committed refund address | Also from RefundPending, with no deadline. Still one send, to the committed address only, callable by anyone |
| `claim`, `open`, `topUp`, `startExit` | — | Unchanged (byte-identical ZKIR) |
| Events | `ChannelClosed`, close kind 1 (payee) or 2 (exit) | Close kind 3: closed by the payee, refund pending. The name is unchanged |

Choosing the event name by condition cost about 8,600 rows. The prototype therefore keeps the name and puts the
difference in the existing one-byte close kind.

**Rows (prototype, measured):**

| Build | Circuit | k | Rows now | Rows A | Fill A | Cap |
|---|---|---|---|---|---|---|
| Jubjub | `closeByPayee` | 17 | 67,051 | 66,965 (−86) | 51.1 % | 85 % |
| Jubjub | `finalizeExit` | 16 | 44,575 | 44,579 (+4) | 68.0 % | 85 % |
| P-256 | `closeByPayee` | 18 | 126,928 | 126,842 (−86) | 48.4 % | 85 % |
| P-256 | `finalizeExit` | 16 | 45,932 | 45,936 (+4) | 70.1 % | 85 % |

Every other unshielded circuit's ZKIR is byte-identical, including the two waived ones: Jubjub `startExit` and
P-256 `claim`. Four verifier keys change: `closeByPayee` and `finalizeExit` in each unshielded build.

**Checked in the simulator.** I swapped the prototype's compiled contracts into a scratch run of the attack (not
committed), and it passed 8 of 8 cases in both builds:

- under the attack, the payee's close pays it its 300, and `finalizeExit` refunds the rest at once;
- a second close is refused (`channel closed`), and so is `claim`;
- a close with nothing left to refund goes straight to Closed, and `finalizeExit` is then refused;
- the exit path still needs the deadline;
- a 2^128 − 1 channel closes with a remainder in two single sends.

**Off-chain changes:**

- the event decoder learns close kind 3;
- unshielded chain state gains `RefundPending`;
- the facilitator's close is followed by a `finalizeExit`, from the payee's side or the funder's treasury;
- the channel manager's SR-12 property changes from "the funder gets `deposited − claimed` in the same transaction"
  to "in the same transaction or the next";
- the services tests change to match.

**Cost.** In unshielded mode, a cooperative close with a remainder takes two transactions instead of one. Option B
would have bundled them; it is rejected (never bundle, status above).

### Option B (rejected 2026-12-16: never bundle; see the status above): Option A's circuits, with `finalizeExit` submitted in the same transaction

The circuits are option A's, with the same rows and the same four verifier keys. The only addition is a rule for
whoever closes: submit `closeByPayee` and then `finalizeExit` as two calls in one transaction. Each call has its own
effects, so neither does two sends, and the ledger balances both in `i128` (fine up to 2^127 − 1).

**What it keeps:**

- the unshielded close's single transaction, and the property that the funder gets its refund in the transaction
  that closes;
- full width, with no cap on channel size;
- one state machine for both custody modes, since shielded `closeByPayee` already leaves the remainder
  refund-pending.

**To verify before choosing it.** Two calls to the same contract, where the second reads the state the first wrote,
in one transaction: `claimMany` already sends several calls in one transaction, but each to a different channel. Test
this on the devnet with Midnight.js 6 before committing to B. If it does not work, option A stands on its own: the
refund then takes a separate, permissionless transaction.

### Option C: cap the unshielded balance below 2^64 at `open` and `topUp`

**State machine.** Unchanged. `open` refuses a deposit of 2^64 or more. `topUp` refuses one that would make
`deposited − claimed` reach 2^64. Claims only lower `deposited − claimed`, so every later `closeByPayee` has
`payout + refund < 2^64`.

**Rows (prototype, measured):**

| Build | Circuit | k | Rows now | Rows C | Fill C | Cap |
|---|---|---|---|---|---|---|
| Jubjub | `open` | 16 | 35,058 | 35,070 (+12) | 53.5 % | 85 % |
| Jubjub | `topUp` | 16 | 34,733 | 34,766 (+33) | 53.0 % | 85 % |
| P-256 | `open` | 16 | 36,432 | 36,444 (+12) | 55.6 % | 85 % |
| P-256 | `topUp` | 16 | 36,090 | 36,123 (+33) | 55.1 % | 85 % |

All other unshielded ZKIR is byte-identical, and four verifier keys change. In a scratch run against the prototype,
the attack's top-up is refused, one unit less is accepted, and `open` at 2^64 is refused (both builds).

**Cost.** An unshielded channel can never hold 2^64 or more outstanding, which is about 18.4 whole tokens at 18
decimals. A funder that needs more opens several channels, or tops up only after the server claims. It is the
smallest change, but it caps the channel instead of removing the limit.

### Comparison

| | A | B | C |
|---|---|---|---|
| Closes the exploit | Yes | Yes | Yes |
| Channel size limit | None below 2^127 | None below 2^127 | Under 2^64 outstanding |
| State machine | Adds RefundPending, like the shielded build | As A | Unchanged |
| Transactions per cooperative close with a remainder | 2 | 1 | 1 |
| Circuits changed (verifier keys) | `closeByPayee`, `finalizeExit` | As A | `open`, `topUp` |
| Row change | −86 and +4 | As A | +12 and +33 |
| To verify first | — | Same-transaction chaining on the devnet | — |

## The shielded contract: no change

The shielded build already works as option A: `closeByPayee` pays the payout and leaves the remainder
`RefundPending`, and `finalizeExit` withdraws it with no deadline. Its Impact program has no VM `add`: every
amount moves as a coin value. Under options A and B, both custody modes share one close-and-refund state machine.
Option C has no shielded counterpart and needs none.

## Spec v0.5 wording

**For options A and B**, in *Channel lifecycle* (the circuit table):

- `closeByPayee` row. Replace "Then: unshielded, it refunds `deposited − cumulative` to the funder in the same
  transaction and closes; shielded, it leaves the remainder pending for the funder" with: "Then it leaves the
  remainder (`deposited − cumulative`) refund-pending, in both custody modes, or closes the channel if there is no
  remainder. Valid while Open or Exiting."
- `finalizeExit` row. Make "or refund-pending in shielded mode" read "or refund-pending, with no deadline".
  Unshielded: anyone; shielded: the holder of the refund key, as now.

In *Custody modes*, the rows "Refund on `closeByPayee`" and "Onchain transactions per channel" become the same for
both modes. Unshielded adds: "Anyone may submit `finalizeExit`, which pays only the committed refund destination."

In *Lifecycle*, step 5: "The resource server submits `closeByPayee` with its latest voucher. The unused funds are
refund-pending until `finalizeExit`." For option B, add: "The party that closes SHOULD submit `finalizeExit` in the
same transaction." (Not adopted: never bundle, per the devnet result above.)

In *POST /settle*, `status` values: `refund_pending` applies after `close` in both modes (today "shielded, after
`close`").

In *Mapping to the base scheme*, the `close` row: "`closeByPayee` settles a final voucher and ends the channel's
payments; the remainder leaves through `finalizeExit`."

In *Security and Trust*, the server's guarantee ("can redeem any voucher it holds … through `close` until
`finalizeExit` lands") stays as written; with the split it holds at every amount. The version history notes that
contract revision `v0.4.0`'s unshielded builds did not meet it when `deposited − claimed ≥ 2^64` (SR-04c).

**For option C**, instead: in the `open` and `topUp` rows, "Unshielded: refuses a deposit or top-up that would bring
`deposited − claimed` to 2^64 or more." In *Encoding*: "An unshielded channel's outstanding balance is below 2^64."

**For all options**, in *Encoding*: "Amounts are at most 2^127 − 1" (ledger 9 balances in `i128`). The "claim while
Open" rule stays as extra protection: in unshielded mode, a resource server SHOULD claim often enough that what it
has served but not claimed stays within what it is prepared to lose (see [plan.md](plan.md), *Spec v0.5*).
