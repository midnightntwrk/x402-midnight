# Amount width: where amounts are narrower than 128 bits

Traced 2026-12-15 on branch `contract-v0.4.0` (Compact toolchain 0.37.0, compact-runtime 0.22.0, ledger-v9 1.0.2),
before any devnet or Preprod run on that stack. Compact runtime 0.22.0 no longer refuses shielded coins above
2^64 − 1 (a defect fixed in toolchain 0.37.0), so a channel can now hold more than 2^64 − 1 in either mode. This
document traces every amount from the spec's wire format down to the ledger, and states what happens to a channel
whose balance is between 2^64 and 2^128 − 1. The ledger facts are read from `midnight-ledger` at tag
`ledger-9.1.0.2`, the version the client packages use.

## Answer

| Channel balance | Unshielded: claim | Unshielded: close by the payee | Unshielded: exit | Shielded: all operations |
|---|---|---|---|---|
| Below 2^64 | Yes | Yes | Yes | Yes |
| 2^64 to 2^127 − 1 | Yes, in one claim or several | Only when it sends at most one non-zero amount (see below) | Yes, the refund is one transfer | Yes |
| 2^127 to 2^128 − 1 | Unreachable in practice (below); a transfer of 2^127 or more is a malformed transaction | As before, and each transfer below 2^127 | As before, and the refund below 2^127 | Unreachable: a coin of 2^127 or more cannot balance |

**No amount is truncated anywhere.** Every narrowing fails closed: the runtime or the ledger refuses the call or the
transaction, and the channel is unchanged.

**Update, 2026-12-15:** the unshielded limit below is fixed in contract revision v0.4.0 by option A
([unshielded-close-split.md](unshielded-close-split.md)). `closeByPayee` now sends once (the payout), and
`finalizeExit` sends the remainder, so no unshielded call sends twice and the VM's 64-bit `add` no longer applies.
With the fix, the unshielded column of the table above reads "Yes" for every balance below 2^127. The text below
records the problem as it was traced. There was one liveness problem, in unshielded mode only:

**Unshielded `closeByPayee` with both a payout and a refund needs `payout + refund < 2^64`.** The circuit sends the
payout to the payee and the refund to the funder in one call. Compact's standard library records each
`sendUnshielded` in the call's effects. The first send inserts the per-token output total. The second adds to it
with the Impact VM's `add`, which decodes both operands as `u64` and uses `checked_add` (`onchain-vm/src/vm.rs`,
`fn add`). So:

- **Claim and close while Open:** this works at any width. The payee claims up to its latest voucher (one send), then
  closes with `cumulative = claimed` (one send, the refund).
- **During an exit:** `claim` is refused while Exiting, so `closeByPayee` is the payee's only way to settle. If
  `deposited − claimed ≥ 2^64` and the latest voucher does not cover the whole deposit, the close fails. After the
  deadline, the funder's `finalizeExit` refunds everything unclaimed. The payee loses what it served since its last
  claim, and the funder receives it. The funder can force this: it tops up past the limit and starts the exit in one
  transaction (SR-04c; the fix is proposed in [unshielded-close-split.md](unshielded-close-split.md)).
- **The boundary:** the services test opens a 2^64 deposit and pays two charges of 2^62, with no claim before the
  exit. The close needs payout 2^63 plus refund 2^63, which is 2^64, and fails. At a deposit of 2^64 − 1, the same
  sequence sums to 2^64 − 1 and succeeds.

The shielded build has no VM arithmetic on amounts: every amount moves as a Zswap coin value (`Uint<128>`), and
its Impact program (the public transcript operations in the compiled contract) has no VM `add`. The `add` in its
ZKIR is in-circuit field arithmetic.

## Where amounts are narrower than 128 bits

| Place | Width | Effect |
|---|---|---|
| Impact VM `add` and `sub` (ledger 9 `onchain-vm`) | Checked `u64` | Unshielded `closeByPayee`, as above. No other circuit sends or receives the same token twice in one call |
| Ledger transaction balancing (`ledger/src/verify.rs`, `balance`) | `i128`, checked | Each unshielded input, output, contract receive and contract send is converted to `i128`. A value of 2^127 or more is a malformed transaction (`BalanceCheckConversionFailure`). The per-token, per-segment running sum must also stay within `i128` |
| Zswap offer deltas (`zswap/src/structure.rs`) | `i128`, saturating | A coin value of 2^127 or more becomes `i128::MAX` in the delta, so the value commitments do not balance and the transaction fails |
| Mints (`onchain-runtime` effects, and the stdlib's mint functions) | `u64` per token per call | Creating a supply of 2^64 or more takes several mints. The test tokens' `mintTo` takes a `Uint<64>` |
| `drip-funder.ts` burn-rate estimate | `number` (53 bits) | Top-up sizing only. Above 2^53 the estimate rounds; it never truncates a payment |

These are not amounts but are also 64 bits or less: `disputeWindow` and `exitDeadline` (`Uint<64>`, Unix seconds),
the shielded coin's Merkle index (`Uint<64>`, the ledger's `mt_index`), the shielded sequence number (`Uint<32>`),
`withdrawDelay` and `withdrawRequestedAt` on the wire (safe integers, seconds).

## Where amounts carry the full 128 bits

| Layer | Amounts | Width |
|---|---|---|
| Unshielded contract (`channel-core.compact`) | `deposited`, `claimed`, `open` and `topUp` amounts, `cumulative`, payout, refund; the `ChannelOpened`, `ToppedUp`, `Claimed` and `ChannelClosed` event fields (16 bytes) | `Uint<128>`, sums cast back with a checked cast |
| Shielded contract (`channel-shielded-jubjub.compact`, `shielded-core.compact`) | `ChannelState.deposited` and `claimed`, the coin value, `cumulative`, payout and refund; the audit and party records (as Fields) | `Uint<128>`; `topUp`'s sum cast refuses a total past 2^128 − 1 (SR-04) |
| Voucher message | Jubjub: `cumulative as Field`. P-256: SHA-256 of a struct whose `cumulative` is `Uint<128>` | Full |
| Receipt chain | `transientHash([tag, head, requestHash, charge])`, with `charge` as a Field | Full |
| SDK (`packages/sdk`) | `bigint` throughout; the wire format's decimal strings are parsed by `amountFromWire`, which refuses amounts above 2^127 − 1 (since 2026-12-16, spec v0.5; it refused only 2^128 and above before) | 2^127 − 1 on the wire |
| Policy signer (`services/src/policy-signer.ts`, `signer-store.ts`) | `bigint`; SQLite columns `last`, `cumulative` and `period_spent` are `TEXT`; it refuses `cumulative > deposited` | Full |
| Payee gate, facilitator, watcher, audit | `bigint`; event and record decoders read all 16 bytes or the whole Field | Full |
| x402 layer (`packages/x402-midnight`) | `amount` is an atomic-unit string `{ asset, amount }` (money prices are refused); the stock `@x402/core` parses amounts with `BigInt` | Full |
| Spec v0.4, *Encoding* | "Amounts are atomic-unit integers, written as decimal strings, of at most 128 bits" | 128 bits, which is more than the ledger accepts in one transfer (2^127 − 1) |
| Spec v0.5, *Encoding* | Amounts from 0 to 2^127 − 1; a funder MUST NOT deposit more than 2^127 − 1 into one channel in total (not enforced by the contract; refused off-chain by the reference funder SDK and treasury, and a channel past it is not served) | 2^127 − 1 |

## Reachability

- **Supply limits.** A token needs a supply of 2^64 or more for any of this to matter. NIGHT's total supply is about
  2.4 × 10^16 atomic units, below 2^55, so NIGHT channels never reach it. A custom token can: mints are `u64` per
  call but unbounded in number. An 18-decimal token reaches 2^64 atomic units at about 18.4 whole tokens.
- **Shielded channels:** 2^127 and above is unreachable. The `open` or `topUp` that would create such a coin fails
  at the ledger.
- **Unshielded channels:** 2^127 and above is reachable only through several top-ups of a token with a supply that
  large, which takes about 2^63 mints.
- **`deposited` is not capped below 2^127** (recorded 2026-12-16). The contract keeps it in a `Uint<128>` and accepts
  top-ups up to 2^128 − 1; nothing in the contract or the services refuses a deposit of 2^127 or more. A single
  payout of 2^127 or more (one claim, one close's payout, or one `finalizeExit` refund) is then a malformed
  transaction at the ledger (`BalanceCheckConversionFailure`): the call fails and the channel is unchanged, never
  truncated. Claims can stay below the limit by settling more often; a refund of 2^127 or more cannot be split.
  Unreachable in practice: it needs a token with a supply of 2^127 or more, about 2^63 mints.
- **The services refuse it off-chain (since 2026-12-17).** The contract still accepts it, but the funder SDK's chain
  ops refuse an open above 2^127 − 1 and a shielded top-up past it, the treasury refuses every open and top-up past
  it, and the payee gate and the facilitator's `/verify` do not serve a channel past it
  (`invalid_batch_settlement_midnight_channel_config`). The payee's vouchers therefore stay at or below 2^127 − 1, so
  only the funder's own refund can be an oversized single send ([audit-scope.md](../audit-scope.md), *Known
  limitations and deviations*).

## Tests (added 2026-12-15)

All in the simulator: the contract, the Compact runtime and the services, not the ledger. The ledger's `i128` limits
are read from source and not exercised.

- `contracts/test/security.test.ts`, SR-04b, at 2^64 − 1, 2^64 and 2^128 − 1:
  - unshielded (Jubjub and P-256): claiming the whole deposit and an exit pay it exactly;
  - `closeByPayee` is accepted at payout + refund = 2^64 − 1 and refused at 2^64, with the channel unchanged;
  - a close with nothing left to pay refunds any width;
  - shielded: claim, close and withdraw move exact coin values, and the audit record holds them; an exit refunds
    the whole coin.
- `services/test/amount-width.test.ts`, unshielded, end to end through the signer, the wire format, the payee gate,
  the facilitator and the contract, at the same three deposits:
  - claiming the whole deposit, and the signer's counters after a restart;
  - closing with a remainder, and claim-then-close where the single call would overflow;
  - exit with and without claims;
  - the exit-settlement boundary above.
- `services/test/shielded-services.test.ts`, "amount width, shielded build": the same lifecycles for the shielded
  build, including a close during an exit at every width.

## What is not decided here

- Whether the spec states a maximum amount: see [plan.md](plan.md), *Spec v0.5*.
- Whether the contract changes. The options, with measured rows, are in
  [unshielded-close-split.md](unshielded-close-split.md). Each changes verifier keys, so none is made without the
  maintainer's decision.
- A devnet run at the 2^64 boundary needs a test token with a supply above 2^64 (two `mintTo` calls). It has not
  been run.
