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

### 3. Audit freeze

- CI green on Node 22 and 24 for the commit.
- A signed tag on that commit, `audit-freeze-v0.4.0`, marks the code under audit. The maintainer pushes it when the
  audit starts.
- The verifier-key hashes of every circuit of the frozen build are published with the tag.
- After the freeze, contract and Tier 1 changes happen only in answer to audit findings, each in its own commit.

## Decisions (2026-12-03)

- **Upstream PR timing.** The PR opens on `binding-v0.4`; `v0.4.0`'s spec change (spec v0.5) follows as a
  revision during review. `binding-v0.4` does not move for `v0.4.0`; on release day it moves once, to
  `eb25897` plus wording and link fixes.
- **The freeze tag's name:** `audit-freeze-v0.4.0`.
- **Preprod re-runs for `v0.4.0`:** the shielded runs only (M2s, and M3's shielded mode), once
  `v0.4.0` passes locally, with a new Blockfrost project created and sealed for them.
