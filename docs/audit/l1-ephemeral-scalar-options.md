# Review finding L-1: options for the records' ephemeral scalar

Status: options for a decision. The contract is unchanged; nothing here is implemented.

## The finding

Every shielded circuit writes its encrypted records with an ephemeral scalar `r` that the caller supplies as a
witness (`ephemeralScalar()`): `R = r·G` goes on the ledger, and each recipient's key is derived from `r·P`. The
circuit cannot tell a fresh `r` from a chosen one. With `r = 0`, `R` is the identity and every record of that call
decrypts with any key. With `r = 1`, the shared point is the recipient's public key, so anyone can read the records
from public data. `contracts/test/security.test.ts` shows both, and shows that the contents stay exact.

What was already fixed (M4): the production witness draws `r` from the CSPRNG, and the fixed-scalar hook exists only
in the simulator's witnesses. What stands: a caller, including a claim-only delegate, can choose `r`.

**What a caller can expose.** Each caller already knows everything in the records of its own call:

| Circuit | Caller | Its records contain |
|---|---|---|
| `open`, `topUp`, `startExit` | The funder | The funder's own channel state, channel secret and keys |
| `claim` | The payee, or a delegate holding the channel opening and payout key | State, channel secret, coin nonce, the payout key's digest |
| `closeByPayee` | The payee | The same |
| `finalizeExit` | The holder of the refund key (the funder) | State and the refund key's digest |

So the auditor guarantee holds: the auditor always receives a correct record. A weak `r` adds three things a caller
could not do by leaking off-chain:

1. **Silent exposure.** A bug (a broken RNG, a reused or constant `r`) exposes records without anyone choosing to
   leak. A reused `r` for the same recipient key gives the same keystream, so the difference of two records'
   plaintexts becomes public.
2. **Self-authenticating disclosure.** The exposed record is bound to the channel by the circuit, so the public can
   verify it, unlike an off-chain claim.
3. **Reach beyond the call.** A party record carries the channel secret. Once that is public, anyone can recompute the
   commitment salts: they can test guesses of the payout key against `payoutCommit` (and so link the channel to a
   payee whose coin key is known). They can also test guesses of later states, which the receipt head's entropy
   still protects.

## Options

Rows and k are from compiling each variant of `channel-shielded-jubjub.compact` with Compact 0.36.1 (`--skip-zk`) and
`zkir-v3 mock-compile`, 2026-12-03. The baseline matches [verifier-keys-v0.3.0.md](../verifier-keys-v0.3.0.md).
The variants were compiled in a scratch copy, not in this repository.

| Circuit | k | Baseline rows | O2 | O3 | O4 |
|---|---|---|---|---|---|
| `open` | 17 | 66,941 | 66,949 (+8) | 67,447 (+506) | 67,469 (+528) |
| `topUp` | 16 | 57,719 (88.1 %, waived) | 57,727 (+8) | 58,227 (+508; 88.8 %) | 58,249 (+530; 88.9 %) |
| `claim` | 16 | 49,978 | 49,986 (+8) | 50,486 (+508) | 50,508 (+530) |
| `closeByPayee` | 16 | 53,813 | 53,821 (+8) | 54,321 (+508) | 54,343 (+530) |
| `startExit` | 16 | 32,910 | 32,918 (+8) | 33,346 (+436) | 33,368 (+458) |
| `finalizeExit` | 16 | 40,802 | 40,810 (+8) | 41,238 (+436) | 41,260 (+458) |

No option moves any circuit to a larger k, so the prover keys stay the same size and proving time stays about the
same. Every option except O1 adds rows to `topUp`, which already runs above the 85 % budget under a waiver capped at
exactly 57,719 rows (`scripts/size-waivers.txt`). Each of O2 to O4 therefore needs that waiver's cap raised.

### O1. Keep the design; make the requirement normative and documented

- **Change.** Spec, *Encrypted records*: "`r` MUST be drawn from a cryptographically secure random generator for each
  call and never reused." *Security and Trust* states that a caller can expose its own call's records, and what that
  reveals (above). The threat model and review findings record L-1 as accepted, with that reasoning.
- **Rows:** none. **Verifier keys:** unchanged. **Contract revision:** unchanged (`v0.3.0`). **Vectors, checkers,
  evidence:** unchanged.
- **Leaves open:** all three points above. Silent exposure depends on each implementation's RNG.

### O2. Refuse `r = 0` in-circuit

- **Change.** `recordBase` asserts that `R = r·G` is not the identity.
- **Rows:** +8 per circuit.
- **Verifier keys:** all six shielded channel circuits change. The unshielded builds, the test tokens and the pure
  helpers do not.
- **Leaves open:** `r = 1`, and any other value the caller knows. It closes only the one value that decrypts with
  any key. Shown for completeness; it does not close the finding.

### O3. Derive `r` in-circuit, deterministically

- **Change.** Drop the `ephemeralScalar` witness:
  `r = transientHash([domainOf("x402:midnight:batch:ephemeral"), channelSecret, channelId, seq]) as JubjubScalar`.
  `channelSecret` is the value the circuit has already checked against `secretCommit`, and `seq` is unique per call,
  so `r` is unique per record set. The cast reduces modulo the Jubjub subgroup order, which gives a small bias. That
  matters for signature nonces but not for an ephemeral Diffie-Hellman key.
- **Rows:** +436 to +508 (one Poseidon hash and a cast).
- **Verifier keys:** all six shielded channel circuits change.
- **Closes:** silent exposure (no RNG involved, no reuse possible), and choosing a public `r`.
- **Costs in security:**
  - Anyone holding the channel secret can compute every `r` of the channel. The payee and any delegate hold it. With
    `r` they can decrypt every record, including the funder's `open` auditor record, which carries the refund key.
    That undoes the fix for review finding L-2 (SR-15).
  - Deriving from a different secret per circuit avoids that: the funder secret for `open`, `topUp` and `startExit`,
    the funder-only refund salt for `finalizeExit`, and the channel secret for `claim` and `closeByPayee`. It was not measured on its own; O4b, the same construction plus
    entropy, measured +458 to +530. But it turns a long-lived secret into a decryption key for past records: a compromised funder
    secret would expose the records of every `open`, `topUp` and `startExit` of all that funder's channels, and so
    the channel secrets inside them. Today a compromised secret exposes no past record without the record secret
    keys.

### O4. Derive `r` in-circuit from a checked secret and caller entropy (hedged)

- **Change.** Replace the `ephemeralScalar` witness with `ephemeralEntropy(): Field`:
  `r = transientHash([domainOf("x402:midnight:batch:ephemeral"), secret, channelId, seq, entropy]) as JubjubScalar`.
  - O4a uses the channel secret as `secret` in every circuit.
  - O4b uses the per-circuit secrets of O3.
  - Both measured the same.
- **Rows:** +458 to +530.
- **Verifier keys:** all six shielded channel circuits change.
- **Closes:**
  - Choosing a public `r`: `r` depends on a secret through the hash, so a caller cannot make it 0, 1 or any other
    publicly known value without also publishing the secret and its entropy.
  - Reuse: `seq` is in the hash, so `r` differs per call even if the entropy repeats.
- **Keeps:** with honest entropy, compromising a secret later reveals no past record, as today.
- **Choosing between O4a and O4b.** If a caller's entropy is weak, the holders of `secret` could compute `r`. O4a
  would then let the payee and its delegates read the funder's `open` record, including the refund key. O4b limits
  each record set to parties who already know its contents. O4b needs two small rewrites: the funder secret and the
  refund salt are each read once and reused, so `r` is bound to the checked value.
- **Leaves open:** a caller that deliberately publishes its secret and entropy. It could publish the plaintext
  off-chain just as well.

## What O2, O3 and O4 also change

All three change the six shielded channel circuits and so their verifier keys:

- **Contract revision and deployment.** A new contract revision (for example `v0.4.0`), redeployed. `v0.3.0`
  deployments cannot be called with the new artifacts.
- **The `topUp` waiver.** Its cap must be raised and recorded again under rule 9.
- **Spec.** *Encrypted records* (how `r` is formed) and its version history. The `enforced-audit` extension says
  only that each transaction publishes `R = r·G`, which stays true.
- **Test vectors.** The records section: today it lists a fixed scalar per step. Under O3 the scalars follow from the
  inputs; under O4 the vectors also list each step's entropy. The ciphertexts change. The other vectors (vouchers,
  request hashes, receipt chain) do not.
- **Independent checkers.** The Python and Rust checkers would derive `r` instead of reading it.
- **Code.** The TypeScript witnesses (`contracts/src/shielded.ts`) and the simulator's fixed-scalar hook. The r = 0
  and r = 1 tests in `security.test.ts` become tests that a caller cannot reach those values.
- **Evidence.** The shielded runs would be repeated for the new revision.

Not affected: the unshielded builds (Jubjub and P-256), their verifier keys, the test tokens, and the pure helpers in
`shielded-pure.compact`.
