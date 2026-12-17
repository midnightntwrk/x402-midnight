# Audit scope

Input for an external audit quote of this repository at contract revision `v0.4.0` (branch `contract-v0.4.0`,
2026-12-03), the revision planned for the audit freeze ([audit/plan.md](audit/plan.md)). It is `binding-v0.4`
(contract revision `v0.3.0`) plus two changes: an unused Ed25519 signer removed from `contracts/src/signers.ts`, and
the shielded build's in-circuit ephemeral scalar (review L-1; [verifier-keys-v0.4.0.md](verifier-keys-v0.4.0.md)).
Counts and classifications only.

**How lines are counted.** Lines that hold code: blank lines and comment-only lines are excluded (`//` and `/* */` in
Compact, TypeScript and Rust; `#` and docstrings in Python and shell). Generated output (`contracts/src/managed/`,
the compiler's TypeScript bindings and ZKIR) is excluded. The code is dense: many lines exceed 120 characters.
Counted 2026-12-03 over every tracked source file (127 files, 16,465 lines in all).

## 1. Line counts

### 1.1 Compact contracts

Three channel builds share two cores. Each build is a separate deployment with 6 exported circuits plus the exported
pure `voucherDigest`.

| Build | Files | Lines |
|---|---|---|
| Unshielded, Jubjub Schnorr vouchers | `verify-jubjub.compact` (12) + `channel-core.compact` (179) | 191 |
| Unshielded, P-256 ECDSA vouchers | `verify-p256.compact` (25) + `channel-core.compact` (179) | 204 |
| Shielded, Jubjub Schnorr vouchers | `shielded/channel-shielded-jubjub.compact` (275) + `shielded/shielded-core.compact` (58) | 333 |
| Shielded pure helpers (TypeScript checks openings with them; not deployed with the channel) | `shielded/shielded-pure.compact` (18) + `shielded-core.compact` | 18 own |
| **Distinct channel contract code** | 6 files | **567** |
| Test tokens (devnet and test-network fixtures, not part of the binding) | `test-token.compact` (5), `shielded/shielded-test-token.compact` (6) | 11 |

**Per circuit.** "Own" counts the circuit's body only. The helpers it calls are counted once, under helpers. Rows
and k are from the 0.37.0 build ([verifier-keys-v0.3.0.md](verifier-keys-v0.3.0.md), whose unshielded rows 0.37.0
leaves unchanged, except the unshielded `closeByPayee` and `finalizeExit`, which option A changed; those and the
shielded build: [verifier-keys-v0.4.0.md](verifier-keys-v0.4.0.md)); the fill is rows against 2^k. The Compact line
counts are from 2026-12-15. The TypeScript counts are from 2026-12-03, and the freeze recounts them.

Unshielded core (`channel-core.compact`), shared by both unshielded builds:

| Circuit | Own lines | Jubjub build: k, rows | P-256 build: k, rows |
|---|---|---|---|
| `open` | 31 | 16, 35,058 | 16, 36,432 |
| `topUp` | 12 | 16, 34,733 | 16, 36,090 |
| `claim` | 14 | 16, 50,034 | 17, 119,125 |
| `closeByPayee` | 23 | 17, 66,965 | 18, 126,842 |
| `startExit` | 12 | 15, 32,356 | 16, 33,713 |
| `finalizeExit` | 17 | 16, 44,579 | 16, 45,936 |
| `voucherDigest` (pure, per build) | 3 (Jubjub) / 9 (P-256) | — | — |
| `verifyVoucher` (per build) | 3 / 3 | — | — |
| Helpers: auth hashes, domain tags, `contractTagOf`, `channelIdOf`, event version, 5 event emitters | 49 | | |
| Declarations, struct, constructor | 21 (+ 6 / 13 per build file) | | |

Shielded build (`channel-shielded-jubjub.compact` with `shielded-core.compact`):

| Circuit | Own lines | k, rows |
|---|---|---|
| `open` | 43 | 17, 67,476 |
| `topUp` | 22 | 16, 58,280 |
| `claim` | 24 | 16, 50,532 |
| `closeByPayee` (with `settleFinal`, 10) | 23 + 10 | 16, 54,367 |
| `startExit` | 18 | 16, 33,369 |
| `finalizeExit` | 23 | 16, 41,272 |
| `voucherDigest` (pure) | 3 | — |
| Witness openings: `openState`, `openPayout`, `openRefund`, `heldCoin` | 22 | |
| Record encryption: `ephemeralOf`, `ephemeralOfFunder`, `recordDomain`, `recordKey`, `seal`, `recordBase`, `recordSlot`, `writeAudit`, `writeParties`, `digestOf` | 44 | |
| Event emitter `emitSeq` | 5 | |
| Commitments, domain tags, point checks, encodings (`shielded-core.compact`) | 51 | |
| Declarations, structs, constructor, 9 witnesses, 5 ledger fields | 45 | |

### 1.2 Off-chain code

Production code (`src/`), by package:

| Package | Files | Lines |
|---|---|---|
| `contracts/src/*.ts`: bindings, witnesses, voucher signer, simulators | 6 | 341 |
| `packages/chain`: wallet, providers, chain state, channel operations, shielded operations, fees, secrets at rest | 17 | 1,883 |
| `packages/sdk`: payer, voucher verification, receipt chain, wire codec | 6 | 667 |
| `packages/x402-midnight`: client, resource-server and facilitator schemes for `@x402/core` | 6 | 794 |
| `services`: policy signer and its store, payee, facilitator, watcher, funder channels, drip funder, audit and audit viewer | 17 | 2,682 |
| **Production total** (Compact channel code 567, test tokens 11, TypeScript 6,367) | 60 | **6,945** |

Tests, harnesses and tooling, not production code:

| Component | Files | Lines | Test cases (CI, release commit) |
|---|---|---|---|
| `contracts/test` (circuits, adversarial witnesses, shielded records, vectors) | 4 | 1,329 | 209 |
| `packages/chain/test` | 12 | 563 | 48 |
| `packages/x402-midnight/test` (stock x402 SDK, settlement) | 2 | 635 | 35 |
| `services/test` (including fixtures and test worlds) | 10 | 2,279 | 209 |
| **Tests total** | 28 | **4,806** | **501** |
| `bench/src`: evidence harnesses (lifecycles, exit drills, leak and secret scans, vectors, close-out) | 22 | 2,733 | |
| `m3/src`: the 1,000-call evidence run | 4 | 605 | |
| `scripts`: sealed env files, Preprod setup, lint, circuit sizes | 9 | 267 | |
| `docs/upstream/x402/independent-check`: Python (601), OpenSSL check (53), Rust (446), compile probe (10) | 4 | 1,110 | |

## 2. Tiers

- **Tier 1:** contracts, cryptographic constructions and witness handling.
- **Tier 2:** off-chain code that holds keys or moves funds: the policy signer, the facilitator, the watcher, the
  server's voucher checks, and the chain code they submit through.
- **Tier 3:** everything else.

### Tier 1: 1,010 lines

| File | Lines | What |
|---|---|---|
| `contracts/src/channel-core.compact` | 179 | Unshielded channel: auth, ids, voucher check, payouts, exits, events |
| `contracts/src/verify-jubjub.compact` | 12 | Jubjub voucher message and verifier |
| `contracts/src/verify-p256.compact` | 25 | P-256 voucher digest and verifier |
| `contracts/src/shielded/channel-shielded-jubjub.compact` | 275 | Shielded channel: openings, coin custody, encrypted records, the in-circuit ephemeral scalar |
| `contracts/src/shielded/shielded-core.compact` | 58 | Commitments, domain tags, point validation |
| `contracts/src/shielded/shielded-pure.compact` | 18 | Pure commitment helpers for off-chain checks |
| `contracts/src/witnesses.ts` | 15 | Unshielded witnesses (funder and payee secrets) |
| `contracts/src/shielded.ts` | 113 | Shielded witnesses (including the ephemeral entropy), record keys, the ephemeral-scalar derivation, record decryption and decoding |
| `contracts/src/channel.ts` | 83 | Voucher schemes: Jubjub signing over the contract's own `voucherDigest`; event decoding |
| `contracts/src/signers.ts` | 20 | P-256 digest signer (the KMS/HSM interface) |
| `packages/sdk/src/receipts.ts` | 94 | Request hashes v1, v2 and rid; the receipt chain step |
| `packages/sdk/src/voucher.ts` | 118 | Voucher wire format and off-chain signature verification |

### Tier 2: 4,647 lines

| File | Lines | What |
|---|---|---|
| `services/src/policy-signer.ts` | 387 | Holds the voucher keys; spending policy; per-channel sequencer; corrective-402 rule |
| `services/src/signer-store.ts` | 225 | The signer's SQLite store: voucher log, budgets, revocations, per-channel lease with fencing token |
| `services/src/http.ts` | 51 | The signer's HTTP endpoints and bearer-token check |
| `services/src/payee.ts` | 449 | Server voucher checks, receipt chain, commit before serving, resend processing |
| `packages/x402-midnight/src/server.ts` | 174 | Resource-server scheme for `@x402/core` (requirements, verification hand-off) |
| `services/src/request-ids.ts` | 40 | Server-issued request ids (rid binding) |
| `services/src/response-cache.ts` | 31 | Retry replay without a second charge |
| `services/src/store.ts` | 84 | Fsynced state file and append-only log (payee receipts) |
| `services/src/facilitator.ts` | 270 | Verify and settle: claim and close submission, both custody modes |
| `packages/x402-midnight/src/facilitator.ts` | 319 | Facilitator scheme and endpoints: `/verify`, `/settle`, `/supported`, retries and duplicates |
| `services/src/watcher.ts` | 193 | Exit detection (events and ledger timer) and settlement on exit |
| `services/src/funder-channels.ts` | 263 | Treasury channel manager: opens channels with fresh voucher keys |
| `services/src/drip-funder.ts` | 75 | Treasury top-ups |
| `services/src/audit-viewer.ts` | 107 | Holds the auditor secret key; decrypts shielded records |
| `services/src/audit-viewer-main.ts` | 57 | Auditor key generation and the viewer process |
| `packages/x402-midnight/src/enforced-audit.ts` | 60 | Client check of the declared auditor key against the deployment |
| `packages/x402-midnight/src/payload.ts` | 46 | Payload and `extra` codecs |
| `packages/sdk/src/wire.ts` | 231 | Wire encodings the voucher checks parse (Field hex, Bech32m, keys, signatures) |
| `packages/chain/src/wallet.ts` | 314 | Wallet backend: holds the wallet seeds, balances, signs and submits |
| `packages/chain/src/channel-ops.ts` | 250 | The six circuits as transactions (unshielded backends) |
| `packages/chain/src/shielded.ts` | 496 | Shielded chain state, channel operations, coin location (`mt_index`), registry |
| `packages/chain/src/chain-state.ts` | 222 | Channel state from events and ledger (exit detection depends on it) |
| `packages/chain/src/providers.ts` | 91 | midnight-js providers, the encrypted private-state store |
| `packages/chain/src/instance.ts` | 36 | MIP-0008 chain-instance check before signing or submitting |
| `packages/chain/src/fees.ts` | 45 | DUST fee policy |
| `packages/chain/src/sealed.ts` | 48 | Secrets at rest: scrypt and AES-256-GCM |
| `packages/chain/src/wallet-state.ts` | 40 | Sealed wallet snapshots |
| `packages/chain/src/submitted.ts` | 10 | Transaction id before finality (`settlement_pending`) |
| `packages/chain/src/traps.ts` | 33 | The one retried WASM trap (wrong `mt_index` candidate in a shielded spend) |

### Tier 3: 1,288 lines of production code, plus all tests, harnesses and tooling

Production files: the simulators (`contracts/src/simulator.ts`, `shielded-simulator.ts`), the test tokens,
`packages/chain/src/{audit-sources,channel-keys,config,index,split-plan,tx-limit}.ts`,
`packages/sdk/src/{index,payer,x402}.ts` (the payer holds no key), `packages/x402-midnight/src/{client,index}.ts`
(the client holds no key), `services/src/{audit,audit-viewer-page,channel-plan,index}.ts`.

`packages/chain/src/channel-keys.ts` (109 lines) derives channel secrets from a master seed. Only the evidence
harnesses (`bench/`, `m3/`) use it. It is Tier 3 as code, and its construction is listed in section 3.

## 3. Cryptographic constructions

### Primitives used as provided

| Primitive | Provider | Used for |
|---|---|---|
| `jubjubSchnorrVerify<5>` | Compact standard library | Jubjub voucher signatures, in `claim` and `closeByPayee` (unshielded Jubjub and shielded builds) |
| `jubjubSchnorrSign`, `jubjubSchnorrVerifyingKey`, `sampleJubjubSchnorrSk` | `@midnight-ntwrk/compact-runtime` | Off-chain Jubjub voucher signing and keys |
| `secp256r1EcdsaVerify` | Compact standard library (ZKIR v3) | P-256 voucher signatures (P-256 build); high-S accepted |
| ECDSA P-256 signing, `prehash: false` | `@noble/curves` | Off-chain P-256 voucher signing (the KMS/HSM stand-in) |
| `persistentHash` (SHA-256) | Compact standard library | Auth hashes; the P-256 voucher digest of the `Voucher` struct |
| `transientHash` (Poseidon) | Compact standard library and runtime | Domain tags, ids, receipt chain, commitment salts, record key derivation and keystream |
| `transientCommit` (Poseidon commitment) | Compact standard library | Shielded state and key commitments |
| `ecMul`, `ecMulGenerator`, `ecAdd`, `jubjubPointX/Y` | Compact standard library | Record ECDH, point validation |
| `receiveShielded`, `sendShielded`, `mergeCoinImmediate`, `degradeToTransient`, `upgradeFromTransient` | Compact standard library (Zswap) | Contract-held shielded coin custody |
| SHA-256, `randomBytes` | `node:crypto` | Request hashes, request ids, nonces, token hashes |
| scrypt (N = 2^17, r = 8, p = 1) and AES-256-GCM | `node:crypto` | Sealed secret files (`sealed.ts`; the `mnsealed:v1` format is ours) |
| Encrypted private-state store | `@midnightntwrk/midnight-js-level-private-state-provider` | Witness secrets at rest, under a password |

### Our compositions

| Construction | Where | Built from |
|---|---|---|
| **Domain separation.** Every Poseidon input starts with `transientHash(pad(32, "x402:midnight:batch:<purpose>"))`, and every SHA-256 auth hash starts with the padded tag. 19 tags: `voucher`, `contract-tag`, `channel-id`, `funder-auth`, `payee-auth`, `receipt`, `request:v2`, `request:rid`, `chan-secret`, `state-salt`, `key-salt`, `refund-salt`, `record`, `record-base`, `record-slot`, `keystream`, `key-digest`, `ephemeral`, `eph-funder` | All Compact files; `receipts.ts`; `shielded.ts` | Poseidon, SHA-256 |
| **Authorization by knowledge of a secret.** `funderAuth` and `payeeAuth` = `persistentHash([tag, secret])`, checked against the stored value. No coin public key or caller is used | `channel-core`, `shielded-core` | SHA-256 |
| **Channel id.** `transientHash([tag, funderAuth, payeeAuth, nonce])`, with no contract address | Both cores | Poseidon |
| **Voucher message.** Jubjub: the five Fields `[domainTag, contractTag, channelId, cumulative, receiptHead]`. P-256: SHA-256 of the same five values as a struct (144 bytes). `contractTag` binds the deployment | `verify-*.compact`, shielded build | Poseidon, SHA-256 |
| **Request hashes.** v1, v2 (with `agentId`) and rid (server id): SHA-256 over a tagged, newline-separated line, truncated to 31 bytes to fit the field | `receipts.ts`; the payee and the signer recompute them | SHA-256 |
| **Receipt chain.** `receiptHead' = transientHash([receiptDomain, receiptHead, requestHash, charge])`, signed in every voucher and stored onchain at each claim | `receipts.ts`; stored by `claim` and `closeByPayee` | Poseidon |
| **Shielded state commitment.** `transientCommit(ChannelState, transientHash([tag, channelSecret, seq]))`: the salt changes with every state change. `secretCommit = transientHash([tag, channelSecret])` | `shielded-core` | Poseidon commitment |
| **Key commitments.** Payout: salted from the channel secret. Refund: salted from a funder-only value, so the payee cannot test guesses (review L-2, SR-15) | `shielded-core` | Poseidon commitment |
| **Encrypted records.** Per state change: an ephemeral `R = r·G`, with `r` derived in-circuit as `transientHash([tag, secret, channelId, seq, entropy])` reduced mod the Jubjub subgroup order, where `secret` is one the circuit has checked (funder secret, refund salt or channel secret) and only `entropy` comes from the caller (review L-1, closed in `v0.4.0`); for each recipient key `P`, `K = transientHash([tag, (r·P).x, (r·P).y])`; ciphertext `c_i = m_i + transientHash([tag, K, i])` for ten Fields; the ledger slot is `transientHash([tag, transientHash([tag, channelId, seq]), recipient])`. The cipher is an additive Poseidon keystream with no authentication tag; the circuit writes the records, and the sequence number in each event exposes a missing record. | Shielded build (`ephemeralOf`, `ephemeralOfFunder`, `recordKey`, `seal`, `recordBase`, `recordSlot`, `writeAudit`, `writeParties`); decryption in `contracts/src/shielded.ts` | Jubjub ECDH, Poseidon |
| **Record contents.** The auditor record carries the payout and refund keys at `open`, as two 16-byte little-endian halves each (`halves`), and later a key digest; the party records carry the channel secret and coin nonce | Shielded build | Field encodings |
| **Point validation.** Record keys and the auditor key: refuse the identity, and refuse small order by checking `8P` (three doublings) against the identity (review S-1, SR-13) | `shielded-core`, constructor, `open` | Jubjub point arithmetic |
| **Coin nonce canonicality.** `open` refuses a deposit coin nonce that does not round-trip through the Field encoding (review H-1) | Shielded `open` | Zswap encoding functions |
| **Event payloads.** Versioned, packed `Misc` payloads; the shielded events carry only the channel id and sequence number | Both cores; decoders in `channel.ts`, `shielded.ts`, `chain-state.ts` | — |
| **Harness key derivation** (evidence harnesses only). SHA-256 over `x402mb/harness-key/v1`, length-prefixed parts, the master seed and the run label; scalars reduced modulo the Jubjub subgroup order | `packages/chain/src/channel-keys.ts` | SHA-256 |
| **Signer lease.** A per-channel lease with a fencing token, so one signer instance writes each channel, and each voucher is committed before it is returned | `signer-store.ts`, `policy-signer.ts` | SQLite transactions (not cryptographic) |

### Refunds after a payee close, and the revision check (explicit items, 2026-12-16)

- **The funder is responsible for its own refund.** After a payee close that leaves a remainder (unshielded
  RefundPending), the funder's channel manager (`services/src/funder-channels.ts`, `refunds.ts`) submits
  `finalizeExit` from the funder's wallet. It finds the channel from chain state on a timer as well as from the
  event, backs off exponentially, stops at an attempt cap and logs giving up at alert level.
- **The payee does not pay for it by default.** `Facilitator.close` settles only the close; the payee's channel
  manager submits `finalizeExit` only with the opt-in `payeeRefunds`, and then on its ordinary wallet and lane, never
  the SR-06 exit reserve or the exit lane, outside the tick, with the same backoff and cap. `POST /settle` for a
  close reports the close's transaction only.
- **A channel can sit in RefundPending indefinitely without loss.** RefundPending admits only `finalizeExit`, which
  anyone may submit and which pays only the committed refund address, so a delayed refund delays the funder's money
  and moves it nowhere else.
- **Revision check.** The deployed contract's verifier keys must be this build's (`contracts/verifier-keys.json`,
  generated by `scripts/verifier-manifest.mjs` from a full-key compile; the hashes in
  [verifier-keys-v0.4.0.md](verifier-keys-v0.4.0.md)), and its maintenance authority must not be at threshold 0.
  Checked at startup by the payee gate and server scheme, the facilitator and its scheme, the channel manager and the
  funder (`verifyRevision`, `verifyRevisions`, `verifyAndStart`), at every payee registration, by the facilitator
  before every claim and close it submits, and by the funder before every open and top-up (since 2026-12-17,
  `revisionGuard`). Both custody modes: the shielded contract's keys are read through the indexer like the unshielded
  ones. A mismatch fails fast with `ContractRevisionError`. Check that only a passed check of a frozen deployment is
  kept (its keys and authority cannot change), that every other check reads the chain again, that a failed check is
  never kept, and that a component without a revision source fails rather than passes.
- **Trust assumption: the deployer (contract maintenance authority).** A one-key deployment (Midnight.js 6's default,
  still the harnesses' default) has a one-key, threshold-1 maintenance authority whose key the deployer holds. That key
  can replace every circuit. On the devnet a close proved for a replaced circuit landed before the services' next check
  (item 6(b) of [evidence/devnet-2026-12-16](evidence/devnet-2026-12-16/README.md)). In scope: whether the trust
  assumption is stated correctly, the revision check's authority rules, and the window between two checks
  ([audit/threat-model-and-coverage.md](audit/threat-model-and-coverage.md), *Trust assumption: the deployer*).
- **Frozen deployment (security-critical): `packages/chain/src/deploy.ts`, `deployContractWith`.** It hand-builds a
  deployment that Midnight.js 6 cannot. Midnight.js's deploy-transaction builder makes the contract state. The helper
  decodes it as a ledger `ContractState`, replaces the authority with an empty committee at threshold 1, and deploys
  it through a `ContractDeploy`/`Intent`/`Transaction` built with `@midnightntwrk/ledger-v9`. The providers prove,
  balance and submit it. It then reads the authority back from the chain and fails unless it is committee 0,
  threshold 1. It applies to every contract the harnesses deploy, and `MN_DEPLOY_AUTHORITY` selects it (one-key by
  default). Check:
  - that the deployed state is exactly the constructor's apart from the authority (the same verifier keys, data and
    balance; the address is derived from it);
  - that no coin a constructor creates can be lost (the builder refuses constructors that create coins);
  - that the private-state write matches `deployContract`'s;
  - that the read-back check cannot pass for a usable authority;
  - the revision check's status rules: `frozen` when threshold > committee, `one-key`, `other`; threshold 0 refused;
    `requireFrozen` / `MN_REQUIRE_FROZEN`.

  Tests: `packages/chain/test/deploy.test.ts` (the ledger refuses every maintenance update on a frozen contract), and
  `services/test/revision-check.test.ts`. On the devnet: item 7 (`Malformed(KeyNotInCommittee)`).

### Amount width (explicit item)

An auditor is asked to check every amount's width end to end, from the wire format through the contract to the
ledger, against [audit/amount-width.md](audit/amount-width.md). Coins and transfers are 128-bit in Compact, but
three limits are narrower:

- the ledger balances in `i128` (each transfer and each coin at most 2^127 − 1);
- the Impact VM's `add` is 64-bit, which limits unshielded `closeByPayee` when it sends both a payout and a refund
  (`payout + refund < 2^64`);
- mints are 64-bit per call.

In scope:

- whether any amount can be truncated rather than refused;
- the unshielded close split (option A, [audit/unshielded-close-split.md](audit/unshielded-close-split.md)). It fixes
  the funder exploit of the 64-bit limit (SR-04c): `closeByPayee` pays only the payee, and `finalizeExit` pays the
  remainder from RefundPending. Check that no unshielded call sends twice, that RefundPending admits only
  `finalizeExit`, and that the refund goes only to the committed address, only once;
- SR-12, weakened: the funder's refund now takes a separate transaction (threat model, SR-12);
- `deposited` is not capped below 2^127 by the contract: a single payout of 2^127 or more (claim, close payout or
  `finalizeExit` refund) is a malformed transaction at the ledger and fails with the channel unchanged. Since
  2026-12-17 the reference enforces the spec's channel total off-chain (*Known limitations and deviations*, below).
  Unreachable in practice (about 2^63 mints of a custom token; [audit/amount-width.md](audit/amount-width.md),
  *Reachability*);
- whether the spec's maximum amount (spec v0.5, [audit/plan.md](audit/plan.md)) is enough without a contract change.

### Known limitations and deviations (spec v0.5, 2026-12-17)

Where the reference implementation does less than the spec says, on purpose. The full list of what was closed is in
[audit/plan.md](audit/plan.md), *Spec and code*.

- **No caller authentication at the facilitator (known limitation).** The spec's
  `invalid_batch_settlement_midnight_delegated_settle_unauthenticated` applies to facilitators that authenticate their
  callers; a facilitator holding shielded delegations from more than one resource server MUST. The reference
  facilitator (`packages/x402-midnight/src/facilitator.ts`, `m3/src/facilitator-service.ts`) is meant to be a trusted
  local component, run by or for one resource server: it binds to 127.0.0.1 and authenticates no caller, so it never
  sends the code. Sharing it between resource servers needs caller authentication added first.
- **Request-level codes at the resource server (known deviation).** `invalid_batch_settlement_midnight_scheme`,
  `network_mismatch`, `custody_mismatch` and `voucher_scheme_mismatch` are sent by the facilitator only. At the
  resource server the stock `@x402/core` refuses an `accepted` that matches none of the server's own requirements
  before the scheme runs, with the core's own error, so the scheme never sees such a payload. The instance-check part
  of `network_mismatch` runs at startup and before a wallet signs or submits, not per request.
- **`invalid_batch_settlement_midnight_receipt_head_mismatch` is never sent (known deviation, as the spec allows).**
  The reference answers every receipt-chain mismatch with the corrective 402, which uses
  `invalid_batch_settlement_midnight_cumulative_amount_mismatch` instead.
- **The channel total is enforced off-chain only (known deviation).** The spec says a funder MUST NOT deposit more
  than 2^127 − 1 into one channel in total. The contract accepts top-ups up to 2^128 − 1. The reference refuses
  past the limit in the funder SDK's chain ops (an open; a shielded top-up), in the treasury backends (every open and
  top-up), and at the payee gate and `/verify` (it does not serve such a channel). The raw unshielded
  `ChannelOps.topUp` holds no channel state and does not check. Past the limit, only the funder's own refund is at
  risk: the payee's vouchers were accepted while the channel was within it, so every claim and close pays at most
  2^127 − 1, while the funder's refund becomes a single send of `deposited − claimed`, which the ledger refuses above
  2^127 − 1, leaving the remainder in the contract.
- **A one-key deployment between two checks.** The facilitator checks again before each claim and close, and the
  treasury before each deposit, but a circuit replaced between a check and the transaction it guards still runs
  once. A frozen deployment has no such window.

## 4. What an auditor would receive

All of it is in the repository at the audit-freeze tag (`audit-freeze-v0.4.0`, contract revision `v0.4.0`;
[audit/plan.md](audit/plan.md)). Sizes are in words and were counted on branch `contract-v0.4.0`, 2026-12-03.

| Item | Path | Size |
|---|---|---|
| Binding specification v0.5 (normative) | `docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md` | 12,022 words |
| Test vectors, machine-readable, version 0.4 | `…/scheme_batch_settlement_midnight.vectors.json` | 1,332 lines |
| `enforced-audit` extension spec | `docs/upstream/x402/specs/extensions/enforced-audit.md` | 2,271 words |
| Conformance list (C1–C9, R1–R8, B1–B7), each claim with the run that checks it | `docs/upstream/x402/enforced-audit-conformance.md` | 2,098 words |
| Threat model and coverage | `docs/audit/threat-model-and-coverage.md` | 2,892 words |
| Amount width, from the wire format to the ledger, with the limits narrower than 128 bits | `docs/audit/amount-width.md` | 1,380 words |
| Internal review findings, by an AI security-review agent: 1 High (fixed), 2 Medium, 5 Low, 3 Suggestions, then later revisions, the Preprod finding P-1 (fixed) and L-1's closure in `v0.4.0`; open items listed | `docs/audit/review-findings.md` | 3,862 words |
| Versions, measurements and test results behind the spec | `docs/reference-implementation.md` | 2,050 words |
| Verifier keys, circuit sizes, rule-9 waivers (three circuits above 85 % of k) | `docs/verifier-keys-v0.3.0.md`, `docs/verifier-keys-v0.4.0.md` (the shielded build) | 1,020 + 377 words |
| Test suites: 501 tests in 28 files (local, 2026-12-03: 209 contract, 48 chain, 35 x402-midnight, 209 services; CI, draft PR 1, run 47167365101 at c6856d9: the same 501 on Node 22 and on Node 24) | `contracts/test`, `packages/*/test`, `services/test` | 4,806 lines |
| Independent vector checkers: Python (standard library only), OpenSSL (P-256), Rust (on Midnight's `midnight-ledger` crates), with their run logs | `docs/upstream/x402/independent-check/` | 1,110 lines; README 1,241 words |
| Evidence, local devnet, `v0.4.0`: the shielded lifecycles (M2s) and the 1,000-call run (M3), with the fee comparison against `v0.3.0` | `docs/evidence-v0.4.0-local.md` | 443 words |
| Evidence, local devnet, `v0.3.0` (the previous revision; its unshielded builds are unchanged in `v0.4.0`): lifecycles, exit drills, key-compromise drill, scale months | `docs/evidence-v0.3.0-local.md` | 637 words |
| **Evidence, Preprod, `v0.4.0` (option A), the reference for this audit (2026-12-16).** Every contract deployed frozen (committee 0, threshold 1, read back), with frozen deployments required (`MN_REQUIRE_FROZEN=1`). M2s 43/43, M2 28/28, M3 31/31 (1,000 calls per mode), leak and secret scans with positive controls, audit reconciliation. SR-04c on-chain on both builds: the payee's close pays its full amount and the funder's `finalizeExit` refunds the rest. The first SR-04c attempt was refused (node code 104, cause undetermined) and the rerun landed. The revision refusals (10 of 10), a maintenance attempt on a frozen contract refused (`KeyNotInCommittee`), close-out. 135 transactions, 132.17 DUST | `docs/evidence/preprod-2026-12-16/README.md` | — |
| Evidence, local devnet, 2026-12-16: option A's SR-04c with the pre-option-A contrast, widths, bundling (never bundle), the refund race, the revision check and circuit-key replacement (6(b)), the empty-committee deployment; frozen runs | `docs/evidence/devnet-2026-12-16/README.md`, `docs/evidence/devnet-2026-12-16-frozen/README.md` | — |
| Evidence, Preprod, `v0.4.0` before option A (2026-12-03): the shielded lifecycles (M2s) and M3 in both modes, leak and secret scans, audit reconciliation, close-out, the fee comparison with `v0.3.0` | `docs/evidence-v0.4.0-preprod.md` | 919 words |
| Evidence, Preprod, `v0.3.0` (the previous revision; its unshielded builds are unchanged in `v0.4.0`): lifecycles, 1,000-call runs, leak and secret scans, audit reconciliation, close-out, with transaction ids | `docs/evidence-v0.3.0-preprod.md` | 2,717 words |
| Preprod procedure and the rules its scripts follow | `docs/preprod-plan.md` | 1,374 words |
| CAIP-2 namespace drafts | `docs/upstream/namespaces/midnight/` | 899 words (`caip2.md`) |
| Evidence harnesses (to re-run the evidence) | `bench/`, `m3/`, `scripts/evidence-local.sh` | 3,358 lines |
| A local devnet (node, indexer, proof server) | `devnet/compose.yml`, `npm run devnet:up` | — |

## 5. Scope options

### (a) Tiers 1 and 2

| Part | Files | Lines |
|---|---|---|
| Compact: all three channel builds and the pure helpers | 6 | 567 |
| Tier 1 TypeScript | 6 | 443 |
| Tier 2 TypeScript | 29 | 4,647 |
| **Total** | **41** | **5,657** |

Circuits: 18 exported channel circuits (6 per build), 3 `voucherDigest` and 5 shielded pure helpers. Two signature
schemes (Jubjub Schnorr, P-256 ECDSA), both custody modes.

### (b) The shielded Jubjub build, its cryptography, and the Tier 2 code it needs

| Part | Files | Lines |
|---|---|---|
| Compact: `channel-shielded-jubjub.compact`, `shielded-core.compact`, `shielded-pure.compact` | 3 | 351 |
| Tier 1 TypeScript: `contracts/src/shielded.ts` (113), `contracts/src/channel.ts` (83; Jubjub signing), `packages/sdk/src/receipts.ts` (94), `packages/sdk/src/voucher.ts` (118) | 4 | 408 |
| Tier 2 TypeScript: every Tier 2 file except `packages/chain/src/channel-ops.ts` (250; the shielded operations import only its error types and output helper) | 28 | 4,397 |
| **Total** | **35** | **5,156** |

Circuits: 6 exported channel circuits, `voucherDigest` and 5 pure helpers. One signature scheme (Jubjub Schnorr).

Left out of (b): the unshielded core and both unshielded builds (215 lines of Compact), the P-256 signer
(`signers.ts`, 20) and the unshielded witnesses (`witnesses.ts`, 15), and `channel-ops.ts`. Most Tier 2 code serves
both custody modes through one interface (the signer, payee, facilitator, watcher, wallet and chain state), so (b)
keeps nearly all of it. The facilitator, payee and funder-channel files contain unshielded paths alongside the
shielded ones.
