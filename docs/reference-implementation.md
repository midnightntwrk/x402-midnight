# Reference implementation: versions, measurements and test results

This file holds what the binding spec
([`scheme_batch_settlement_midnight.md`](upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md),
v0.5) leaves out under x402's authoring rules: the SDK packages and versions, the measurements and the test results
of this repository at contract revision `v0.4.0`. Normative text stays in the spec. Each section below names the
spec section it supports. The full runs, with transaction ids and fees, are in
[evidence-v0.4.0-preprod.md](evidence-v0.4.0-preprod.md) and [evidence-v0.4.0-local.md](evidence-v0.4.0-local.md);
the previous revision's are in [evidence-v0.3.0-preprod.md](evidence-v0.3.0-preprod.md) and
[evidence-v0.3.0-local.md](evidence-v0.3.0-local.md).

## What implements the spec

- The client, resource-server and facilitator schemes for `@x402/core` 2.32.0, in package `x402-midnight`
  (`packages/x402-midnight`).
- Both custody modes and both voucher schemes, in Compact: contract revision `v0.4.0`, built with Compact toolchain
  0.36.1 (language 0.28.0, compact-runtime 0.21.0), on Midnight.js 5.0.2, wallet SDK 2.0.1 and ledger-v9 1.0.2.

`v0.4.0` derives the shielded records' ephemeral scalar in-circuit (review finding L-1; spec v0.5, *Encrypted
records*). It changes the six shielded circuits and their verifier keys
([verifier-keys-v0.4.0.md](verifier-keys-v0.4.0.md)) and the records section of the vectors (version 0.4). The
unshielded builds, the test tokens and the wire format are unchanged.

The previous revision, `v0.3.0` (release `binding-v0.4`, spec v0.4), is revision `v0.2.0` recompiled: its circuits
are byte-identical, while its verifier keys changed with the toolchain's prover
([verifier-keys-v0.3.0.md](verifier-keys-v0.3.0.md)).

## Networks and libraries

Supports the spec's *Network Identifiers* (ledger requirement) and *Encoding on the wire*.

- **Ledger 9 on the networks.** All three registered networks report ledger 9.1.0.1 on node `2.1.101` (read from each
  public RPC on 2026-11-20): Mainnet since 6 November 2026, Preview since its relaunch on 7 November, and Preprod
  since an in-place upgrade on 9 November. Stagenet still ran node `2.0.0-d9729c13` (read 2026-11-20).
- **Client libraries.** `@midnightntwrk/ledger-v9` 1.0.2, built from the `midnight-ledger` tag `ledger-9.1.0.2`
  (called ledger-v9 1.0.2 below).
- **`payTo` encodings.** The Bech32m addresses are those of `@midnightntwrk/wallet-sdk-address-format` 4.0.1,
  unchanged from 4.0.0-rc.0, which the test vectors were generated with.

## Evidence, contract revision `v0.4.0`

Local runs on the devnet (node 2.1.101, ledger 9.1.0.1; indexer 4.4.101, proof server 9.0.2) and Preprod runs, both
2026-12-03, proving on a local proof server. Every channel the Preprod runs opened was closed afterwards. `v0.4.0`
changed only the shielded build, so the runs repeat the shielded lifecycles and the 1,000-call run. The unshielded
lifecycles, the exit drills and the scale months are the previous revision's (below).

| Area | Local (`v0.4.0`) | Preprod (`v0.4.0`) |
|---|---|---|
| Tests | 501 (209 contract), locally and in CI on Node 22 and 24 | — |
| Lifecycles, shielded | 43 of 43 checks (`m2s-local-2026-12-03T17-13-52-658Z`) | 43 of 43 checks (`m2s-preprod-2026-12-03T18-11-27-800Z`) |
| Stock x402 client, 1,000 paid calls per mode | 31 of 31 checks (`m3-local-2026-12-03T17-31-55-583Z`) | 31 of 31 checks, both modes (`m3-preprod-2026-12-03T18-33-24-541Z`) |
| Payment latency | Paid round trip 13.57 ms at p95 unshielded, 13.11 ms shielded | 13.11 ms unshielded, 15.69 ms shielded (run-to-run variation: the paid path runs no circuit) |
| Redemption cost | 4 transactions and 1.583 DUST (unshielded), 5 and 2.790 DUST (shielded) per 1,000 payments | 4 and 1.583 DUST (unshielded), 5 and 2.789 DUST (shielded) |
| Shielded privacy | Leak scans: 0 of 387 values (lifecycles) and 0 of 32 (1,000-call run); unshielded positive controls 23 and 28 | The same: 0 of 387 and 0 of 32; controls 23 and 28 |
| Audit | 8 of 8 shielded channels with zero discrepancies; all 1,000 payments per mode verified against the onchain anchors | The same |
| Secrets (SR-09) | None of 38 secrets in 81 files or 3 container logs | None of 38 in 82 files or the container log |
| Test vectors | `--check` identical; Python 170 checks, Rust 128 (each deriving the ephemeral scalar), OpenSSL 8 | — |

`v0.4.0` keeps the wire behaviour of `v0.3.0` (the list below): it changes how the circuits derive the records'
ephemeral scalar, which spec v0.5 specifies, and nothing on the wire.

## Evidence, the previous revision `v0.3.0`

Local runs on a ledger-9 network (node 2.1.101, ledger 9.1.0.1; indexer 4.4.101, proof server 9.0.2), 2026-11-20.
Preprod runs on 2026-11-30, same revision and toolchain, proving on a local proof server; every channel they opened
was closed afterwards, one of them by the funder's unilateral exit.

| Area | Local (`v0.3.0`) | Preprod (`v0.3.0`) |
|---|---|---|
| Lifecycles, shielded | Open, payments, claims, close, exit, drip top-ups, concurrent settlement, delegated facilitator (claim-only and close grants): 43 of 43 checks (`m2s-local-2026-11-20T21-53-15-633Z`) | The same lifecycles: 43 of 43 checks (`m2s-preprod-2026-11-30T21-29-43-805Z`) |
| Lifecycles, unshielded | Open, payments, claims, cooperative close, exit settled by the payee's close, drip top-ups, concurrent settlement, on both voucher schemes: 28 of 28 checks, audit zero discrepancies over 5 channels per scheme (`m2-local-2026-11-24T00-52-21-484Z`) | The same lifecycles: 28 of 28 checks, audit zero discrepancies over 5 channels per scheme (`m2-preprod-2026-11-30T21-50-28-637Z`) |
| Stock x402 client, 1,000 paid calls per mode | 31 of 31 checks (`m3-local-2026-11-20T22-45-42-842Z`); with request binding by server id, 33 of 33 (`m3-local-server-id-2026-11-20T22-53-23-955Z`); again after the v0.4 settlement behaviour, 31 of 31 (`m3-local-2026-11-24T04-23-24-060Z`) | 31 of 31 checks (`m3-preprod-2026-11-30T22-09-01-139Z`) |
| Payment latency | Paid round trip 12.5 ms at p95 unshielded, 12.2 ms shielded, over 1,000 payments each | 13.3 ms at p95 unshielded, 13.2 ms shielded, over 1,000 payments each |
| Redemption cost | 4 transactions (unshielded) and 5 (shielded) per 1,000 payments | 4 transactions and 1.583 DUST (unshielded), 5 and 2.787 DUST (shielded) per 1,000 payments |
| Shielded privacy | Leak scans: 0 of 387 values (lifecycles) and 0 of 32 (1,000-call run); the unshielded positive controls found 23 and 28 (`m2s-local-2026-11-20T21-53-15-633Z`, `m3-local-2026-11-20T22-45-42-842Z`) | Leak scans: 0 of 387 values (lifecycles, `m2s-preprod-2026-11-30T21-29-43-805Z`) and 0 of 32 (1,000-call run, `m3-preprod-2026-11-30T22-09-01-139Z`); the unshielded positive controls found 23 and 28 |
| Audit | The auditor rebuilds 8 of 8 shielded channels with zero discrepancies, and verifies all 1,000 payments per mode against the onchain anchors | The same: 8 of 8 shielded channels, zero discrepancies; all 1,000 payments per mode verified against the onchain anchors |
| Exit liveness | Delayed and withheld exit events, an exhausted fee wallet and a restarted proof server: the resource server loses 0 in every case (`m4-liveness-local-2026-11-20T22-10-38-642Z`) | Local only. One funder's unilateral exit ran on Preprod (`startExit`, the 900 s window, `finalizeExit`): the remainder came back to the funder |
| Key compromise | Kill switch to `finalizeExit` in 1,603 s with a 900 s window; loss 750,000 against a bound of `balance − L` = 750,000 | Local only |
| Malicious witnesses | Every circuit and witness tested in the simulator (208 contract tests) | — |

Revision `v0.2.0` was also run on Stagenet (2026-10-16); Stagenet has not moved to the release set, so `v0.3.0` does
not run there.

**`v0.3.0`, aligned with spec v0.4:** the wire names and shapes, the encodings, the error codes, the corrective 402
(adopted at the signer when the server is ahead; resent by the client when it is behind), retries answered from a
response cache, the facilitator's `/verify` of vouchers, `withdrawDelay` (exact; 900 s in every conformance claim),
the network ids, the `enforced-audit` declaration with the client's key check, request binding by server id,
self-managed vouchers only, `settlement_pending` with the transaction id, the *Retries and duplicates* refusals with
`extra.channelStates[]`, batch capacity with `maxClaimChannels`, the 128-bit `requestNonce` minimum, MIP-0008's
instance check against the registry before a wallet signs or submits, `PAYMENT-REQUEST-ID` in
`Access-Control-Expose-Headers`, and each party storing, durably and before the channel opens, every secret it needs
to end the channel ([conformance list](upstream/x402/enforced-audit-conformance.md), B1–B7).

## Measurements and behaviour behind spec sections

- ***Custody modes*, onchain transactions.** For 1,000 payments on one channel: 4 transactions unshielded (open, 2
  claims, close) and 5 shielded (the refund is a separate withdrawal, `finalizeExit`).
- ***Request Processing*, commit before serving.** The implementation group-commits the writes. Its paid round trip
  is 12.5 ms at p95 unshielded and 12.2 ms shielded, over 1,000 payments each (run
  `m3-local-2026-11-20T22-45-42-842Z`, contract revision `v0.3.0`).
- ***Request Processing*, retries.** Of fifty parallel copies of one paid request, the implementation charges and
  computes one, and answers the other 49 with the replayed response.
- ***Payment response*.** A request served again (its response could not be cached) repeats the first payment
  response, and the implementation adds `extra.retry: true`.
- ***POST /settle*, batch capacity.** The implementation landed up to 16 claims in one transaction on its local
  network. That is a measurement, not a default.
- ***Privacy Considerations*, shielded mode.** A scan of all public data from the shielded runs found none of the
  amounts, running totals, payout or refund keys, or wallet addresses involved (the leak scans in *Evidence*).
- ***Privacy Considerations*, per-agent lines.** In a simulated month of 10 agents buying from 20 vendors (local
  network, `v0.3.0`), one channel per buyer and vendor took 23 channels and 273 transactions, against 202 and 1,310
  with one channel per agent (`scale-devnet-2026-11-20T23-01-11-960Z`, `scale-devnet-2026-11-20T23-41-43-116Z`).
- ***Security and Trust*, witnesses.** Every witness of every circuit is tested with adversarial values in the
  simulator. That is testing, not formal verification.
- ***Security and Trust*, hash stability.** The move from the ledger 9 release candidates to ledger-v9 1.0.2, and
  from Compact 0.35.0 to 0.36.1, changed no `transientHash` output the binding uses: every test vector value is
  byte-identical when recomputed and claimed on contract revision `v0.3.0` (checked 2026-11-20).
- ***Security and Trust*, known limitations.** The stock `@x402/fetch` retries a request once, so it recovers 16
  vouchers per request after a gap. The implementation's voucher signer does not detect a lost store by itself: the
  operator restores the backup, or closes the channels.

## Test vectors: how they were generated and checked

Supports the spec's *Test Vectors*.

**Version 0.4, contract revision `v0.4.0`** (2026-12-03): the records section was regenerated from the shielded
build with `x402-vectors.ts --records`, with fixed entropy per step; every other section is version 0.3's, unchanged.
`--check` reproduces the whole file. The Python checker (170 checks) and the Rust checker (128) derive each step's
ephemeral scalar from its specified secret, and fail a tampered copy exactly where it was changed. The rest of this
section describes how versions 0.2 and 0.3 were generated and checked, on the previous revisions.

**Generated** from the compiled contracts (contract revision `v0.2.0`: compactc 0.35.0, compact-runtime 0.20.0),
with this repository's request hashes (v1, v2 and rid), receipt chain and wire codec, and the shielded contract's
records from the runtime's simulator.

**Re-checked on `v0.3.0`** (Compact toolchain 0.36.1, compact-runtime 0.21.0, ledger-v9 1.0.2), 2026-11-20, and
again on 2026-11-24 with all four checkers: every value byte-identical, nothing regenerated. Every valid voucher was
claimed again, in order, by the recompiled `claim` circuit, and both invalid cases were refused.

**Checked:**

- Every valid voucher was claimed, in order, by the real `claim` circuit in the runtime's simulator, and every
  invalid case was refused there with `bad voucher signature`.
- Every record was read back from the simulated ledger and decrypted with its recipient's key.
- The repository's own test recomputes the request hashes, the receipt chain, the record slots and the record
  decryption from the formulas in the spec, not with the implementation's code.
- The P-256 signatures verify with OpenSSL (3.6.5; re-run with 4.1.0 on `v0.3.0`, 8 of 8 checks).
- **Independently of this implementation:** a Python program using only its standard library, written from
  Midnight's Rust sources and the circuit compactc emits for `jubjubSchnorrVerify`, recomputes every Jubjub value
  from the tag strings, checks every signature, decrypts every record, and checks the P-256 preimages and signatures.
  It also recomputes every rid hash and its receipt step. It passes all 157 checks (re-run against compactc 0.36.1's
  circuit, whose ZKIR is unchanged), and fails a tampered copy exactly where it was changed
  ([`independent-check/`](upstream/x402/independent-check/README.md)). Its limits: the Schnorr semantics come from
  Midnight's compiler output rather than Rust source.
- **With Midnight's own Rust implementation:** a Rust program computes every Poseidon- and Jubjub-based value with
  the `midnight-ledger` crates (transient-crypto, base-crypto and coin-structure, at the `ledger-9.1.0.2` tag), not
  with a reimplementation. These values are the tags, the channel id, the receipt chain (including the rid receipt
  step), the voucher messages, the Jubjub signatures (by three verifiers that agree) and the encrypted records. It
  also recomputes the rid hashes with SHA-256. It passes all 115 checks, and fails the same tampered copy exactly
  where it was changed ([`independent-check/rust/`](upstream/x402/independent-check/README.md)). P-256 and the v1
  and v2 request hashes use no Midnight primitive and are covered by the Python check.
