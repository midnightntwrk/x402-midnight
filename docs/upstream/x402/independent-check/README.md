# Independent checks of the test vectors

`verify_jubjub_vectors.py` checks [`scheme_batch_settlement_midnight.vectors.json`](../specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json)
with an implementation independent of the reference implementation: Python 3.11, standard library only. It uses
none of this repository's code and not Midnight's JS/WASM runtime.

```bash
python3 -I docs/upstream/x402/independent-check/verify_jubjub_vectors.py \
  docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
# options: --tags v0.1|v0.2 (default v0.2)  --zkir v3|v2 (default v3)  --no-p256  --rust-constants <blstrs.rs>
```

**Where each primitive comes from.** Each is reimplemented from Midnight's published Rust sources (`midnight-zk`,
`midnight-ledger`, `midnight-zkir`); the file header gives the source file and line for each:

- **The BLS12-381 scalar field and Midnight's `transient_hash`:** Poseidon, width 3, rate 2, 8 full and 60 partial
  rounds, S-box x^5.
  - The round constants and the MDS matrix are regenerated with the Grain LFSR named in Midnight's constants file.
  - With `--rust-constants <path>`, they are also compared against that file: `circuits/src/hash/poseidon/constants/blstrs.rs`
    in a checkout of `midnightntwrk/midnight-zk`. The recorded runs used that file.
- **The Jubjub curve:**
  - its parameters;
  - Midnight's generator (the cofactor-cleared standard generator);
  - the reduction of a hash into a Jubjub scalar, which ZKIR 3.1 emits as `jubjub_scalar_from_native` (reduce mod r).
- **Compact's field representation** of byte arrays, `Bytes<32>` and `ContractAddress`.
- **The Schnorr check of `jubjubSchnorrVerify`:**
  - taken from the ZKIR that compactc emits for a probe contract (`compile_probe/`; ZKIR 3.1, captured with 0.35.0
    and `--feature-zkir-v3`, and ZKIR 2 for comparison). Compactc 0.36.1, which emits ZKIR 3.1 only, emits the
    same `check` circuit byte for byte (2026-11-20);
  - the stdlib's body is compiled into compactc and is not in the Rust sources.

**What it checks** (`run-v0.5-2026-12-16.txt`: the same 170 passed on 2026-12-16, for spec v0.5, whose vectors are unchanged; `run-v0.4-2026-12-03.txt`: 170 passed, 0 failed, on contract revision v0.4.0, whose records derive
the ephemeral scalar in-circuit; `run-v0.3-2026-11-20.txt`: 157 on contract revision v0.3.0; `run-v0.3.txt`, the same 157 on 2026-10-21; `run-v0.2.txt`, 148, is the v0.2 file's run). The binding's own formulas come from the
specification:

- **Jubjub:**
  - the voucher key;
  - the domain tag and contract tag, from the tag strings;
  - the channel id, from `funderAuth`, `payeeAuth` and the nonce;
  - every request hash and the tagged receipt chain;
  - every digest and signature;
  - both invalid cases, including the other deployment's contract tag.
- **requestHash v2:** every case, v1 and v2.
- **requestHash bound to a server id (v0.3):** the tag, each request id's format, every rid hash, and its receipt step
  from the previous head.
- **Records:**
  - each public key from its secret;
  - each ephemeral scalar, derived as the circuit derives it (v0.4.0, review L-1): `transientHash` of the step's
    tag, its specified secret (the funder secret for `open`, `topUp` and `startExit`; the channel secret for `claim`
    and `closeByPayee`; the refund salt for `finalizeExit`), the channel id, the sequence number and the step's
    entropy, reduced mod r. The secret per circuit comes from the specification, not from the file's label;
  - each ephemeral point from the derived scalar;
  - every record base and slot;
  - the decryption of all 14 records, equal to the plaintext, whose first word is the action code.
- **P-256:**
  - the tags and channel id;
  - the 144-byte digest preimage layout;
  - SHA-256 of each preimage;
  - the ECDSA signatures (textbook ECDSA over the digest, big-endian).

**Negative control.** A copy of the file with seven values changed (a signature, a contract tag, the receipt
domain, a v2 hash, one record ciphertext word, an ephemeral scalar and a P-256 signature) fails exactly those
checks. A copy with a rid hash and the rid receipt step's head changed fails exactly those two, in both checks.
On the v0.4 file (2026-12-03), a copy with one step's entropy, another step's ephemeral scalar and one record
ciphertext word changed fails exactly 4 checks in both checkers (the entropy: the derived scalar and its point; the
scalar: the scalar; the word: that record's decryption), and nothing else.

**Limits.**

- The Schnorr semantics come from Midnight's compiler output, not from Rust source.
- The ZKIR 3.1 scalar conversion was read from the `midnight-zkir` sources of 2026-09-16. Every revision found
  reduces mod r, but that is not proof that the bundled binary is that exact revision.
- The Poseidon MDS security checks of the Sage script were not reimplemented; the first candidate it would produce
  equals Midnight's matrix.

## P-256 with OpenSSL

`openssl/check_p256.py` checks the P-256 section with the `openssl` command-line tool: each voucher's signature
verifies with `openssl pkeyutl -verify` over the digest as given (no prehash, like the contract's
`secp256r1EcdsaVerify`), each invalid case is refused, and SHA-256 of each digest preimage is its digest.

```bash
python3 -I docs/upstream/x402/independent-check/openssl/check_p256.py \
  docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
# expected: "== 8 passed, 0 failed" (run-openssl-v0.5-2026-12-16.txt, run-openssl-v0.4-2026-12-03.txt and run-openssl-v0.3-2026-11-20.txt, OpenSSL 4.1.0)
```

## In the contract's own claim circuit

`bench/src/x402-vectors.ts --check <vectors>` regenerates every value from the current build and runtime, reuses
the file's Jubjub signatures (each only for the digest it was committed with), claims every voucher in the real
`claim` circuit, refuses both invalid cases there, and exits 1 unless the output equals the file
(`run-circuit-v0.5-2026-12-16.txt`: identical, on contract revision v0.4.0 with option A, compactc 0.37.0; `run-circuit-v0.4-2026-12-03.txt`: identical, on contract revision v0.4.0; `run-circuit-v0.3-2026-11-20.txt`: identical,
on contract revision v0.3.0). The v0.4 file's records section was regenerated with `--records`, which rewrites only
that section; every other section is the v0.3 file's, unchanged.

## Against Midnight's own Rust implementation (the check a Midnight engineer runs)

The Python verifier reimplements Midnight's primitives from their source. The stronger check computes every
Poseidon- and Jubjub-based value with Midnight's own Rust crates. `rust/` does exactly that: it parses the vectors,
builds each input as the binding specifies, and calls `midnight-ledger` code for every hash, curve operation and
signature check. It never reimplements a primitive.

```bash
# Rust 1.95 (rust/rust-toolchain.toml pins it); the first build fetches midnight-ledger at the pinned revision
cd docs/upstream/x402/independent-check/rust
cargo run --release -- ../../specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
# expected: "== 128 passed, 0 failed", exit status 0 (run-rust-v0.5-2026-12-16.txt and run-rust-v0.4-2026-12-03.txt, contract revision v0.4.0; 115 on the
# v0.3 file: run-rust-v0.3-2026-11-20.txt at ledger-9.1.0.2; run-rust-v0.3.txt
# at the earlier revision; 110 for the v0.2 file, run-rust-v0.2.txt)
```

What it computes with Midnight's code:

| Values | Midnight code |
|---|---|
| Domain tags, contract tag, channel id, receipt-chain domain | `transient_crypto::hash::transient_hash` over the Compact runtime's field encoding (`AlignedValue` → `ValueReprAlignedValue::field_vec`, as `onchain-runtime-wasm` does for `transientHash`) |
| The receipt chain and the five-Field voucher message | the same |
| The rid receipt step (v0.3) | the same; its rid hashes with SHA-256 (`sha2`) |
| Jubjub voucher signatures (valid and invalid) | `transient_crypto::schnorr::verify`, plus the compiled `jubjubSchnorrVerify<5>` equation rebuilt from `EmbeddedGroupAffine` / `EmbeddedFr` under both ZKIR 3.1 and ZKIR 2 scalar conversion; all three must agree |
| Encrypted records | `transient_hash` and the wide reduction to `EmbeddedFr` for the derived ephemeral scalar (v0.4.0); `EmbeddedGroupAffine` for `r·G` and `s·R`; `transient_hash` for the record base, slot, key and keystream; every record decrypts to its plaintext |

**Which revision.** `midnight-ledger` tag `ledger-9.1.0.2` (`055e413`, 2026-11-16), the source of
`@midnightntwrk/ledger-v9` 1.0.2: transient-crypto 3.1.0, base-crypto 1.1.1 and coin-structure 3.0.1, with
`Cargo.lock` seeded from that tag's workspace lock (midnight-circuits 7.3.0, midnight-curves 0.3.1). The earlier
runs used rev `a3b17c6` (2026-09-14; midnight-circuits 7.2.4) and passed the same 115 checks. An engineer checking another ledger release changes the `rev` in `rust/Cargo.toml`, or
points the three dependencies at a local clone with `path =`, and runs it again.

**Not covered by Midnight's crates.** These use no Midnight primitive and are covered by the Python verifier and
the repository's tests:

- P-256 ECDSA;
- SHA-256 request hashes, v1 and v2 (the rid hashes are recomputed in both checks);
- byte layouts.

The body of `jubjubSchnorrVerify` is compiled into compactc and not in Rust source; the Rust library verifier and
the equation from the compiler's ZKIR stand in for it.

