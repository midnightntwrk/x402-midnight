# x402 Midnight test vectors: check with Midnight's own Rust crates

This program recomputes every Poseidon and Jubjub value in
`scheme_batch_settlement_midnight.vectors.json` (binding v0.2). It uses the
`midnight-ledger` crates for all of that work. It does not reimplement any Midnight
primitive: it parses the JSON, builds the inputs the x402 binding specifies, calls
Midnight's code and compares the results. It is a cross-check of the standard-library
Python verifier (`independent-check/verify_jubjub_vectors.py`), which reimplements
those primitives itself.

## Prerequisites

- **Rust 1.95.0.** `rust-toolchain.toml` pins it, so rustup installs it on first use. Rust 1.92
  does not work, because the ledger's `storage-core` depends on `sysinfo` 0.39.1, which needs
  rustc 1.95 or later.
- **Network access on the first build**, so cargo can fetch the git dependency and the
  crates.io crates. After that, `--offline` works.

## Midnight revision used

| Crate | Version | Source |
|---|---|---|
| `midnight-transient-crypto` | 3.1.0 | `midnightntwrk/midnight-ledger` tag `ledger-9.1.0.2`, rev `055e413da8dca271a8a636544ea85f705936351d` (2026-11-16; the source of `@midnightntwrk/ledger-v9` 1.0.2) |
| `midnight-base-crypto` | 1.1.1 | same rev |
| `midnight-coin-structure` | 3.0.1 | same rev |
| `midnight-circuits` (Poseidon) | 7.3.0 | crates.io, pinned by `Cargo.lock` |
| `midnight-curves` (BLS12-381, Jubjub) | 0.3.1 | crates.io, pinned by `Cargo.lock` |

`Cargo.lock` starts from the lock file of the midnight-ledger workspace at that revision,
so the crates.io versions are the ones Midnight builds with. To build against a local
clone instead, replace each `git = ..., rev = ...` in `Cargo.toml` with
`path = "<clone>/transient-crypto"` (and the same for `base-crypto` and `coin-structure`).

## Run

```bash
cd docs/upstream/x402/independent-check/rust
cargo run --release -- ../../specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
```

A clean build compiles about 260 crates. On an Apple-silicon laptop it took 26 seconds,
not counting downloads. The run itself is instant. The exit status is 0 only if every
check passes.

Expected output (`../run-rust-v0.2.txt` holds the full run on the committed vectors):

```
== self-checks (Midnight crate encodings)
PASS  Bytes<32> FieldRepr: runtime AlignedValue encoding == Rust [u8; 32]::field_vec
...
PASS  domainTag == domainOf("x402:midnight:batch:voucher")  [computed 0x70a3eb9f...9afb]
PASS  contractTag == transientHash([domainOf("x402:midnight:batch:contract-tag"), ContractAddress])  [computed 0x079b73cc...335a]
...
PASS  voucher 1: Schnorr over recomputed digest verifies (expected valid)  [library=true stdlib-zkir-v3=true stdlib-zkir-v2=true]
...
== 110 passed, 0 failed
```

The results are 4 self-checks, 40 checks on the jubjub section, 59 on records and 7 on
the p256 section. During development, a copy of the vectors with six values changed was run as a negative control:

- one signature response;
- the contract tag;
- the receipt domain;
- one record slot;
- one ciphertext word;
- one ephemeral scalar.

The program failed exactly those six checks and exited with status 1.

## What each check proves, and which Midnight code computes it

The **encoding of hash inputs** follows the code path the Compact runtime takes for
`transientHash<T>(v)` (`onchain-runtime-wasm/src/primitives.rs`, `transient_hash`):

1. Build an `AlignedValue`, the value plus its Compact alignment, where `Field` is a field
   atom and `Bytes<32>` / `ContractAddress` is a 32-byte atom.
2. Take `ValueReprAlignedValue(..).field_vec()`.
3. Apply `transient_crypto::hash::transient_hash`, which is `PoseidonChip::hash` from
   `midnight-circuits`.

| Check | What it proves |
|---|---|
| **Self-checks** | The runtime encoding of `Bytes<32>` equals Rust's `[u8; 32]` `FieldRepr`, and the encoding of the contract address equals `coin-structure`'s `ContractAddress` `FieldRepr`. So the Compact-side and ledger-side encodings agree. The Jubjub generator is in the prime-order subgroup. |
| **voucherKey** | The key is on the curve (`EmbeddedGroupAffine::new`) and in the subgroup (`is_torsion_free`). `signingKey·G` equals the key, both through the curve operations and through `schnorr::vk`. |
| **domainTag, contractTag, channelId, receiptChain.domain** | Each is recomputed from its tag string, where `domainOf(t) = transientHash<Bytes<32>>(pad(32, t))`:<ul><li>contractTag = `H([domainOf(contract-tag), ContractAddress])`</li><li>channelId = `H([domainOf(channel-id), funderAuth, payeeAuth, nonce])`</li></ul> |
| **Per voucher** | <ul><li>`requestHash` is SHA-256 (the `sha2` crate, not a Midnight primitive) of `METHOD\nurl\nbodyHash\nnonce`, truncated to 31 bytes and read big-endian.</li><li>The receipt chain is `head' = H([domainOf(receipt), head, requestHash, charge])` from genesis 0.</li><li>`cumulative` is the running sum of the charges.</li><li>The five-Field digest is `[domainTag, contractTag, channelId, cumulative, receiptHead]`.</li></ul> |
| **Per voucher: Schnorr** | The signature is verified over the recomputed digest by three verifiers, which must agree with each other and with `valid`:<ul><li>`transient_crypto::schnorr::verify`, Midnight's own library verifier;</li><li>the compiled form of `jubjubSchnorrVerify<5>`, rebuilt from crate operations: `c = transient_hash([R.x, R.y, pk.x, pk.y, msg…])`, and the signature is valid iff `G·resp == R + pk·c`. The Field-to-scalar conversion is `EmbeddedFr::from_le_bytes_wide` (ZKIR 3.1 `jubjub_scalar_from_native`, which is runtime `jubjubScalarFromNative`);</li><li>the same rebuilt form with ZKIR v2 semantics, `EmbeddedGroupAffine * Fr`, which reduces mod r by subtraction.</li></ul> |
| **Invalid cases** | Each digest is rebuilt, including the other deployment's `contractTag`, and none of the three verifiers accepts it. |
| **checkedInCircuit** | The final claimed amount and the final receipt head match the chain. |
| **Records** | <ul><li>Each recipient's public key equals `secret·G`, and `R` equals `r·G`.</li><li>recordBase = `H([domainOf(record-base), channelId, seq])`.</li><li>slot = `H([domainOf(record-slot), recordBase, who])`, with who = 0 for the auditor, 1 for the funder and 2 for the payee.</li><li>Decryption on the recipient side: `K = H([domainOf(record), (secret·R).x, (secret·R).y])` and `pt[i] = ct[i] − H([domainOf(keystream), K, i])` in Fr. All 14 records decrypt to the vector's plaintext, and `pt[0]` is the action code.</li></ul> |
| **p256 (Poseidon parts only)** | The tags and channel ID are recomputed. The 144-byte preimage is `domainTag ‖ contractTag ‖ channelId ‖ cumulative (16 bytes, little-endian) ‖ receiptHead`, with each Field read through `Fr::from_le_bytes`. `SHA-256(preimage)` equals the digest. |

## What this program does not check, and why

- **ECDSA P-256 signatures.** This is not a Midnight Poseidon or Jubjub primitive. The Python
  verifier checks it with textbook ECDSA.
- **`requestHashV2` cases and the `wire` encodings.** These use SHA-256 or byte layouts only, with
  no Midnight crate involved. The Python verifier covers them.
- **The body of `jubjubSchnorrVerify` itself.** The Compact stdlib compiles that body into
  `compactc`, and it is not in the Rust sources. This program checks the vectors two ways:
  - against Midnight's Rust library verifier (`transient_crypto::schnorr`);
  - against the challenge and verification equation read from the ZKIR that compactc emits
    (`independent-check/compile_probe/`; 0.35.0 and 0.36.1 emit it identically).

  Both accept the valid vouchers and reject the invalid ones. The library verifier is
  slightly stricter: it also rejects an identity announcement.
- **The `keyDigest` tag in `records.tags`.** No formula for it is given in the vectors, so it
  is not checked.
