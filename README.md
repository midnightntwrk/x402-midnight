# x402-midnight

A Midnight binding of the x402 `batch-settlement` scheme, with the `enforced-audit` extension: an agent pays per
HTTP request with offchain cumulative vouchers against a payment channel held by a Compact contract, and the
resource server redeems a batch of them onchain in one transaction. Two custody modes, from one contract design:

- **unshielded:** channel state and amounts are public;
- **shielded:** the ledger holds only commitments; every state change writes a record encrypted to a designated
  auditor, inside the circuit.

**Status:** a proof of concept. No real value. The reference implementation has had an internal review by an AI
security-review agent (Midnight Expert `compact-core:security-reviewer`; findings in
[docs/audit/review-findings.md](docs/audit/review-findings.md)), plus its own adversarial tests. It has had no human or
external security audit and is unaudited. The reference contracts MUST NOT be deployed on Mainnet with real value until
an external audit is complete; contract deployment on Mainnet is permissionless. The spec drafts are in `docs/upstream/x402/specs/`
([SOURCE.md](SOURCE.md) says where every part came from).

## Layout

| Path | What |
|---|---|
| `contracts/` | Compact contracts (unshielded Jubjub and P-256 builds, shielded Jubjub build, test tokens), their TypeScript bindings and tests |
| `packages/chain` | All chain access: the wallet, midnight-js providers, chain state, channel operations, fee policy |
| `packages/sdk` | Payer client, voucher wire format, receipt chain |
| `packages/x402-midnight` | Client, resource-server and facilitator schemes for the stock `@x402/core` |
| `services/` | Policy signer, payee gate, facilitator, watcher (channel manager), drip funder, audit and audit viewer |
| `bench/` | Evidence harnesses: lifecycles, exit liveness, leak and secret scans, vectors, verifier keys, scale run |
| `m3/` | The M3 evidence run: 1,000 paid calls per custody mode through the stock x402 client |
| `devnet/` | This repository's own local devnet (compose project `x402-midnight-devnet`) |
| `docs/upstream/` | The spec drafts, the vectors, the conformance list, the independent checkers, the CAIP-2 drafts |
| `docs/audit/` | The internal review's findings, and the threat model with its coverage (edited for publication) |
| `docs/notes/` | Issue drafts on Midnight.js and x402 behaviour the code works around |
| `docs/release-checklist.md` | Steps before the repository goes public, starting with the full-history secret scan |

## Versions

| Component | Version |
|---|---|
| Compact toolchain | 0.36.1 (language 0.28.0), `compact compile +0.36.1` |
| Compact runtime | `@midnight-ntwrk/compact-runtime` 0.21.0 |
| Compact.js | `@midnight-ntwrk/compact-js` 3.0.2 |
| On-chain runtime | `@midnightntwrk/onchain-runtime-v4` 4.0.2 |
| Midnight.js | `@midnightntwrk/midnight-js-*` 5.0.2 |
| Ledger | `@midnightntwrk/ledger-v9` 1.0.2 (the `midnight-ledger` tag `ledger-9.1.0.2`); the networks report ledger 9.1.0.1 (node 2.1.101) |
| Wallet SDK | `@midnightntwrk/wallet-sdk` 2.0.1 |
| x402 | `@x402/core`, `@x402/express`, `@x402/fetch` 2.32.0 |
| Local devnet | node 2.1.101 (ledger 9.1.0.1), indexer-standalone 4.4.101, proof server 9.0.2 |
| Node.js / npm | >= 22.12 / 11 |

The runtime, ledger, on-chain runtime and Compact.js are pinned exactly in the root `overrides`, so one copy of
each is installed.

## Running it

```bash
npx -y npm@11 install
(cd contracts && npm run compact)        # compact compile +0.36.1, all six builds
npm run devnet:up                         # node :19944, indexer :18088, proof server :16300
npm test                                  # unit and simulator suites
npm run lint:auth                         # forbidden patterns (ownPublicKey, kernel.caller, proof-server --verbose, rule 13)
(cd contracts && npm run sizes)           # rows against each circuit's k (rule 9)
```

Vector checks:

```bash
(cd bench && npx tsx src/x402-vectors.ts --check ../docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json)
python3 -I docs/upstream/x402/independent-check/verify_jubjub_vectors.py docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
python3 -I docs/upstream/x402/independent-check/openssl/check_p256.py docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
(cd docs/upstream/x402/independent-check/rust && cargo run --release -- ../../specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json)
```

Onchain evidence, on the local devnet:

```bash
(cd bench && MN_NETWORK=local npx tsx src/m2s-lifecycle.ts b,e,a,c,d,x,w)   # shielded lifecycles, audit, leak and secret scans
(cd bench && MN_NETWORK=local npx tsx src/m2-lifecycle.ts a,b,c,d jubjub,p256) # unshielded lifecycles, both voucher schemes
(cd bench && MN_NETWORK=local npx tsx src/m4-liveness.ts A,B,C,D,E)          # SR-06 exit liveness, key compromise
(cd m3 && MN_NETWORK=local npx tsx src/run.ts 1000)                           # M3: stock x402 client, both custody modes
```

Preprod needs `MN_BLOCKFROST_PROJECT_ID` and funded seeds from sealed env files (`scripts/sealed-env.ts`); see
[docs/preprod-plan.md](docs/preprod-plan.md).

## Rules

- No real keys in the repository; secrets are sealed at rest and git-ignored.
- The proof server never runs with `--verbose` (it logs proof preimages, witness secrets included).
- No `ownPublicKey()` or `kernel.caller()` for authorization.
- Voucher digests come only from the contract's `voucherDigest`.
- Services read chain state only through `packages/chain` (rule 13).
- Every deployable circuit stays at or below 85 % of its k (rule 9), unless `scripts/size-waivers.txt` waives it for
  the current toolchain (three circuits in `v0.3.0`).
- Nothing here runs on Mainnet.

## License

Apache-2.0 ([LICENSE](LICENSE)).
