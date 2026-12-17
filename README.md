# x402-midnight

[![ci](https://github.com/midnightntwrk/x402-midnight/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/midnightntwrk/x402-midnight/actions/workflows/ci.yml)

A Midnight binding of the [x402](https://github.com/x402-foundation/x402) `batch-settlement` scheme, plus the
`enforced-audit` extension. An agent pays per HTTP request with offchain cumulative vouchers, drawn against a payment
channel that a Compact contract holds. The resource server then redeems a batch of those vouchers onchain in one
transaction. One contract design supports two custody modes:

- **unshielded:** channel state and amounts are public;
- **shielded:** the ledger holds only commitments, and every state change writes a record encrypted to a designated
  auditor, inside the circuit.

This repository is the reference implementation for the binding's specification v0.5, at contract revision `v0.4.0`:
the revision planned for the external audit, whose shielded build derives its records' ephemeral scalar in-circuit
(review finding L-1; [docs/audit/plan.md](docs/audit/plan.md)). The previous revision, `v0.3.0`, is release
`binding-v0.4` (spec v0.4).

## Status

**Unaudited. Not for Mainnet value.** This is a proof of concept, used on test networks only. The reference
implementation has had an internal review by an AI security-review agent (Midnight Expert
`compact-core:security-reviewer`; findings in [docs/audit/review-findings.md](docs/audit/review-findings.md)), and
has its own adversarial tests. It has had no human or external security audit. The contracts MUST NOT be deployed on
Mainnet with real value until an external audit is complete. Deployment on Mainnet is permissionless, so nothing but
this notice stops it.

**What the audit will cover.** An external audit is required before any Mainnet use with real value; the proposed
scope is in [docs/audit-scope.md](docs/audit-scope.md) (steps: [docs/audit/plan.md](docs/audit/plan.md)). It covers
the Compact contracts, the cryptographic design, the protocol in the binding spec, and the Tier 1 code: the contracts'
TypeScript witnesses and bindings, the voucher signing and verification, and the receipt chain. The services
(`services/`, and the chain and scheme packages they run on) are reference code: an operator audits its own
deployment. A deployment should use the audited contract build byte for byte; the verifier-key hashes of the audited
build are published, so anyone can check a deployment against them.

## Specification and evidence

| Document | What |
|---|---|
| [Binding spec, v0.5](docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md) (contract revision `v0.4.0`) | `batch-settlement` on Midnight: wire format, contract, facilitator interface, security, test vectors |
| [Test vectors](docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json) | Fixed vectors for every encoding, signature and record in the spec |
| [`enforced-audit` extension](docs/upstream/x402/specs/extensions/enforced-audit.md) | The extension, proposed separately from the binding |
| [Reference implementation](docs/reference-implementation.md) | The SDK versions, measurements and test results behind the spec, which x402's spec rules keep out of the spec |
| [Conformance list](docs/upstream/x402/enforced-audit-conformance.md) | Each conformance claim, with the run that checks it |
| [Independent checkers](docs/upstream/x402/independent-check/README.md) | The vectors re-checked without this code: Python (standard library only), OpenSSL, and Rust on Midnight's own crates |
| [Preprod evidence, `v0.4.0` (option A), reference](docs/evidence/preprod-2026-12-16/README.md) | **The reference evidence for `v0.4.0`**, 2026-12-16. On Midnight Preprod, every contract deployed frozen, with frozen deployments required: the shielded and unshielded lifecycles, the 1,000-call run in both modes, SR-04c on-chain on both builds, the revision refusals, a refused maintenance attempt, and the close-out. With transaction ids, block links and DUST costs |
| [Local devnet evidence, 2026-12-16](docs/evidence/devnet-2026-12-16/README.md) | Option A on a local devnet: SR-04c and the pre-option-A contrast, widths, bundling, the refund race, the revision check, an empty-committee deployment; [frozen runs](docs/evidence/devnet-2026-12-16-frozen/README.md) |
| [Preprod evidence, `v0.4.0`, 2026-12-03](docs/evidence-v0.4.0-preprod.md) | Before option A: the shielded lifecycles and the 1,000-call run (both modes) on Midnight Preprod, with transaction ids, fees and the close-out |
| [Preprod evidence, `v0.3.0`](docs/evidence-v0.3.0-preprod.md) | The previous revision's runs on Midnight Preprod (2026-11-24 to 11-30), with transaction ids, fees and the close-out |
| [Local devnet evidence, `v0.4.0`](docs/evidence-v0.4.0-local.md) | The shielded lifecycles and the 1,000-call run on contract revision `v0.4.0` |
| [Local devnet evidence, `v0.3.0`](docs/evidence-v0.3.0-local.md) | The previous revision's runs, plus the exit drills and scale months, on a local devnet; the unshielded builds are unchanged in `v0.4.0` |
| [Verifier keys, `v0.4.0`](docs/verifier-keys-v0.4.0.md) | The six shielded circuits' keys, against `v0.3.0` |
| [Verifier keys, `v0.3.0`](docs/verifier-keys-v0.3.0.md) | How to reproduce the deployed verifier keys; every key not listed for `v0.4.0` is unchanged |
| [Threat model and coverage](docs/audit/threat-model-and-coverage.md) | Each threat, and the test or run that covers it |
| [SOURCE.md](SOURCE.md) | Where each part of this repository came from |

## Layout

| Path | What |
|---|---|
| `contracts/` | Compact contracts (unshielded Jubjub and P-256 builds, shielded Jubjub build, test tokens), their TypeScript bindings and tests |
| `packages/chain` | All chain access: the wallet, midnight-js providers, chain state, channel operations, fee policy |
| `packages/sdk` | Payer client, voucher wire format, receipt chain |
| `packages/x402-midnight` | Client, resource-server and facilitator schemes for the stock `@x402/core` |
| `services/` | Policy signer, payee gate, facilitator, watcher (channel manager), drip funder, audit and audit viewer |
| `bench/` | Evidence harnesses: lifecycles, exit liveness, leak and secret scans, vectors, verifier keys, scale run, close-out |
| `m3/` | The M3 evidence run: 1,000 paid calls per custody mode through the stock x402 client |
| `devnet/` | A local devnet (Docker Compose project `x402-midnight-devnet`) |
| `scripts/` | Sealed env files, Preprod wallet setup, the forbidden-pattern lint, circuit sizes, the local evidence run |
| `docs/upstream/` | The spec drafts, the vectors, the conformance list, the independent checkers, the CAIP-2 drafts |
| `docs/audit/` | The internal review's findings, and the threat model with its coverage |
| `docs/notes/` | Issue drafts on Midnight.js and x402 behavior the code works around |

## Versions

| Component | Version |
|---|---|
| Compact toolchain | 0.37.0 (language 0.29.0), `compact compile +0.37.0` |
| Compact runtime | `@midnight-ntwrk/compact-runtime` 0.22.0 |
| Compact.js | `@midnightntwrk/compact-js` 6.1.0, with `@midnightntwrk/platform-js` 4.0.0 |
| On-chain runtime | `@midnightntwrk/onchain-runtime-v4` 4.0.2 |
| Midnight.js | `@midnightntwrk/midnight-js-*` 6.0.0 |
| Ledger | `@midnightntwrk/ledger-v9` 1.0.2 (the `midnight-ledger` tag `ledger-9.1.0.2`); the networks run node 2.1.300 (Preview: 2.1.101) |
| Wallet SDK | `@midnightntwrk/wallet-sdk` 2.0.1 |
| x402 | `@x402/core`, `@x402/express`, `@x402/fetch` 2.32.0 |
| Local devnet | node 2.1.300, indexer-standalone 4.4.101, proof server 9.0.2 (Midnight's Preprod matrix, 2026-12-15) |
| Node.js / npm | >= 22.12 / 11 (CI runs Node 22 and 24) |

The root `overrides` pin the runtime, ledger, on-chain runtime, Compact.js and Platform JS exactly, so only one copy of each is
installed.

## Prerequisites

- Node.js 22.12 or later, and npm 11 (`npx -y npm@11` works with an older npm).
- The [Compact devtools](https://github.com/midnightntwrk/compact) (`compact`), with toolchain 0.37.0:
  `compact update 0.37.0`.
- Python 3 for the independent checker, and OpenSSL for its P-256 check. Rust (`cargo`) is needed only for the Rust
  checker.
- Docker, for the local devnet. The tests and the vector checks don't need it.

## Tests

```bash
npx -y npm@11 install
(cd contracts && npm run compact)        # all six builds, with prover keys (the first compile downloads the ZK parameters)
npm test                                  # unit and simulator suites; no devnet, no network
npm run typecheck
npm run lint:auth                         # forbidden patterns (ownPublicKey, kernel.caller, proof-server --verbose, rule 13)
(cd contracts && npm run sizes)           # each circuit's rows against its k (rule 9)
```

For the tests alone, `npm run compact:skip-zk -w @mn-x402/contracts` compiles without prover keys, which is much
faster; this is what CI does ([.github/workflows/ci.yml](.github/workflows/ci.yml)). Two latency tests use strict
local budgets; CI raises them with `MN_VERIFY_P95_BUDGET_MS` and `MN_SIGN_P95_BUDGET_MS` because shared runners are
slower.

**What CI covers.** On every pull request and every push to `main`, on Node 22 and 24: the contracts compile
without prover keys; each circuit's size stays within its budget; the forbidden-pattern lint and the typecheck run;
and the full test suite runs, including the circuits in the simulator. CI also checks the vectors in three ways:
against the compiled circuits, with the Python checker and with OpenSSL. The Rust checker and every onchain run
(local devnet and Preprod) are run by hand, and their results are recorded in the evidence files.

## Vector checks

All four checkers read the same vectors file and must agree:

```bash
v=docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.vectors.json
(cd bench && npx tsx src/x402-vectors.ts --check "../$v")                    # this implementation, against the compiled circuits
python3 -I docs/upstream/x402/independent-check/verify_jubjub_vectors.py "$v"  # Python, standard library only
python3 -I docs/upstream/x402/independent-check/openssl/check_p256.py "$v"     # P-256 with OpenSSL
(cd docs/upstream/x402/independent-check/rust && cargo run --release -- "../../../../../$v")   # Rust, on the midnight-ledger crates
```

The [independent checkers' README](docs/upstream/x402/independent-check/README.md) explains what each one checks,
where its semantics come from, and how it fails on a tampered copy.

## Onchain evidence on a local devnet

```bash
npm run devnet:up                         # node :19944, indexer :18088, proof server :16300
bash scripts/evidence-local.sh            # every run below plus the scale months, in order (about 4.5 h)
```

Or one at a time:

```bash
(cd bench && MN_NETWORK=local npx tsx src/m2s-lifecycle.ts b,e,a,c,d,x,w)    # shielded lifecycles, audit, leak and secret scans
(cd bench && MN_NETWORK=local npx tsx src/m2-lifecycle.ts a,b,c,d jubjub,p256) # unshielded lifecycles, both voucher schemes
(cd bench && MN_NETWORK=local npx tsx src/m4-liveness.ts A,B,C,D,E)          # exit liveness and the key-compromise drill
(cd m3 && MN_NETWORK=local npx tsx src/run.ts 1000)                           # M3: stock x402 client, both custody modes
```

Outputs and logs go to `bench/out/` and `m3/out/` (git-ignored). The devnet uses well-known, devnet-only seeds,
which are committed on purpose. `npm run devnet:stop` stops the devnet and keeps its state.

## Onchain evidence on Preprod

The Preprod runs use the same harnesses with `MN_NETWORK=preprod`. You need three wallets funded from the Preprod
faucet, and a Blockfrost project id for Preprod. Every secret lives in a sealed, git-ignored env file
(`scripts/sealed-env.ts`): the wallet seeds, the Blockfrost id, the private-state password and the harness master
seed. Each command runs inside those files:

```bash
npx tsx scripts/sealed-env.ts run .env.preprod-wallets.sealed .env.preprod-blockfrost.sealed \
  .env.preprod-private-state.sealed .env.preprod-harness.sealed -- env MN_NETWORK=preprod <command>
```

[docs/preprod-plan.md](docs/preprod-plan.md) gives the full procedure: generating the sealed files, wallet set-up
(`scripts/preprod-setup.ts status | register | split`), and the runs. It also sets the rules each Preprod script
follows: every command first checks that the node is Midnight Preprod (MIP-0008's instance check), each process has a
hard transaction limit, the scripts stop on anything unexpected, and logs are redacted. Channels that a stopped run
left open are closed from a fresh process with `bench/src/close-out.ts`, using the master seed and the run's journal.
`bench/src/exit-stranded.ts` performs the funder's unilateral exit.

What each command did, with the transaction ids:

- [docs/evidence-v0.4.0-preprod.md](docs/evidence-v0.4.0-preprod.md): contract revision `v0.4.0`, 2026-12-03. The
  shielded lifecycles and the 1,000-call run, in both custody modes.
- [docs/evidence-v0.3.0-preprod.md](docs/evidence-v0.3.0-preprod.md): the previous revision, `v0.3.0`,
  2026-11-24 to 11-30. Every run, including the unshielded lifecycles (unchanged in `v0.4.0`), the close-out and
  the funder's unilateral exit.

Nothing here runs on Mainnet: the network config knows only `local` and `preprod`, and every Preprod command checks
the chain it reached before it signs anything.

## Rules the code keeps

- No real keys in the repository; secrets are sealed at rest and git-ignored.
- The proof server never runs with `--verbose` (it logs proof preimages, witness secrets included).
- No `ownPublicKey()` or `kernel.caller()` for authorization.
- Voucher digests come only from the contract's `voucherDigest`.
- Services read chain state only through `packages/chain` (rule 13).
- Every deployable circuit stays at or below 85 % of its k (rule 9), unless `scripts/size-waivers.txt` waives it for
  the current toolchain (three circuits in `v0.4.0`).

## Security

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## License

Apache-2.0 ([LICENSE](LICENSE)).
