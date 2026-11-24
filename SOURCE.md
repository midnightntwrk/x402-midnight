# Where this repository came from

Everything here was copied from the private repository `mbs-midnight/mn-x402-channels`, at commit
`d66ed006c91463f2976b2562d8880208acc2a869` (2026-10-29), which carries the signed tag `stagenet-final`. That
repository stays on the pre-release ledger-9 stack and is not upgraded further.

The first commit of this repository is the copy exactly as it was at that commit, at the same paths. The
commits after it move the code to the current release set; their diffs are the whole of what changed.

Only what the x402 submission needs was copied. Left behind: the story demo, the M3.5 console, Passport,
the AP4M-style prototypes, the videos, the Stagenet wallet shim, the M0 spikes and probes, and the
internal planning documents.

## Parts and their source

"Last change" is the last commit in `mn-x402-channels` that touched the part, at or before `d66ed00`.

| Part | Path here | Path there | Last change |
|---|---|---|---|
| Channel contracts, unshielded (Jubjub and P-256 builds) | `contracts/src/channel-core.compact`, `verify-jubjub.compact`, `verify-p256.compact` | same | `1abe464` (2026-10-15); the builds `7f6bd09` (2026-10-05) |
| Channel contract, shielded (Jubjub) | `contracts/src/shielded/` | same | `1abe464` (2026-10-15) |
| Test tokens (devnet and test-network fixtures) | `contracts/src/test-token.compact`, `contracts/src/shielded/shielded-test-token.compact` | same | `1d6874f`, `1abe464` |
| Contract TypeScript (bindings, witnesses, simulators, signers) | `contracts/src/*.ts` | same | `1abe464` (channel, shielded), `68d5d84` (signers), `945b2ba` (simulator), `1f6d718` (shielded simulator), `7f6bd09` (witnesses) |
| Contract tests (circuits, malicious witnesses, shielded records, vectors) | `contracts/test/` | `channel`, `security`, `shielded`, `x402-vectors` tests | `1abe464`, `ddeb2c8`, `1abe464`, `3e1a264` |
| Chain access (wallet, providers, chain state, channel ops, fees) | `packages/chain/` | same | `d659576` (2026-10-23) |
| Payer SDK, voucher wire format, receipt chain | `packages/sdk/` | same | `2c129de` (2026-10-21) |
| x402 scheme packages for `@x402/core` (client, resource server, facilitator) | `packages/x402-midnight/` | same | `2c129de` (2026-10-21) |
| Services (policy signer, payee gate, facilitator, watcher, drip funder, audit, audit viewer) | `services/` | same | `2c129de` (2026-10-21) |
| Lifecycle and exit-liveness harnesses (M2s, SR-06 drills) | `bench/src/m2s-lifecycle.ts`, `m4-liveness.ts` | same | `ddeb2c8` (2026-10-15) |
| Unshielded lifecycle harness (M2, both builds), imported after the first copy | `bench/src/m2-lifecycle.ts` | same | `ddeb2c8` (2026-10-16) |
| Shared-channel lifecycles L1–L11 (devnet), imported after the first copy | `bench/src/shared-lifecycle.ts` | same | `4a4b84c` (2026-10-15) |
| Leak scan and secret scan (C9, SR-09) | `bench/src/leak-scan.ts`, `secret-scan.ts` | same | `423a6a6` (2026-10-19), `1f6d718` (2026-10-06) |
| Vector generator | `bench/src/x402-vectors.ts` | same | `3e1a264` (2026-10-21) |
| Verifier-key comparison | `bench/src/verifier-keys.ts` | same | `715880d` (2026-10-21) |
| Shared-channel scale run | `bench/src/scale-month.ts`, `scale-report.ts`, `devnet-wallets.ts`, `tx-facts.ts` | same | `4a4b84c`, `669bd85`, `ff5415b`, `ff5415b` |
| M3 evidence run (stock x402 client, 1,000 paid calls per custody mode) | `m3/src/` | `demo/src/run.ts`, `report.ts`, `views.ts`, `facilitator-service.ts` | `2c129de`, `b82523e`, `b82523e`, `a5d8ef0` |
| Build checks and sealed secrets | `scripts/check-forbidden.sh`, `circuit-sizes.sh`, `size-waivers.txt`, `sealed-env.ts` | same | `782f772`, `7a44f5b`, `7a44f5b`, `1f6d718` |
| Spec drafts: the binding, its vectors, the `enforced-audit` extension | `docs/upstream/x402/specs/` | same | `715880d` (2026-10-21) |
| `enforced-audit` conformance list (C1–C9, R1–R8) | `docs/upstream/x402/enforced-audit-conformance.md` | same | `8413a41` (2026-10-16) |
| Independent checkers of the vectors (Python, Rust) | `docs/upstream/x402/independent-check/` | same | `3e1a264` (2026-10-21) |
| CAIP-2 namespace drafts | `docs/upstream/namespaces/midnight/` | same | `2c129de` (2026-10-21) |
| Issue drafts on Midnight.js and x402 behaviour the code works around (not filed) | `docs/notes/` | `docs/upstream/midnight-js-wrong-mt-index-trap.md`, `no-api-to-locate-contract-held-coin-mt-index.md`, `x402-request-context-for-scheme-clients.md` | `b82523e` (2026-10-06) |
| Internal review findings and threat model (edited for publication: internal working notes and material about components outside this repository removed; findings unchanged) | `docs/audit/review-findings.md`, `threat-model-and-coverage.md` | same | `186b77c` (2026-10-07) |
| Local devnet compose file | `devnet/compose.yml` | same | `1d6874f` (2026-10-05); rewritten here for the release set |

The contract sources are those of `mn-x402-channels` tag `v0.2.0` (`ca5f326`): `git diff v0.2.0 d66ed00` over
the `.compact` files is empty. Recompiled with Compact toolchain 0.36.1 they are contract revision `v0.3.0` of
this repository.
