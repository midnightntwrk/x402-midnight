# Import check: what was left behind, and whether the submission needs it

2026-11-24. The source is `mn-x402-channels` at `d66ed00` (381 files); the first commit of this repository copied
130 of them. Of the 251 left out, 186 are the story demo, Passport, the Stagenet shim and their screens and docs,
left out on purpose ([SOURCE.md](../SOURCE.md)). This lists the other 65, and whether the x402 submission needs them.
`bench/src/m2-lifecycle.ts`, the one left out by mistake, was imported on 2026-11-23.

## Referenced by code, tests or docs here, and not present

| File there | Referenced from here | Needed? |
|---|---|---|
| `docs/request-hash-v2.md` (112 lines) | `packages/sdk/src/receipts.ts`, `voucher.ts`, `services/src/payee.ts`, `services/test/shared-channels.test.ts`, and `bench/src/x402-vectors.ts` (one vector is "the encoding note's own example") | **Yes**, or repoint: the binding now defines `requestHash` v2 itself, so the comments could cite the spec's *Receipt chain* section instead |
| `bench/src/shared-lifecycle.ts` (403 lines) | `services/test/shared-channels.test.ts` ("the same lifecycles are bench/src/shared-lifecycle.ts"), `bench/src/scale-report.ts --lifecycle` | **Yes** if the spec's *Shared channels* section is to rest on onchain lifecycles too; today it cites only the scale runs. It would need the same port as `m2-lifecycle.ts` and a local run |
| `docs/runbooks/shared-channels.md` (122 lines) | `services/src/funder-channels.ts` | Yes for operators of shared channels; it is documentation, no code depends on it |
| `docs/upstream/midnight-js-wrong-mt-index-trap.md`, `no-api-to-locate-contract-held-coin-mt-index.md` | `packages/chain/src/shielded.ts`, `traps.ts` | Yes as notes: they explain two workarounds in the shielded settlement code |
| `docs/upstream/x402-request-context-for-scheme-clients.md` | `packages/x402-midnight/src/client.ts` | Yes as a note: it explains why `withRequestBinding` exists |
| `docs/audit/` (README, SPEC, scope, threat model, review findings) | The conformance list cites "review L-1"; `scripts/check-forbidden.sh` cites "SPEC.md build rule 6"; the spec's *Security and Trust* cites an internal review | **Yes** for `review-findings.md` and `threat-model-and-coverage.md` (or drop the citations): they hold the review the spec and the conformance list point to |
| `RESULTS.md`, `SPEC.md` | A comment in `contracts/src/channel-core.compact` ("RESULTS.md, Event cost"); `scripts/check-forbidden.sh` | No: the evidence is in `docs/evidence-v0.3.0-local.md`, and the rules in the README. The `.compact` comment stays, since the contract sources stay byte-identical to `v0.2.0`; the script's comment can be reworded |
| `bench/src/lifecycle.ts`, `shielded-lifecycle.ts` | Header comments in `contracts/test/channel.test.ts` and `shielded.test.ts` | No: the M1 and M1.5 harnesses, superseded by `m2-lifecycle.ts` and `m2s-lifecycle.ts`. The comments should point there |
| `bench/src/probe/concurrent-open.ts` | A measurement cited in `services/src/funder-channels.ts` | No: a one-off devnet probe; the comment records its result |

## Not referenced, and not needed

- **Evidence outside the spec's claims:** `demo/src/throughput.ts`, `payee-capacity.ts`, `load-gen.mjs` (sustained
  vouchers per payee process and the localhost round trip on the simulator; the spec's latency figures come from M3,
  which was imported); `bench/src/deploy-cost.ts` (deploy cost against the block budget). Worth importing only if the
  spec is to cite them.
- **M0 and M1 work:** the signature spikes (`contracts/src/spike/`, their tests, `spike-bench.ts`,
  `spike-multicall.ts`), the probes (`contracts/src/probe/`, `probe.ts`, `shielded-probe.ts`, `sync-probe.ts`,
  `rc-facade-raw.ts`, `memory.ts`, `export-unbound.ts`, `counter.ts` and `counter.compact`), `visibility.ts` (the
  M1.5 table), `finalize-exit.ts` and `stagenet-setup.ts` (Stagenet helpers), `docs/m45-rule9-options.md`,
  `docs/design/credit-lines.md`.
- **The M3.5 console and its page:** `demo/src/console/`, `bench/src/m35-console.ts`, `bench/web/`,
  `scripts/m35-run.sh`; the audit viewer that replaced it was imported.
- **Replaced here:** `README.md`, `.github/workflows/ci.yml`, `package-lock.json`, `HANDOFF.md`, `docs/release.md`,
  `scripts/shim-pins.mjs`, `docs/shim-verification.log`, `bench/out/scale-shared-channels.md` (run output).
- **Filed or internal x402 notes:** `docs/upstream/x402/NOTES.md`, `feature-issue.md`, `request-binding-pr.md`,
  `upstream-template.md`; `docs/upstream/scoped-transaction-104-transcript.md`, `wallet-sdk-rc0-unshielded-sync.md`,
  `midnight-js-contract-events-no-replay-for-later-subscribers.md` (pre-release SDK issues).
