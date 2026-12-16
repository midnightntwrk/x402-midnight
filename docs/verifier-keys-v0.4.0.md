# Contract revision v0.4.0: verifier keys against v0.3.0

v0.4.0 changes one contract: the shielded build, `contracts/src/shielded/channel-shielded-jubjub.compact`. Each
circuit now derives its records' ephemeral scalar in-circuit, instead of taking it as a witness (review finding L-1,
option O4b; [audit/l1-ephemeral-scalar-options.md](audit/l1-ephemeral-scalar-options.md)). The derivation is one
Poseidon hash over a secret the circuit has already checked, the channel id, the sequence number and the caller's
entropy, followed by a cast to `JubjubScalar`. Compact toolchain 0.36.1 (language 0.28.0, runtime 0.21.0), as for
v0.3.0. Compared 2026-12-03.

**What changed and what did not.**

- **The six shielded channel circuits changed**, and so did their verifier keys: 6 of 6.
- **Unchanged:** both unshielded builds (`channel-jubjub`, `channel-p256`; 12 circuits), the two test tokens and the
  shielded pure helpers (`shielded-pure.compact`). Their sources are unchanged, and their verifier keys are
  byte-identical to v0.3.0's.
- **No circuit moves to a larger k.** The prover keys stay the same size; proving time is about the same.
- **Rule 9.** `topUp` was already above 85 % of k = 16 under a waiver capped at 57,719 rows. It now has 58,250
  rows (88.9 %), and the cap was raised to 58,250 for toolchain 0.36.1 (waiver recorded 2026-12-03,
  [audit/plan.md](audit/plan.md)). The other shielded circuits stay within 85 %.
- **Deployed contracts.** A v0.3.0 deployment cannot be called with v0.4.0 artifacts: the verifier keys differ. The
  evidence runs deploy fresh contracts.

| Circuit | sha256 v0.3.0 | sha256 v0.4.0 | k | Rows v0.3.0 | Rows v0.4.0 | Fill v0.4.0 |
|---|---|---|---|---|---|---|
| `open` | `845b984acb05d6074e9014bbd234ccaa55b5e69567ebec2bf79cc3fc05723547` | `bfccd5da54a455f442b142c2b4fd881166b8c91e5448234f96361834e8f1a107` | 17 | 66,941 | 67,470 | 51.5 % |
| `topUp` | `061b56475e3a74b93783392b0147f5722d6dcc1d6b32affbe97b8eee893ff0a5` | `b03aed7f42caa78e21b3a295ec8b12225e3fb0cb42eab4e4626f149d28afbe49` | 16 | 57,719 | 58,250 | 88.9 % **(waived)** |
| `claim` | `d7d4376f11bd88758dec3b4b16646356dff1d8f9c4a78763fbe9fb3070303462` | `13eaab28eba235b73b905e8af90db1cfbafaabf6c45f2f1a3c39946ae4ba0c86` | 16 | 49,978 | 50,508 | 77.1 % |
| `closeByPayee` | `157731d815d0dd9481939f81b36e7f13c898fa6f0eb3601ee58717fd0b6f0ab9` | `4b95175c7d71fd04579e0c5b190daeb8d8507f47cb671306a77e8fdd7ea75269` | 16 | 53,813 | 54,343 | 82.9 % |
| `startExit` | `d7a7327654c636693f2ead135e3b04551f93d4ae0cb0930bbc7a477f72ef5513` | `9961175d3d2ced36bcc14ae1af1cc4ee24852b71a973af26e7f32394f6083a76` | 16 | 32,910 | 33,369 | 50.9 % |
| `finalizeExit` | `9bb696dfca4d3c6b1884a196e40af995adfb5560265fd9bd65ae2996a745722a` | `67b52c15ec95bf7b95cfd16f54323571ac234df68f944b6b8da04825647be39c` | 16 | 40,802 | 41,260 | 63.0 % |

The v0.3.0 hashes match [verifier-keys-v0.3.0.md](verifier-keys-v0.3.0.md). The verifier keys of every circuit
that did not change are listed there.

Reproduce the table above with toolchain 0.36.1 (`compact compile +0.36.1`, runtime 0.21.0): `npm run compact`
in `contracts/`, then `shasum -a 256 src/managed/*/keys/*.verifier` and `npm run sizes`.

## Toolchain 0.37.0 (stack upgrade, 2026-12-15)

The same sources (v0.4.0, with the license header) recompiled with Compact toolchain 0.37.0 (language 0.29.0,
runtime 0.22.0), for Midnight.js 6.0.0, which accepts only 0.37.0 artifacts. Compared against the 0.36.1 build of
the same commit.

- **Unshielded builds and the unshielded test token: byte-identical.** Every `.zkir`, `.bzkir`, prover key and
  verifier key of `channel-jubjub`, `channel-p256` and `test-token` is unchanged, so their verifier keys are still
  those of [verifier-keys-v0.3.0.md](verifier-keys-v0.3.0.md).
- **Shielded `startExit`: byte-identical.**
- **Changed: five shielded channel circuits and the shielded test token's `mintTo`.** The only difference in their
  ZKIR is additional `impact` operations (public transcript operations; `topUp` gains 20, `open` and `mintTo`
  4 each). There are no new inputs or witnesses, and the circuits compute the same values: the test vectors,
  including the encrypted records, are byte-identical. The rows come from the compiler: 0.37.0's prover measures
  the 0.36.1 ZKIR at exactly the 0.36.1 rows.
- **No circuit moves to a larger k.** `topUp` stays above 85 % of k = 16 (88.9 %); its rule-9 cap was re-recorded
  for toolchain 0.37.0 at 58,280 rows (`scripts/size-waivers.txt`).
- **Deployed contracts.** A shielded deployment from the 0.36.1 build cannot be called with these artifacts: the
  verifier keys differ. Unshielded deployments can, as their keys are unchanged.

| Contract | Circuit | sha256 (0.36.1) | sha256 (0.37.0) | k | Rows 0.36.1 | Rows 0.37.0 | Fill 0.37.0 |
|---|---|---|---|---|---|---|---|
| `channel-shielded-jubjub` | `open` | `bfccd5da54a455f442b142c2b4fd881166b8c91e5448234f96361834e8f1a107` | `44f210c832aed8ae13ce0b4deab212b2019e782553f1c68d8d8f7584b79e5dd1` | 17 | 67,470 | 67,476 | 51.5 % |
| `channel-shielded-jubjub` | `topUp` | `b03aed7f42caa78e21b3a295ec8b12225e3fb0cb42eab4e4626f149d28afbe49` | `9177275a5c4a78d13c25d799f8628d53665ec52b5145f5f5cfa3c3320d426e13` | 16 | 58,250 | 58,280 | 88.9 % **(waived)** |
| `channel-shielded-jubjub` | `claim` | `13eaab28eba235b73b905e8af90db1cfbafaabf6c45f2f1a3c39946ae4ba0c86` | `964e1794ea43685554aeda219eb87a67ea95beb6c1221f6c104e5553f31d34f2` | 16 | 50,508 | 50,532 | 77.1 % |
| `channel-shielded-jubjub` | `closeByPayee` | `4b95175c7d71fd04579e0c5b190daeb8d8507f47cb671306a77e8fdd7ea75269` | `cee8f50918d3c87a5aec2f2833687cff8c27e90406d74ae878e5be64a815865c` | 16 | 54,343 | 54,367 | 83.0 % |
| `channel-shielded-jubjub` | `startExit` | `9961175d3d2ced36bcc14ae1af1cc4ee24852b71a973af26e7f32394f6083a76` | identical | 16 | 33,369 | 33,369 | 50.9 % |
| `channel-shielded-jubjub` | `finalizeExit` | `67b52c15ec95bf7b95cfd16f54323571ac234df68f944b6b8da04825647be39c` | `3cc75fbd3e7c54aaa2b2ef905024067b78a40447814ebac68a722190b0862401` | 16 | 41,260 | 41,272 | 63.0 % |
| `shielded-test-token` | `mintTo` | `cfde1ca9fc21ce3d1f0930f851c14761ebf28373aa4a0b1b30eee6a8640b80e2` | `7f88d06f6607a1c73db8d23a5350a3d1bfc54424c1f4c2931cd57d9e1b5984c2` | 14 | 9,744 | 9,750 | 59.5 % |

**Runtime change seen by the tests.** Compact runtime 0.22.0 no longer refuses shielded coins above 2^64 − 1 (a
defect fixed in toolchain 0.37.0: `ShieldedCoinInfo.value` is a `Uint<128>`, and so are ledger 9's coins). A
shielded channel's bound is now its own `deposited: Uint<128>`: `topUp`'s cast refuses a sum past 2^128 − 1 with no
wraparound (`security.test.ts`, SR-04).

Reproduce: `npm run compact` in `contracts/` (toolchain 0.37.0), then `shasum -a 256 src/managed/*/keys/*.verifier`
and `npm run sizes`.

## Option A: the unshielded close split (2026-12-15)

Contract revision v0.4.0 also changes the unshielded core (`contracts/src/channel-core.compact`, shared by the Jubjub
and P-256 builds), to fix the funder exploit SR-04c ([audit/unshielded-close-split.md](audit/unshielded-close-split.md),
option A):

- `closeByPayee` pays only the payee. Any remainder is left RefundPending, a status appended to the enum, so Open,
  Exiting and Closed keep 0, 1 and 2.
- `finalizeExit` pays the remainder from RefundPending, with no deadline.
- The event name is unchanged: `ChannelClosed` gains close kind 3.

Toolchain 0.37.0, compared with the 0.37.0 build before the change (commit `e4f2a2a`).

- **Changed: four circuits, the unshielded `closeByPayee` and `finalizeExit` in each build.** Their `.zkir`,
  `.bzkir`, prover keys and verifier keys differ.
- **Byte-identical: everything else** (64 of 80 files): the other unshielded circuits, the whole shielded build, the
  shielded pure helpers and both test tokens.
- **Rule 9.** All four changed circuits are within 85 % of k, with no k change, and no waiver changes.
- **Deployed contracts.** An unshielded deployment from before the change cannot be closed or finalized with these
  artifacts: those two verifier keys differ. Its open, top-up, claim and exit keys are unchanged.

| Build | Circuit | sha256 before (v0.3.0 to v0.4.0 at `e4f2a2a`) | sha256 after (option A) | k | Rows before | Rows after | Fill after |
|---|---|---|---|---|---|---|---|
| `channel-jubjub` | `closeByPayee` | `d002b6c3da9abfd4adab838bd14e7862b6f2fe374cfd196cf7af6bd0380b12ff` | `64d3f55787dcd08f42ab0c8669cfc7512318e54c3c33be091d422e8efd655e53` | 17 | 67,051 | 66,965 | 51.1 % |
| `channel-jubjub` | `finalizeExit` | `e348bab915927898cfd0239d2423b1a703ad5cd0b1d125c03a79f8e4e8c6e543` | `7f36613ee7a980b88fa333bc4d70a9e4c32b5f9da3180b8144f0586fe96c1061` | 16 | 44,575 | 44,579 | 68.0 % |
| `channel-p256` | `closeByPayee` | `83f76dddd5bf14428ec686ed0b7bf6f2b61bb4a63b12f6e041b70feaaef195e4` | `26f84909d936b571e486ddb27462c1473c5303d47832bcd86f24aa818e48c1a0` | 18 | 126,928 | 126,842 | 48.4 % |
| `channel-p256` | `finalizeExit` | `4ad43947f2af924cb3e0195a19938de227a00ed8377ba483edc8537ff5013e4a` | `19103a8badc520cc79295b26d4789261f56820ebce743b35cf68d29c5ae40a3a` | 16 | 45,932 | 45,936 | 70.1 % |

The "before" hashes match [verifier-keys-v0.3.0.md](verifier-keys-v0.3.0.md): these four keys had not changed since
v0.3.0.

Reproduce: `npm run compact` in `contracts/` (toolchain 0.37.0), then `shasum -a 256 src/managed/*/keys/*.verifier`
and `npm run sizes`.
