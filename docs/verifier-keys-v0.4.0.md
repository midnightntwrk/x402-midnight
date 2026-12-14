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

Reproduce: `npm run compact` in `contracts/` (toolchain 0.36.1), then `shasum -a 256 src/managed/*/keys/*.verifier`
and `npm run sizes`.
