# Contract revision v0.3.0: verifier keys against v0.2.0

v0.3.0 is the `v0.2.0` contract sources (the eight `.compact` files in `contracts/src/` are byte-identical to
`v0.2.0`'s, apart from the license header added later; see [SOURCE.md](../SOURCE.md)) compiled with Compact toolchain 0.36.1 (language 0.28.0, runtime
0.21.0). The baseline is the same sources compiled fresh with 0.35.0 (`--feature-zkir-v3`, runtime 0.20.0), the build whose keys matched the Stagenet deployments byte for byte.
Compared 2026-11-20.

**What changed and what did not.**

- **The circuits did not change.** Every `.zkir` and `.bzkir` file is byte-identical between the two builds, and so
  is the generated `contract/index.js` apart from the runtime version string and the embedded verifier-key hashes.
- **Every channel circuit's verifier key changed: 18 of 18.** The two test tokens' keys did not.
- **The cause is key generation, not the circuits.** The 0.36.1 toolchain ships `midnight-zkir` 3.2.0, built on
  `midnight-circuits` 7.3.0, which lays out the same ZKIR in more rows. 0.35.0 shipped 3.1.0-rc.1. The ledger 9
  changelog says 7.3.0 "changes the verifier keys of zkir V2 circuits that use `hash_to_curve`, and of zkir v3
  circuits that `encode` a Jubjub scalar"; our channel circuits grew whether or not they verify a Jubjub signature.
- **13 of the 18 channel circuits move up one k.** Larger prover keys and slower proofs; the onchain cost is measured
  by the evidence runs.
- **Three circuits break build rule 9** (at most 85 % of the k ceiling): unshielded Jubjub `startExit` 98.7 % of
  k=15, P-256 `claim` 90.8 % of k=17, shielded `topUp` 88.0 % of k=16. **Waived for v0.3.0** (waiver
  recorded 2026-11-23; see "Rule 9 waivers" below).
- **Deployed contracts.** A v0.2.0 deployment cannot be called with v0.3.0 artifacts (`findDeployedContract`
  refuses mismatched keys), and v0.2.0 artifacts no longer load in Midnight.js 5. The evidence runs deploy fresh
  contracts.

| Build | Circuit | Verifier key | sha256 v0.2.0 (0.35.0) | sha256 v0.3.0 (0.36.1) | ZKIR | k, rows (zkir 3.1.0-rc.1) | k, rows (zkir 3.2.0) | Fill v0.3.0 |
|---|---|---|---|---|---|---|---|---|
| `channel-jubjub` | `claim` | changed | `c709f3f8534bea19c227996b4565643aec21377941fdab5b5fe6f4e97a44a51a` | `15b4b3cbabdb5f64ddf180d145a334c525cb693b6c94cd2ae525dd5a4290c4e0` | identical | 15, 27,021 | 16, 50,034 | 76.3 % |
| `channel-jubjub` | `closeByPayee` | changed | `073da9d562eacf8d80d93d7ccf077288225509b7c96bd2849e055471b81de232` | `d002b6c3da9abfd4adab838bd14e7862b6f2fe374cfd196cf7af6bd0380b12ff` | identical | 16, 37,738 | 17, 67,051 | 51.2 % |
| `channel-jubjub` | `finalizeExit` | changed | `70863faeec4f43f3fe930b047ece45d69b6c5a3b2265d2436cf78b97536df7ff` | `e348bab915927898cfd0239d2423b1a703ad5cd0b1d125c03a79f8e4e8c6e543` | identical | 15, 23,061 | 16, 44,575 | 68.0 % |
| `channel-jubjub` | `open` | changed | `bf4f7624ac3e865e4811afa04912b8d61937d1a6ffd726da413a370ee965ba64` | `3ded964be89b53d9b55e247d13ba63c99df4914ebac5367fd5620b290c487490` | identical | 15, 20,397 | 16, 35,058 | 53.5 % |
| `channel-jubjub` | `startExit` | changed | `34f3937df5a34e8a0197d180dbb74ad3537d79d2001a6808820af0f48760a7bf` | `c27673dcdd0dc67a3f557557792a3c43d84939ab150dc425d119a76cdb7576e5` | identical | 15, 18,791 | 15, 32,356 | 98.7 % **(waived)** |
| `channel-jubjub` | `topUp` | changed | `27839a01bd552c75c1280c180fae1d6a91ea872d97043d067c93c07317cd54e4` | `a7bea1f65d5a2470e129a34b5e7f3f59e284b1862890a95f5a9605adc2237573` | identical | 15, 20,072 | 16, 34,733 | 53.0 % |
| `channel-p256` | `claim` | changed | `afdaefce2554cf90ee6b88f2d609a723ccc3655b030b5af2bc04c880398be7bd` | `a79ee36a77d707308a8c9110b3ae926d0f0301aca166577ae3b7cb2ae56c44f7` | identical | 17, 90,059 | 17, 119,125 | 90.9 % **(waived)** |
| `channel-p256` | `closeByPayee` | changed | `d5233f37c8ff0ef8b0f11e9115ffc927e9587c7316354ac7d01c96e3a33f914a` | `83f76dddd5bf14428ec686ed0b7bf6f2b61bb4a63b12f6e041b70feaaef195e4` | identical | 17, 100,809 | 18, 126,928 | 48.4 % |
| `channel-p256` | `finalizeExit` | changed | `c3aee395b67f666b9d0b9563daf692303b923ed4ab882ede8f5d2d26d24a8419` | `4ad43947f2af924cb3e0195a19938de227a00ed8377ba483edc8537ff5013e4a` | identical | 15, 23,120 | 16, 45,932 | 70.1 % |
| `channel-p256` | `open` | changed | `d581fb564ee32de19cbf4616c144923dac1d0b76de83c72d41ee1f101b73e338` | `3e8792762f111ab6c98c143ca5b31a7a4c1eecf86649c20c0e0d21fd51e43256` | identical | 15, 20,473 | 16, 36,432 | 55.6 % |
| `channel-p256` | `startExit` | changed | `c8841e0fd99b4bfe2382a53609c0d3f8dce912c78ca9356a33e4a5d31dc26d90` | `aff350d7e32c60341d057a346744b2e03fe9f1181057dbae2eedb8c108171d21` | identical | 15, 18,850 | 16, 33,713 | 51.4 % |
| `channel-p256` | `topUp` | changed | `05ec2083d37a755d460276897da5989663c62c8c0db05b6cd6f86df9a04d017b` | `854234c13143f8a893e05f2b7af11c4af4ef295100e819a6df9544450e4f527a` | identical | 15, 20,131 | 16, 36,090 | 55.1 % |
| `channel-shielded-jubjub` | `claim` | changed | `3b9d21a5e204390d478855078fbfa120f1a19c29c23166bb0e69b8394e2d9047` | `d7d4376f11bd88758dec3b4b16646356dff1d8f9c4a78763fbe9fb3070303462` | identical | 16, 36,961 | 16, 49,978 | 76.3 % |
| `channel-shielded-jubjub` | `closeByPayee` | changed | `3f38852144fe184e4d262f544969c7b326360eda39d03ed2ecc0a984a04143bc` | `157731d815d0dd9481939f81b36e7f13c898fa6f0eb3601ee58717fd0b6f0ab9` | identical | 16, 40,796 | 16, 53,813 | 82.1 % |
| `channel-shielded-jubjub` | `finalizeExit` | changed | `974040ddafd99a8bf7cbf9f8d4697326080d568a2cc3bbac6f57d0549bffc757` | `9bb696dfca4d3c6b1884a196e40af995adfb5560265fd9bd65ae2996a745722a` | identical | 15, 27,785 | 16, 40,802 | 62.3 % |
| `channel-shielded-jubjub` | `open` | changed | `6f0cde93ad8bc153f7ff0440b3a33d11be663cab39857185ffcd1c2638841f13` | `845b984acb05d6074e9014bbd234ccaa55b5e69567ebec2bf79cc3fc05723547` | identical | 16, 46,256 | 17, 66,941 | 51.1 % |
| `channel-shielded-jubjub` | `startExit` | changed | `9b84c75fb1320a21c477e50eaba62e8ed2f3c69b3f1a5b97dc9239520ae670a2` | `d7a7327654c636693f2ead135e3b04551f93d4ae0cb0930bbc7a477f72ef5513` | identical | 15, 19,893 | 16, 32,910 | 50.2 % |
| `channel-shielded-jubjub` | `topUp` | changed | `6252a1fc41de225a5bc0eb88e705e83d39e30927eed266afd05ea9afe4408ae7` | `061b56475e3a74b93783392b0147f5722d6dcc1d6b32affbe97b8eee893ff0a5` | identical | 16, 44,702 | 16, 57,719 | 88.1 % **(waived)** |
| `test-token` | `mintTo` | unchanged | `8d8d346b0fb296ebc03cceaa683bf0269a30739731f318725636c36f722a0817` | `8d8d346b0fb296ebc03cceaa683bf0269a30739731f318725636c36f722a0817` | identical | 13, 4,003 | 13, 4,003 | 48.9 % |
| `shielded-test-token` | `mintTo` | unchanged | `cfde1ca9fc21ce3d1f0930f851c14761ebf28373aa4a0b1b30eee6a8640b80e2` | `cfde1ca9fc21ce3d1f0930f851c14761ebf28373aa4a0b1b30eee6a8640b80e2` | identical | 14, 9,744 | 14, 9,744 | 59.5 % |

## Rule 9 waivers

| Build | Circuit | k | Rows (cap) | Fill | Toolchain | Reason |
|---|---|---|---|---|---|---|
| `channel-jubjub` | `startExit` | 15 | 32,356 | 98.7 % | 0.36.1 | Circuit byte-identical to v0.2.0; zkir 3.2.0 lays it out in more rows (18,791 under 3.1.0-rc.1, 57 %) |
| `channel-p256` | `claim` | 17 | 119,125 | 90.9 % | 0.36.1 | Circuit byte-identical to v0.2.0; zkir 3.2.0 lays it out in more rows (90,059 under 3.1.0-rc.1, 69 %) |
| `channel-shielded-jubjub` | `topUp` | 16 | 57,719 | 88.1 % | 0.36.1 | Circuit byte-identical to v0.2.0; zkir 3.2.0 lays it out in more rows (44,702 under 3.1.0-rc.1, 68 %) |

The waivers are listed in `scripts/size-waivers.txt`, one line per circuit with its row cap and the toolchain it
was granted under. `npm run sizes` passes with them and fails if a waived circuit grows past its cap. A waiver
applies only under the toolchain it names, so every toolchain bump re-checks all three: on a new toolchain the
circuits are held to 85 % again until each waiver is renewed or dropped.

Reproduce: compile this repository's `contracts/` twice, once with toolchain 0.35.0 (each build's
`compact compile` line from `contracts/package.json`, with `+0.35.0 --feature-zkir-v3` in place of `+0.36.1` and its
own output directory) and once with `npm run compact` (0.36.1), then compare `keys/*.verifier` and `zkir/*` per build, and run
`zkir-v3 mock-compile` from each toolchain over the same `.bzkir` files (`COMPACT_TOOLCHAIN=0.35.0 npm run sizes`
prints the old layout for the new files).

