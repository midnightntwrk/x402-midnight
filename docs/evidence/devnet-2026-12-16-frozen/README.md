# Frozen deployments on the local devnet, 2026-12-16

The harnesses with `MN_DEPLOY_AUTHORITY=frozen` (`packages/chain/src/deploy.ts`). Every contract they deploy has an
empty maintenance committee at threshold 1, so no one, the deployer included, can change a circuit. Same devnet as
[the 2026-12-16 run](../devnet-2026-12-16/README.md): node 2.1.300, indexer 4.4.101, proof server 9.0.2. Nothing ran
on Preprod.

| Run | Exit | Seconds | Result |
|---|---|---|---|
| M3, 200 paid calls per mode, frozen (`logs/m3-frozen.log`) | 0 | 500 | 31 of 31 checks; 21 transactions. Both test tokens, the unshielded Jubjub build and the shielded build were all deployed frozen. The helper refuses to return unless the chain reports committee 0, threshold 1 |
| M2 lifecycle (a), Jubjub and P-256, frozen (`logs/m2-a-frozen.log`) | 0 | 386 | 12 of 12 checks. The payee gate's revision check reports `frozen`, with no warning |
| Authority read back through the indexer (`logs/authority-readback.txt`) | — | — | All four channel contracts (M3's unshielded `03f29ec6…` and shielded `c612961c…`; m2's Jubjub `00a85dfc…` and P-256 `4e5ee1e0…`): committee 0, threshold 1, counter 0, status `frozen` |

Maintenance on a frozen contract is refused by the node as `Malformed(KeyNotInCommittee)`. That is shown on this
devnet by item 7 of the 2026-12-16 run, and in process by `packages/chain/test/deploy.test.ts`.
