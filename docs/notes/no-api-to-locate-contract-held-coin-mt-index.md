> Imported from `mn-x402-channels` (`docs/upstream/no-api-to-locate-contract-held-coin-mt-index.md` at `d66ed00`), unchanged: an issue draft, not filed. Versions, paths and line numbers are as of its writing.

# DRAFT — not filed

Last verified: 2026-10-06T17:05Z (local devnet, indexer-standalone 4.4.0-rc.5; installed
`@midnightntwrk/ledger-v9` 1.0.0-rc.5).

Target repo: `midnightntwrk/midnight-docs` (main ask: document the recipe). Secondary asks:
`midnightntwrk/midnight-js` (a helper) and `midnightntwrk/midnight-indexer` (`mtIndex` on the
shielded contract events).

> **Reframed.** We first drafted this as "there is no API to find a contract-held coin's
> `mt_index`". There is one. We missed it because nothing connects it to this use case.
> This report is now a docs and discoverability issue, plus two small convenience requests.

---

## Document how a DApp finds the `mt_index` of a contract-held shielded coin (indexer `zswapLedgerEvents` + ledger `Event.deserialize`)

### Summary

To spend a shielded coin that a contract holds through witnesses (MIP-0012 stateless custody,
using `sendShielded` or `mergeCoinImmediate` on a witness-supplied `QualifiedShieldedCoinInfo`),
the DApp has to supply the coin's commitment-tree index, `mt_index`. The DApp knows the coin
(`nonce`, `color`, `value`), and therefore its commitment, and it knows the creating
transaction. We found no documentation of how to get from those to `mt_index`.

An exact API exists:

- The indexer exposes, per transaction, `zswapLedgerEvents { id raw maxId }` (on `Transaction`,
  `RegularTransaction` and `SystemTransaction`, and also as a subscription).
- ledger-v9 `Event.deserialize(raw).content` decodes each of those to
  `{ tag: 'zswapOutput', commitment, contract, mtIndex }` (`ledger-v9.d.ts:1411-1421`).
- The ledger emits one such event for every output it inserts, transient outputs included, with
  `contract` set for contract-owned outputs (mirror `ledger/src/semantics.rs:377-400`).

Without this recipe, DApps fall back to guessing. We tried every index in the transaction's
`[zswapStartIndex, zswapEndIndex)` window and retried on failure. A wrong guess either fails
at the proof server (400) or traps the WASM (see `midnight-js-wrong-mt-index-trap.md`).

### Versions

| Component | Version |
|---|---|
| `@midnightntwrk/ledger-v9` | 1.0.0-rc.5 |
| `@midnight-ntwrk/midnight-js-*` | 5.0.0-rc.2 |
| `@midnight-ntwrk/compact-runtime` | 0.20.0 |
| Indexer | indexer-standalone 4.4.0-rc.5 (local devnet), API v4. Also in the `midnight-indexer` mirror `indexer-api/graphql/schema-v4.graphql:939,1196,1252,1311` |
| Node.js | 22.22.0 (macOS, arm64) |

### Steps to reproduce (minimal) — the recipe

```ts
import { Event, ZswapOutput } from '@midnightntwrk/ledger-v9';

// 1. The coin's commitment as a contract-owned output. It does not depend on the segment.
//    midnight-js computes it the same way (midnight-js-contracts dist/index.js:2703).
const commitment = ZswapOutput.newContractOwned(coinInfo /* {type, nonce, value} */, 0, contractAddress).commitment;

// 2. The creating transaction's zswap ledger events. Here they are taken from the contract
//    event we already read; `transactions(offset: { hash })` works too.
const q = `{ contractEvents(filter: { contractAddress: "${contractAddress}" }, limit: 100, offset: 0) {
             id transaction { hash zswapLedgerEvents { id raw } } } }`;

// 3. Decode the events and match on commitment (and contract).
for (const ev of tx.zswapLedgerEvents) {
  const c = Event.deserialize(Buffer.from(ev.raw, 'hex')).content;
  if (c.tag === 'zswapOutput' && c.commitment === commitment && c.contract === contractAddress) {
    return { ...coinInfo, mt_index: c.mtIndex };   // a QualifiedShieldedCoinInfo, ready for the witness
  }
}
```

An equivalent fallback that we also verified: deserialize the creating transaction (`raw`).
Apply its guaranteed offer, then its fallible offers in segment order, to a blank
`ZswapChainState` with `tryApply`, which returns `Map<CoinCommitment, bigint>`. Add
`zswapStartIndex` to each value.

### Expected

The docs for shielded tokens held by contracts (the MIP-0012 / `QualifiedShieldedCoinInfo` /
`sendShielded` pages) say where `mt_index` comes from and show the recipe above. The
`ZswapLedgerEvent` page in the indexer API reference links to `Event.deserialize`.

### Actual

- The indexer reference documents `ZswapLedgerEvent` as an opaque `raw` blob
  (`midnight-docs/api-reference/midnight-indexer/types/objects/zswap-ledger-event.mdx`). In the
  docs mirror we found no page linking it to `Event` / `EventDetails`, or to finding a
  contract coin's `mt_index` (grep for `zswapLedgerEvents`, `mtIndex`, `EventDetails`). That
  search was not exhaustive.
- midnight-js has no helper for this. `PublicDataProvider` does not request
  `zswapLedgerEvents` (no match in `midnight-js-indexer-public-data-provider` 5.0.0-rc.2 `dist/`).
- The wallet SDK uses these events only for the wallet's own coins (`wallet-sdk-indexer-client`
  `ZswapEvents` subscription, `ZswapLocalState.replayRawEvents`).
- The shielded contract events (`ShieldedReceiveEvent`, `ShieldedMintEvent`) carry
  `commitment` but not `mtIndex`.

Evidence that the recipe works, on the local devnet (read-only; genesis tx id 4, the only
transaction with zswap outputs on the freshly reset devnet):

```
tx id 4 hash bd0e1a4a67a96c8c7d5b4ffd650963e634a820dd6fd374a862f54b895ae0d4a4 zswapStartIndex=0 zswapEndIndex=28 zswapLedgerEvents=28
first event: {"eventId":2,"tag":"zswapOutput","commitment":"0a0753b1270bc1c3d5ad2e7679bea6cdd8ca50d36694d9e82d5dd3696a91f5a9","contract":null,"mtIndex":"0","sourceTx":"bd0e1a4a…d4a4"}
zswapOutput events: 28, mtIndex 0..27, contiguous=true
cross-check vs tryApply(tx offers)+zswapStartIndex: 28/28 commitments agree on mt_index
```

Not demonstrated on chain: a **contract-owned** output. The devnet had been reset, and we did
not deploy for this report. That it works is inferred from the event type (`contract` field)
and from the emission code, which runs the same way for every output. We verified offline that
`ZswapOutput.newContractOwned(coin, 0, addr).commitment` is the key `ZswapChainState.tryApply`
reports for that coin. We did not query Stagenet's per-transaction `zswapLedgerEvents` field
in this session. The wallet SDK's `zswapLedgerEvents` subscription works there.

### Root cause

Verified in source. This is a gap in documentation and convenience, not a missing capability:

- `ledger-v9.d.ts:1379-1386`: `class Event { static deserialize(raw); readonly source; readonly content: EventDetails }`.
- `ledger-v9.d.ts:1411-1421`: `EventDetails` variant `{ tag: 'zswapOutput', commitment, contract, mtIndex }`.
- Mirror `ledger/src/events.rs:92-97` (`EventDetails::ZswapOutput { commitment, preimage_evidence, contract, mt_index }`)
  and `ledger/src/semantics.rs:377-400` (one event per output and transient output, with
  `contract: output.contract_address` and `mt_index` from the insertion map).
- Indexer schema (live introspection of the local indexer): `Transaction.zswapLedgerEvents`,
  `RegularTransaction.zswapLedgerEvents`, `SystemTransaction.zswapLedgerEvents`,
  `Subscription.zswapLedgerEvents(id)`.

Ruled out as lookup paths:

- ledger-v9 `ZswapChainState` has no lookup by commitment. Its members are `firstFree`,
  `tryApply`, `filter`, `postBlockUpdate` and (de)serialisation (`ledger-v9.d.ts:2899-2947`).
- Rust `MerkleTree::find_path_for_leaf` (mirror `transient-crypto/src/merkle_tree.rs:1054`) is a
  linear scan. It is not exposed for the zswap tree in the JS API. The `findPathForLeaf` in
  `ledger-v9.d.ts:985` is an `@internal` method on `StateBoundedMerkleTree` (contract ledger state), not on the zswap tree.

### Workaround in this repo

`packages/chain/src/shielded.ts`:

- `indexerShieldedAccess().txWindow` reads `[zswapStartIndex, zswapEndIndex)` for the
  creating transaction.
- `shieldedOpsFrom` → `spend` tries each index in that window (capped by
  `MN_MT_INDEX_MAX_CANDIDATES`) and retries on a proof-server 400 or a WASM trap.
- Trap handling is in `packages/chain/src/traps.ts`.

**Planned replacement:** add `zswapLedgerEvents { raw }` to the `txWindow` query, decode with
`Event.deserialize`, and match on the commitment. That gives the exact `mt_index` with no
candidate retry. The trap path can then be treated as a bug everywhere.

### Suggested fix

1. **Docs** (`midnight-docs`): on the shielded-token and contract-custody pages, add a short
   "Finding `mt_index` for a coin your contract holds" section with the recipe above. On the
   indexer `ZswapLedgerEvent` page, say that `raw` decodes with ledger `Event.deserialize`,
   and list the `zswapOutput` variant.
2. **midnight-js** (convenience): add a
   `PublicDataProvider.queryShieldedOutputIndex(txHash | contractAddress, commitment): Promise<bigint | null>`,
   or a `qualifyContractCoin(coinInfo, contractAddress, txHash)` helper in
   `midnight-js-contracts` that returns a `QualifiedShieldedCoinInfo`.
3. **Indexer** (convenience): add `mtIndex` to `ShieldedReceiveEvent` and `ShieldedMintEvent`,
   so a contract's own event stream carries the index of each coin it received or minted.
