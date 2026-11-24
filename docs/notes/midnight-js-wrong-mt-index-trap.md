> Imported from `mn-x402-channels` (`docs/upstream/midnight-js-wrong-mt-index-trap.md` at `d66ed00`), unchanged: an issue draft, not filed. Versions, paths and line numbers are as of its writing.

# DRAFT — not filed

Last verified: 2026-10-06T17:05Z. Reproduced offline against the installed
`@midnightntwrk/ledger-v9` 1.0.0-rc.5, with no network. Originally observed on the local devnet
through midnight-js 5.0.0-rc.2.

Target repo: `midnightntwrk/midnight-ledger` (the panic in `transient-crypto` and the missing
leaf check). Cross-reference from `midnightntwrk/midnight-js` (`midnight-js-contracts`, which
calls the trapping function and passes the trap through as an untyped error).

---

## `ZswapInput.newContractOwned` traps the WASM (`RuntimeError: unreachable`) for a wrong `mt_index` in a collapsed part of a contract's filtered commitment tree

### Summary

A contract that holds a shielded coin through witnesses (MIP-0012 stateless custody) spends
it with Compact stdlib `sendShielded` or `mergeCoinImmediate` on a `QualifiedShieldedCoinInfo`
whose `mt_index` the DApp supplies. If that `mt_index` is wrong, the outcome depends on where
the index falls in the contract-filtered `ZswapChainState`:

| Wrong `mt_index` falls on | Result |
|---|---|
| The other leaf of the coin's own leaf pair (the height-1 node is kept) | Input builds. The proof server rejects the proof with 400 later. |
| A leaf pair collapsed at **height 1** (both leaves belong to others) | **WASM panic**: `RuntimeError: unreachable`. This aborts the call, and in midnight-js surfaces as `Unexpected error executing scoped transaction '<unnamed>': RuntimeError: unreachable`. |
| A subtree collapsed at height ≥ 2, or past `firstFree` | Typed error: `Error: invalid index into sparse merkle tree: N -- write creating spend proof` |

All three are the same caller mistake, but only the third is reported as one. The trap is
not catchable as a typed error. It gives no hint that the index is the cause. A Rust
panic in WASM can also leave the module instance in an undefined state (inferred; we did not
observe follow-on failures). The 400 case gives no hint either.

### Versions

| Component | Version |
|---|---|
| `@midnightntwrk/ledger-v9` | 1.0.0-rc.5 |
| `@midnight-ntwrk/midnight-js-contracts` | 5.0.0-rc.2 |
| `@midnight-ntwrk/compact-runtime` | 0.20.0 |
| `@midnightntwrk/onchain-runtime-v4` | 4.0.0-rc.4 |
| `@midnight-ntwrk/compact-js` | 3.0.0-rc.3 |
| compactc | 0.35.0 |
| Proof server | `midnightntwrk/proof-server:9.0.0-rc.8` |
| Indexer / node (devnet) | indexer-standalone 4.4.0-rc.5, midnight-node 2.1.0-beta.1 |
| Node.js | 22.22.0 (macOS, arm64) |

Rust source citations below are from the `midnight-ledger` mirror @ `730dba08` (2026-03-30,
`ledger-wasm` 8.0.3). The installed ledger-v9 rc.5 is newer. Its WASM contains the same
strings (`transient-crypto/src/merkle_tree.rs`, `internal error: entered unreachable code`,
`invalid index into sparse merkle tree`, `-- write creating spend proof`). Its behaviour
matches the code paths below exactly, but we have not read the v9 Rust source.

### Steps to reproduce (minimal)

Offline. Only ledger-v9 is needed.

```js
import * as L from '@midnightntwrk/ledger-v9';
const tt = L.sampleRawTokenType(), addr = L.sampleContractAddress();
const N = 8, OWN = 3;
let offer, own;
for (let k = 0; k < N; k++) {
  const coin = L.createShieldedCoinInfo(tt, 100n + BigInt(k));
  const out = k === OWN ? L.ZswapOutput.newContractOwned(coin, 0, addr)
                        : L.ZswapOutput.new(coin, 0, L.sampleCoinPublicKey(), L.sampleEncryptionPublicKey());
  if (k === OWN) own = { coin, commitment: out.commitment };
  const o = L.ZswapOffer.fromOutput(out, tt, coin.value);
  offer = offer ? offer.merge(o) : o;
}
const [state, idx] = new L.ZswapChainState().tryApply(offer);
const filtered = state.filter(addr).postBlockUpdate(new Date(), 3600n);   // what the indexer serves as contractZswapState
for (let i = 0n; i < BigInt(N + 3); i++) {
  try { L.ZswapInput.newContractOwned({ ...own.coin, mt_index: i }, 0, addr, filtered); console.log(i, 'built'); }
  catch (e) { console.log(i, `${e.constructor.name}: ${e.message}`); }
}
```

### Expected

`newContractOwned` checks that the leaf at `mt_index` is this coin's commitment. On a
mismatch, or when the index cannot be resolved in the tree it was given, it throws a typed
error such as `coin commitment at mt_index 2 does not match (expected 0x…)`.

### Actual (exact error text)

Script output (`idx` placed the contract coin at index 1):

```
ledger-v9 1.0.0-rc.5; 8 outputs, firstFree=8; contract coin at mt_index 1
full state:
  mt_index 0..7: built
  mt_index 8: Error: invalid index into sparse merkle tree: 8 -- write creating spend proof
filtered state:
  mt_index 0: built                      <- wrong, but the sibling of the real leaf: fails later at the proof server
  mt_index 1: built                      <- correct
  mt_index 2: RuntimeError: unreachable
  mt_index 3: RuntimeError: unreachable
  mt_index 4: Error: invalid index into sparse merkle tree: 4 -- write creating spend proof
  ...
  mt_index 10: Error: invalid index into sparse merkle tree: 10 -- write creating spend proof
```

With 6 outputs and the contract coin at index 0, indices 2–5 trap and indices 6 and above
return the typed error.

JS stack of the trap (the WASM has no name section):

```
RuntimeError: unreachable
    at wasm://wasm/027d7a16:wasm-function[4528]:0x3d2f27
    ... 4 more wasm frames
    at ZswapInput.newContractOwned (node_modules/@midnightntwrk/ledger-v9/midnight_ledger_wasm_v9_bg.js:6999:26)
```

On the devnet through midnight-js (`bench/out/m2s-local-*/events.jsonl`, 2026-10-06):

```
topUp: Unexpected error executing scoped transaction '<unnamed>': RuntimeError: unreachable
finalizeExit: Unexpected error executing scoped transaction '<unnamed>': RuntimeError: unreachable
```

The sibling case on the devnet (`bench/out/run-shielded-local.log`: window `[36, 38)`, correct
index 37, tried 36 first):

```
Unexpected error submitting scoped transaction '<unnamed>': Error: 'prove' returned an error: Error: Failed Proof Server response: url="http://localhost:6300/prove", code="400", status="Bad Request"
```

### Root cause

**Where it traps.** Verified by the offline repro. The attribution to a specific Rust line is
inferred from the mirror source, and the pattern matches exactly.

`transient-crypto/src/merkle_tree.rs`, `MerkleTree::path_for_index_internal` (mirror lines
1145-1189). The descent loop turns a `Collapsed` or `Stub` node into
`Err(InvalidIndex)` only while `at.height() > 1` (lines 1162-1163). Once it reaches height 1,
the final match is:

```rust
let path_elem = match (siblings, i, at) {
    (_, _, Stub { .. }) => return Err(InvalidIndex(index)),
    (false, _, at) => at.root(),
    (true, 0, Node { right, .. }) => right.root(),
    (true, 1, Node { left, .. }) => left.root(),
    _ => unreachable!(),          // line 1185: (true, _, Collapsed { .. }) lands here
};
```

A height-1 `Collapsed` node is a leaf pair that `ZswapChainState::filter(contract)` folded away
because neither leaf belongs to the contract. It hits `unreachable!()`. wasm32 builds abort
on panic, and the JS side sees `RuntimeError: unreachable`. A collapsed subtree of height ≥ 2
is caught by the loop and returns `InvalidIndex`, which explains the typed error for
indices 4-7 above.

**Why the sibling index "succeeds".** Verified in mirror source. `path_for_leaf` (lines
1113-1143) never compares the caller's `leaf` with the hash stored at `index`. It returns the
sibling hashes for that position, with the caller's leaf attached. Built against the wrong
position, the path hashes to a root that does not match, so the spend proof cannot be satisfied.
The proof server returns 400 (observed). That the circuit's root check is the cause is inferred.

**Call path.** Verified in installed `midnight-ledger` mirror source and `midnight-js-contracts` 5.0.0-rc.2 `dist/index.js`:

```
submitCallTx                                   midnight-js-contracts dist/index.js:3888
 └ scoped → runScope                                                       :3228 → :3151
    └ fn(innerTxCtx)  (errors wrapped "Unexpected error executing scoped transaction")  :3165
       └ createUnprovenCallTx → createUnprovenCallTxFromInitialStates      :3807 → :3621
          └ createUnprovenLedgerCallTx                                      :3531 (called :3698)
             └ zswapCallsToSegmentedOffer                                   :2645 (called :3581)
                └ ZswapInput.newContractOwned(qualifiedCoinInfo, 0, address, rehashedChainState)  :2739
                   └ ledger-v9 midnight_ledger_wasm_v9_bg.js:6999 → wasm zswapinput_newContractOwned
                      └ ledger-wasm/src/zswap_wasm.rs:407-417 → zswap::Input::new_contract_owned
                         └ zswap/src/construct.rs:197  tree.path_for_leaf(coin.mt_index, ((), hash)).map_err(InvalidIndex)?
                            └ transient-crypto/src/merkle_tree.rs:1185  unreachable!()
```

The tree is the contract-filtered state. midnight-js reads `block.contractZswapState(address)`
from the indexer (`midnight-js-indexer-public-data-provider` `dist/index.js:2119-2139`). In the
indexer mirror this is built as `ledger_state.zswap.filter(&[address])`
(`indexer-common/src/domain/ledger/ledger_state.rs:420`). midnight-js then rehashes it
(`chainState.postBlockUpdate(...)`, `dist/index.js:2736`). The coin's commitment is already
computed one step earlier: `zswap/src/construct.rs:194`. midnight-js does the same at
`dist/index.js:2703`.

midnight-js keeps the original error as `cause` (`new Error(..., { cause: err })`, `:3165`),
but its message is only `RuntimeError: unreachable`.

### Workaround in this repo

`packages/chain/src/shielded.ts`, `shieldedOpsFrom` → `spend`. This is a capped candidate search
over the creating transaction's `[zswapStartIndex, zswapEndIndex)` window. A trap or a
prove/400 error moves on to the next candidate. Any other error is final.
`packages/chain/src/traps.ts` classifies `RuntimeError: unreachable` and logs every trap
(`reportTrap`). It retries only inside the candidate search. Anywhere else a trap is thrown as
`WasmTrapError`. The cap is `MN_MT_INDEX_MAX_CANDIDATES`, default 16.

The candidate search itself exists only because there is no obvious API for the index. See
`no-api-to-locate-contract-held-coin-mt-index.md`: the index can be read exactly from
`zswapLedgerEvents`, which removes the need to guess.

### Suggested fix

1. `transient-crypto` `path_for_index_internal`: replace `_ => unreachable!()` with
   `(_, _, Collapsed { .. }) => return Err(InvalidIndex(index))`. Keep `unreachable!()` only for
   truly impossible shapes, or return an error for those too.
2. `MerkleTree::path_for_leaf`, or `zswap::Input::new_from_secret_key`: when the leaf at `index`
   is present (`self.index(index)`), compare its hash with `leaf_hash(&leaf)` and return a
   typed error on mismatch (for example
   `OfferCreationFailed::LeafMismatch { index, expected: Commitment }`). This turns the
   "sibling builds, prover says 400" case into an immediate, explicit error. It costs one
   hash comparison.
3. midnight-js (optional): in `zswapCallsToSegmentedOffer`, catch errors from
   `ZswapInput.newContractOwned` and rethrow them with the circuit id, contract address,
   commitment and `mt_index`, so DApp authors can see which input failed.
