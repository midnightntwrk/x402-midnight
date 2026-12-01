---
namespace-identifier: midnight-caip2
title: Midnight Namespace - Chains
author: Mahesh Sashital (Midnight Foundation)
discussions-to: TBD
status: Draft
type: Standard
created: 2026-10-14
requires: CAIP-2
---

# CAIP-2

*For context, see the [CAIP-2][] specification.*

## Rationale

In [CAIP-2][] a general blockchain identification scheme is defined.
This is the implementation of CAIP-2 for Midnight.
It is based on Midnight's own [MIP-0008][], *CAIP-2 Network Identifiers for Midnight*, and **follows MIP-0008 as amended in midnightntwrk/midnight-improvement-proposals#436 (merged 21 November 2026; MIP status: Draft)**.
MIP-0008 defers this namespace's registration with ChainAgnostic until it is Accepted, so this profile is not proposed before then.
Blockchains in the `midnight` namespace are identified by Midnight's network names, the `NetworkId` values its ledger, wallets and SDKs use for each network.
The same names appear in the Bech32m prefix of every Midnight address on networks other than mainnet (`mn_addr_preprod1…`).

## Syntax

The namespace `midnight` refers to the Midnight blockchain platform.

### Reference Definition

A reference follows the CAIP-2 grammar, `[-_a-zA-Z0-9]{1,32}`.
Its canonical form is the registry's spelling, all lowercase.
Implementations reject malformed identifiers, and accept unregistered names only in explicit development or local modes.

The registered references, with the genesis identifier of each network's current chain instance (MIP-0008's canonical registry, verified there on 2026-11-20):

| Network | Native `NetworkId` | Node `system_chain` | CAIP-2 identifier | Genesis identifier |
|---------|--------------------|---------------------|-------------------|--------------------|
| Mainnet | `mainnet` | `Midnight Mainnet` | `midnight:mainnet` | `0x1941ca8e2bb88146c14dea084d3be7eb6e96ca7135429c543848b628124f2854` |
| Preprod | `preprod` | `Midnight Preprod` | `midnight:preprod` | `0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b` |
| Preview | `preview` | `Midnight Preview` | `midnight:preview` | `0x3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796` |

The genesis identifier is the hash of block 0, as returned by `chain_getBlockHash(0)`: `0x` followed by 64 lowercase hex digits.
It is verification metadata, not part of the CAIP-2 identifier.

**Unregistered names.** These are valid CAIP-2 strings, but not registered references, and carry no uniqueness guarantee:

| Name | Use |
|---|---|
| `undeployed` | Local and emulated chains; every local chain uses it |
| `stagenet` | Midnight's staging network; it may be reset or redeployed without notice |
| `qanet`, `devnet` | Internal environments |
| `testnet` | A legacy label with no current public network. It MUST NOT be treated as an alias for `preprod` or `preview` |
| `govnet` | Reserved |

No name is silently aliased to another: distinct environments always have distinct identifiers.

**Resets and reuse.** MIP-0008's reset and reuse rules apply. In short: a registered name survives a reset of its network; a reset MUST produce a new genesis identifier, which is recorded in MIP-0008's registry, while the old one moves to its *Superseded instances* table with an end date; an in-place upgrade is not a reset; nothing carries across a reset; `mainnet` is never reset or reused; and a retired name is never reassigned.

Superseded instances: none recorded.

| CAIP-2 identifier | Genesis identifier | Current until |
|---|---|---|
| — | — | — |

**Preview's relaunch, a pre-MIP exception.** Preview relaunched as a new chain on 7 November 2026, before MIP-0008's reset rules, and kept its genesis identifier.
A client that must tell the two instances apart, for example one holding Preview state from before that date, also compares `chain_getBlockHash(29)` with `0xb05a5b4ce244dd42b827129f3f155dfb13090218b5810bdc69e59edc96e0dbef`, the first block after the relaunch (2026-11-07 00:34:47 UTC).

**Adding a reference.** A new public network, or the promotion of an unregistered name, is added by amending MIP-0008, and then this profile.

### Resolution Method

A client resolves `midnight:<name>` and checks the chain instance in two steps, as MIP-0008 specifies:

1. **Network name.** Read the network ID that the indexer or DApp connector reports, and check that `midnight:` + that ID equals the identifier. A client with node RPC access only MAY instead check that `system_chain` equals the registered chain name.
2. **Chain instance.** Read `chain_getBlockHash(0)` and check that it equals the registered genesis identifier. An all-zero hash means the read failed and never matches.

Wallets and any service that holds or moves value MUST perform both checks before the first value-bearing operation on a connection. Read-only tools MAY skip step 2.

#### Example Request

Preprod's public RPC is served by Blockfrost and needs a project id.

```bash
curl -s -H 'content-type: application/json' \
  -d '{"id":1,"jsonrpc":"2.0","method":"system_chain","params":[]}' \
  'https://rpc.midnight-preprod.blockfrost.io?project_id=<project_id>'
```

#### Example Response

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "Midnight Preprod"
}
```

`Midnight Preprod` resolves to `midnight:preprod`.

The instance check uses the same endpoint:

```bash
curl -s -H 'content-type: application/json' \
  -d '{"id":1,"jsonrpc":"2.0","method":"chain_getBlockHash","params":[0]}' \
  'https://rpc.midnight-preprod.blockfrost.io?project_id=<project_id>'
```

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b"
}
```

Both values are reported by the connected node.
Applications requiring authenticated network identification SHOULD use a trusted or self-hosted node.

### Backwards Compatibility

Not applicable.

## Test Cases

This is a list of manually composed examples:

```text
# Midnight mainnet
midnight:mainnet

# Midnight preprod (public pre-production test network)
midnight:preprod

# Midnight preview (public preview test network)
midnight:preview
```

## References

- [MIP-0008][] - CAIP-2 Network Identifiers for Midnight: the canonical registry, reset rules and instance check this profile follows
- [Midnight Docs][] - Network and SDK documentation, including public RPC endpoints
- [Midnight Node][] - Node implementation and its JSON-RPC interface
- [Midnight Wallet][] - Wallet SDK; the address-format package defines the Bech32m prefix with the `NetworkId` segment
- [Substrate RPC][] - The `system_chain` and `chain_getBlockHash` methods exposed by the node

[Midnight Docs]: https://docs.midnight.network/
[Midnight Node]: https://github.com/midnightntwrk/midnight-node
[Midnight Wallet]: https://github.com/midnightntwrk/midnight-wallet
[Substrate RPC]: https://polkadot.js.org/docs/substrate/rpc/
[CAIP-2]: https://chainagnostic.org/CAIPs/caip-2
[MIP-0008]: https://github.com/midnightntwrk/midnight-improvement-proposals/blob/main/mips/mip-0008-caip-2-network-identifiers.md

## Copyright

Copyright and related rights waived via [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
