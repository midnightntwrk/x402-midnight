---
namespace-identifier: midnight-caip2
title: Midnight Namespace - Chains
author: TBD (as in README.md)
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
Blockchains in the `midnight` namespace are identified by Midnight's `NetworkId` values, the names its ledger, wallets and SDKs use for each network.
The same names appear in the Bech32m prefix of every Midnight address on networks other than mainnet (`mn_addr_preprod1…`).

## Syntax

The namespace `midnight` refers to the Midnight blockchain platform.

### Reference Definition

The initial references are:

| Network | Native `NetworkId` | Node `system_chain` | CAIP-2 identifier |
|---------|--------------------|---------------------|-------------------|
| Mainnet | `mainnet` | `Midnight Mainnet` | `midnight:mainnet` |
| Preprod | `preprod` | `Midnight Preprod` | `midnight:preprod` |
| Preview | `preview` | `Midnight Preview` | `midnight:preview` |

A reference matches `[-a-z0-9]{3,32}`, the CAIP-2 reference syntax restricted to Midnight's lowercase `NetworkId` form.

**Which references are conformant.**

- Only the references listed in this profile are conformant.
- `undeployed`, Midnight's `NetworkId` for local development chains, is not included because it does not identify a globally unique network.
- `stagenet`, Midnight's staging network, is not included either: it is a pre-release test network whose long-term status is not settled.
  Like `undeployed`, it may be written `midnight:stagenet` in testing, but it is not a registered reference.
- A future public network can be added with a distinct reference and genesis block.
- Future references are registered through updates to this CASA profile, supported by the network's genesis block hash and an announcement by Midnight's maintainers.

The registered genesis hashes, as reported by each network's public node (`chain_getBlockHash(0)`) on 2026-10-14, are:

| Network | Genesis block hash |
|---------|--------------------|
| Mainnet | `1941ca8e2bb88146c14dea084d3be7eb6e96ca7135429c543848b628124f2854` |
| Preprod | `df831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b` |
| Preview | `3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796` |

> **To confirm with Midnight's maintainers before submission:**
>
> - that these genesis hashes are final, and in particular that no public test network is planned to be reset under the same name.

### Resolution Method

To resolve a blockchain reference for the Midnight namespace, call the node's `system_chain` JSON-RPC method and map the returned chain name to the reference table above.
Applications that need to confirm which chain they are connected to SHOULD also call `chain_getBlockHash` with the block number `0` and compare the result with the registered genesis hash.

#### Example Request

```bash
curl -s -H 'content-type: application/json' \
  -d '{"id":1,"jsonrpc":"2.0","method":"system_chain","params":[]}' \
  https://rpc.preprod.midnight.network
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

A genesis check uses the same endpoint:

```bash
curl -s -H 'content-type: application/json' \
  -d '{"id":1,"jsonrpc":"2.0","method":"chain_getBlockHash","params":[0]}' \
  https://rpc.preprod.midnight.network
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

- [Midnight Docs][] - Network and SDK documentation, including public RPC endpoints
- [Midnight Node][] - Node implementation and its JSON-RPC interface
- [Midnight Wallet][] - Wallet SDK; the address-format package defines the Bech32m prefix with the `NetworkId` segment
- [Substrate RPC][] - The `system_chain` and `chain_getBlockHash` methods exposed by the node

[Midnight Docs]: https://docs.midnight.network/
[Midnight Node]: https://github.com/midnightntwrk/midnight-node
[Midnight Wallet]: https://github.com/midnightntwrk/midnight-wallet
[Substrate RPC]: https://polkadot.js.org/docs/substrate/rpc/
[CAIP-2]: https://chainagnostic.org/CAIPs/caip-2

## Copyright

Copyright and related rights waived via [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
