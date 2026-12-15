// This file is part of x402-midnight.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * Network configuration. Everything that differs between the local devnet and Preprod lives here.
 *
 *   proofServers.contract    proves contract circuits (ZKIR 3.1).
 *   proofServers.walletDust  proves the wallet's own DUST-spend proofs.
 *
 * On the release set (proof server 9.0.2, node 2.1.101) one proof server serves both, so the two
 * entries are the same URL by default. They stay separate so that a deployment can split them.
 *
 * The local devnet is this repository's own compose project (devnet/compose.yml) on its own ports:
 * node 19944, indexer 18088, proof server 16300.
 *
 * Preprod's RPC and indexer are served by Blockfrost: the endpoints are midnight-js's own
 * `networks.preprod(projectId)`, with the project id from MN_BLOCKFROST_PROJECT_ID. The URLs then
 * carry the id, so they are never logged. Nothing here talks to Mainnet.
 *
 * Every field can be overridden from the environment (MN_* names below).
 */
import { networks } from '@midnightntwrk/midnight-js-utils';

export type NetworkName = 'local' | 'preprod';
export type WalletBackend = 'facade';

export interface NetworkConfig {
  readonly name: NetworkName;
  readonly networkId: string;
  readonly indexerHttp: string;
  readonly indexerWs: string;
  readonly nodeRpc: string;
  readonly proofServers: { readonly contract: string; readonly walletDust: string };
  readonly wallet: WalletBackend;
}

const LOCAL_PROOF_SERVER = 'http://localhost:16300';

const DEFAULTS: Record<NetworkName, () => NetworkConfig> = {
  local: () => ({
    name: 'local',
    networkId: 'undeployed',
    indexerHttp: 'http://localhost:18088/api/v4/graphql',
    indexerWs: 'ws://localhost:18088/api/v4/graphql/ws',
    nodeRpc: 'ws://localhost:19944',
    proofServers: { contract: LOCAL_PROOF_SERVER, walletDust: LOCAL_PROOF_SERVER },
    wallet: 'facade',
  }),
  preprod: () => {
    const id = process.env.MN_BLOCKFROST_PROJECT_ID;
    if (!id) throw new Error('MN_BLOCKFROST_PROJECT_ID is not set: Preprod is served by Blockfrost and needs a project id');
    const n = networks.preprod(id);
    return {
      name: 'preprod',
      networkId: n.networkId,
      indexerHttp: n.indexer.queryURL,
      indexerWs: n.indexer.subscriptionURL,
      nodeRpc: n.nodeWsURL,
      proofServers: { contract: LOCAL_PROOF_SERVER, walletDust: LOCAL_PROOF_SERVER },
      wallet: 'facade',
    };
  },
};

export function networkConfig(name: NetworkName = (process.env.MN_NETWORK ?? 'local') as NetworkName): NetworkConfig {
  const make = DEFAULTS[name];
  if (!make) throw new Error(`unknown network ${name}; expected one of ${Object.keys(DEFAULTS).join(', ')}`);
  const d = make();
  const e = process.env;
  return {
    name,
    networkId: e.MN_NETWORK_ID ?? d.networkId,
    indexerHttp: e.MN_INDEXER_HTTP ?? d.indexerHttp,
    indexerWs: e.MN_INDEXER_WS ?? d.indexerWs,
    nodeRpc: e.MN_NODE_RPC ?? d.nodeRpc,
    proofServers: {
      contract: e.MN_PROOF_SERVER ?? d.proofServers.contract,
      walletDust: e.MN_WALLET_PROOF_SERVER ?? e.MN_PROOF_SERVER ?? d.proofServers.walletDust,
    },
    wallet: 'facade',
  };
}

/** Transaction lifetime, in seconds, that the providers' MidnightConfig gives every transaction they build. */
export const TTL_SECONDS = Number(process.env.MN_TTL_SECONDS ?? 3600);
