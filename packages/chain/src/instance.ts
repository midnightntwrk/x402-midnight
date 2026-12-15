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
 * MIP-0008 chain-instance check: the node's chain name and genesis identifier must equal the registry's entry for the
 * network id. Registered names only; unregistered ones (`undeployed`, …) have no entry and are development use.
 */
import { WebSocket } from 'ws';

/** MIP-0008's canonical registry (verified there 2026-11-20). */
export const MIP0008_REGISTRY: Readonly<Record<string, { chain: string; genesis: string }>> = {
  mainnet: { chain: 'Midnight Mainnet', genesis: '0x1941ca8e2bb88146c14dea084d3be7eb6e96ca7135429c543848b628124f2854' },
  preprod: { chain: 'Midnight Preprod', genesis: '0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b' },
  preview: { chain: 'Midnight Preview', genesis: '0x3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796' },
};

function rpc(url: string, calls: Array<[string, unknown[]]>, timeoutMs = 20_000): Promise<unknown[]> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const out: unknown[] = new Array(calls.length);
    let left = calls.length;
    const timer = setTimeout(() => { ws.terminate(); reject(new Error('node RPC timed out')); }, timeoutMs);
    ws.on('error', (e) => { clearTimeout(timer); reject(e); });
    ws.on('open', () => calls.forEach(([method, params], id) => ws.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }))));
    ws.on('message', (data) => {
      const m = JSON.parse(String(data));
      if (m.error) { clearTimeout(timer); ws.close(); reject(new Error(`${calls[m.id]?.[0]}: ${m.error.message ?? JSON.stringify(m.error)}`)); return; }
      out[m.id] = m.result;
      if (--left === 0) { clearTimeout(timer); ws.close(); resolve(out); }
    });
  });
}

/** Throws unless the node at `nodeRpc` is the registered instance of `networkId`. Returns what it read. */
export async function checkChainInstance(networkId: string, nodeRpc: string): Promise<{ chain: string; genesis: string; registered: boolean }> {
  const [chain, genesis] = (await rpc(nodeRpc, [['system_chain', []], ['chain_getBlockHash', [0]]])) as [string, string];
  const entry = MIP0008_REGISTRY[networkId];
  if (!entry) return { chain, genesis, registered: false };
  if (chain !== entry.chain) throw new Error(`wrong network: node reports "${chain}", expected "${entry.chain}" for midnight:${networkId}`);
  if (!/^0x[0-9a-f]{64}$/.test(genesis) || /^0x0{64}$/.test(genesis)) throw new Error(`genesis read failed: ${genesis}`);
  if (genesis !== entry.genesis) throw new Error(`wrong chain instance: genesis ${genesis}, registry has ${entry.genesis} for midnight:${networkId} (reset, fork or private deployment)`);
  return { chain, genesis, registered: true };
}

/**
 * The instance check every party runs before its first open, payment or settlement on a connection (spec "Network
 * Identifiers", instance check): a registered network id must pass `checkChainInstance`; an unregistered one
 * (`undeployed`, `stagenet`, …) is accepted only in the explicit local mode, never under another network's name.
 */
export async function requireChainInstance(config: { name: string; networkId: string; nodeRpc: string }, check = checkChainInstance) {
  if (MIP0008_REGISTRY[config.networkId]) return check(config.networkId, config.nodeRpc);
  if (config.name !== 'local') throw new Error(`midnight:${config.networkId} is not a registered MIP-0008 network; unregistered names are for the local mode only`);
  return check(config.networkId, config.nodeRpc);
}
