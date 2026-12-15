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
 * MIP-0008 instance check (spec v0.4 "Network Identifiers"): the node's chain name and genesis identifier against the
 * registry, through a stub node RPC; and which network ids a wallet may open on (registered ones checked, unregistered
 * ones in the local mode only).
 */
import { describe, it, expect, afterEach } from 'vitest';
import { WebSocketServer } from 'ws';
import type { AddressInfo } from 'node:net';
import { checkChainInstance, requireChainInstance, MIP0008_REGISTRY } from '../src/instance.js';

let servers: WebSocketServer[] = [];
afterEach(() => { for (const s of servers) s.close(); servers = []; });

/** A node RPC that answers system_chain and chain_getBlockHash(0) with the given values. */
async function node(chain: string, genesis: string): Promise<string> {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  servers.push(wss);
  await new Promise((r) => wss.once('listening', r));
  wss.on('connection', (ws) => ws.on('message', (d) => {
    const m = JSON.parse(String(d));
    const result = m.method === 'system_chain' ? chain : m.method === 'chain_getBlockHash' && m.params?.[0] === 0 ? genesis : null;
    ws.send(JSON.stringify(result === null ? { jsonrpc: '2.0', id: m.id, error: { message: 'unexpected call' } } : { jsonrpc: '2.0', id: m.id, result }));
  }));
  return `ws://127.0.0.1:${(wss.address() as AddressInfo).port}`;
}

const PREPROD = MIP0008_REGISTRY.preprod;

describe('MIP-0008 instance check', () => {
  it('passes for the registered chain name and genesis', async () => {
    expect(await checkChainInstance('preprod', await node(PREPROD.chain, PREPROD.genesis))).toEqual({ chain: PREPROD.chain, genesis: PREPROD.genesis, registered: true });
  });

  it('refuses another network, a reset or forked instance, and an unreadable genesis', async () => {
    await expect(checkChainInstance('preprod', await node('Midnight Preview', MIP0008_REGISTRY.preview.genesis))).rejects.toThrow(/wrong network/);
    await expect(checkChainInstance('preprod', await node(PREPROD.chain, '0x' + 'ab'.repeat(32)))).rejects.toThrow(/wrong chain instance/);
    await expect(checkChainInstance('preprod', await node(PREPROD.chain, '0x' + '0'.repeat(64)))).rejects.toThrow(/genesis read failed/);
    await expect(checkChainInstance('mainnet', await node(PREPROD.chain, PREPROD.genesis))).rejects.toThrow(/wrong network/);
  });

  it('an unregistered name is reported unregistered, and a wallet opens on it only in the local mode', async () => {
    const url = await node('Development', '0x' + '12'.repeat(32));
    expect((await checkChainInstance('undeployed', url)).registered).toBe(false);
    expect((await requireChainInstance({ name: 'local', networkId: 'undeployed', nodeRpc: url })).registered).toBe(false);
    await expect(requireChainInstance({ name: 'preprod', networkId: 'undeployed', nodeRpc: url })).rejects.toThrow(/not a registered MIP-0008 network/);
    await expect(requireChainInstance({ name: 'preprod', networkId: 'testnet', nodeRpc: url })).rejects.toThrow(/not a registered/);
    // A registered id is checked in every mode: the local mode cannot borrow Preprod's name.
    await expect(requireChainInstance({ name: 'local', networkId: 'preprod', nodeRpc: url })).rejects.toThrow(/wrong network/);
  });
});
