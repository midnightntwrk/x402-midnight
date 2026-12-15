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
 * Corrective-402 recovery by client-side resend (spec "Corrective 402"): the resource server never reads the signer's
 * log. When its count is below the signer's, the client's signer returns the vouchers it already signed after the
 * server's count and the client resends them, in order, with their original receipts; the server records each as paid,
 * not served. No rollback, no new signature for them.
 *
 *   - a resource server that lost its receipt store restarts from the last on-chain anchor and recovers (per-agent and
 *     shared channels);
 *   - exports with paid-not-served entries verify against the anchors, and the audit viewer counts them per agent.
 */
import { describe, it, expect } from 'vitest';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { SimChain } from '@mn-x402/chain';
import { PayerClient, verifyReceipt, bodyHash, NETWORK_IDS } from '@mn-x402/sdk';
import { PayeeGate, policySignerServer, listen, auditUnshielded, type ExportRecord } from '../src/index.js';
import { makeWorld, hex, tmp, PRICE } from './world.js';
import { sharedWorld } from './shared-world.js';

const ok = (_q: http.IncomingMessage, r: http.ServerResponse) => { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"ok":true}'); };
const serve = (g: PayeeGate) => listen(http.createServer(g.middleware(ok)));

describe.each(['jubjub', 'p256'] as const)('resend after a resource server lost its state (per-agent channel, %s)', (build) => {
  it('restarts from the on-chain anchor; the client resends the vouchers signed after it; the export verifies from the anchor', async () => {
    const w = await makeWorld(build);
    const signerUrl = await listen(policySignerServer(w.signer));
    w.signer.setChannelFacts(w.chain.contractAddress, w.channelId, { payer: '00'.repeat(32), salt: 1n });
    const payer = new PayerClient({ agentId: 'agent-1', signerUrl, network: NETWORK_IDS.local, channels: { [w.chain.contractAddress]: { channelId: w.channelId, build } } });
    let url = await serve(w.gate);
    for (let i = 0; i < 2; i++) expect((await payer.fetch(`${url}/a/${i}`)).status).toBe(200);
    // The first two settle on chain: the anchor is at 2·PRICE.
    await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (v) => v?.claimed === 2n * PRICE, 5_000);
    const anchorHead = w.state.channel(w.channelId)!.receiptHead;
    for (let i = 2; i < 5; i++) expect((await payer.fetch(`${url}/a/${i}`)).status).toBe(200);

    // The resource server loses its receipt store: a new gate on an empty directory starts from the anchor.
    const lost = new PayeeGate({ ...w.gate.cfg, dataDir: tmp('lost-payee') }, w.state, w.chain.registry());
    await lost.register(w.channelId);
    url = await serve(lost);
    const r = await payer.fetch(`${url}/a/5`);
    expect(r.status).toBe(200);
    expect(payer.correctives).toBe(1);
    expect(payer.resent).toBe(3);
    expect(lost.resentLinks).toBe(3);
    const recs = lost.exportReceipts();
    expect(recs.map((x) => [x.cumulative, x.served ?? true, x.refusal ?? ''])).toEqual([
      [3n * PRICE, false, 'resent'], [4n * PRICE, false, 'resent'], [5n * PRICE, false, 'resent'], [6n * PRICE, true, ''],
    ]);
    // Nothing was signed twice: the signer's log has exactly one voucher per cumulative.
    expect(w.signer.exportLog().map((x) => x.cumulative)).toEqual([1n, 2n, 3n, 4n, 5n, 6n].map((k) => k * PRICE));
    // Settle, and verify the new export from the anchor it started at to the new anchor.
    await w.facilitator.settle(lost.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (v) => v?.claimed === 6n * PRICE, 5_000);
    const chk = verifyReceipt(recs, { startHead: anchorHead, startCumulative: 2n * PRICE, anchoredHead: w.state.channel(w.channelId)!.receiptHead });
    expect(chk).toEqual({ ok: true });
  });

  it('a gap above MAX_RESEND: the client resends in rounds of 16, with this request\'s voucher each time; nothing is signed twice', async () => {
    const w = await makeWorld(build);
    const signerUrl = await listen(policySignerServer(w.signer));
    w.signer.setChannelFacts(w.chain.contractAddress, w.channelId, { payer: '00'.repeat(32), salt: 1n });
    const payer = new PayerClient({ agentId: 'agent-1', signerUrl, network: NETWORK_IDS.local, channels: { [w.chain.contractAddress]: { channelId: w.channelId, build } } });
    let url = await serve(w.gate);
    for (let i = 0; i < 20; i++) expect((await payer.fetch(`${url}/g/${i}`)).status).toBe(200);
    // Nothing settled: the lost server starts from the channel's genesis and is 20 vouchers behind.
    const lost = new PayeeGate({ ...w.gate.cfg, dataDir: tmp('lost-gap') }, w.state, w.chain.registry());
    await lost.register(w.channelId);
    url = await serve(lost);
    expect((await payer.fetch(`${url}/g/20`)).status).toBe(200);
    expect(payer.correctives).toBe(2);
    expect(payer.resent).toBe(20);
    const recs = lost.exportReceipts();
    expect(recs.filter((x) => x.refusal === 'resent')).toHaveLength(20);
    expect(recs.at(-1)).toMatchObject({ cumulative: 21n * PRICE });
    expect(recs.at(-1)!.served).toBeUndefined();
    expect(w.signer.exportLog()).toHaveLength(21);
    expect(verifyReceipt(recs, { startHead: 0n, startCumulative: 0n, anchoredHead: recs.at(-1)!.receiptHead })).toEqual({ ok: true });
  });

  it('a server state not on the signer\'s chain is refused, not resent', async () => {
    const w = await makeWorld(build);
    const signerUrl = await listen(policySignerServer(w.signer));
    const payer = new PayerClient({ agentId: 'agent-1', signerUrl, network: NETWORK_IDS.local, channels: { [w.chain.contractAddress]: { channelId: w.channelId, build } } });
    const url = await serve(w.gate);
    expect((await payer.fetch(`${url}/b/0`)).status).toBe(200);
    const r = await w.signer.corrective({
      agentId: 'agent-1', contractAddress: w.chain.contractAddress, payee: hex(new Uint8Array(32).fill(0xaa)),
      channelState: { channelId: '0x' + w.channelId.toString(16).padStart(64, '0'), balance: '0', totalClaimed: '0', withdrawRequestedAt: 0, chargedCumulativeAmount: '0', receiptHead: '0x' + '0'.repeat(63) + '7' },
    });
    expect(r).toMatchObject({ action: 'refused' });
  });
});

describe.each(['unshielded', 'shielded'] as const)('resend on a shared channel (%s)', (custody) => {
  it('a lost resource server recovers: the resent links keep their agents (v2 facts recomputed), and the audit counts them as paid, not served', async () => {
    const w = await sharedWorld({ custody, build: 'jubjub', agents: 2 });
    const v = w.vendors[0];
    const pay = (i: number, url = v.url) => w.payer(w.agents[i]).fetch(`${url}/data/${i}-${Math.random().toString(16).slice(2)}`);
    for (let i = 0; i < 4; i++) expect((await pay(i % 2)).status).toBe(200);
    const id = w.funder.all()[0].channelId;

    const lost = new PayeeGate({ ...v.gate.cfg, dataDir: tmp('lost-shared') }, v.state, (v.gate as any).registry);
    await lost.register(id, { attribution: 'v2' });
    const url = await listen(http.createServer(lost.middleware(ok)));
    expect((await pay(0, url)).status).toBe(200);
    const recs = lost.exportReceipts();
    expect(recs.filter((r) => r.refusal === 'resent').map((r) => r.agentId)).toEqual([w.agents[0], w.agents[1], w.agents[0], w.agents[1]]);
    expect(recs.at(-1)).toMatchObject({ agentId: w.agents[0] });
    expect(recs.at(-1)!.served).toBeUndefined();

    if (custody === 'unshielded') {
      await v.facilitator.settle(lost.latestVoucher(id)!);
      await v.state.waitFor(id, (x) => x?.claimed === 5n * PRICE, 5_000);
      const rep = await auditUnshielded({
        contractAddress: w.contractAddress, build: w.build, history: w.funderState.history(), registry: (w.chain as SimChain).registry(),
        exports: { signer: w.signer.exportLog() as ExportRecord[], payee: recs as ExportRecord[] },
      });
      expect(rep.discrepancies).toEqual([]);
      const ch = rep.channels.find((c) => c.channelId === id)!;
      expect(ch.exports.payee).toMatchObject({ records: 5, verifiedUpToAnchor: 5, paidNotServed: 4, attributed: 5 });
      const a0 = ch.agents!.find((a) => a.agentId === w.agents[0])!;
      expect(a0).toMatchObject({ payments: 1, paidNotServed: 2, paidNotServedAmount: 2n * PRICE });
    }
  });
  it('vouchers the signer issued after this request\'s own (another agent\'s) are not resent by this client, and nothing is signed twice', async () => {
    const w = await sharedWorld({ custody, build: 'jubjub', agents: 2 });
    const v = w.vendors[0];
    const signFor = (agent: string, path: string) => w.signer.sign({ agentId: agent, contractAddress: w.contractAddress, payee: v.payee, charge: PRICE.toString(), request: { method: 'GET', path, bodyHash: bodyHash(''), nonce: randomBytes(16).toString('hex') } });
    expect((await w.payer(w.agents[0]).fetch(`${v.url}/data/first`)).status).toBe(200);
    await signFor(w.agents[1], '/lost'); // agent 1 signs and never sends
    // Agent 0's request waits for the lost voucher, gets the corrective 402; meanwhile agent 1 signs another one.
    const hooked: typeof fetch = async (input, init) => {
      if (String(input).endsWith('/corrective')) await signFor(w.agents[1], '/later');
      return fetch(input, init);
    };
    const p0 = new PayerClient({ agentId: w.agents[0], signerUrl: (w.payer(w.agents[0]) as any).o.signerUrl, network: NETWORK_IDS.local, channels: { [w.contractAddress]: { build: 'jubjub' } }, requestHashVersion: 2, fetch: hooked });
    expect((await p0.fetch(`${v.url}/data/second`)).status).toBe(200);
    expect(p0.resent).toBe(1);
    const recs = v.gate.exportReceipts();
    expect(recs.map((r) => [r.agentId, r.request?.path, r.refusal ?? ''])).toEqual([
      [w.agents[0], '/data/first', ''], [w.agents[1], '/lost', 'resent'], [w.agents[0], '/data/second', ''],
    ]);
    // Four vouchers signed in all: agent 0's second request has exactly one.
    expect(w.signer.exportLog().map((r: any) => r.request?.path)).toEqual(['/data/first', '/lost', '/data/second', '/later']);
  });
});
