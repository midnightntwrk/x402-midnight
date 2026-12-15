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
 * The server-id request binding (spec "Request binding by server id"): the request ids a resource server issues, and
 * the payee gate and policy signer with them on a shared channel (contract simulator, no HTTP).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomBytes } from 'node:crypto';
import { bodyHash, checkAttribution, requestHashServerId, type VoucherPayload } from '@mn-x402/sdk';
import { RequestIds, RequestIdRefused, VoucherRejected } from '../src/index.js';
import { sharedWorld, PRICE, type SharedWorld } from './shared-world.js';

const facts = (path: string, body?: string) => ({ method: 'GET', path, bodyHash: bodyHash(body) });
const refusal = (f: () => void) => { try { f(); } catch (e) { return e instanceof RequestIdRefused ? e.reason : `other: ${String(e)}`; } return 'passed'; };

describe('request ids (server-id binding)', () => {
  it('issue: a fresh 32-hex id per request, which passes for that request', () => {
    const ids = new RequestIds({ ttlMs: 300_000 });
    const a = ids.issue(facts('/v1/a')), b = ids.issue(facts('/v1/a'));
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(b).not.toBe(a);
    expect(refusal(() => ids.check(a, facts('/v1/a'), 'voucher-1'))).toBe('passed');
    expect(ids.issued).toBe(2);
  });

  it('an unknown id is refused', () => {
    const ids = new RequestIds({ ttlMs: 300_000 });
    expect(refusal(() => ids.check(randomBytes(16).toString('hex'), facts('/v1/a'), 'v'))).toBe('unknown');
  });

  it('expiry: an id older than its lifetime is refused as expired, then forgotten', () => {
    let now = 1_000_000;
    const ids = new RequestIds({ ttlMs: 300_000, now: () => now });
    const id = ids.issue(facts('/v1/a'));
    now += 300_000;
    expect(refusal(() => ids.check(id, facts('/v1/a'), 'v'))).toBe('passed');
    now += 1;
    expect(refusal(() => ids.check(id, facts('/v1/a'), 'v'))).toBe('expired');
    now += 300_000;
    ids.issue(facts('/v1/b')); // issuing prunes ids past twice their lifetime
    expect(refusal(() => ids.check(id, facts('/v1/a'), 'v'))).toBe('unknown');
  });

  it('reuse: an id pays for one voucher; a retry of that voucher passes, another voucher is refused', () => {
    const ids = new RequestIds({ ttlMs: 300_000 });
    const id = ids.issue(facts('/v1/a'));
    ids.pay(id, 'voucher-1');
    expect(refusal(() => ids.check(id, facts('/v1/a'), 'voucher-1'))).toBe('passed');
    expect(refusal(() => ids.check(id, facts('/v1/a'), 'voucher-2'))).toBe('already-paid');
  });

  it('an id issued for one request does not pay for another (method, path or body)', () => {
    const ids = new RequestIds({ ttlMs: 300_000 });
    const id = ids.issue(facts('/v1/a', 'x'));
    expect(refusal(() => ids.check(id, facts('/v1/b', 'x'), 'v'))).toBe('other-request');
    expect(refusal(() => ids.check(id, facts('/v1/a', 'y'), 'v'))).toBe('other-request');
    expect(refusal(() => ids.check(id, { ...facts('/v1/a', 'x'), method: 'POST' }, 'v'))).toBe('other-request');
    expect(refusal(() => ids.check(id, { ...facts('/v1/a', 'x'), method: 'get' }, 'v'))).toBe('passed');
  });
});

describe('the payee gate and the policy signer with server-id receipts (shared channel)', () => {
  let w: SharedWorld;
  beforeAll(async () => { w = await sharedWorld({ custody: 'unshielded', build: 'jubjub', agents: 2 }); });
  afterAll(async () => { await w?.close(); });

  const n = (x: unknown) => BigInt(String(x));
  /** A voucher the signer signs for `requestId` (server-id binding), as the client would send it. */
  async function signed(agentId: string, requestId: string): Promise<VoucherPayload> {
    const nonce = randomBytes(16).toString('hex');
    const v = await w.signer.sign({ agentId, contractAddress: w.contractAddress, payee: w.vendors[0].payee, serverId: { requestId, nonce }, charge: PRICE.toString() });
    const s: any = v.sig;
    return {
      channelId: n(v.channelId), cumulative: n(v.cumulative), receiptHead: n(v.receiptHead), sig: { announcement: { x: n(s.announcement.x), y: n(s.announcement.y) }, response: n(s.response) },
      requestHash: n(v.requestHash), requestNonce: nonce, charge: PRICE, requestId, ...(v.agentId ? { agentId: v.agentId } : {}),
    };
  }
  const code = (f: () => void) => { try { f(); } catch (e) { return e instanceof VoucherRejected ? e.code : `other: ${String(e)}`; } return 'passed'; };

  it('a paid request: the signer covers the agent on the shared channel, the gate accepts and records the id', async () => {
    const gate = w.vendors[0].gate;
    gate.requestIds = new RequestIds({ ttlMs: 300_000 });
    const id = gate.requestIds.issue(facts('/d/1'));
    const p = await signed(w.agents[0], id);
    expect(p.agentId).toBe(w.agents[0]);
    expect(p.requestHash).toBe(requestHashServerId({ requestId: id, nonce: p.requestNonce, agentId: w.agents[0] }));
    const rec = await gate.accept(p, { method: 'GET', path: '/d/1' });
    expect(rec.serverId).toEqual({ requestId: id, nonce: p.requestNonce, agentId: w.agents[0] });
    expect(checkAttribution(rec)).toEqual({ ok: true });
    const log = w.signer.exportLog();
    expect(log.at(-1)!.serverId).toEqual(rec.serverId);
    expect(checkAttribution(log.at(-1)!)).toEqual({ ok: true });
    // A retry of the same voucher passes the binding; another voucher with the paid id does not.
    expect(code(() => gate.check(p, { method: 'GET', path: '/d/1' }))).toBe('passed');
    const again = await signed(w.agents[1], id);
    expect(code(() => gate.check(again, { method: 'GET', path: '/d/1' }))).toBe('request-id-unknown');
  });

  it('refused with request_id_unknown: an unknown id, an expired id, an id issued for another request', async () => {
    const gate = w.vendors[0].gate;
    let now = Date.now();
    gate.requestIds = new RequestIds({ ttlMs: 300_000, now: () => now });
    const unknown = await signed(w.agents[0], randomBytes(16).toString('hex'));
    expect(code(() => gate.check(unknown, { method: 'GET', path: '/d/2' }))).toBe('request-id-unknown');
    const other = await signed(w.agents[0], gate.requestIds.issue(facts('/d/3')));
    expect(code(() => gate.check(other, { method: 'GET', path: '/d/4' }))).toBe('request-id-unknown');
    const late = await signed(w.agents[0], gate.requestIds.issue(facts('/d/5')));
    now += 300_001;
    expect(code(() => gate.check(late, { method: 'GET', path: '/d/5' }))).toBe('request-id-unknown');
  });

  it('a shared channel requires the agentId: a server-id receipt without one is refused (attribution_required)', async () => {
    const gate = w.vendors[0].gate;
    gate.requestIds = new RequestIds({ ttlMs: 300_000 });
    const id = gate.requestIds.issue(facts('/d/6'));
    const { agentId: _a, ...p } = await signed(w.agents[0], id);
    const noAgent = { ...p, requestHash: requestHashServerId({ requestId: id, nonce: p.requestNonce }) } as VoucherPayload;
    expect(code(() => gate.check(noAgent, { method: 'GET', path: '/d/6' }))).toBe('attribution-required');
  });

  it('a gate whose server issues no ids refuses server-id receipts', async () => {
    const gate = w.vendors[0].gate;
    const ids = new RequestIds({ ttlMs: 300_000 });
    const p = await signed(w.agents[0], ids.issue(facts('/d/7')));
    gate.requestIds = undefined;
    expect(code(() => gate.check(p, { method: 'GET', path: '/d/7' }))).toBe('request-id-unknown');
  });
});
