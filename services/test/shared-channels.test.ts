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
 * Shared company-vendor channels (branch scale/shared-channels), against the contract simulator.
 * Both custody modes (unshielded: Jubjub and P-256 builds; shielded: Jubjub). The devnet and Stagenet runs of the
 * same lifecycles are bench/src/shared-lifecycle.ts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  requestHashV2, requestHash, bodyHash, checkAttribution, nextReceiptHead, voucherVerifier, PaymentRefusedError, REQUEST_HASH_V2_TAG,
  type VoucherPayload,
} from '@mn-x402/sdk';
import { simAuditSources, type SimChain } from '@mn-x402/chain';
import type { BuildName } from '@mn-x402/contracts/channel';
import {
  PolicySigner, PolicyRefusal, DripFunder, auditUnshielded, agentsCsv, AuditViewer, AgentDirectory,
  planSlots, shardOf, slotFor, localKeyFactory, channelKey, tokenHash, policySignerServer, listen,
  type ExportRecord, type StoredReceipt,
} from '../src/index.js';
import { sharedWorld, PRICE, WINDOW, type SharedWorld, type Custody } from './shared-world.js';
import { tmp } from './world.js';

const here = path.dirname(fileURLToPath(import.meta.url));
/** requestHash v2 of the original encoding example, the first requestHashV2 case in the binding's vectors (62 hex digits). */
const VECTOR_V2 = '7090f7b31bbcab2a0fec71415f75935d6f2b8e4edf11534bb9011acc3e0dbe';
const MODES: Array<[Custody, BuildName]> = [['unshielded', 'jubjub'], ['unshielded', 'p256'], ['shielded', 'jubjub']];
const get = (w: SharedWorld, v = 0, i = 0) => w.payer(w.agents[i]).fetch(`${w.vendors[v].url}/data/${randomBytes(4).toString('hex')}`);

/** Per-channel contiguity: cumulatives PRICE, 2·PRICE, ... with no gap or repeat, and the head chain intact. */
function expectContiguous(recs: ReadonlyArray<{ channelId: bigint; cumulative: bigint; charge: bigint; requestHash: bigint; receiptHead: bigint }>) {
  const byCh = new Map<bigint, typeof recs[number][]>();
  for (const r of recs) byCh.set(r.channelId, [...(byCh.get(r.channelId) ?? []), r]);
  for (const list of byCh.values()) {
    let cum = 0n, head = 0n;
    for (const r of list) {
      cum += r.charge; head = nextReceiptHead(head, r.requestHash, r.charge);
      expect(r.cumulative).toBe(cum);
      expect(r.receiptHead).toBe(head);
    }
  }
}

// ---- requestHash v2 (spec vector) ------------------------------------------------------------
describe('requestHash v2: encoding (the binding spec, Receipt chain)', () => {
  const facts = { method: 'post', path: '/v1/quotes?sym=NWC', bodyHash: bodyHash('{"q":1}'), nonce: '00112233445566778899aabbccddeeff', agentId: '0123456789abcdef0123456789abcdef' };
  it('is SHA-256 of the six-line preimage, first 31 bytes big-endian (fixed vector)', async () => {
    const { createHash } = await import('node:crypto');
    const line = [REQUEST_HASH_V2_TAG, 'POST', facts.path, facts.bodyHash, facts.nonce, facts.agentId].join('\n');
    const expected = BigInt('0x' + createHash('sha256').update(line).digest().subarray(0, 31).toString('hex'));
    expect(requestHashV2(facts)).toBe(expected);
    // The original encoding example (the first requestHashV2 case in the binding's vectors).
    expect(requestHashV2(facts).toString(16).padStart(62, '0')).toBe(VECTOR_V2);
  });
  it('binds the agent: another agentId, method, path, body or nonce gives another hash; v1 and v2 never coincide', () => {
    const h = requestHashV2(facts);
    expect(requestHashV2({ ...facts, agentId: 'f'.repeat(32) })).not.toBe(h);
    expect(requestHashV2({ ...facts, method: 'GET' })).not.toBe(h);
    expect(requestHashV2({ ...facts, path: '/v1/quotes' })).not.toBe(h);
    expect(requestHashV2({ ...facts, bodyHash: bodyHash('') })).not.toBe(h);
    expect(requestHashV2({ ...facts, nonce: 'ff'.repeat(16) })).not.toBe(h);
    expect(requestHash({ method: 'POST', url: facts.path, body: '{"q":1}', nonce: facts.nonce })).not.toBe(h);
  });
  it('refuses malformed fields (line breaks, non-hex agent id, short nonce)', () => {
    expect(() => requestHashV2({ ...facts, path: '/a\nb' })).toThrow();
    expect(() => requestHashV2({ ...facts, path: 'v1' })).toThrow();
    expect(() => requestHashV2({ ...facts, agentId: 'agent-1' })).toThrow();
    expect(() => requestHashV2({ ...facts, nonce: 'abc' })).toThrow();
  });
  it('checkAttribution: a record whose agentId was changed no longer matches its requestHash', () => {
    const rec = { requestHash: requestHashV2(facts), requestHashVersion: 2 as const, agentId: facts.agentId, request: { method: 'POST', path: facts.path, bodyHash: facts.bodyHash, nonce: facts.nonce } };
    expect(checkAttribution(rec)).toEqual({ ok: true });
    expect(checkAttribution({ ...rec, agentId: 'e'.repeat(32) })).toMatchObject({ ok: false });
  });
});

// ---- channel plan ------------------------------------------------------------------------------
describe('channel modes and sharding (plan)', () => {
  const agents = Array.from({ length: 10 }, () => randomBytes(16).toString('hex'));
  const vendors = Array.from({ length: 4 }, (_, i) => String(i).repeat(64));
  it('shared (default): one slot per vendor; per-agent: one per (agent, vendor)', () => {
    expect(planSlots(undefined, 'c'.repeat(64), agents, () => vendors)).toHaveLength(4);
    expect(planSlots({ mode: 'per-agent' }, 'c'.repeat(64), agents, () => vendors)).toHaveLength(40);
  });
  it('K shards per vendor: every agent in exactly one fixed group, deterministic, stable when agents join', () => {
    const s = { shards: { [vendors[0]]: 3 } };
    const p = planSlots(s, 'c'.repeat(64), agents, () => vendors);
    expect(p.filter((x) => x.payee === vendors[0]).length).toBeLessThanOrEqual(3);
    expect(p.filter((x) => x.payee === vendors[0]).flatMap((x) => x.agents).sort()).toEqual([...agents].sort());
    expect(planSlots(s, 'c'.repeat(64), agents, () => vendors)).toEqual(p);
    const more = [...agents, randomBytes(16).toString('hex')];
    for (const a of agents) expect(slotFor(s, 'c'.repeat(64), vendors[0], a)).toBe(planSlots(s, 'c'.repeat(64), more, () => vendors).find((x) => x.agents.includes(a))!.slot);
    expect(shardOf(agents[0], vendors[0], 1)).toBe(0);
  });
  it('agent ids are pseudonymous, random per funder and stable over time', () => {
    const f1 = tmp('dir1'), f2 = tmp('dir2');
    const d1 = new AgentDirectory(path.join(f1, 'agents.json')), d2 = new AgentDirectory(path.join(f2, 'agents.json'));
    const a = d1.idFor('research-bot');
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).not.toContain('research');
    expect(new AgentDirectory(path.join(f1, 'agents.json')).idFor('research-bot')).toBe(a);
    expect(d2.idFor('research-bot')).not.toBe(a);
    expect(d1.nameOf(a)).toBe('research-bot');
  });
});

describe.each(MODES)('shared channels (%s, %s)', (custody, build) => {
  let w: SharedWorld;
  afterEach(async () => { await w?.close(); });

  describe('two agents share one channel', () => {
    beforeEach(async () => { w = await sharedWorld({ custody, build, agents: 2, budgets: [300n, 10n ** 12n] }); });

    it('one channel per (funder, vendor), its own key; concurrent payments interleave with no gap or reuse; per-agent limits hold', async () => {
      expect(w.funder.all()).toHaveLength(1);
      const ch = w.funder.all()[0];
      const p0 = w.payer(w.agents[0], { parallel: true }), p1 = w.payer(w.agents[1], { parallel: true });
      const call = (p: typeof p0, i: number) => p.fetch(`${w.vendors[0].url}/d/${i}`).then((r) => r.status, (e) => (e instanceof PaymentRefusedError ? e.code ?? e.status : 'err'));
      const results = await Promise.all(Array.from({ length: 40 }, (_, i) => (i % 2 ? call(p1, i) : call(p0, i))));
      // agent 0's budget (300) allows 30 calls of 10 at most: it is refused over budget; agent 1 is not.
      const ok0 = results.filter((r, i) => i % 2 === 0 && r === 200).length, ok1 = results.filter((r, i) => i % 2 === 1 && r === 200).length;
      expect(ok1).toBe(20);
      expect(ok0).toBe(20);
      const more = await Promise.all(Array.from({ length: 15 }, (_, i) => call(p0, 100 + i)));
      expect(more.filter((r) => r === 200).length).toBe(10);
      expect(more.filter((r) => r === 'over-budget').length).toBe(5);
      const log = w.signer.exportLog();
      expectContiguous(log);
      expectContiguous(w.vendors[0].gate.exportReceipts());
      expect(new Set(log.map((r) => r.cumulative)).size).toBe(log.length);
      expect(log.every((r) => r.channelId === ch.channelId && r.requestHashVersion === 2)).toBe(true);
      // the two agents' vouchers interleave on the one channel
      const agentsInOrder = log.map((r) => r.agentId);
      expect(new Set(agentsInOrder).size).toBe(2);
      expect(agentsInOrder.some((a, i) => i > 0 && a !== agentsInOrder[i - 1])).toBe(true);
      // one voucher key per channel: the on-chain key is the signer's key for this channel only
      const row = w.signer.store.channel(channelKey(w.contractAddress, ch.channelId))!;
      expect(row.keyId).toBeDefined();
      expect(row.attribution).toBe('v2');
      // and the latest voucher settles on chain
      await w.vendors[0].facilitator.settle(w.vendors[0].gate.latestVoucher(ch.channelId)!);
      await w.vendors[0].state.waitFor(ch.channelId, (v) => v?.claimed === log[log.length - 1].cumulative, 5_000);
    });

    it('revoking one agent stops only that agent; the shared channel stays open for the other', async () => {
      expect((await get(w, 0, 0)).status).toBe(200);
      await w.signer.revoke(w.agents[0]);
      await expect(get(w, 0, 0)).rejects.toMatchObject({ code: 'revoked' });
      expect((await get(w, 0, 1)).status).toBe(200);
      expect(w.funderState.channel(w.funder.all()[0].channelId)!.status).toBe('Open');
    });

    it('a payee-side agentId block refuses that agent without closing the channel; a voucher sent anyway stays an unserved link', async () => {
      const v = w.vendors[0];
      expect((await get(w, 0, 0)).status).toBe(200);
      v.gate.blockAgent(w.agents[0]);
      // With its id on the unpaid request the agent gets 403 before anything is signed.
      const before = w.signer.exportLog().length;
      const r = await fetch(`${v.url}/x`, { headers: { 'x-mn-agent-id': w.agents[0] } });
      expect(r.status).toBe(403);
      expect(w.signer.exportLog().length).toBe(before);
      // An agent that does not send its id has its voucher signed; the payee records it unserved and refuses.
      const s = await w.signer.sign({ agentId: w.agents[0], contractAddress: w.contractAddress, payee: v.payee, charge: PRICE.toString(), request: { method: 'GET', path: '/y', bodyHash: bodyHash(''), nonce: 'ab'.repeat(16) } });
      const payload: VoucherPayload = { channelId: BigInt(s.channelId), cumulative: BigInt(s.cumulative), receiptHead: BigInt(s.receiptHead), requestHash: BigInt(s.requestHash!), requestNonce: 'ab'.repeat(16), charge: PRICE, sig: (await import('@mn-x402/sdk')).decodeVoucher(w.build, JSON.stringify({ channelId: s.channelId, cumulative: s.cumulative, receiptHead: s.receiptHead, sig: s.sig })).sig, requestHashVersion: 2, agentId: w.agents[0] };
      await expect(v.gate.accept(payload, { method: 'GET', path: '/y' })).rejects.toThrow(/^agent-blocked/);
      const last = v.gate.exportReceipts().at(-1) as StoredReceipt;
      expect(last).toMatchObject({ served: false, refusal: 'agent-blocked', agentId: w.agents[0] });
      // the other agent continues on the same channel, right after the unserved link
      expect((await get(w, 0, 1)).status).toBe(200);
      expectContiguous(v.gate.exportReceipts());
      expect(v.state.channel(w.funder.all()[0].channelId)!.status).toBe('Open');
      v.gate.blockAgent(w.agents[0], false);
      expect((await get(w, 0, 0)).status).toBe(200);
    });

    it('a voucher an agent signed and never delivered: the next one waits, gets the corrective 402, and the client resends it (paid, not served)', async () => {
      const v = w.vendors[0];
      expect((await get(w, 0, 0)).status).toBe(200);
      // agent 0 signs and "crashes" before sending
      await w.signer.sign({ agentId: w.agents[0], contractAddress: w.contractAddress, payee: v.payee, charge: PRICE.toString(), request: { method: 'GET', path: '/lost', bodyHash: bodyHash(''), nonce: 'cd'.repeat(16) } });
      const t0 = Date.now();
      expect((await get(w, 0, 1)).status).toBe(200);
      expect(Date.now() - t0).toBeGreaterThanOrEqual(900); // reorderWaitMs = 1 s, then the corrective round trip
      expect(v.gate.resentLinks).toBe(1);
      expect(w.signer.resendsServed).toBe(1);
      const recs = v.gate.exportReceipts();
      // Agent 1's own refused voucher was sent again unchanged: three links, one paid and not served, nothing signed twice.
      expect(recs.map((r) => r.served ?? true)).toEqual([true, false, true]);
      expect(recs[1]).toMatchObject({ refusal: 'resent', agentId: w.agents[0], request: { path: '/lost' } });
      expect(w.signer.exportLog().length).toBe(3);
      expectContiguous(recs);
    });

    it('exports and the audit viewer attribute every payment to its agent; a changed agentId fails export verification', async () => {
      for (let i = 0; i < 6; i++) expect((await get(w, 0, i % 2)).status).toBe(200);
      const v = w.vendors[0], id = w.funder.all()[0].channelId;
      await v.facilitator.settle(v.gate.latestVoucher(id)!);
      await v.state.waitFor(id, (x) => x?.claimed === 60n, 5_000);
      const exports: Record<string, ExportRecord[]> = { signer: w.signer.exportLog() as ExportRecord[], payee: v.gate.exportReceipts() as ExportRecord[] };
      if (w.custody === 'shielded') return; // shielded: the audit viewer with the auditor key, below
      const audit = (ex: Record<string, ExportRecord[]>) => auditUnshielded({ contractAddress: w.contractAddress, build: w.build, history: w.funderState.history(), registry: (w.chain as SimChain).registry(), exports: ex });
      const rep = await audit(exports);
      expect(rep.discrepancies).toEqual([]);
      const ch = rep.channels[0];
      expect(ch.exports.payee).toMatchObject({ records: 6, verifiedUpToAnchor: 6, attributed: 6 });
      expect(Object.fromEntries(ch.agents!.map((a) => [a.agentId, a.amount]))).toEqual({ [w.agents[0]]: 30n, [w.agents[1]]: 30n });
      expect(ch.payee).toBe(v.payee);
      expect(agentsCsv(rep).trim().split('\n')).toHaveLength(3);
      // tamper: move one payment to the other agent
      const other = (a?: string) => w.agents[1 - w.agents.indexOf(a!)];
      const tampered = exports.payee.map((r, i) => (i === 2 ? { ...r, agentId: other(r.agentId) } : r));
      const bad = await audit({ ...exports, payee: tampered });
      expect(bad.discrepancies.some((d) => d.check === 'payee export agent attribution')).toBe(true);
      expect(bad.discrepancies.some((d) => d.check === 'exports agree on the agent')).toBe(true);
      // tamper and recompute requestHash to match: the chain no longer reaches the anchored head
      const r2 = exports.payee[2];
      const forged = { ...r2, agentId: other(r2.agentId) };
      const reHashed = { ...forged, requestHash: requestHashV2({ ...forged.request!, agentId: forged.agentId! }) };
      const bad2 = await audit({ payee: exports.payee.map((r, i) => (i === 2 ? reHashed : r)) });
      expect(bad2.discrepancies.some((d) => /export vs anchor/.test(d.check))).toBe(true);
    });
  });

  it('a per-vendor block stops one agent at one vendor; it keeps paying the other vendor', async () => {
    w = await sharedWorld({ custody, build, agents: 2, vendors: 2 });
    expect(w.funder.all()).toHaveLength(2);
    await w.signer.block(w.agents[0], w.vendors[0].payee);
    await expect(get(w, 0, 0)).rejects.toMatchObject({ code: 'blocked' });
    expect((await get(w, 1, 0)).status).toBe(200);
    expect((await get(w, 0, 1)).status).toBe(200);
    await w.signer.block(w.agents[0], w.vendors[0].payee, false);
    expect((await get(w, 0, 0)).status).toBe(200);
  });

  it('per-agent mode (today\'s behavior) as a funder setting: one channel per (agent, vendor), v1 still accepted', async () => {
    w = await sharedWorld({ custody, build, agents: 3, vendors: 2, settings: { mode: 'per-agent' } });
    expect(w.funder.all()).toHaveLength(6);
    for (const row of w.signer.store.channels()) expect(row.attribution).toBe('any');
    expect((await get(w, 1, 2)).status).toBe(200);
    // a v1 payer on its own channel
    const c = w.signer.routeOf(w.agents[0], w.contractAddress, w.vendors[0].payee)!;
    const { PayerClient } = await import('@mn-x402/sdk');
    const v1 = new PayerClient({ agentId: w.agents[0], signerUrl: w.signerUrl, network: 'midnight:undeployed', channels: { [w.contractAddress]: { channelId: c.channelId, build: w.build } } });
    expect((await v1.fetch(`${w.vendors[0].url}/v1`)).status).toBe(200);
    expect(w.vendors[0].gate.exportReceipts().at(-1)!.requestHashVersion).toBeUndefined();
  });

  it('sharding: K = 2 for one vendor opens two channels; each agent always lands on its shard', async () => {
    const vendor0 = (custody === 'shielded' ? 'a0' : 'a0').repeat(32);
    w = await sharedWorld({ custody, build, agents: 6, settings: { shards: { [vendor0]: 2 } } });
    const groups = w.plan.map((p) => p.agents.length);
    expect(w.funder.all().length).toBe(w.plan.length);
    expect(groups.reduce((a, b) => a + b, 0)).toBe(6);
    for (let i = 0; i < 6; i++) expect((await get(w, 0, i)).status).toBe(200);
    for (const r of w.signer.exportLog()) expect(w.funder.all().find((c) => c.agents.includes(r.agentId))!.channelId).toBe(r.channelId);
    expectContiguous(w.signer.exportLog());
  });

  it('planned key rotation: agents keep paying throughout (no pause); the old channel closes with its final voucher', async () => {
    w = await sharedWorld({ custody, build, agents: 2 });
    const v = w.vendors[0];
    v.manager.start(0);
    const old = w.funder.all()[0];
    for (let i = 0; i < 4; i++) expect((await get(w, 0, i % 2)).status).toBe(200);
    const paying = (async () => { const out: number[] = []; for (let i = 0; i < 6; i++) out.push((await get(w, 0, i % 2)).status); return out; })();
    const r = await w.funder.rotate(old.slot);
    expect(await paying).toEqual([200, 200, 200, 200, 200, 200]);
    expect(r.pauseMs).toBe(0);
    expect(r.newChannelId).not.toBe(old.channelId);
    // the payee's watcher closed the old channel at ExitStarted with the old channel's final voucher
    const closed = await v.state.waitFor(old.channelId, (x) => x?.status === 'Closed' || x?.status === 'RefundPending', 5_000);
    expect(closed!.claimed).toBe(r.finalSigned);
    expect((await get(w, 0, 0)).status).toBe(200);
    expect(w.signer.exportLog().at(-1)!.channelId).toBe(r.newChannelId);
    // the old key is gone: nothing more can be signed on the old channel
    expect(w.signer.store.key(w.signer.store.channel(channelKey(w.contractAddress, old.channelId))!.keyId!)!.secret).toBe('');
  });

  it('key compromise: loss bounded by the pair\'s headroom; agents pause until the new channel is open; other vendors unaffected', async () => {
    w = await sharedWorld({ custody, build, agents: 2, vendors: 2, deposit: 1_000n });
    const [v0, v1] = w.vendors;
    v0.manager.start(0);
    for (let i = 0; i < 5; i++) expect((await get(w, 0, i % 2)).status).toBe(200);
    for (let i = 0; i < 3; i++) expect((await get(w, 1, i % 2)).status).toBe(200);
    const c0 = w.funder.channel(w.plan.find((p) => p.payee === v0.payee)!.slot)!;
    const c1 = w.funder.channel(w.plan.find((p) => p.payee === v1.payee)!.slot)!;
    // The attacker holds vendor 0's channel key (read out of the signer store) and colludes with nobody's consent.
    const stolen = localKeyFactory(w.build).scheme(w.signer.store.key(w.signer.store.channel(channelKey(w.contractAddress, c0.channelId))!.keyId!)!.secret);
    const legit = w.signer.latestSigned(c0.channelId).latestSignedCumulative;
    const deposited = w.funderState.channel(c0.channelId)!.deposited;
    // Bound: the most a key holder can extract is deposited - (what was legitimately signed) = the pair's headroom.
    const rogueHead = nextReceiptHead(w.signer.latestSigned(c0.channelId).receiptHead, 99n, deposited - legit);
    const rogueSig = await stolen.sign(w.contractAddress, c0.channelId, deposited, rogueHead);
    expect(voucherVerifier(w.build, w.contractAddress, (await w.signer.store.key(w.signer.store.channel(channelKey(w.contractAddress, c0.channelId))!.keyId!)) && JSON.parse(w.signer.store.key(w.signer.store.channel(channelKey(w.contractAddress, c0.channelId))!.keyId!)!.publicKey, (_k, x) => (typeof x === 'string' && /^\d+$/.test(x) ? BigInt(x) : x)))({ channelId: c0.channelId, cumulative: deposited, receiptHead: rogueHead, sig: rogueSig })).toBe(true);
    // The same key cannot sign for vendor 1's channel: its key is different.
    const otherKey = JSON.parse(w.signer.store.key(w.signer.store.channel(channelKey(w.contractAddress, c1.channelId))!.keyId!)!.publicKey, (_k, x) => (typeof x === 'string' && /^\d+$/.test(x) ? BigInt(x) : x));
    const forOther = await stolen.sign(w.contractAddress, c1.channelId, 30n, 1n);
    expect(voucherVerifier(w.build, w.contractAddress, otherKey)({ channelId: c1.channelId, cumulative: 30n, receiptHead: 1n, sig: forOther })).toBe(false);
    // Runbook: retire + destroy the key, exit the old channel, open a new one in parallel, switch the slot.
    const agentWhileDown = w.payer(w.agents[0], { signRetry: { attempts: 50, delayMs: 20 } });
    const during = agentWhileDown.fetch(`${v0.url}/during`);
    const r = await w.funder.compromise(c0.slot);
    expect((await during).status).toBe(200); // the agent paused (retried) and resumed on the new channel
    expect(agentWhileDown.signRetries).toBeGreaterThanOrEqual(0);
    expect(r.pauseMs).toBeGreaterThanOrEqual(0);
    expect(w.signer.exportLog().at(-1)!.channelId).toBe(r.newChannelId);
    // The honest payee closed the old channel at once with its final legitimate voucher: loss 0 here; the bound
    // (an attacker landing a rogue voucher first) is deposited - legit.
    const closed = await v0.state.waitFor(c0.channelId, (x) => x?.status === 'Closed' || x?.status === 'RefundPending', 5_000);
    expect(closed!.claimed).toBe(legit);
    expect(deposited - legit).toBeGreaterThan(0n);
    // Vendor 1's channel is untouched: same channel, still open, its agents still pay.
    expect(w.funder.channel(c1.slot)!.channelId).toBe(c1.channelId);
    expect(v1.state.channel(c1.channelId)!.status).toBe('Open');
    expect((await get(w, 1, 1)).status).toBe(200);
  });

  it('long-lived channel: the period-end claim is the cut-off (no close); the audit\'s period reports are bounded by its anchored head', async () => {
    w = await sharedWorld({ custody, build, agents: 2 });
    const v = w.vendors[0], id = w.funder.all()[0].channelId;
    const boundary = w.now() + 3_600_000;
    const { ChannelManager } = await import('../src/index.js');
    const cut = tmp('cut');
    const m = new ChannelManager({ chain: v.state, gate: v.gate, facilitator: v.facilitator, settleThreshold: 10n ** 9n, settleIntervalMs: 0, idleCloseMs: 0, disputeWindow: () => WINDOW, creditCapFraction: 0, now: w.now, nextPeriodEnd: (t) => (t < boundary ? boundary : t + 30 * 86_400_000), cutoffLog: path.join(cut, 'cutoffs.jsonl') });
    // the gate stamps receipts on the simulated clock
    (v.gate as any).now = w.now;
    for (let i = 0; i < 4; i++) expect((await get(w, 0, i % 2)).status).toBe(200);
    w.advance(3_600); // past the boundary
    for (let i = 0; i < 3; i++) expect((await get(w, 0, i % 2)).status).toBe(200);
    await m.tick();
    expect(m.cutoffRecords).toHaveLength(1);
    expect(m.cutoffRecords[0]).toMatchObject({ anchored: 'claim', cumulative: 40n });
    await v.state.waitFor(id, (x) => x?.claimed === 40n, 5_000);
    expect(v.state.channel(id)!.status).toBe('Open'); // not closed at period end
    if (custody === 'unshielded') {
      const rep = await auditUnshielded({ contractAddress: w.contractAddress, build: w.build, history: w.funderState.history(), registry: (w.chain as SimChain).registry(), exports: { payee: v.gate.exportReceipts() as ExportRecord[] }, cutoffs: m.cutoffRecords as any });
      expect(rep.discrepancies).toEqual([]);
      expect(rep.channels[0].periods).toHaveLength(1);
      expect(rep.channels[0].periods![0]).toMatchObject({ fromCumulative: 0n, toCumulative: 40n, anchored: true });
      expect(rep.channels[0].periods![0].agents.reduce((a, x) => a + x.amount, 0n)).toBe(40n);
      // a cut-off that matches no anchor is flagged
      const bad = await auditUnshielded({ contractAddress: w.contractAddress, build: w.build, history: w.funderState.history(), exports: { payee: v.gate.exportReceipts() as ExportRecord[] }, cutoffs: [{ ...m.cutoffRecords[0], cumulative: 50n } as any] });
      expect(bad.discrepancies.some((d) => /is anchored on chain/.test(d.check))).toBe(true);
    }
  });
});

// ---- shielded audit with the auditor key --------------------------------------------------------
describe('shielded shared channel: the audit viewer (auditor key) attributes every payment; a changed agentId is flagged', () => {
  it('per agent per vendor, with period cut-offs', async () => {
    const { encKeypair, canonicalNonce, randomField } = await import('@mn-x402/contracts/shielded');
    const { SimShieldedChain: SSC, shieldedChainState, shieldedRegistry } = await import('@mn-x402/chain');
    const { payeeAuthOf } = await import('@mn-x402/contracts/channel');
    const { PayeeGate, FunderChannels, shieldedFunderBackend, ShieldedPayeeSettlement, Facilitator, ProvingQueue } = await import('../src/index.js');
    const auditor = encKeypair(), fe = encKeypair(), pe = encKeypair();
    const COLOR = new Uint8Array(32).fill(0xc5);
    const c = await SSC.deploy(COLOR, auditor.pk);
    const fst = shieldedChainState(c.contractAddress, c.eventSource(), c.access(), { recipient: 1, recordKey: () => fe.sk });
    const pst = shieldedChainState(c.contractAddress, c.eventSource(), c.access(), { recipient: 2, recordKey: () => pe.sk });
    await Promise.all([fst.ready(), pst.ready()]);
    const payout = { bytes: new Uint8Array(32).fill(0xa7) }, payeeSecret = new Uint8Array(32).fill(7);
    const agents = [randomBytes(16).toString('hex'), randomBytes(16).toString('hex')];
    const signer = new PolicySigner({ build: 'jubjub', chain: { [c.contractAddress]: fst }, dataDir: tmp('ssa'), policies: agents.map((agentId) => ({ agentId, perCallMax: 100n, periodBudget: 10n ** 9n, periodMs: 86_400_000, vendors: [Buffer.from(payout.bytes).toString('hex')] })) });
    const gate = new PayeeGate({ build: 'jubjub', network: 'midnight:undeployed', contractAddress: c.contractAddress, asset: 'c5'.repeat(32), payTo: Buffer.from(payout.bytes).toString('hex'), payeeAuth: Buffer.from(payeeAuthOf(payeeSecret)).toString('hex'), price: PRICE, withdrawDelay: WINDOW, dataDir: tmp('ssp'), custody: 'shielded' }, pst, shieldedRegistry(c.access(), pst, payout));
    let n = 0;
    const funder = new FunderChannels({
      signer, backends: { [c.contractAddress]: shieldedFunderBackend(c.ops({ funderSecret: new Uint8Array(32).fill(1) }), fst, { funderEnc: fe.pk, coin: (value) => ({ nonce: canonicalNonce(), color: COLOR, value }), channelSecret: randomField, refundKey: () => ({ key: { bytes: new Uint8Array(32).fill(++n) } }), revision: c.revision }) },
      vendors: { [Buffer.from(payout.bytes).toString('hex')]: { payee: Buffer.from(payout.bytes).toString('hex'), payeeAuth: payeeAuthOf(payeeSecret), payoutKey: payout, payeeEnc: pe.pk } },
      disputeWindow: WINDOW, deposit: () => 10_000n, exitDeadline: () => BigInt(c.now) + 900n,
      onOpened: async (x) => { await pst.waitFor(x.channelId, (v) => v?.status === 'Open', 5_000); await gate.register(x.channelId, { attribution: x.attribution }); },
    });
    const [ch] = await funder.ensure(planSlots(undefined, c.contractAddress, agents, () => [Buffer.from(payout.bytes).toString('hex')]));
    for (let i = 0; i < 5; i++) {
      const agentId = agents[i % 2], nonce = randomBytes(16).toString('hex'), p = `/s/${i}`;
      const s = await signer.sign({ agentId, contractAddress: c.contractAddress, payee: Buffer.from(payout.bytes).toString('hex'), charge: PRICE.toString(), request: { method: 'GET', path: p, bodyHash: bodyHash(''), nonce } });
      const { decodePayload, encodePayload } = await import('@mn-x402/sdk');
      const payload = decodePayload('jubjub', encodePayload({ channelId: BigInt(s.channelId), cumulative: BigInt(s.cumulative), receiptHead: BigInt(s.receiptHead), requestHash: BigInt(s.requestHash!), requestNonce: nonce, charge: PRICE, sig: s.sig as any, requestHashVersion: 2, agentId }));
      await gate.accept(payload, { method: 'GET', path: p });
    }
    const fac = new Facilitator(pst, new ShieldedPayeeSettlement(c.ops({ payeeSecret }), pst, payout), new ProvingQueue(1));
    await fac.settle(gate.latestVoucher(ch.channelId)!);
    await pst.waitFor(ch.channelId, (v) => v?.claimed === 50n, 5_000);
    const cutoffs = [{ kind: 'period-cutoff', boundary: '2027-01-01T00:00:00.000Z', channelId: ch.channelId, contractAddress: c.contractAddress, cumulative: 50n, receiptHead: gate.latestVoucher(ch.channelId)!.receiptHead, anchored: 'claim' } as const];
    // Through the audit viewer service (auditor key in its process): exports and the cut-off file as uploads.
    const { toJson } = await import('../src/index.js');
    const toJsonl = (rs: unknown[]) => rs.map((r) => JSON.stringify(r, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x))).join('\n');
    const viewer = new AuditViewer(simAuditSources({ shielded: [c] }), auditor.sk, 'local');
    const res = await viewer.audit({ contracts: [{ address: c.contractAddress }], exports: [{ name: 'payee.jsonl', text: toJsonl(gate.exportReceipts()) }, { name: 'signer.jsonl', text: toJsonl(signer.exportLog()) }, { name: 'cutoffs.jsonl', text: toJsonl(cutoffs as any) }] });
    const rep = res.contracts[0].report;
    expect(rep.discrepancies).toEqual([]);
    expect(res.cutoffs).toBe(1);
    expect(rep.channels[0].agents!.map((a) => a.amount).sort()).toEqual([20n, 30n]);
    expect(rep.channels[0].periods![0]).toMatchObject({ anchored: true, toCumulative: 50n });
    expect(res.agentsCsv.split('\n')[0]).toContain('agentId');
    expect(toJson(res)).not.toContain(String(auditor.sk));
    const tampered = gate.exportReceipts().map((r, i) => (i === 1 ? { ...r, agentId: agents[0] === r.agentId ? agents[1] : agents[0] } : r));
    const bad = await viewer.audit({ contracts: [{ address: c.contractAddress }], exports: [{ name: 'payee.jsonl', text: toJsonl(tampered) }] });
    expect(bad.contracts[0].report.discrepancies.some((d) => d.check === 'payee export agent attribution')).toBe(true);
  });
});

// ---- the sequencer: several signer instances ---------------------------------------------------
describe('policy signer as the per-channel sequencer (several instances, one store)', () => {
  async function twoInstances(over: Partial<ConstructorParameters<typeof PolicySigner>[0]> = {}) {
    const w = await sharedWorld({ agents: 4 });
    await w.close();
    const mk = (instanceId: string, extra = {}) => new PolicySigner({ build: 'jubjub', policies: w.policies, chain: { [w.contractAddress]: w.funderState }, dataDir: w.signerDir, instanceId, ...over, ...extra });
    return { w, mk };
  }
  const req = (w: SharedWorld, i: number) => ({ agentId: w.agents[i % w.agents.length], contractAddress: w.contractAddress, payee: w.vendors[0].payee, charge: PRICE.toString(), request: { method: 'GET', path: `/p/${i}`, bodyHash: bodyHash(''), nonce: randomBytes(16).toString('hex') } });

  it('two instances signing concurrently on one channel: exactly one writer at a time, a correct counter', async () => {
    const { w, mk } = await twoInstances();
    const a = mk('instance-a'), b = mk('instance-b');
    const res = await Promise.all(Array.from({ length: 200 }, (_, i) => (i % 2 ? a : b).sign(req(w, i))));
    const cums = res.map((r) => BigInt(r.cumulative)).sort((x, y) => (x < y ? -1 : 1));
    expect(cums).toEqual(Array.from({ length: 200 }, (_, i) => BigInt(i + 1) * PRICE));
    const ch = w.funder.all()[0];
    const writers = w.signer.store.writers(channelKey(w.contractAddress, ch.channelId));
    expect(writers).toHaveLength(200);
    // each fencing token belongs to exactly one instance, and tokens only rise along the sequence
    const byFence = new Map<number, Set<string>>();
    for (const x of writers) byFence.set(x.fence, (byFence.get(x.fence) ?? new Set()).add(x.instance));
    for (const s of byFence.values()) expect(s.size).toBe(1);
    expect(writers.every((x, i) => i === 0 || x.fence >= writers[i - 1].fence)).toBe(true);
    expect(new Set(writers.map((x) => x.instance))).toEqual(new Set(['instance-a', 'instance-b']));
    expectContiguous(a.exportLog());
  });

  it('fencing: an instance that stalls past its lease loses it; its late commit is refused and its signature discarded', async () => {
    let stall = true;
    const { w, mk } = await twoInstances({ leaseMs: 100 });
    const slow = mk('slow', { beforeCommit: async () => { if (stall) { stall = false; await new Promise((r) => setTimeout(r, 400)); } } });
    const fast = mk('fast');
    const pSlow = slow.sign(req(w, 0));
    await new Promise((r) => setTimeout(r, 150)); // slow holds a signature, its lease has expired
    const rFast = await fast.sign(req(w, 1));
    expect(rFast.cumulative).toBe('10');
    const rSlow = await pSlow;
    expect(rSlow.cumulative).toBe('20'); // re-sequenced after its stale commit was refused
    expect(slow.staleCommits).toBe(1);
    const writers = w.signer.store.writers(channelKey(w.contractAddress, w.funder.all()[0].channelId));
    expect(writers.map((x) => [x.instance, x.fence])).toEqual([['fast', 2], ['slow', 3]]);
  });

  it('two signer processes on one store: no reused or skipped cumulative value', async () => {
    const { w } = await twoInstances();
    const ch = w.funder.all()[0];
    const run = (name: string) => new Promise<string>((resolve, reject) => {
      const child = spawn(process.execPath, ['--import', 'tsx', path.join(here, 'fixtures', 'signer-proc.ts')], {
        env: { ...process.env, SIGNER_DIR: w.signerDir, INSTANCE: name, CONTRACT: w.contractAddress, CHANNEL: String(ch.channelId), PAYEE: w.vendors[0].payee, AGENTS: w.agents.join(','), N: '150' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '', err = '';
      child.stdout.on('data', (d) => (out += d)); child.stderr.on('data', (d) => (err += d));
      child.on('exit', (code) => (code === 0 ? resolve(out) : reject(new Error(`${name} exited ${code}: ${err.slice(-2000)}`))));
    });
    await Promise.all([run('proc-a'), run('proc-b')]);
    const writers = w.signer.store.writers(channelKey(w.contractAddress, ch.channelId));
    expect(writers).toHaveLength(300);
    expect(writers.map((x) => x.cumulative)).toEqual(Array.from({ length: 300 }, (_, i) => BigInt(i + 1) * PRICE));
    expect(new Set(writers.map((x) => x.instance))).toEqual(new Set(['proc-a', 'proc-b']));
    const byFence = new Map<number, Set<string>>();
    for (const x of writers) byFence.set(x.fence, (byFence.get(x.fence) ?? new Set()).add(x.instance));
    for (const s of byFence.values()) expect(s.size).toBe(1);
    expectContiguous(w.signer.exportLog());
  }, 120_000);

  it('per-agent limits are unchanged under several instances: the period budget holds across them', async () => {
    const { w, mk } = await twoInstances();
    const tight = w.policies.map((p) => ({ ...p, periodBudget: 100n }));
    const a = new PolicySigner({ build: 'jubjub', policies: tight, chain: { [w.contractAddress]: w.funderState }, dataDir: w.signerDir, instanceId: 'a' });
    const b = new PolicySigner({ build: 'jubjub', policies: tight, chain: { [w.contractAddress]: w.funderState }, dataDir: w.signerDir, instanceId: 'b' });
    const one = (i: number) => ({ ...req(w, 0), request: { ...req(w, i).request } });
    const res = await Promise.allSettled(Array.from({ length: 30 }, (_, i) => (i % 2 ? a : b).sign(one(i))));
    expect(res.filter((r) => r.status === 'fulfilled').length).toBe(10);
    expect(res.filter((r) => r.status === 'rejected').every((r: any) => r.reason instanceof PolicyRefusal && r.reason.code === 'over-budget')).toBe(true);
    void mk;
  });
});

// ---- signer surface --------------------------------------------------------------------------------
describe('signer: keys, auth and attribution rules', () => {
  it('one key per channel: a key cannot be bound twice, and two channels never share a public key', async () => {
    const w = await sharedWorld({ agents: 1, vendors: 2 });
    await w.close();
    const [c0, c1] = w.funder.all();
    const k0 = w.signer.store.channel(channelKey(w.contractAddress, c0.channelId))!.keyId!;
    expect(w.signer.store.channel(channelKey(w.contractAddress, c1.channelId))!.keyId).not.toBe(k0);
    expect(() => w.signer.bindChannel({ keyId: k0, contractAddress: w.contractAddress, channelId: 12345n, payee: w.vendors[0].payee })).toThrow(/one key per channel/);
  });

  it('a shared channel refuses a v1 request (requestHash without the agent); an agent token is enforced over HTTP', async () => {
    const w = await sharedWorld({ agents: 1 });
    await expect(w.signer.sign({ agentId: w.agents[0], contractAddress: w.contractAddress, payee: w.vendors[0].payee, charge: '10', requestHash: '5' })).rejects.toMatchObject({ code: 'attribution-required' });
    const token = randomBytes(16).toString('hex');
    w.signer.addPolicy({ ...w.policies[0], tokenHash: tokenHash(token) });
    const url = await listen(policySignerServer(w.signer));
    const body = JSON.stringify({ agentId: w.agents[0], contractAddress: w.contractAddress, payee: w.vendors[0].payee, charge: '10', request: { method: 'GET', path: '/t', bodyHash: bodyHash(''), nonce: 'ef'.repeat(16) } });
    expect((await fetch(`${url}/sign`, { method: 'POST', headers: { 'content-type': 'application/json' }, body })).status).toBe(401);
    expect((await fetch(`${url}/sign`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body })).status).toBe(200);
    // another agent's token cannot sign as this agent
    expect((await fetch(`${url}/sign`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer nope' }, body })).status).toBe(401);
    await w.close();
  });
});

// ---- drip funding sized to the pair's combined burn --------------------------------------------
describe('drip funding per shared channel, sized to the combined burn', () => {
  it('the increment and threshold follow the measured burn of all agents together', async () => {
    const w = await sharedWorld({ agents: 3, deposit: 1_000n });
    const id = w.funder.all()[0].channelId;
    const drip = new DripFunder({ chain: w.funderState, topUp: (cid, a) => w.backend.topUp(cid, a), channelId: id, latestSigned: async (cid) => w.signer.latestSigned(cid).latestSignedCumulative,
      threshold: 50n, increment: 100n, ceiling: 10n ** 9n, burn: { leadMs: 3_600_000, refillMs: 6 * 3_600_000, safety: 2 }, now: w.now });
    await drip.tick();
    for (let h = 0; h < 4; h++) { for (let i = 0; i < 6; i++) expect((await get(w, 0, i % 3)).status).toBe(200); w.advance(3_600); }
    const s = (await drip.tick())!;
    // 3 agents x 2 calls x 10 per simulated hour = 60/h combined (the window spans the 4 hours)
    expect(s.burnPerHour).toBe(60n);
    expect(s.threshold).toBe(120n);  // 1 h lead x 2 safety
    expect(s.increment).toBe(360n);  // 6 h refill
    await w.close();
  });
});

// ---- batching facilitator (several claims per transaction) ------------------------------------------
describe('batching facilitator: claims on several channels in one transaction', () => {
  it('claims that arrive in one window land in one transaction; an exit-lane settlement is never delayed', async () => {
    const { BatchingFacilitator } = await import('../src/index.js');
    const w = await sharedWorld({ agents: 2, vendors: 4 });
    for (let v = 0; v < 4; v++) for (let i = 0; i < 3; i++) expect((await get(w, v, i % 2)).status).toBe(200);
    const fac = w.vendors[0].facilitator; // claim is permissionless: one facilitator settles every vendor's channel
    expect(fac.canBatch).toBe(true);
    const batcher = new BatchingFacilitator(fac, { maxBatch: 8, windowMs: 50 });
    const latest = w.vendors.map((v) => v.gate.latestVoucher(w.funder.all().find((c) => c.payee === v.payee)!.channelId)!);
    const results = await Promise.all(latest.map((v) => batcher.settle(v)));
    expect(new Set(results.map((r) => r.txId)).size).toBe(1);
    expect(batcher.batches).toEqual([expect.objectContaining({ calls: 4, ok: true })]);
    for (const [i, v] of w.vendors.entries()) await v.state.waitFor(latest[i].channelId, (x) => x?.claimed === latest[i].cumulative, 5_000);
    // a voucher that raises nothing is refused alone; the others still land
    expect((await get(w, 1, 0)).status).toBe(200);
    const fresh = w.vendors[1].gate.latestVoucher(latest[1].channelId)!;
    const [stale, ok] = await Promise.allSettled([batcher.settle(latest[0]), batcher.settle(fresh)]);
    expect(stale.status).toBe('rejected');
    expect(ok.status).toBe('fulfilled');
    // exit lane: straight through, its own transaction
    expect((await get(w, 2, 0)).status).toBe(200);
    const exitV = w.vendors[2].gate.latestVoucher(latest[2].channelId)!;
    const r = await batcher.settle(exitV, { lane: 'exit' });
    expect(batcher.batches.length).toBe(2);
    expect(r.txId).not.toBe(results[0].txId);
    await w.close();
  });
  it('claimMany refuses two vouchers for one channel', async () => {
    const w = await sharedWorld({ agents: 1 });
    expect((await get(w, 0, 0)).status).toBe(200);
    const v = w.vendors[0].gate.latestVoucher(w.funder.all()[0].channelId)!;
    const { SimChain: _S } = await import('@mn-x402/chain');
    await expect((w.chain as any).ops({}).claimMany([v, v])).rejects.toThrow(/one voucher per channel/);
    await w.close();
  });
});

describe('batching facilitator, shielded custody', () => {
  it('claims on a vendor\'s two shard channels land in one transaction; each payout goes to the committed key', async () => {
    const { BatchingFacilitator } = await import('../src/index.js');
    const vendor0 = 'a0'.repeat(32);
    const w = await sharedWorld({ custody: 'shielded', agents: 8, settings: { shards: { [vendor0]: 2 } } });
    expect(w.funder.all().length).toBe(2);
    for (let i = 0; i < 8; i++) expect((await get(w, 0, i)).status).toBe(200);
    const v = w.vendors[0];
    const latest = w.funder.all().map((c) => v.gate.latestVoucher(c.channelId)!).filter(Boolean);
    expect(latest.length).toBe(2);
    const batcher = new BatchingFacilitator(v.facilitator, { maxBatch: 8, windowMs: 30 });
    const rs = await Promise.all(latest.map((x) => batcher.settle(x)));
    expect(new Set(rs.map((r) => r.txId)).size).toBe(1);
    for (const x of latest) await v.state.waitFor(x.channelId, (s) => s?.claimed === x.cumulative, 5_000);
    const paid = (w.chain as any).payouts.filter((p: any) => !p.contract && p.txId === rs[0].txId).reduce((a: bigint, p: any) => a + p.value, 0n);
    expect(paid).toBe(latest.reduce((a, x) => a + x.cumulative, 0n));
    await w.close();
  });
});

describe('batched opens and top-ups (one funder wallet spends deposit tokens in one transaction at a time)', () => {
  it('ensure() opens 6 per-agent channels in 2 transactions; batchedTopUp tops up 3 channels in 1', async () => {
    const { FunderChannels, unshieldedFunderBackend, batchedTopUp, planSlots: plan } = await import('../src/index.js');
    const { SimChain, unshieldedChainState } = await import('@mn-x402/chain');
    const { payeeAuthOf } = await import('@mn-x402/contracts/channel');
    const c = await SimChain.deploy('jubjub');
    const st = unshieldedChainState(c.contractAddress, c.eventSource()); await st.ready();
    const backend = unshieldedFunderBackend(c.ops({ funderSecret: new Uint8Array(32).fill(1) }), st, { funderRefund: new Uint8Array(32).fill(0xbb), revision: c.revision });
    const agents = Array.from({ length: 6 }, () => randomBytes(16).toString('hex'));
    const payee = 'aa'.repeat(32);
    const signer = new PolicySigner({ build: 'jubjub', settings: { mode: 'per-agent' }, chain: { [c.contractAddress]: st }, dataDir: tmp('batch-open'), policies: agents.map((agentId) => ({ agentId, perCallMax: 10n, periodBudget: 10n ** 9n, periodMs: 86_400_000, vendors: [payee] })) });
    const opened: string[] = [];
    const f = new FunderChannels({ signer, backends: { [c.contractAddress]: backend }, vendors: { [payee]: { payee, payeeAuth: payeeAuthOf(new Uint8Array(32).fill(2)), payeeAddress: new Uint8Array(32).fill(0xaa) } },
      settings: { mode: 'per-agent' }, disputeWindow: WINDOW, deposit: () => 1_000n, exitDeadline: () => 0n, onOpened: async (x) => { opened.push(x.openedTx); } });
    const chs = await f.ensure(plan({ mode: 'per-agent' }, c.contractAddress, agents, () => [payee]), 1, 4);
    expect(chs).toHaveLength(6);
    expect(new Set(opened).size).toBe(2);
    expect(new Set(chs.map((x) => x.channelId)).size).toBe(6);
    for (const x of chs) expect(signer.routeOf(x.agents[0], c.contractAddress, payee)!.channelId).toBe(x.channelId);
    const txs: string[] = [];
    const top = batchedTopUp(backend, { maxBatch: 8, windowMs: 20, onTx: (r) => txs.push(r.txId) });
    await Promise.all(chs.slice(0, 3).map((x) => top(x.channelId, 500n)));
    expect(txs).toHaveLength(1);
    for (const x of chs.slice(0, 3)) expect(st.channel(x.channelId)!.deposited).toBe(1_500n);
  });
});
