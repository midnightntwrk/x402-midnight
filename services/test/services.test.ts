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
 * M2 (unshielded) SDK and services, against the contract simulator (SPEC test
 * plan 2). Both verifier builds. FR / test-plan ids are in each describe title;
 * RESULTS.md maps every test to its requirement.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import http from 'node:http';
import { writeFileSync, chmodSync } from 'node:fs';
import path from 'node:path';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { unshieldedChainState, PushEventSource, ChainStateError, txFailed } from '@mn-x402/chain';
import { ProviderFailedError } from '@midnightntwrk/midnight-js-contracts';
import { BUILDS, type BuildName } from '@mn-x402/contracts/channel';
import {
  PayerClient, requestHash, nextReceiptHead, verifyReceipt, voucherVerifier, encodeEnvelope, encodePayload, decodePayload,
  HEADER_PAYMENT, X402_VERSION, SCHEME, type Receipt, type VoucherPayload,
} from '@mn-x402/sdk';
import {
  PolicyRefusal, VoucherRejected, X402_CODES, ChannelManager, DripFunder, ProvingQueue, auditUnshielded, auditCsv,
  policySignerServer, listen, Facilitator, UnshieldedSettlement, type ExportRecord, type Settlement,
} from '../src/index.js';
import { makeWorld, schemeFor, hex, tmp, PAYEE_ADDR, PRICE, WINDOW, type World } from './world.js';

/** A voucher signed directly with the voucher key, bypassing policy (a misbehaving or compromised signer). */
async function rogueVoucher(w: World, prev: { cumulative: bigint; head: bigint }, charge = PRICE, path = '/rogue') {
  const nonce = 'ab'.repeat(16);
  const rh = requestHash({ method: 'GET', url: path, nonce });
  const cumulative = prev.cumulative + charge;
  const receiptHead = nextReceiptHead(prev.head, rh, charge);
  const sig = await w.scheme.sign(w.chain.contractAddress, w.channelId, cumulative, receiptHead);
  return { payload: { channelId: w.channelId, cumulative, receiptHead, requestHash: rh, requestNonce: nonce, charge, sig } as VoucherPayload, req: { method: 'GET', path } };
}

const lastOf = (w: World) => { const l = w.signer.latestSigned(w.channelId); return { cumulative: l.latestSignedCumulative, head: l.receiptHead }; };

// ---- SDK: receipts (build-independent) -------------------------------------------
describe('FR-13 / FR-22 verifyReceipt', () => {
  const chain = (n: number): Receipt[] => {
    let head = 0n, cum = 0n;
    return Array.from({ length: n }, (_, i) => {
      const rh = requestHash({ method: 'GET', url: `/r/${i}`, nonce: i.toString(16).padStart(16, '0') });
      head = nextReceiptHead(head, rh, 5n); cum += 5n;
      return { requestHash: rh, charge: 5n, cumulative: cum, receiptHead: head };
    });
  };
  const anchor = (rs: Receipt[]) => ({ startHead: 0n, startCumulative: 0n, anchoredHead: rs[rs.length - 1].receiptHead });
  it('accepts a real chain, including a segment that starts after an earlier anchor', () => {
    const rs = chain(20);
    expect(verifyReceipt(rs, anchor(rs))).toEqual({ ok: true });
    expect(verifyReceipt(rs.slice(8), { startHead: rs[7].receiptHead, startCumulative: rs[7].cumulative, anchoredHead: rs[19].receiptHead })).toEqual({ ok: true });
  });
  it('rejects a gap, a reorder and an extra payment', () => {
    const rs = chain(10);
    const a = anchor(rs);
    expect(verifyReceipt([...rs.slice(0, 4), ...rs.slice(5)], a)).toMatchObject({ ok: false, index: 4 });
    expect(verifyReceipt([rs[0], rs[2], rs[1], ...rs.slice(3)], a)).toMatchObject({ ok: false, index: 1 });
    const extra = { ...rs[3], requestHash: rs[3].requestHash + 1n };
    expect(verifyReceipt([...rs.slice(0, 4), extra, ...rs.slice(4)], a)).toMatchObject({ ok: false, index: 4 });
  });
  it('rejects a chain that does not reach the anchored head', () => {
    const rs = chain(5);
    expect(verifyReceipt(rs.slice(0, 4), anchor(rs))).toMatchObject({ ok: false, index: 4 });
  });
});

describe('chain-state interface (SPEC rule 13)', () => {
  it('fails closed on an unknown event version, and every later read throws', async () => {
    const src = new PushEventSource();
    const name = Buffer.from('x402mb/ChannelOpened'.padEnd(32, '\0')).toString('hex');
    src.push(name, '02' + '00'.repeat(255));
    const st = unshieldedChainState('00', src);
    await expect(st.ready()).rejects.toThrow('unknown event version 2');
    expect(() => st.channel(1n)).toThrow(ChainStateError);
  });
  it('dedups at-least-once redelivery by event id and ignores other contracts\' events', async () => {
    let deliver!: (e: any) => void;
    const st = unshieldedChainState('00', { start: async (on) => { deliver = on; return { lastExistingId: null, stop() {} }; } });
    await st.ready();
    const payload = (dep: number) => '01' + '07'.padEnd(64, '0') + dep.toString(16).padStart(2, '0').padEnd(32, '0') + '00'.repeat(191);
    const opened = { id: 1, name: Buffer.from('x402mb/ChannelOpened'.padEnd(32, '\0')).toString('hex'), payload: payload(50) };
    deliver(opened); deliver(opened);
    deliver({ id: 2, name: Buffer.from('other/Thing'.padEnd(32, '\0')).toString('hex'), payload: '' });
    expect(st.history().length).toBe(1);
    expect(st.channel(7n)).toMatchObject({ deposited: 50n, status: 'Open' });
  });
});

describe.each(BUILDS)('M2 services (%s build)', (build: BuildName) => {
  let w: World;
  beforeEach(async () => { w = await makeWorld(build); });

  // ---- SDK: voucher round trip ---------------------------------------------------------
  describe('FR-03 / FR-04 sign/verify round trip against voucherDigest', () => {
    it('verifies a signed voucher and rejects any changed field, another key or another deployment', async () => {
      const key = await w.scheme.voucherKey();
      const v = { channelId: w.channelId, cumulative: 70n, receiptHead: 9n, sig: await w.scheme.sign(w.chain.contractAddress, w.channelId, 70n, 9n) };
      const verify = voucherVerifier(build, w.chain.contractAddress, key);
      expect(verify(v)).toBe(true);
      expect(verify({ ...v, cumulative: 71n })).toBe(false);
      expect(verify({ ...v, receiptHead: 8n })).toBe(false);
      expect(verify({ ...v, channelId: w.channelId + 1n })).toBe(false);
      const otherKey = build === 'jubjub' ? RT.jubjubSchnorrVerifyingKey(42n) : await schemeFor('jubjub').voucherKey().then(() => ({ x: 1n, y: 2n, identity: false }));
      expect(voucherVerifier(build, w.chain.contractAddress, otherKey)(v)).toBe(false);
      expect(voucherVerifier(build, RT.sampleContractAddress(), key)(v)).toBe(false);
    });
    it('the on-chain claim accepts what the off-chain verifier accepts', async () => {
      const { payload } = await w.voucherFor();
      expect(voucherVerifier(build, w.chain.contractAddress, await w.scheme.voucherKey())(payload)).toBe(true);
      await w.anyone.claim(payload);
      expect(w.state.channel(w.channelId)!.claimed).toBe(PRICE);
    });
  });

  // ---- policy signer ------------------------------------------------------------------
  describe('FR-11 policy signer', () => {
    const req = (charge: bigint, over: Record<string, string> = {}) => ({
      agentId: 'agent-1', contractAddress: w.chain.contractAddress, channelId: w.channelId.toString(), payee: hex(PAYEE_ADDR),
      requestHash: '5', charge: charge.toString(), ...over,
    });
    const refusal = async (p: Promise<unknown>, code: string) => {
      await expect(p).rejects.toBeInstanceOf(PolicyRefusal);
      await expect(p).rejects.toThrow(new RegExp(`^${code}:`));
    };
    it('boundary: cumulative = deposited is signed; deposited + 1 is refused', async () => {
      await w.signer.sign(req(999n));
      const r = await w.signer.sign(req(1n));
      expect(r.cumulative).toBe('1000');
      await refusal(w.signer.sign(req(1n)), 'over-cap');
    });
    it('boundary: deposited 1,000 / claimed 400 / cumulative 700 is signed (cap is deposited, not deposited - claimed)', async () => {
      const r400 = await w.signer.sign(req(400n));
      await w.anyone.claim({ channelId: w.channelId, cumulative: 400n, receiptHead: BigInt(r400.receiptHead), sig: await w.scheme.sign(w.chain.contractAddress, w.channelId, 400n, BigInt(r400.receiptHead)) });
      expect(w.state.channel(w.channelId)).toMatchObject({ deposited: 1_000n, claimed: 400n });
      expect((await w.signer.sign(req(300n))).cumulative).toBe('700');
    });
    it('refuses over the per-call max, over the period budget, a wrong payee, another channel, and an unknown agent', async () => {
      const s = w.newSigner({ perCallMax: 50n, periodBudget: 120n });
      await refusal(s.sign(req(51n)), 'over-per-call-max');
      await s.sign(req(50n)); await s.sign(req(50n));
      await refusal(s.sign(req(21n)), 'over-budget');
      await refusal(s.sign(req(1n, { payee: 'cc'.repeat(32) })), 'wrong-payee');
      await refusal(s.sign(req(1n, { channelId: (w.channelId + 1n).toString() })), 'wrong-channel');
      await refusal(s.sign(req(1n, { agentId: 'agent-2' })), 'unknown-agent');
      await refusal(s.sign(req(0n)), 'bad-charge');
    });
    it('the period budget resets after the period', async () => {
      let now = 1_000_000;
      const s = new (w.signer.constructor as any)({ scheme: w.scheme, policies: [{ ...w.policy, periodBudget: 20n, periodMs: 1_000 }], chain: { [w.chain.contractAddress]: w.state }, dataDir: w.signerDir + '-p', now: () => now });
      await s.sign(req(20n));
      await refusal(s.sign(req(1n)), 'over-budget');
      now += 1_000;
      expect((await s.sign(req(1n))).cumulative).toBe('21');
    });
    it('refuses after revoke (kill switch), over HTTP, and the admin token guards /revoke', async () => {
      const srv = policySignerServer(w.signer, { adminToken: 'test-token' });
      const url = await listen(srv);
      try {
        const post = (p: string, body: unknown, auth?: string) => fetch(new URL(p, url), { method: 'POST', headers: { 'content-type': 'application/json', ...(auth ? { authorization: auth } : {}) }, body: JSON.stringify(body) });
        expect((await post('/sign', req(10n))).status).toBe(200);
        expect((await post('/revoke', { agentId: 'agent-1' })).status).toBe(401);
        expect((await post('/revoke', { agentId: 'agent-1' }, 'Bearer test-token')).status).toBe(200);
        const r = await post('/sign', req(10n));
        expect([r.status, (await r.json()).code]).toEqual([403, 'revoked']);
        const g = await (await fetch(new URL(`/channels/${w.channelId}`, url))).json();
        expect(g.latestSignedCumulative).toBe('10');
      } finally { srv.close(); }
    });
    // FR-11's bound is 10 ms and holds locally. On shared CI runners the fsync in the write-ahead append can stall:
    // one Node 24 run measured p50 4.9 ms but p95 50 ms (2026-12-01), while every other run stayed under 8 ms. CI
    // still measures and logs p95 but asserts only MN_SIGN_P95_BUDGET_MS (generous); local runs keep the 10 ms bound.
    it('sign latency p95 < 10 ms (policy checks, signing, one fsynced write-ahead append)', async () => {
      const wb = await makeWorld(build, { deposit: 10_000n });
      for (let i = 0; i < 300; i++) await wb.voucherFor();
      const sorted = wb.signer.signMs.slice(50).sort((a, b) => a - b);
      const p95 = sorted[Math.floor(sorted.length * 0.95)];
      console.log(`${build} sign p50=${sorted[Math.floor(sorted.length / 2)].toFixed(2)} ms p95=${p95.toFixed(2)} ms (n=${sorted.length})`);
      expect(p95).toBeLessThan(Number(process.env.MN_SIGN_P95_BUDGET_MS ?? 10));
    }, 60_000);
    it('signs nothing after ExitStarted', async () => {
      await w.signer.sign(req(10n));
      await w.funder.startExit(w.channelId, w.deadline());
      expect(w.state.channel(w.channelId)!.status).toBe('Exiting');
      await refusal(w.signer.sign(req(10n)), 'channel-not-open');
    });
    it('counters survive a restart: cumulative, receipt head, spend and revocation', async () => {
      const a = await w.signer.sign(req(10n));
      const b = await w.signer.sign(req(15n));
      const s2 = w.newSigner();
      expect(s2.latestSigned(w.channelId)).toMatchObject({ latestSignedCumulative: 25n, receiptHead: BigInt(b.receiptHead) });
      const c = await s2.sign(req(5n));
      expect(c.cumulative).toBe('30');
      expect(BigInt(c.receiptHead)).toBe(nextReceiptHead(BigInt(b.receiptHead), 5n, 5n));
      expect(a.receiptHead).not.toBe(b.receiptHead);
      await s2.revoke('agent-1');
      await refusal(w.newSigner().sign(req(1n)), 'revoked');
      expect(w.newSigner().exportLog().map((r) => r.cumulative)).toEqual([10n, 25n, 30n]);
    });
  });

  // ---- payee middleware -------------------------------------------------------------------
  describe('FR-04 / FR-13 payee middleware', () => {
    const rejected = async (p: Promise<unknown>, code: string) => {
      await expect(p).rejects.toBeInstanceOf(VoucherRejected);
      await expect(p).rejects.toThrow(new RegExp(`^${code}:`));
    };
    it('boundary: cumulative = deposited is accepted; deposited + 1 is refused', async () => {
      for (let i = 0; i < 100; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      expect(w.gate.latestVoucher(w.channelId)!.cumulative).toBe(1_000n);
      const over = await rogueVoucher(w, lastOf(w), 1n);
      // charge must equal the price, so a 1-unit over-cap voucher needs a gate priced at 1.
      const g1 = new (w.gate.constructor as any)({ ...w.gate.cfg, price: 1n, dataDir: w.payeeDir, depositLagMs: 100 }, w.state, w.chain.registry());
      await g1.register(w.channelId);
      await rejected(g1.accept(over.payload, over.req), 'over-cap');
    });
    it('boundary: deposited 1,000 / claimed 400 / cumulative 700 is accepted', async () => {
      for (let i = 0; i < 40; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      expect(w.state.channel(w.channelId)).toMatchObject({ deposited: 1_000n, claimed: 400n });
      for (let i = 0; i < 30; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      expect(w.gate.latestVoucher(w.channelId)!.cumulative).toBe(700n);
      expect(w.gate.unsettled(w.channelId)).toBe(300n);
    });
    it('accepts nothing after ExitStarted (withdrawal_pending, spec v0.5)', async () => {
      const v1 = await w.voucherFor(); await w.gate.accept(v1.payload, v1.req);
      const v2 = await rogueVoucher(w, lastOf(w));
      await w.funder.startExit(w.channelId, w.deadline());
      await rejected(w.gate.accept(v2.payload, v2.req), 'channel-exiting');
      expect(X402_CODES['channel-exiting']).toBe('invalid_batch_settlement_midnight_withdrawal_pending');
    });
    it('rejects a forged signature, a replay, a voucher for another request, a skipped receipt and a wrong charge', async () => {
      const v = await w.voucherFor('/a');
      const forged = build === 'jubjub' ? { ...(v.payload.sig as any), response: (v.payload.sig as any).response + 1n } : { ...(v.payload.sig as any), s: (v.payload.sig as any).s + 1n };
      await rejected(w.gate.accept({ ...v.payload, sig: forged }, v.req), 'bad-signature');
      await rejected(w.gate.accept(v.payload, { method: 'GET', path: '/b' }), 'wrong-request-hash');
      await w.gate.accept(v.payload, v.req);
      // The same voucher for the same request again is a retry (spec v0.2): served, nothing charged or stored.
      const n = w.gate.exportReceipts().length;
      expect((await w.gate.accept(v.payload, v.req)).retry).toBe(true);
      expect(w.gate.exportReceipts().length).toBe(n);
      const next = await w.voucherFor('/c');
      await rejected(w.gate.accept({ ...next.payload, receiptHead: next.payload.receiptHead + 1n }, next.req), 'wrong-receipt-head');
      await rejected(w.gate.accept({ ...next.payload, charge: 11n }, next.req), 'wrong-charge');
      // Once a newer voucher is accepted, the older one is a replay again.
      await w.gate.accept(next.payload, next.req);
      await rejected(w.gate.accept(v.payload, v.req), 'wrong-cumulative');
    });
    it('a retry is answered only within maxTimeoutSeconds of the acceptance; later it is refused (wrong-cumulative)', async () => {
      let t = Date.now();
      const g = new (w.gate.constructor as any)({ ...w.gate.cfg, dataDir: tmp('retry-window'), now: () => t }, w.state, w.chain.registry());
      await g.register(w.channelId);
      const v = await w.voucherFor('/rw');
      await g.accept(v.payload, v.req);
      t += 299_000;
      expect((await g.accept(v.payload, v.req)).retry).toBe(true);
      t += 2_000;
      await rejected(g.accept(v.payload, v.req), 'wrong-cumulative');
    });
    it('the receipt store survives a restart (lastAccepted and head carry over)', async () => {
      for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      const g2 = await w.newGate();
      expect(g2.latestVoucher(w.channelId)!.cumulative).toBe(30n);
      const v = await w.voucherFor(); await g2.accept(v.payload, v.req);
      expect(g2.exportReceipts().length).toBe(4);
    });
    it('refuses to register a channel that pays someone else', async () => {
      const other = await w.funder.open({ nonce: 9n, voucherKey: await w.scheme.voucherKey(), payeeAuth: new Uint8Array(32), payeeAddress: new Uint8Array(32).fill(0xcc), funderRefund: new Uint8Array(32).fill(0xbb), amount: 10n, disputeWindow: WINDOW });
      await expect(w.gate.register(other.channelId)).rejects.toThrow('not this payee');
    });
    it('verifies a payload\'s signature once (verify hook, then accept); a payload changed in between is verified again', async () => {
      const v = await w.voucherFor();
      w.gate.check(v.payload, v.req);
      const n = w.gate.verifyMs.length;
      await w.gate.accept(v.payload, v.req);
      expect(w.gate.verifyMs.length).toBe(n); // no second signature check
      const next = await w.voucherFor();
      const mutable: any = { ...next.payload };
      w.gate.check(mutable, next.req);
      mutable.sig = build === 'jubjub' ? { ...mutable.sig, response: mutable.sig.response + 1n } : { ...mutable.sig, s: mutable.sig.s + 1n };
      await rejected(w.gate.accept(mutable, next.req), 'bad-signature');
    });
    it('group commit: concurrent receipts on many channels are all durable before serving', async () => {
      const ids = [w.channelId];
      for (const n of [2n, 3n, 4n]) ids.push(await w.open(n, 1_000n)); // sequential: the simulator is one state
      for (const id of ids.slice(1)) await w.gate.register(id);
      const signer = w.newSigner();
      for (const id of ids.slice(1)) signer.addPolicy({ ...w.policy, agentId: `ag-${id}`, channelId: id });
      const per = async (id: bigint, agentId: string) => {
        for (let i = 0; i < 10; i++) {
          const nonce = RT.sampleContractAddress().slice(0, 32), path = `/g/${id}/${i}`;
          const rh = requestHash({ method: 'GET', url: path, nonce });
          const r = await signer.sign({ agentId, contractAddress: w.chain.contractAddress, channelId: id.toString(), payee: w.policy.payee!, requestHash: rh.toString(), charge: PRICE.toString() });
          const payload = decodePayload(build, encodePayload({ channelId: id, cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: rh, requestNonce: nonce, charge: PRICE, sig: r.sig as any }));
          await w.gate.accept(payload, { method: 'GET', path });
        }
      };
      await Promise.all(ids.map((id, i) => per(id, i === 0 ? 'agent-1' : `ag-${id}`)));
      const g2 = await w.newGate(); // reloads from disk
      for (const id of ids.slice(1)) await g2.register(id);
      expect(g2.exportReceipts().length).toBe(40);
      for (const id of ids) expect(g2.latestVoucher(id)!.cumulative).toBe(100n);
    });
    it('a voucher above a deposit this payee has not seen yet waits for its chain state (signer saw the top-up first)', async () => {
      const real = w.state;
      let lagging = true;
      // The payee's view of the channel misses the latest top-up until it "arrives".
      const view = (id: bigint) => { const v = real.channel(id); return v && lagging ? { ...v, deposited: 1_000n } : v; };
      const listeners = new Set<() => void>();
      const lag: any = { ...real, channel: view, waitFor: (id: bigint, pred: any, ms = 1_000) => new Promise((res, rej) => {
        const tick = () => { if (pred(view(id))) { listeners.delete(tick); res(view(id)); } };
        listeners.add(tick); tick(); setTimeout(() => { listeners.delete(tick); rej(new Error('timeout')); }, ms);
      }) };
      const g = new (w.gate.constructor as any)({ ...w.gate.cfg, dataDir: tmp('lag'), depositLagMs: 5_000 }, lag, w.chain.registry());
      await g.register(w.channelId);
      const signer = w.newSigner();
      for (let i = 0; i < 100; i++) { const v = await w.voucherFor(undefined, signer); await g.accept(v.payload, v.req); }
      await w.funder.topUp(w.channelId, 500n);
      await real.waitFor(w.channelId, (v) => v?.deposited === 1_500n, 5_000);
      const v101 = await w.voucherFor(undefined, signer); // the signer already sees 1,500
      const accepted = g.accept(v101.payload, v101.req);
      setTimeout(() => { lagging = false; for (const l of [...listeners]) l(); }, 200);
      await expect(accepted).resolves.toMatchObject({ cumulative: 1_010n });
      expect(g.depositWaits).toBe(1);
      // The wait is bounded: a view that never catches up still refuses (same receipt store, so last = 1,010).
      const dir = g.cfg.dataDir;
      const stuck: any = { ...real, channel: (id: bigint) => { const v = real.channel(id); return v && { ...v, deposited: 1_010n }; },
        waitFor: (_id: bigint, _p: any, ms = 1_000) => new Promise((_r, rej) => setTimeout(() => rej(new Error('timeout')), ms)) };
      const g3 = new (w.gate.constructor as any)({ ...w.gate.cfg, dataDir: dir, depositLagMs: 300 }, stuck, w.chain.registry());
      await g3.register(w.channelId);
      const v102 = await w.voucherFor(undefined, signer);
      const t0 = Date.now();
      await rejected(g3.accept(v102.payload, v102.req), 'over-cap');
      expect(Date.now() - t0).toBeGreaterThanOrEqual(250);
    });
    it('SR-07: 50 parallel copies of one voucher through the middleware: one charge, one computation, 49 identical replayed responses', async () => {
      for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      const v = await w.voucherFor('/race');
      let computed = 0;
      const url = await listen(http.createServer(w.gate.middleware((_q, r) => { computed++; r.writeHead(200, { 'content-type': 'application/json' }); r.end(JSON.stringify({ n: computed })); })));
      const header = encodeEnvelope({ x402Version: X402_VERSION, scheme: SCHEME, network: 'midnight:undeployed', kind: 'voucher', payload: encodePayload(v.payload) });
      const res = await Promise.all(Array.from({ length: 50 }, () => fetch(`${url}/race`, { headers: { [HEADER_PAYMENT]: header } })));
      expect(res.map((r) => r.status)).toEqual(Array(50).fill(200));
      const bodies = await Promise.all(res.map((r) => r.text()));
      expect(new Set(bodies)).toEqual(new Set(['{"n":1}']));
      expect(computed).toBe(1);
      expect(w.gate.latestVoucher(w.channelId)!.cumulative).toBe(40n);
      expect(w.gate.exportReceipts().length).toBe(4);
    });
    it('below the middleware (no response to replay): one charge, at most one re-serve, the rest refused', async () => {
      const v = await w.voucherFor();
      const results = await Promise.allSettled(Array.from({ length: 50 }, () => w.gate.accept(v.payload, v.req)));
      const ok = results.filter((r): r is PromiseFulfilledResult<any> => r.status === 'fulfilled');
      expect(ok.length).toBe(2);
      expect(ok.filter((r) => !r.value.retry).length).toBe(1);
      expect(results.filter((r: any) => r.status === 'rejected').every((r: any) => /^retry-exhausted:/.test(r.reason.message))).toBe(true);
      expect(w.gate.exportReceipts().length).toBe(1);
    });
    it('SR-07: 50 distinct vouchers for the same step (voucher key used outside the signer): exactly one is accepted', async () => {
      const prev = lastOf(w);
      const forks = await Promise.all(Array.from({ length: 50 }, (_, i) => rogueVoucher(w, prev, PRICE, `/fork/${i}`)));
      const results = await Promise.allSettled(forks.map((f) => w.gate.accept(f.payload, f.req)));
      expect(results.filter((r) => r.status === 'fulfilled').length).toBe(1);
      expect(w.gate.latestVoucher(w.channelId)!.cumulative).toBe(prev.cumulative + PRICE);
    });
    it('a receipt that cannot be made durable fails the gate closed', async () => {
      const dir = tmp('broken');
      writeFileSync(path.join(dir, 'payee-receipts.jsonl'), '');
      chmodSync(path.join(dir, 'payee-receipts.jsonl'), 0o444); // readable, not writable: the receipt cannot be written
      const g = new (w.gate.constructor as any)({ ...w.gate.cfg, dataDir: dir }, w.state, w.chain.registry());
      await g.register(w.channelId);
      const v = await w.voucherFor();
      await expect(g.accept(v.payload, v.req)).rejects.toThrow();
      const v2 = await w.voucherFor();
      await expect(g.accept(v2.payload, v2.req)).rejects.toThrow(/receipt store failed/);
    });
    it('FR-04: off-chain verification p95 < 5 ms (no chain call on the hot path)', async () => {
      // The signer runs in its own process in production: sign first, then time the payee alone.
      const wb = await makeWorld(build, { deposit: 10_000n });
      const vs = [];
      for (let i = 0; i < 300; i++) vs.push(await wb.voucherFor());
      for (const v of vs) await wb.gate.accept(v.payload, v.req);
      const sorted = wb.gate.verifyMs.slice(50).sort((a, b) => a - b); // first 50: warm-up
      const p95 = sorted[Math.floor(sorted.length * 0.95)];
      console.log(`${build} verify p50=${sorted[Math.floor(sorted.length / 2)].toFixed(2)} ms p95=${p95.toFixed(2)} ms (n=${sorted.length})`);
      // FR-04's 5 ms is the requirement on a developer machine; CI's shared runners set a looser budget (ci.yml).
      expect(p95).toBeLessThan(Number(process.env.MN_VERIFY_P95_BUDGET_MS ?? 5));
    }, 60_000);
  });

  // ---- end to end over HTTP --------------------------------------------------------------
  describe('FR-14 payer SDK -> policy signer -> payee over HTTP; deposit payloads rejected', () => {
    let servers: http.Server[] = [];
    afterEach(() => { for (const s of servers) s.close(); servers = []; });
    it('pays 50 calls with vouchers, then the facilitator settles the latest one', async () => {
      const signerSrv = policySignerServer(w.signer); servers.push(signerSrv);
      const api = http.createServer(w.gate.middleware((_req, res) => { res.writeHead(200); res.end('ok'); })); servers.push(api);
      const [signerUrl, apiUrl] = await Promise.all([listen(signerSrv), listen(api)]);
      const payer = new PayerClient({ agentId: 'agent-1', signerUrl, network: 'midnight:undeployed', channels: { [w.chain.contractAddress]: { channelId: w.channelId, build } } });
      for (let i = 0; i < 50; i++) expect((await payer.fetch(`${apiUrl}/v1/data?i=${i}`)).status).toBe(200);
      expect(payer.paid).toBe(50);
      expect(w.gate.latestVoucher(w.channelId)!.cumulative).toBe(500n);
      const r = await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      expect(r.kind).toBe('claim');
      expect(w.state.channel(w.channelId)!.claimed).toBe(500n);
      expect(w.chain.payouts.at(-1)).toMatchObject({ to: hex(PAYEE_ADDR), amount: 500n });
      // A request-path deposit is rejected with a clear error.
      const dep = encodeEnvelope({ x402Version: X402_VERSION, scheme: SCHEME, network: 'midnight:undeployed', kind: 'deposit', payload: '{}' });
      const res = await fetch(`${apiUrl}/v1/data`, { headers: { [HEADER_PAYMENT]: dep } });
      expect(res.status).toBe(402);
      expect((await res.json()).error).toMatch(/deposit payloads are not accepted/);
    });
  });

  // ---- facilitator queue -----------------------------------------------------------------
  describe('FR-10 facilitator proving queue', () => {
    it('SR-06 DUST reserve: with the ordinary wallet out of DUST, the exit settlement (closeByPayee) lands through the reserve wallet; ordinary ones fail', async () => {
      const noDust: Settlement = { custody: 'unshielded', settle: async () => { throw new Error('could not balance dust: no DUST available'); }, close: async () => { throw new Error('could not balance dust'); } };
      const fac = new Facilitator(w.state, noDust, new ProvingQueue(2, 1), { attempts: 1, delayMs: 1 }, new UnshieldedSettlement(w.anyone, w.payee));
      for (let i = 0; i < 4; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await expect(fac.settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow(/could not balance dust/);
      await w.funder.startExit(w.channelId, w.deadline());
      await expect(fac.settle(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' })).rejects.toThrow(/channel exiting: claim is refused/);
      const r = await fac.close(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' });
      expect(r.kind).toBe('close');
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 40n, status: 'RefundPending' }); // the funder's refund is its own (not from the reserve)
    });
    it('a call refused because it was built on stale state (node 104, "mismatch between expected") is rebuilt and resubmitted, within the cap', async () => {
      const real = new UnshieldedSettlement(w.anyone, w.payee);
      const stale = (how: 'code' | 'message' | 'cause' | 'chain') => how === 'chain'
        ? new Error('claim: submitTx rejected the transaction', { cause: new Error('SubmissionError (node: Custom error: 104)', { cause: new Error('RpcError: 1010: Invalid Transaction: Custom error: 104') }) })
        : Object.assign(new Error(how === 'message'
        ? 'claim: guaranteed execution would fail: mismatch between expected (<[…]>)' : 'claim: submitTx rejected the transaction (circuit \'claim\')'),
        how === 'code' ? { nodeError: 104 } : how === 'cause' ? { causes: [{ class: 'SubmissionError', message: 'Transaction is invalid and was rejected by the node (node: Custom error: 104)' }] } : {});
      for (const how of ['code', 'message', 'cause', 'chain'] as const) {
        let builds = 0;
        const s: Settlement = { custody: 'unshielded', settle: async (v) => { builds++; if (builds === 1) throw stale(how); return real.settle(v); }, close: (v) => real.close(v) };
        const fac = new Facilitator(w.state, s, new ProvingQueue(1), { attempts: 2, delayMs: 1 });
        const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req);
        const r = await fac.settle(w.gate.latestVoucher(w.channelId)!);
        expect(builds, how).toBe(2); // rebuilt: settle runs again, so the call is built from the state the chain now holds
        expect(r.contentionRetries, how).toBe(1);
        expect(r.retryReasons?.[0], how).toMatch(/^stale-state: /);
        await w.state.waitFor(w.channelId, (c) => c?.claimed === v.payload.cumulative, 5_000);
      }
      // Bounded: always stale gives up after the cap; another node error is not retried at all.
      let n = 0;
      const always: Settlement = { custody: 'unshielded', settle: async () => { n++; throw stale('code'); }, close: (v) => real.close(v) };
      const v2 = await w.voucherFor(); await w.gate.accept(v2.payload, v2.req);
      n = 0;
      await expect(new Facilitator(w.state, always, new ProvingQueue(1), { attempts: 2, delayMs: 1 }).settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow(/submitTx rejected/);
      expect(n).toBe(3);
      let m = 0;
      const other: Settlement = { custody: 'unshielded', settle: async () => { m++; throw Object.assign(new Error('claim: rejected'), { nodeError: 170 }); }, close: (v) => real.close(v) };
      await expect(new Facilitator(w.state, other, new ProvingQueue(1), { attempts: 2, delayMs: 1 }).settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow(/rejected/);
      expect(m).toBe(1);
    });
    it('DUST contention as midnight-js delivers it (wallet failure only on the sanitized cause) is retried, bounded, and logged', async () => {
      // The form recorded on the local devnet, 2026-11-30 (one DUST coin, two settlements at once).
      const contention = () => txFailed('claim', new ProviderFailedError('balanceTx', 'claim',
        new Error('(FiberFailure) Wallet.InsufficientFunds: Insufficient Funds: could not balance dust', { cause: new Error('Wallet.InsufficientFunds: Insufficient Funds: could not balance dust') })));
      const real = new UnshieldedSettlement(w.anyone, w.payee);
      let failures = 1;
      const flaky: Settlement = { custody: 'unshielded', settle: async (v) => { if (failures-- > 0) throw contention(); return real.settle(v); }, close: (v) => real.close(v) };
      const fac = new Facilitator(w.state, flaky, new ProvingQueue(1), { attempts: 2, delayMs: 1 });
      for (let i = 0; i < 4; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      const r = await fac.settle(w.gate.latestVoucher(w.channelId)!);
      expect(r.contentionRetries).toBe(1);
      expect(r.retryReasons).toEqual(['dust-contention: (FiberFailure) Wallet.InsufficientFunds: Insufficient Funds: could not balance dust <- Wallet.InsufficientFunds: Insufficient Funds: could not balance dust']);
      // Bounded: past the attempts it fails with the cause in the message.
      const always: Settlement = { custody: 'unshielded', settle: async () => { throw contention(); }, close: async () => { throw contention(); } };
      const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req);
      await expect(new Facilitator(w.state, always, new ProvingQueue(1), { attempts: 2, delayMs: 1 }).settle(w.gate.latestVoucher(w.channelId)!))
        .rejects.toThrow(/balanceTx rejected the transaction .* <- \(FiberFailure\) Wallet\.InsufficientFunds/);
    });
    it('SR-06: a slot reserved for exit claims: busy ordinary settlements never delay an exit claim', async () => {
      const q = new ProvingQueue(2, 1);
      const gates: Array<() => void> = [];
      const hold = () => new Promise<void>((r) => gates.push(r));
      const order: string[] = [];
      const n1 = q.run('n1', async () => { order.push('n1'); await hold(); });
      const n2 = q.run('n2', async () => { order.push('n2'); await hold(); }); // must wait: only one ordinary slot
      await new Promise((r) => setTimeout(r, 10));
      expect(order).toEqual(['n1']);
      const e1 = q.run('e1', async () => { order.push('e1'); }, 'exit'); // takes the reserved slot at once
      await e1;
      expect(order).toEqual(['n1', 'e1']);
      gates[0](); await n1;
      await new Promise((r) => setTimeout(r, 10));
      expect(order).toEqual(['n1', 'e1', 'n2']);
      gates[1](); await n2;
      expect(() => new ProvingQueue(1, 1)).toThrow(/at least one slot/);
    });
    it('honors the concurrency limit and records depth and wait time (lifecycle d shape)', async () => {
      const q = new ProvingQueue(1);
      let running = 0, peak = 0;
      const job = () => q.run('j', async () => { running++; peak = Math.max(peak, running); await new Promise((r) => setTimeout(r, 20)); running--; return 1; });
      const out = await Promise.all([job(), job(), job()]);
      expect(peak).toBe(1);
      expect(q.maxDepth).toBe(3);
      expect(out.map((o) => o.depthAtEnqueue)).toEqual([0, 1, 2]);
      expect(out[2].waitMs).toBeGreaterThanOrEqual(30);
      expect(ProvingQueue.defaultConcurrency('p256')).toBe(1);
    });
    it('retries a settle that failed on DUST contention and records it; other failures are not retried', async () => {
      const { TxFailedError } = await import('@mn-x402/chain');
      const { Facilitator: F, UnshieldedSettlement: U, ProvingQueue: Q } = await import('../src/index.js');
      let calls = 0;
      const flaky = { ...w.anyone, claim: async (v: any) => { if (++calls <= 2) throw new TxFailedError('claim: Insufficient Funds: could not balance dust', null); return w.anyone.claim(v); } };
      const f = new F(w.state, new U(flaky, w.payee), new Q(1), { attempts: 3, delayMs: 5 });
      for (let i = 0; i < 2; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      const r = await f.settle(w.gate.latestVoucher(w.channelId)!);
      expect([calls, r.contentionRetries, w.state.channel(w.channelId)!.claimed]).toEqual([3, 2, 20n]);
      const broken = { ...w.anyone, claim: async () => { calls++; throw new TxFailedError('claim: node rejected (170)', 170); } };
      const g = new F(w.state, new U(broken, w.payee), new Q(1), { attempts: 3, delayMs: 5 });
      const v3 = await w.voucherFor(); await w.gate.accept(v3.payload, v3.req);
      calls = 0;
      await expect(g.settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow('170');
      expect(calls).toBe(1);
    });
    it('retries a settle whose submission lost the node RPC connection (Stagenet 1000 Normal Closure)', async () => {
      const { TxFailedError } = await import('@mn-x402/chain');
      const { Facilitator: F, UnshieldedSettlement: U, ProvingQueue: Q } = await import('../src/index.js');
      let calls = 0;
      const dropped = { ...w.anyone, claim: async (v: any) => {
        if (++calls === 1) throw new TxFailedError("claim: Unexpected error submitting scoped transaction '<unnamed>': Error: Transaction submission error | Transaction submission failed | disconnected from wss://rpc.stagenet.shielded.tools/: 1000:: Normal Closure", null);
        return w.anyone.claim(v);
      } };
      const f = new F(w.state, new U(dropped, w.payee), new Q(1), { attempts: 3, delayMs: 5 });
      for (let i = 0; i < 2; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      const r = await f.settle(w.gate.latestVoucher(w.channelId)!);
      expect([calls, r.contentionRetries, w.state.channel(w.channelId)!.claimed]).toEqual([2, 1, 20n]);
    });
    it('two channels settling in the same window both land; the second waits in the queue', async () => {
      const id2 = await w.open(2n, 1_000n);
      await w.gate.register(id2);
      const s2 = w.newSigner({ agentId: 'agent-1', channelId: id2 });
      for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      for (let i = 0; i < 4; i++) { const v = await w.voucherFor(`/x/${i}`, s2, id2); await w.gate.accept(v.payload, v.req); }
      const [a, b] = await Promise.all([w.facilitator.settle(w.gate.latestVoucher(w.channelId)!), w.facilitator.settle(w.gate.latestVoucher(id2)!)]);
      expect([w.state.channel(w.channelId)!.claimed, w.state.channel(id2)!.claimed]).toEqual([30n, 40n]);
      expect([a.queueDepthAtEnqueue, b.queueDepthAtEnqueue]).toEqual([0, 1]);
    });
  });

  // ---- watcher / channel manager -------------------------------------------------------
  describe('FR-08 channel manager and watcher', () => {
    const manager = (over: Record<string, unknown> = {}) => new ChannelManager({
      chain: w.state, gate: w.gate, facilitator: w.facilitator, settleThreshold: 1_000_000n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => w.chain.now * 1000, ...over,
    });
    it('receives every event type', async () => {
      const m = manager(); m.start(0);
      await w.funder.topUp(w.channelId, 5n);
      const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req);
      await w.facilitator.settle(v.payload);
      await w.funder.startExit(w.channelId, w.deadline());
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000); // the manager closes the exit at once (SR-12)
      await w.funder.finalizeExit(w.channelId); // the funder's own refund
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      m.stop();
      expect([...new Set(m.seen.map((e) => e.event.type))].sort()).toEqual(['ChannelClosed', 'Claimed', 'ExitStarted', 'RefundPending', 'ToppedUp'].sort());
    });
    it('FR-08 / SR-12: on ExitStarted closes at once with closeByPayee and the latest voucher; the funder gets exactly deposited - claimed in its own next transaction (finalizeExit)', async () => {
      const settled: Array<[string, string]> = [];
      const m = manager({ onSettled: (r: any) => settled.push([r.reason, r.kind]) }); m.start(0);
      for (let i = 0; i < 7; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.funder.startExit(w.channelId, w.deadline());
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
      await expect.poll(() => settled).toEqual([['exit-started', 'close']]);
      await m.tick(); // the payee side does not submit the refund by default
      expect(w.chain.payouts.filter((p) => p.to === 'bb'.repeat(32))).toEqual([]);
      await w.funder.finalizeExit(w.channelId); // the funder's own refund (FunderChannels does this automatically)
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      m.stop();
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 70n, refunded: 930n });
      expect(w.chain.payouts.filter((p) => p.to === 'bb'.repeat(32)).map((p) => p.amount)).toEqual([1_000n - 70n]);
      // Option A: the close paid the payee; the refund is its own transaction (SR-12 weakened from "same transaction").
      const closeTx = w.chain.payouts.find((p) => p.to === 'aa'.repeat(32))!.txId, refundTx = w.chain.payouts.find((p) => p.to === 'bb'.repeat(32))!.txId;
      expect(refundTx).not.toBe(closeTx);
    });
    it('option A, opt-in payeeRefunds: a failing finalizeExit leaves the channel RefundPending; the manager retries with backoff until the refund lands', async () => {
      let fails = 1;
      const real = new UnshieldedSettlement(w.anyone, w.payee);
      const flaky: Settlement = {
        custody: 'unshielded', settle: (v) => real.settle(v), close: (v) => real.close(v),
        finalize: async (id) => { if (fails-- > 0) throw new Error('could not balance dust: no DUST available'); return real.finalize(id); },
      };
      const fac = new Facilitator(w.state, flaky, new ProvingQueue(1), { attempts: 0, delayMs: 1 });
      for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await fac.close(w.gate.latestVoucher(w.channelId)!);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
      const refunded: bigint[] = [], logs: any[] = [];
      const m = manager({ facilitator: fac, onRefunded: (id: bigint) => refunded.push(id), payeeRefunds: { baseDelayMs: 1_000 }, log: (e: any) => logs.push(e) });
      await m.tick(); await m.refunds!.idle();
      expect(logs).toEqual([expect.objectContaining({ event: 'refund-failed', who: 'payee', attempt: 1, reason: expect.stringMatching(/DUST/) })]);
      await m.tick(); await m.refunds!.idle(); // still backing off: no attempt
      expect(m.refunds!.stateOf(w.channelId)).toMatchObject({ attempts: 1 });
      w.chain.now += 1; // one second on the manager's clock: the backoff has elapsed
      await m.tick(); await m.refunds!.idle();
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(refunded).toEqual([w.channelId]);
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 30n, refunded: 970n, status: 'Closed' });
      expect(w.chain.payouts.filter((p) => p.to === 'bb'.repeat(32)).map((p) => p.amount)).toEqual([970n]);
      await m.tick(); // Closed: nothing more to do
      expect(w.chain.payouts.filter((p) => p.to === 'bb'.repeat(32)).length).toBe(1);
    });
    it('SR-12: a manager that cannot close (a claim-only delegate) alerts the payee on ExitStarted and sends nothing', async () => {
      const alerts: any[] = [];
      const claimOnly = new Facilitator(w.state, new UnshieldedSettlement(w.anyone), new ProvingQueue(1));
      const m = manager({ facilitator: claimOnly, onAlert: (a: any) => alerts.push(a) }); m.start(0);
      for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.funder.startExit(w.channelId, w.deadline());
      await expect.poll(() => alerts.length).toBe(1);
      await m.tick();
      m.stop();
      expect(alerts).toEqual([expect.objectContaining({ channelId: w.channelId, kind: 'exit-needs-payee' })]);
      expect(w.state.channel(w.channelId)).toMatchObject({ status: 'Exiting', claimed: 0n });
    });
    describe('SR-06 exit liveness', () => {
      /**
       * The payee's event view from an indexer that stalls at ExitStarted: that event and everything after it
       * are held back (in order) until `release`, or forever.
       */
      const withheld = () => {
        const held: any[] = [];
        let sink: ((e: any) => void) | undefined, stalled = false;
        const isExit = (e: { name: string }) => Buffer.from(e.name, 'hex').toString('utf8').includes('ExitStarted');
        const st = unshieldedChainState(w.chain.contractAddress, { start: (on) => { sink = on; return w.chain.events.start((e) => { if (stalled || isExit(e)) { stalled = true; held.push(e); } else on(e); }); } });
        return { st, release: () => { stalled = false; for (const e of held.splice(0)) sink!(e); } };
      };
      const accept = async (n: number) => { for (let i = 0; i < n; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); } };
      it('ExitStarted withheld entirely: the ledger timer sees the exit and the latest voucher is settled (loss 0)', async () => {
        const { st } = withheld(); await st.ready();
        const settled: string[] = [], alerts: any[] = [];
        const m = manager({ chain: st, registry: w.chain.registry(), ledgerCheckMs: 0, creditCapFraction: 0, onSettled: (r: any) => settled.push(r.reason), onAlert: (a: any) => alerts.push(a) });
        await accept(6);
        await w.funder.startExit(w.channelId, w.deadline());
        expect(st.channel(w.channelId)!.status).toBe('Open'); // the payee's event view never learns of the exit
        await m.tick();
        expect(settled).toEqual(['exit-ledger']);
        expect(alerts[0]).toMatchObject({ source: 'ledger' });
        await expect(w.chain.registry().ledgerSnapshot(w.channelId)).resolves.toMatchObject({ claimed: 60n, status: 'RefundPending' }); // closed by the payee (SR-12); the refund is the funder's
        expect(w.chain.payouts.filter((p) => p.to === hex(PAYEE_ADDR)).reduce((a, p) => a + p.amount, 0n)).toBe(60n); // everything accepted was paid
      });
      it('ExitStarted delayed by half the dispute window: settled from the ledger first; the late event causes no second settle', async () => {
        const { st, release } = withheld(); await st.ready();
        const settled: string[] = [];
        const m = manager({ chain: st, registry: w.chain.registry(), ledgerCheckMs: 0, creditCapFraction: 0, onSettled: (r: any) => settled.push(r.reason) }); m.start(0);
        await accept(4);
        await w.funder.startExit(w.channelId, w.deadline());
        w.chain.now += Number(WINDOW) / 2;
        await m.tick();
        release(); // ExitStarted, then the payee's own close (RefundPending)
        await st.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
        await m.tick();
        m.stop();
        expect(settled).toEqual(['exit-ledger']);
        expect((await w.chain.registry().ledgerSnapshot(w.channelId))!.claimed).toBe(40n);
      });
      it('unsettled credit above 10% of deposited is settled at once (the cap); at exactly 10% it waits', async () => {
        const settled: string[] = [];
        const m = manager({ onSettled: (r: any) => settled.push(r.reason) });
        await accept(10); // 100 of a 1,000 deposit: exactly 10%
        await m.tick();
        expect(settled).toEqual([]);
        await accept(1);
        await m.tick();
        expect(settled).toEqual(['credit-cap']);
        expect((await w.chain.registry().ledgerSnapshot(w.channelId))!.claimed).toBe(110n);
      });
    });
    it('settles at the threshold, closes when idle, and alerts with < 25% of the dispute window left', async () => {
      const alerts: unknown[] = [];
      let nowMs = w.chain.now * 1000;
      const m = manager({ settleThreshold: 50n, idleCloseMs: 60_000, now: () => nowMs, onAlert: (a: unknown) => alerts.push(a) });
      for (let i = 0; i < 5; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await m.tick();
      expect(w.state.channel(w.channelId)!.claimed).toBe(50n);
      const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req);
      await m.tick();
      expect(w.state.channel(w.channelId)!.status).toBe('Open');
      nowMs += 60_000;
      await m.tick();
      expect(w.state.channel(w.channelId)).toMatchObject({ status: 'RefundPending', claimed: 60n }); // the remainder waits for the funder's finalizeExit
      // Alert: a second channel in exit with < 25% of its window left.
      const id2 = await w.open(3n, 100n);
      await w.gate.register(id2);
      await w.funder.startExit(id2, w.deadline());
      nowMs = (Number(w.deadline()) - 60) * 1000; // 60 s left of a 300 s window
      await m.tick();
      expect(alerts).toEqual([{ channelId: id2, remainingS: 60n, windowS: WINDOW, kind: 'deadline' }]);
    });
  });

  // ---- drip funder ---------------------------------------------------------------------------
  describe('SR-08 key-compromise drill', () => {
    /**
     * The voucher key leaks mid-run. The attacker bypasses the policy signer and signs for the colluding payee,
     * who claims the most the contract allows. Loss = what the payee receives beyond the funder's latest
     * honestly signed cumulative L at the moment of compromise; it must be <= deposited - L. Payouts can only
     * go to the payee address committed at open, so without a colluding payee the key buys nothing.
     */
    const payeeHex = 'aa'.repeat(32), refundHex = 'bb'.repeat(32);
    const paid = (to: string, ww: World = w) => ww.chain.payouts.filter((p) => p.to === to).reduce((a, p) => a + p.amount, 0n);
    const honestRun = async (n: number) => {
      for (let i = 0; i < n; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      for (let i = 0; i < 5; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
    };
    it('attacker first: the colluding payee claims everything, then kill switch -> startExit -> finalizeExit; loss = deposited - L', async () => {
      await honestRun(20);
      const L = lastOf(w), deposited = w.state.channel(w.channelId)!.deposited;
      // A cumulative above deposited is refused by the contract: the bound is enforced on chain, not by the signer.
      const over = await rogueVoucher(w, L, deposited - L.cumulative + 1n);
      await expect(w.facilitator.settle(over.payload)).rejects.toThrow(/cumulative/);
      const max = await rogueVoucher(w, L, deposited - L.cumulative);
      await w.facilitator.settle(max.payload);
      const t0 = performance.now();
      w.signer.revoke('agent-1');
      await expect(w.voucherFor()).rejects.toThrow(PolicyRefusal);
      await w.funder.startExit(w.channelId, w.deadline());
      const responseMs = performance.now() - t0;
      w.chain.now = Number(w.deadline());
      await w.anyone.finalizeExit(w.channelId);
      const loss = paid(payeeHex) - L.cumulative;
      console.log(`${build} SR-08 attacker-first: deposited=${deposited} L=${L.cumulative} loss=${loss} refund=${paid(refundHex)} response=${responseMs.toFixed(1)} ms + dispute window ${WINDOW} s`);
      expect(loss).toBe(deposited - L.cumulative);
      expect(paid(payeeHex) + paid(refundHex)).toBe(deposited);
    });
    it('funder first: kill switch and startExit at once; a rogue claim inside the window is still bounded; the honest vouchers are settled too', async () => {
      await honestRun(20);
      const L = lastOf(w), deposited = w.state.channel(w.channelId)!.deposited;
      w.signer.revoke('agent-1');
      await w.funder.startExit(w.channelId, w.deadline());
      await expect(w.voucherFor()).rejects.toThrow(PolicyRefusal);
      const max = await rogueVoucher(w, L, deposited - L.cumulative);
      // Claim is refused while Exiting (SR-12); the colluding payee holds its own secret and closes with the rogue voucher.
      await expect(w.anyone.claim(max.payload)).rejects.toThrow(/channel not open/);
      await w.facilitator.close(max.payload, { lane: 'exit' });
      // Nothing can go higher after that: the channel is closed.
      await expect(w.facilitator.close((await rogueVoucher(w, { cumulative: deposited, head: max.payload.receiptHead }, 1n)).payload)).rejects.toThrow(/closed/);
      expect(paid(payeeHex) - L.cumulative).toBeLessThanOrEqual(deposited - L.cumulative);
      expect(paid(payeeHex) + paid(refundHex)).toBe(deposited);
      expect(w.state.channel(w.channelId)!.status).toBe('Closed');
    });
    it('drip funding bounds the loss: with deposits topped up only from signer headroom, deposited - L stays under threshold + increment', async () => {
      const w2 = await makeWorld(build, { deposit: 100n });
      const drip = new DripFunder({ chain: w2.state, topUp: (id, a) => w2.funder.topUp(id, a), channelId: w2.channelId, latestSigned: async (id) => w2.signer.latestSigned(id).latestSignedCumulative, threshold: 30n, increment: 100n, ceiling: 10_000n });
      for (let i = 0; i < 37; i++) { const v = await w2.voucherFor(); await w2.gate.accept(v.payload, v.req); await drip.tick(); }
      const L = { cumulative: w2.signer.latestSigned(w2.channelId).latestSignedCumulative, head: w2.signer.latestSigned(w2.channelId).receiptHead };
      const deposited = w2.state.channel(w2.channelId)!.deposited;
      expect(deposited).toBeGreaterThan(100n); // the drip did top up
      const max = await rogueVoucher(w2, L, deposited - L.cumulative);
      await w2.facilitator.settle(max.payload);
      const loss = paid(payeeHex, w2) - L.cumulative;
      console.log(`${build} SR-08 drip: deposited=${deposited} L=${L.cumulative} loss=${loss} (bound threshold+increment=130)`);
      expect(loss).toBe(deposited - L.cumulative);
      expect(loss).toBeLessThanOrEqual(30n + 100n);
    });
  });

  describe('FR-12 drip funder', () => {
    it('tops up from signer headroom (deposited - latest signed), three times, stopping at the ceiling', async () => {
      const w2 = await makeWorld(build, { deposit: 100n });
      const drip = new DripFunder({ chain: w2.state, topUp: (id, a) => w2.funder.topUp(id, a), channelId: w2.channelId, latestSigned: async (id) => w2.signer.latestSigned(id).latestSignedCumulative, threshold: 30n, increment: 100n, ceiling: 400n });
      expect((await drip.tick())!.action).toBe('none');
      for (let round = 0; round < 4; round++) {
        while (w2.signer.latestSigned(w2.channelId).latestSignedCumulative + 30n <= w2.state.channel(w2.channelId)!.deposited) {
          const v = await w2.voucherFor(); await w2.gate.accept(v.payload, v.req);
        }
        await drip.tick();
      }
      expect(drip.samples.filter((s) => s.action === 'top-up').length).toBe(3);
      expect(drip.samples.at(-1)!.action).toBe('at-ceiling');
      expect(w2.state.channel(w2.channelId)!.deposited).toBe(400n);
      // Nothing was claimed, yet headroom shrank: the trigger is signed spend, not claimed.
      expect(w2.state.channel(w2.channelId)!.claimed).toBe(0n);
      expect(drip.samples[1]).toMatchObject({ action: 'top-up', unsettled: drip.samples[1].latestSigned });
    });
  });

  // ---- audit viewer --------------------------------------------------------------------------
  describe('FR-21 / FR-22 audit viewer (unshielded)', () => {
    const run = async () => {
      for (let i = 0; i < 12; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      for (let i = 0; i < 8; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
      await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
      await w.funder.finalizeExit(w.channelId); // the funder's own refund
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    };
    const exportsOf = () => ({ signer: w.signer.exportLog() as ExportRecord[], payee: w.gate.exportReceipts() as ExportRecord[] });
    it('rebuilds the channel, reconciles with on-chain state and verifies both exports: zero discrepancies', async () => {
      await run();
      const rep = await auditUnshielded({ contractAddress: w.chain.contractAddress, build, history: w.state.history(), registry: w.chain.registry(), exports: exportsOf() });
      expect(rep.discrepancies).toEqual([]);
      const ch = rep.channels[0];
      // The close pays the payee (RefundPending, close kind 3); finalizeExit then pays the funder (option A).
      expect(ch.timeline.map((t) => t.action)).toEqual(['ChannelOpened', 'Claimed', 'FinalClaim', 'RefundPending', 'ChannelClosed(exit)']);
      expect(ch.final).toMatchObject({ claimed: 200n, refunded: 800n, status: 'Closed' });
      expect(ch.exports.signer).toEqual({ records: 20, verifiedUpToAnchor: 20, unanchored: 0 });
      expect(auditCsv(rep).trim().split('\n').length).toBe(6);
    });
    it('flags a removed, an added and a reordered payment in an export', async () => {
      await run();
      const base = exportsOf().payee;
      const variants: Record<string, ExportRecord[]> = {
        removed: [...base.slice(0, 5), ...base.slice(6)],
        added: [...base.slice(0, 5), { ...base[5], requestHash: base[5].requestHash + 1n }, ...base.slice(5)],
        reordered: [base[0], base[2], base[1], ...base.slice(3)],
      };
      for (const [name, recs] of Object.entries(variants)) {
        const rep = await auditUnshielded({ contractAddress: w.chain.contractAddress, build, history: w.state.history(), exports: { [name]: recs } });
        expect(rep.discrepancies.length, name).toBe(1);
        expect(rep.discrepancies[0].check).toMatch(new RegExp(`^${name} export vs anchor`));
      }
    });
  });
});
