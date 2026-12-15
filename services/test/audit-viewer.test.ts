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
 * FR-21: the audit viewer page server. The auditor secret key stays in the process:
 * no response or page carries it and no request can supply it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'node:http';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { SimChain, SimShieldedChain, simAuditSources, type CoinKey } from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import { requestHash, nextReceiptHead } from '@mn-x402/sdk';
import { AuditViewer, auditViewerServer, listen, parseExport } from '../src/index.js';
import { jsonReplacer } from '../src/store.js';
import { secret, hex } from './world.js';

const COLOR = new Uint8Array(32).fill(0xc5);
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) }, REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xbb) };

let srv: http.Server, url = '', bare: http.Server, bareUrl = '';
const auditor = encKeypair();
let u: SimChain, s: SimShieldedChain, exportText = '';

beforeAll(async () => {
  const scheme = jubjubScheme(31337n);
  // Unshielded: open, then a claim of 3 chained receipts.
  u = await SimChain.deploy('jubjub');
  const uf = u.ops({ funderSecret: secret(1) });
  const { channelId } = await uf.open({ nonce: 1n, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: secret(0xaa), funderRefund: secret(0xbb), amount: 1_000n, disputeWindow: 300n });
  let head = 0n, cum = 0n;
  const recs: unknown[] = [];
  for (let i = 0; i < 3; i++) {
    const rh = requestHash({ method: 'GET', url: `/x/${i}`, nonce: 'ab'.repeat(16) });
    head = nextReceiptHead(head, rh, 10n); cum += 10n;
    recs.push({ channelId, requestHash: rh, charge: 10n, cumulative: cum, receiptHead: head });
  }
  await u.ops({}).claim({ channelId, cumulative: cum, receiptHead: head, sig: await scheme.sign(u.contractAddress, channelId, cum, head) });
  exportText = recs.map((r) => JSON.stringify(r, jsonReplacer)).join('\n');
  // Shielded: open, claim by the payee, close, withdrawal.
  const fe = encKeypair(), pe = encKeypair();
  s = await SimShieldedChain.deploy(COLOR, auditor.pk);
  const sf = s.ops({ funderSecret: secret(3) });
  await sf.open({ nonce: 1n, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), payeeAuth: payeeAuthOf(secret(4)), funderEnc: fe.pk, payeeEnc: pe.pk, coin: { nonce: canonicalNonce(), color: COLOR, value: 500n }, disputeWindow: 300n, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: REFUND });
  const viewer = new AuditViewer(simAuditSources({ unshielded: [u], shielded: [s] }), auditor.sk, 'midnight:undeployed');
  url = await listen(srv = auditViewerServer(viewer));
  bareUrl = await listen(bare = auditViewerServer(new AuditViewer(simAuditSources({ unshielded: [u], shielded: [s] }), undefined, 'midnight:undeployed')));
});
afterAll(() => { srv.close(); bare.close(); });

const post = (base: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${base}/api/audit`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
const SK = () => auditor.sk.toString();

describe('FR-21 audit viewer page server', () => {
  it('serves the page and its info without the auditor secret key (public key only)', async () => {
    const page = await (await fetch(url)).text();
    expect(page).toContain('Channel audit viewer');
    expect(page).not.toContain(SK());
    const info = await (await fetch(`${url}/api/info`)).text();
    expect(info).not.toContain(SK());
    expect(JSON.parse(info)).toMatchObject({ hasAuditorKey: true, auditorPublicKey: { x: String((auditor.pk as any).x), y: String((auditor.pk as any).y) } });
  });
  it('audits both custody modes from addresses (custody detected), with an uploaded export; JSON and CSV', async () => {
    const r = await post(url, { contracts: [{ address: u.contractAddress }, { address: s.contractAddress }], exports: [{ name: 'payee-receipts.jsonl', text: exportText }] });
    const text = await r.text();
    expect(r.status).toBe(200);
    expect(text).not.toContain(SK());
    const res = JSON.parse(text);
    expect(res.contracts.map((c: any) => [c.custody, c.report.channels.length, c.report.discrepancies.length])).toEqual([['unshielded', 1, 0], ['shielded', 1, 0]]);
    expect(res.contracts[0].report.channels[0].exports['payee-receipts']).toEqual({ records: 3, verifiedUpToAnchor: 3, unanchored: 0 });
    expect(res.contracts[1].report.channels[0].timeline[0]).toMatchObject({ action: 'open', amount: '500' });
    expect(res.csv.split('\n')[0]).toBe('contract,channelId,eventId,transactionId,action,amount,deposited,claimed,receiptHead,status');
    expect(res.csv).toContain(s.contractAddress);
  });
  it('an export file of another contract does not flag this one (no records of its channels)', async () => {
    const res = await (await post(url, { contracts: [{ address: u.contractAddress }, { address: s.contractAddress }], exports: [{ name: 'payee-u', text: exportText }] })).json();
    expect(res.contracts.map((c: any) => c.report.discrepancies.length)).toEqual([0, 0]);
    expect(res.contracts[1].report.channels[0].exports).toEqual({});
  });
  it('flags a tampered export', async () => {
    const recs = parseExport(exportText);
    const bad = [recs[0], recs[2], recs[1]].map((x) => JSON.stringify(x, jsonReplacer)).join('\n');
    const res = await (await post(url, { contracts: [{ address: u.contractAddress }], exports: [{ name: 'payee', text: bad }] })).json();
    expect(res.contracts[0].report.discrepancies.length).toBe(1);
  });
  it('never accepts a key from the browser', async () => {
    const r = await post(url, { contracts: [{ address: s.contractAddress }], auditorKey: '123' });
    expect(r.status).toBe(400);
    expect((await r.json()).error).toMatch(/keys are not accepted/);
  });
  it('SR-13: refuses a shielded contract sealed to another auditor key instead of decrypting noise', async () => {
    const other = new AuditViewer(simAuditSources({ shielded: [s] }), encKeypair().sk, 'midnight:undeployed');
    await expect(other.audit({ contracts: [{ address: s.contractAddress }] })).rejects.toThrow(/sealed to another auditor key/);
  });
  it('without a key in its environment it audits unshielded contracts only', async () => {
    expect((await (await fetch(`${bareUrl}/api/info`)).json())).toMatchObject({ hasAuditorKey: false, auditorPublicKey: null });
    const r = await post(bareUrl, { contracts: [{ address: s.contractAddress }] });
    expect(r.status).toBe(400);
    expect((await r.json()).error).toMatch(/no auditor key/);
    expect((await post(bareUrl, { contracts: [{ address: u.contractAddress }] })).status).toBe(200);
  });
  it('answers loopback hosts only (DNS rebinding) and rejects bad input', async () => {
    const port = new URL(url).port;
    const evil = await new Promise<number>((resolve) => http.get({ host: '127.0.0.1', port, path: '/api/info', headers: { host: 'attacker.example' } }, (res) => { res.resume(); resolve(res.statusCode!); }));
    expect(evil).toBe(403);
    expect((await post(url, { contracts: [{ address: 'zz' }] })).status).toBe(400);
    expect((await post(url, { contracts: [{ address: 'ab'.repeat(32) }] })).status).toBe(400);
    expect((await fetch(`${url}/api/audit`, { method: 'POST', body: '{}' })).status).toBe(415);
  });
});
void hex;
