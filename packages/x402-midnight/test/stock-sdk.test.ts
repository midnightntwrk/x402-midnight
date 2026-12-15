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
 * M3 step 1 (SPEC "Check before building": x402 SDK extension points; offering both modes
 * in one 402). x402-midnight against the STOCK x402 v2 SDK, unmodified:
 *   resource server: @x402/express paymentMiddleware + x402ResourceServer + HTTPFacilitatorClient
 *   facilitator:     @x402/core x402Facilitator behind the stock /supported, /verify, /settle wire
 *   client:          @x402/fetch wrapFetchWithPayment + x402Client (+ the request-binding adapter)
 * Chains are the contract simulators (unshielded and shielded custody, Jubjub).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'node:http';
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { paymentMiddleware, x402ResourceServer } from '@x402/express';
import { HTTPFacilitatorClient } from '@x402/core/server';
import { x402Facilitator } from '@x402/core/facilitator';
import { wrapFetchWithPayment, x402Client, decodePaymentResponseHeader } from '@x402/fetch';
import type { PaymentRequired } from '@x402/core/types';
import {
  SimChain, SimShieldedChain, unshieldedChainState, shieldedChainState, shieldedRegistry, channelFunderSecret, type CoinKey,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, funderAuthOf } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ShieldedDelegatedSettlement, policySignerServer, listen,
} from '@mn-x402/services';
import { fieldToWire, payToWire, x402Error, keyToWireHex, requestHashServerId, nextReceiptHead } from '@mn-x402/sdk';
import {
  MidnightBatchClientScheme, MidnightBatchServerScheme, MidnightBatchFacilitatorScheme, facilitatorServer, settlePayload,
  withRequestBinding, preferCustody, enforcedAuditDeclaration, retryReplay, requestIdHeader, exposeHeader, NETWORKS, SCHEME,
} from '../src/index.js';

const NET = NETWORKS.local;
const PRICE = 19_088_743n, WINDOW = 900n;
const secret = (n: number) => new Uint8Array(32).fill(n);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const tmp = (p: string) => mkdtempSync(path.join(os.tmpdir(), `mnx402-${p}-`));
const PAYEE_ADDR = new Uint8Array(32).fill(0xaa), REFUND_ADDR = new Uint8Array(32).fill(0xbb);
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xa5) }, REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xb5) };
const b64json = (h: string | null) => JSON.parse(Buffer.from(h ?? '', 'base64').toString('utf8'));

let servers: http.Server[] = [];
let apiUrl = '', facUrl = '', signerUrl = '', smallUrl = '';
let u: { chain: SimChain; gate: PayeeGate; channelId: bigint; state: ReturnType<typeof unshieldedChainState> };
let s: { chain: SimShieldedChain; gate: PayeeGate; channelId: bigint; payeeState: ReturnType<typeof shieldedChainState> };
let channels: Record<string, { channelId: bigint; build: 'jubjub' }>;
let auditorPk: { x: bigint; y: bigint };
let signerOpts: ConstructorParameters<typeof PolicySigner>[0];
/** The auditor key sealed in each shielded deployment (what a client reads from the ledger). */
let sealed: (contractAddress: string) => Promise<{ x: bigint; y: bigint } | undefined>;
/** How many times the paid route's handler ran (a replayed retry does not run it). */
let computed = 0;

beforeAll(async () => {
  const scheme = jubjubScheme(424242n);
  // Unshielded deployment.
  const uc = await SimChain.deploy('jubjub');
  const uFunder = uc.ops({ funderSecret: secret(1) });
  const uId = (await uFunder.open({ nonce: 1n, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: PAYEE_ADDR, funderRefund: REFUND_ADDR, amount: 10_000n * PRICE, disputeWindow: WINDOW })).channelId;
  const uState = unshieldedChainState(uc.contractAddress, uc.eventSource());
  await uState.ready();
  const uGate = new PayeeGate({ build: 'jubjub', network: NET, contractAddress: uc.contractAddress, asset: uc.sim.colorHex, payTo: hex(PAYEE_ADDR), payeeAuth: hex(payeeAuthOf(secret(2))), price: PRICE, withdrawDelay: WINDOW, dataDir: tmp('u-payee'), custody: 'unshielded', reorderWaitMs: 200 }, uState, uc.registry());
  await uGate.register(uId);
  u = { chain: uc, gate: uGate, channelId: uId, state: uState };
  // Shielded deployment.
  const auditor = encKeypair(), fe = encKeypair(), pe = encKeypair();
  auditorPk = auditor.pk;
  const sc = await SimShieldedChain.deploy(new Uint8Array(32).fill(0xc5), auditor.pk);
  const sFunder = sc.ops({ funderSecret: secret(3) });
  const sChSecret = randomField();
  const sId = (await sFunder.open({ nonce: 1n, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(4)), funderEnc: fe.pk, payeeEnc: pe.pk, coin: { nonce: canonicalNonce(), color: new Uint8Array(32).fill(0xc5), value: 10_000n * PRICE }, disputeWindow: WINDOW, channelSecret: sChSecret, payoutKey: PAYOUT, refundKey: REFUND })).channelId;
  const sState = (sk: bigint) => shieldedChainState(sc.contractAddress, sc.eventSource(), sc.access(), { recipient: 2, recordKey: () => sk });
  const payeeState = sState(pe.sk), funderState = shieldedChainState(sc.contractAddress, sc.eventSource(), sc.access(), { recipient: 1, recordKey: () => fe.sk });
  await Promise.all([payeeState.ready(), funderState.ready()]);
  const sGate = new PayeeGate({ build: 'jubjub', network: NET, contractAddress: sc.contractAddress, asset: 'c5'.repeat(32), payTo: hex(PAYOUT.bytes), payeeAuth: hex(payeeAuthOf(secret(4))), price: PRICE, withdrawDelay: WINDOW, dataDir: tmp('s-payee'), custody: 'shielded', reorderWaitMs: 200 }, payeeState, shieldedRegistry(sc.access(), payeeState, PAYOUT));
  await sGate.register(sId);
  s = { chain: sc, gate: sGate, channelId: sId, payeeState };
  channels = { [uc.contractAddress]: { channelId: uId, build: 'jubjub' }, [sc.contractAddress]: { channelId: sId, build: 'jubjub' } };
  sealed = async (addr) => (addr === sc.contractAddress ? (await sc.access().ledger()).auditorKey : undefined);

  // Policy signer: one agent per custody mode.
  // The treasury registers each channel's x402 facts (funder auth hash, open nonce) with the signer.
  signerOpts = {
    scheme, chain: { [uc.contractAddress]: uState, [sc.contractAddress]: funderState }, dataDir: tmp('signer'),
    policies: [
      { agentId: 'agent-u', contractAddress: uc.contractAddress, channelId: uId, payee: hex(PAYEE_ADDR), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000, channelFacts: { payer: hex(funderAuthOf(secret(1))), salt: 1n } },
      { agentId: 'agent-s', contractAddress: sc.contractAddress, channelId: sId, payee: hex(PAYOUT.bytes), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000, channelFacts: { payer: hex(funderAuthOf(channelFunderSecret(secret(3), sChSecret))), salt: 1n } },
    ],
  };
  const signer = new PolicySigner(signerOpts);

  // Shared facilitator (stock x402Facilitator): unshielded claims are permissionless; the shielded
  // channel is delegated to it with the default claim-only grant.
  const delegateState = sState(pe.sk);
  await delegateState.ready();
  const fac = new x402Facilitator().register(NET, new MidnightBatchFacilitatorScheme({
    [uc.contractAddress]: new Facilitator(uState, new UnshieldedSettlement(uc.ops({})), new ProvingQueue(1)),
    [sc.contractAddress]: new Facilitator(delegateState, new ShieldedDelegatedSettlement(sc.ops({}), delegateState, [{ channelId: sId, recordKey: pe.sk, payoutKey: PAYOUT, payoutEncKey: 'payee-enc-pk' }]), new ProvingQueue(1)),
  }, ['facilitator-wallet'], { [uc.contractAddress]: uc.registry(), [sc.contractAddress]: shieldedRegistry(sc.access(), delegateState, PAYOUT) }));

  // Resource server: stock express middleware; ONE route, both custody modes offered.
  const serverScheme = new MidnightBatchServerScheme([uGate, sGate]);
  const rs = new x402ResourceServer(new HTTPFacilitatorClient({ url: (facUrl = await listen(track(facilitatorServer(fac)))) })).register(NET, serverScheme);
  const app = express();
  // Retries of the latest voucher are answered from the first response (mounted before the payment middleware).
  app.use(retryReplay(serverScheme));
  app.use(requestIdHeader());
  // The shielded option declares the enforced-audit extension with the deployment's sealed auditor key.
  app.use(paymentMiddleware({ 'GET /v1/data': {
    accepts: [serverScheme.option(uGate), serverScheme.option(sGate)], description: 'metered data',
    extensions: enforcedAuditDeclaration([{ requirements: sGate.requirements(), auditorKey: auditor.pk }]),
  } }, rs));
  app.get('/v1/data', (_q, r) => { computed++; r.json({ data: 'ok', n: computed }); });
  apiUrl = await listen(track(http.createServer(app)));
  // The same payee behind a cache too small for any response: retries can only be re-served (at most once).
  const small = express();
  small.use(retryReplay(serverScheme, { maxBytes: 4 }));
  small.use(paymentMiddleware({ 'GET /v1/big': { accepts: [serverScheme.option(uGate)], description: 'uncacheable' } }, rs));
  small.get('/v1/big', (_q, r) => { computed++; r.json({ data: 'x'.repeat(64), n: computed }); });
  smallUrl = await listen(track(http.createServer(small)));
  signerUrl = await listen(track(policySignerServer(signer)));
});
afterAll(() => { for (const x of servers) x.close(); servers = []; });
function track(x: http.Server) { servers.push(x); return x; }

type AgentOpts = { bind?: boolean; binding?: 'auto' | 'request' | 'server-id'; spend?: boolean; signer?: string; audit?: 'check' | 'require'; sealedKey?: typeof sealed };
const agent = (agentId: string, custody: 'unshielded' | 'shielded', o: AgentOpts = {}) => {
  const scheme = new MidnightBatchClientScheme({
    agentId, signerUrl: o.signer ?? signerUrl, channels, ...(o.binding ? { requestBinding: o.binding } : {}),
    ...(o.audit ? { sealedAuditorKey: o.sealedKey ?? sealed, requireEnforcedAudit: o.audit === 'require' } : {}),
  });
  const client = new x402Client().register(NET, scheme).registerPolicy(preferCustody(custody, channels));
  // Stock spend controls only allow known USD assets by default; Midnight test tokens are opted in by config.
  if (o.spend !== false) client.setSpendControls({ allowedAssets: [u.gate.cfg.asset, s.gate.cfg.asset].map((asset) => ({ network: NET, asset, maxAmountPerPayment: PRICE.toString() })) });
  const paid = wrapFetchWithPayment(fetch, client);
  return Object.assign(o.bind === false ? paid : withRequestBinding(paid), { scheme });
};
/** A paid fetch that captures the payment header it sends; `send: false` captures without sending. */
const capturing = (agentId: string, custody: 'unshielded' | 'shielded', send = true, binding?: 'server-id') => {
  const box: { header: string | null } = { header: null };
  const spy: typeof fetch = async (input, init) => {
    const req = new Request(input, init);
    if (req.headers.get('payment-signature')) { box.header = req.headers.get('payment-signature'); if (!send) return new Response('held', { status: 418 }); }
    return fetch(req);
  };
  const client = new x402Client().register(NET, new MidnightBatchClientScheme({ agentId, signerUrl, channels, ...(binding ? { requestBinding: binding } : {}) })).registerPolicy(preferCustody(custody, channels));
  client.setSpendControls({ allowedAssets: [u.gate.cfg.asset, s.gate.cfg.asset].map((asset) => ({ network: NET, asset, maxAmountPerPayment: PRICE.toString() })) });
  const paid = wrapFetchWithPayment(spy, client);
  return { pay: binding ? paid : withRequestBinding(paid), box };
};
const decodeHeader = (h: string) => JSON.parse(Buffer.from(h, 'base64').toString('utf8'));

describe('x402-midnight with the stock x402 SDK (M3 step 1, wire v0.2)', () => {
  it('the stock middleware answers 402 with one batch-settlement option per custody mode, in the v0.2 shape', async () => {
    const r = await fetch(`${apiUrl}/v1/data`);
    expect(r.status).toBe(402);
    const pr = b64json(r.headers.get('payment-required')) as PaymentRequired;
    expect(pr.x402Version).toBe(2);
    expect(pr.accepts.map((a) => [a.scheme, a.network, (a.extra as any).custody])).toEqual([[SCHEME, NET, 'unshielded'], [SCHEME, NET, 'shielded']]);
    expect(pr.accepts[0]).toMatchObject({
      payTo: payToWire('unshielded', NET, hex(PAYEE_ADDR)), amount: PRICE.toString(), maxTimeoutSeconds: 300,
      extra: { contractAddress: u.chain.contractAddress, custody: 'unshielded', voucherScheme: 'jubjub-schnorr', receiverAuthorizer: hex(payeeAuthOf(secret(2))), withdrawDelay: 900 },
    });
    expect(pr.accepts[0].payTo).toMatch(/^mn_addr_undeployed1/);
    expect(pr.accepts[1]).toMatchObject({ payTo: payToWire('shielded', NET, hex(PAYOUT.bytes)), extra: { contractAddress: s.chain.contractAddress, custody: 'shielded', withdrawDelay: 900 } });
    expect(pr.accepts[1].payTo).toMatch(/^mn_shield-cpk_undeployed1/);
    // enforced-audit: declared for the shielded option, with the sealed key.
    const auditors = (pr.extensions as any)['enforced-audit'].info.auditors;
    expect(auditors).toHaveLength(1);
    expect(auditors[0]).toMatchObject({ match: { payTo: pr.accepts[1].payTo, extra: { contractAddress: s.chain.contractAddress } }, keyType: 'jubjub', publicKey: keyToWireHex('jubjub', auditorPk), recordFormat: 'midnight-batch-settlement/v1' });
  });

  it.each(['unshielded', 'shielded'] as const)('the stock client picks the %s option by config and pays per request with v0.2 vouchers', async (custody) => {
    const pay = agent(custody === 'unshielded' ? 'agent-u' : 'agent-s', custody, custody === 'shielded' ? { audit: 'require' } : {});
    const gate = custody === 'unshielded' ? u.gate : s.gate, other = custody === 'unshielded' ? s.gate : u.gate;
    const id = custody === 'unshielded' ? u.channelId : s.channelId;
    const otherBefore = other.exportReceipts().length;
    for (let i = 0; i < 5; i++) {
      const r = await pay(`${apiUrl}/v1/data?i=${i}`);
      expect(r.status).toBe(200);
      expect((await r.json()).data).toBe('ok');
      const settled = decodePaymentResponseHeader(r.headers.get('payment-response')!);
      expect(settled).toMatchObject({ success: true, network: NET, extra: { chargedAmount: PRICE.toString(), commitmentId: `${fieldToWire(id)}:${BigInt(i + 1) * PRICE}`, channelState: { channelId: fieldToWire(id), chargedCumulativeAmount: (BigInt(i + 1) * PRICE).toString() } } });
    }
    expect(gate.latestVoucher(id)!.cumulative).toBe(5n * PRICE);
    expect(other.exportReceipts().length).toBe(otherBefore);
  });

  it('the payload is the v0.2 wire: channelConfig, voucher and receipt, with Field values as 0x hex', async () => {
    const { pay, box } = capturing('agent-u', 'unshielded');
    expect((await pay(`${apiUrl}/v1/data?wire=1`)).status).toBe(200);
    const p = decodeHeader(box.header!).payload;
    expect(Object.keys(p).sort()).toEqual(['channelConfig', 'receipt', 'type', 'voucher']);
    expect(p.channelConfig).toMatchObject({ payer: hex(funderAuthOf(secret(1))), receiver: payToWire('unshielded', NET, hex(PAYEE_ADDR)), receiverAuthorizer: hex(payeeAuthOf(secret(2))), token: u.gate.cfg.asset, withdrawDelay: 900, salt: fieldToWire(1n) });
    expect(p.voucher.channelId).toBe(fieldToWire(u.channelId));
    expect(p.voucher.receiptHead).toMatch(/^0x[0-9a-f]{64}$/);
    expect(p.voucher.signature).toMatch(/^[0-9a-f]{192}$/);
    expect(p.receipt.requestHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(p.receipt.charge).toBe(PRICE.toString());
  });

  it('settlement goes through the stock HTTPFacilitatorClient to the shared facilitator (both modes)', async () => {
    const fc = new HTTPFacilitatorClient({ url: facUrl, timeoutMs: 60_000 } as any);
    const supported = await fc.getSupported();
    expect(supported.kinds).toEqual(expect.arrayContaining([expect.objectContaining({ scheme: SCHEME, network: NET })]));
    const reqs = b64json((await fetch(`${apiUrl}/v1/data`)).headers.get('payment-required')).accepts;
    for (const [i, x] of [[0, u], [1, s]] as const) {
      const v = x.gate.latestVoucher(x.channelId)!;
      const r = await fc.settle({ x402Version: 2, accepted: reqs[i], payload: settlePayload('jubjub', 'claim', v) as any }, reqs[i]);
      expect(r).toMatchObject({ success: true, network: NET, amount: v.cumulative.toString(), extra: { kind: 'claim', cumulative: v.cumulative.toString(), channelState: { channelId: fieldToWire(x.channelId) } } });
      expect(r.transaction).toMatch(/^sim-/);
    }
    const uCum = u.gate.latestVoucher(u.channelId)!.cumulative;
    expect(u.state.channel(u.channelId)!.claimed).toBe(uCum);
    const sCum = s.gate.latestVoucher(s.channelId)!.cumulative;
    await s.payeeState.waitFor(s.channelId, (c) => c?.claimed === sCum, 5_000);
    expect(s.chain.payouts.filter((p) => !p.contract && p.to === hex(PAYOUT.bytes)).reduce((a, p) => a + p.value, 0n)).toBe(sCum);
    // x402 verify on the facilitator: nothing left to settle.
    const again = await fc.verify({ x402Version: 2, accepted: reqs[0], payload: settlePayload('jubjub', 'claim', u.gate.latestVoucher(u.channelId)!) as any }, reqs[0]);
    expect(again).toMatchObject({ isValid: false, invalidReason: x402Error('cumulative_below_claimed') });
  });

  it('facilitator /verify checks a request-path voucher: config, status, amounts and signature', async () => {
    const fc = new HTTPFacilitatorClient({ url: facUrl, timeoutMs: 60_000 } as any);
    const { pay, box } = capturing('agent-u', 'unshielded', false);
    await pay(`${apiUrl}/v1/data?fv=1`).catch(() => undefined);
    const body = decodeHeader(box.header!);
    const ok = await fc.verify({ x402Version: 2, accepted: body.accepted, payload: body.payload }, body.accepted);
    expect(ok).toMatchObject({ isValid: true, payer: hex(funderAuthOf(secret(1))), extra: { channelId: fieldToWire(u.channelId) } });
    const tamper = (f: (p: any) => void) => { const p = structuredClone(body.payload); f(p); return fc.verify({ x402Version: 2, accepted: body.accepted, payload: p }, body.accepted); };
    expect(await tamper((p) => { p.channelConfig.salt = fieldToWire(2n); })).toMatchObject({ isValid: false, invalidReason: x402Error('channel_id_mismatch') });
    expect(await tamper((p) => { p.voucher.maxClaimableAmount = (BigInt(p.voucher.maxClaimableAmount) + 1n).toString(); })).toMatchObject({ isValid: false, invalidReason: x402Error('voucher_signature') });
    expect(await tamper((p) => { p.channelConfig.withdrawDelay = 3600; })).toMatchObject({ isValid: false, invalidReason: x402Error('withdraw_delay_mismatch') });
    expect(await tamper((p) => { p.channelConfig.receiver = payToWire('unshielded', NET, '11'.repeat(32)); })).toMatchObject({ isValid: false, invalidReason: x402Error('receiver_mismatch') });
    expect(await fc.settle({ x402Version: 2, accepted: body.accepted, payload: body.payload }, body.accepted)).toMatchObject({ success: false, errorReason: x402Error('payload_type') });
  });

  it('the server checks the channelConfig: a config that does not derive the channel is refused', async () => {
    const { pay, box } = capturing('agent-u', 'unshielded', false);
    await pay(`${apiUrl}/v1/data?cfg=1`).catch(() => undefined);
    const body = decodeHeader(box.header!);
    body.payload.channelConfig.salt = fieldToWire(7n);
    const r = await fetch(`${apiUrl}/v1/data?cfg=1`, { headers: { 'payment-signature': Buffer.from(JSON.stringify(body)).toString('base64') } });
    expect(r.status).toBe(402);
    expect(b64json(r.headers.get('payment-required')).error).toBe(x402Error('channel_id_mismatch'));
  });

  it('a request-path deposit or refund payload is refused with payload_type', async () => {
    const pr = b64json((await fetch(`${apiUrl}/v1/data`)).headers.get('payment-required'));
    for (const type of ['deposit', 'refund']) {
      const body = { x402Version: 2, resource: pr.resource, accepted: pr.accepts[0], payload: { type, amount: '1' } };
      const r = await fetch(`${apiUrl}/v1/data`, { headers: { 'payment-signature': Buffer.from(JSON.stringify(body)).toString('base64') } });
      expect(r.status).toBe(402);
      expect(b64json(r.headers.get('payment-required')).error).toBe(x402Error('payload_type'));
    }
  });

  it('a voucher is bound to its request: replayed on another path it is refused', async () => {
    const { pay, box } = capturing('agent-u', 'unshielded');
    expect((await pay(`${apiUrl}/v1/data?q=a`)).status).toBe(200);
    const replay = await fetch(`${apiUrl}/v1/data?q=b`, { headers: { 'payment-signature': box.header! } });
    expect(replay.status).toBe(402);
    expect(b64json(replay.headers.get('payment-required')).error).toBe(x402Error('request_hash_mismatch'));
  });

  it('a retry of the latest voucher for the same request gets the cached first response: no charge, no second computation', async () => {
    const { pay, box } = capturing('agent-u', 'unshielded');
    const first = await pay(`${apiUrl}/v1/data?retry=1`);
    expect(first.status).toBe(200);
    const firstBody = await first.text(), firstPr = first.headers.get('payment-response');
    const before = u.gate.exportReceipts().length, cum = u.gate.latestVoucher(u.channelId)!.cumulative, n = computed;
    const again = await fetch(`${apiUrl}/v1/data?retry=1`, { headers: { 'payment-signature': box.header! } });
    expect(again.status).toBe(200);
    expect(await again.text()).toBe(firstBody);
    expect(again.headers.get('payment-response')).toBe(firstPr);
    expect(computed).toBe(n);
    expect(u.gate.exportReceipts().length).toBe(before);
    expect(u.gate.latestVoucher(u.channelId)!.cumulative).toBe(cum);
    // The same voucher for another request is not a retry.
    expect((await fetch(`${apiUrl}/v1/data?retry=2`, { headers: { 'payment-signature': box.header! } })).status).toBe(402);
  });

  it('SR-07: 50 parallel requests carrying the same voucher: one charge, one computation, 49 identical replayed responses', async () => {
    const { pay, box } = capturing('agent-s', 'shielded', false);
    await pay(`${apiUrl}/v1/data?race=1`).catch(() => undefined);
    expect(box.header).toBeTruthy();
    const before = s.gate.exportReceipts().length, cum = s.gate.latestVoucher(s.channelId)!.cumulative, n = computed;
    const res = await Promise.all(Array.from({ length: 50 }, () => fetch(`${apiUrl}/v1/data?race=1`, { headers: { 'payment-signature': box.header! } })));
    expect(res.map((r) => r.status)).toEqual(Array(50).fill(200));
    const bodies = await Promise.all(res.map((r) => r.text()));
    expect(new Set(bodies).size).toBe(1);
    expect(new Set(res.map((r) => r.headers.get('payment-response'))).size).toBe(1);
    expect(computed).toBe(n + 1);
    expect(s.gate.exportReceipts().length).toBe(before + 1);
    expect(s.gate.latestVoucher(s.channelId)!.cumulative).toBe(cum + PRICE);
    expect(s.gate.replays).toBeGreaterThanOrEqual(49);
  });

  it('a response too large to cache is re-served at most once; a further retry gets the corrective 402', async () => {
    const { pay, box } = capturing('agent-u', 'unshielded');
    expect((await pay(`${smallUrl}/v1/big?r=1`)).status).toBe(200);
    const n = computed, before = u.gate.exportReceipts().length;
    const second = await fetch(`${smallUrl}/v1/big?r=1`, { headers: { 'payment-signature': box.header! } });
    expect(second.status).toBe(200);
    expect(decodePaymentResponseHeader(second.headers.get('payment-response')!)).toMatchObject({ extra: { retry: true } });
    expect(computed).toBe(n + 1);
    const third = await fetch(`${smallUrl}/v1/big?r=1`, { headers: { 'payment-signature': box.header! } });
    expect(third.status).toBe(402);
    expect(b64json(third.headers.get('payment-required')).error).toBe(x402Error('cumulative_amount_mismatch'));
    expect(computed).toBe(n + 1);
    expect(u.gate.exportReceipts().length).toBe(before);
  });

  it('a voucher signed and never delivered: the next request gets the corrective 402, resends it (paid, not served), and is served', async () => {
    const { pay } = capturing('agent-u', 'unshielded', false);
    await pay(`${apiUrl}/v1/data?undelivered=1`).catch(() => undefined);
    const before = u.gate.exportReceipts().length;
    const client = agent('agent-u', 'unshielded');
    const r = await client(`${apiUrl}/v1/data?after-undelivered=1`);
    expect(r.status).toBe(200);
    expect(client.scheme.resent).toBe(1);
    const recs = u.gate.exportReceipts().slice(before);
    expect(recs.map((x) => [x.served ?? true, x.refusal ?? ''])).toEqual([[false, 'resent'], [true, '']]);
  });

  it('every 402 carries a fresh request id in each Midnight option and in PAYMENT-REQUEST-ID; a paid request is matched without one', async () => {
    const a = await fetch(`${apiUrl}/v1/data?rid=1`), b = await fetch(`${apiUrl}/v1/data?rid=1`);
    const pa = b64json(a.headers.get('payment-required')) as PaymentRequired, pb = b64json(b.headers.get('payment-required')) as PaymentRequired;
    const ids = pa.accepts.map((x) => (x.extra as any).requestId);
    expect(ids[0]).toMatch(/^[0-9a-f]{32}$/);
    expect(new Set(ids).size).toBe(1); // one id for the 402, in both options
    expect(a.headers.get('payment-request-id')).toBe(ids[0]);
    expect((pb.accepts[0].extra as any).requestId).not.toBe(ids[0]);
  });

  it('PAYMENT-REQUEST-ID is listed in Access-Control-Expose-Headers, merged with what the server already exposes (spec v0.4, browsers)', async () => {
    const a = await fetch(`${apiUrl}/v1/data?cors=1`);
    expect(a.headers.get('payment-request-id')).toMatch(/^[0-9a-f]{32}$/);
    expect(a.headers.get('access-control-expose-headers')?.split(',').map((x) => x.trim())).toContain('PAYMENT-REQUEST-ID');
    const res = (h: Record<string, string | string[]>) => ({ getHeader: (n: string) => h[n.toLowerCase()], setHeader(n: string, v: string) { h[n.toLowerCase()] = v; return this; } });
    const kept: Record<string, string | string[]> = { 'access-control-expose-headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE' };
    exposeHeader(res(kept) as any, 'PAYMENT-REQUEST-ID');
    expect(kept['access-control-expose-headers']).toBe('PAYMENT-REQUIRED, PAYMENT-RESPONSE, PAYMENT-REQUEST-ID');
    exposeHeader(res(kept) as any, 'payment-request-id');
    expect(kept['access-control-expose-headers']).toBe('PAYMENT-REQUIRED, PAYMENT-RESPONSE, PAYMENT-REQUEST-ID');
    const star: Record<string, string> = { 'access-control-expose-headers': '*' };
    exposeHeader(res(star) as any, 'PAYMENT-REQUEST-ID');
    expect(star['access-control-expose-headers']).toBe('*');
  });

  it.each(['unshielded', 'shielded'] as const)('without the adapter the stock client falls back to the server-issued request id (%s), and the receipts verify', async (custody) => {
    const pay = agent(custody === 'unshielded' ? 'agent-u' : 'agent-s', custody, { bind: false, ...(custody === 'shielded' ? { audit: 'require' as const } : {}) });
    const gate = custody === 'unshielded' ? u.gate : s.gate;
    const before = gate.exportReceipts().length;
    for (let i = 0; i < 3; i++) {
      const r = await pay(`${apiUrl}/v1/data?fallback=${custody}-${i}`);
      expect(r.status).toBe(200);
    }
    const recs = gate.exportReceipts().slice(before);
    expect(recs).toHaveLength(3);
    for (const r of recs) {
      expect(r.serverId?.requestId).toMatch(/^[0-9a-f]{32}$/);
      expect(r.requestHash).toBe(requestHashServerId(r.serverId!));
    }
    expect(new Set(recs.map((r) => r.serverId!.requestId)).size).toBe(3);
    expect(pay.scheme.serverIdPayments).toBe(3);
    // The chain still links: each receipt extends the previous head.
    const all = gate.exportReceipts();
    for (let k = all.length - 3; k < all.length; k++) expect(all[k].receiptHead).toBe(nextReceiptHead(all[k - 1]?.receiptHead ?? 0n, all[k].requestHash, all[k].charge));
  });

  it('a request id pays once: its voucher replayed on another request, or a new voucher on the paid id, is refused (request_id_unknown)', async () => {
    const c = capturing('agent-u', 'unshielded', true, 'server-id');
    expect((await c.pay(`${apiUrl}/v1/data?once=1`)).status).toBe(200);
    const header = c.box.header!;
    // The same payment header on another request: the id was issued for /v1/data?once=1.
    const r = await fetch(`${apiUrl}/v1/data?once=2`, { headers: { 'PAYMENT-SIGNATURE': header } });
    expect(r.status).toBe(402);
    expect(b64json(r.headers.get('payment-required')).error).toBe(x402Error('request_id_unknown'));
  });

  it('the fallback recovers from a corrective 402 too: a server-id voucher never delivered is resent (paid, not served), then the request is served', async () => {
    const { pay } = capturing('agent-u', 'unshielded', false, 'server-id');
    await pay(`${apiUrl}/v1/data?undelivered-rid=1`).catch(() => undefined);
    const before = u.gate.exportReceipts().length;
    const client = agent('agent-u', 'unshielded', { bind: false });
    const r = await client(`${apiUrl}/v1/data?after-undelivered-rid=1`);
    expect(r.status).toBe(200);
    expect(client.scheme.resent).toBe(1);
    const recs = u.gate.exportReceipts().slice(before);
    expect(recs.map((x) => [x.served ?? true, x.refusal ?? '', !!x.serverId])).toEqual([[false, 'resent', true], [true, '', true]]);
    for (const x of recs) expect(x.requestHash).toBe(requestHashServerId(x.serverId!));
  });

  it('a resource server that lost its state restarts from the on-chain anchor and recovers by resend (x402 path)', async () => {
    const lostGate = new PayeeGate({ ...u.gate.cfg, dataDir: tmp('u-payee-lost') }, u.state, u.chain.registry());
    await lostGate.register(u.channelId);
    const scheme2 = new MidnightBatchServerScheme([lostGate]);
    const rs2 = new x402ResourceServer(new HTTPFacilitatorClient({ url: facUrl })).register(NET, scheme2);
    const app2 = express();
    app2.use(retryReplay(scheme2));
    app2.use(paymentMiddleware({ 'GET /v1/data': { accepts: [scheme2.option(lostGate)], description: 'restarted payee' } }, rs2));
    app2.get('/v1/data', (_q, r) => { r.json({ data: 'ok' }); });
    const url2 = await listen(track(http.createServer(app2)));
    const anchor = u.state.channel(u.channelId)!.claimed;
    const signed = u.gate.latestVoucher(u.channelId)!.cumulative;
    const client = agent('agent-u', 'unshielded');
    const r = await client(`${url2}/v1/data?restarted=1`);
    if ((signed - anchor) / PRICE <= 16n) {
      expect(r.status).toBe(200);
      expect(client.scheme.resent).toBe(Number((signed - anchor) / PRICE));
      expect(lostGate.exportReceipts().filter((x) => x.refusal === 'resent').length).toBe(Number((signed - anchor) / PRICE));
    } else {
      // More than MAX_RESEND behind: the stock fetch retries once, so this request resends 16 with its own voucher
      // (refused again, not re-signed); each further request moves the server forward until it has caught up.
      expect(r.status).toBe(402);
      expect(client.scheme.resent).toBe(16);
      let ok = false;
      for (let i = 0; i < 10 && !ok; i++) ok = (await client(`${url2}/v1/data?restarted=${i + 2}`)).status === 200;
      expect(ok).toBe(true);
    }
  });

  it('a resource server that lost its state more than 16 vouchers behind recovers over several requests, signing nothing twice (x402 path)', async () => {
    const warm = agent('agent-u', 'unshielded');
    for (let i = 0; i < 17; i++) expect((await warm(`${apiUrl}/v1/data?warm=${i}`)).status).toBe(200);
    const lostGate = new PayeeGate({ ...u.gate.cfg, dataDir: tmp('u-payee-lost-big') }, u.state, u.chain.registry());
    await lostGate.register(u.channelId);
    const scheme2 = new MidnightBatchServerScheme([lostGate]);
    const rs2 = new x402ResourceServer(new HTTPFacilitatorClient({ url: facUrl })).register(NET, scheme2);
    const app2 = express();
    app2.use(retryReplay(scheme2));
    app2.use(paymentMiddleware({ 'GET /v1/data': { accepts: [scheme2.option(lostGate)], description: 'restarted payee' } }, rs2));
    app2.get('/v1/data', (_q, r) => { r.json({ data: 'ok' }); });
    const url2 = await listen(track(http.createServer(app2)));
    const anchor = u.state.channel(u.channelId)!.claimed;
    const signed = u.gate.latestVoucher(u.channelId)!.cumulative;
    const client = agent('agent-u', 'unshielded');
    const r = await client(`${url2}/v1/data?restarted-big=1`);
    const behind = (signed - anchor) / PRICE;
    expect(behind > 16n).toBe(true);
    // The stock fetch retries once: this request resends 16 with its own voucher (refused again, not re-signed).
    expect(r.status).toBe(402);
    expect(client.scheme.resent).toBe(16);
    // Each further request moves the server forward; every request has exactly one voucher.
    let failed = 1, ok = false;
    while (!ok && failed < 10) { ok = (await client(`${url2}/v1/data?restarted-big=${failed + 1}`)).status === 200; if (!ok) failed++; }
    expect(ok).toBe(true);
    const resent = lostGate.exportReceipts().filter((x) => x.refusal === 'resent').length;
    expect(resent).toBe(Number(behind) + failed);
    expect(lostGate.latestVoucher(u.channelId)!.cumulative).toBe(signed + BigInt(failed + 1) * PRICE);
  });

  it('a channel with its own payee secret: the client takes receiverAuthorizer from the signer\'s channel facts, not the 402', async () => {
    // The payee gives this channel its own payee secret, so its payeeAuth is not the requirement's receiverAuthorizer.
    const ownAuth = payeeAuthOf(secret(9));
    const pId = (await u.chain.ops({ funderSecret: secret(1) }).open({ nonce: 7n, voucherKey: await signerOpts.scheme!.voucherKey(), payeeAuth: ownAuth, payeeAddress: PAYEE_ADDR, funderRefund: REFUND_ADDR, amount: 100n * PRICE, disputeWindow: WINDOW })).channelId;
    await u.state.waitFor(pId, (v) => !!v, 5_000);
    await u.gate.register(pId, { payeeAuth: hex(ownAuth) });
    const facts = { payer: hex(funderAuthOf(secret(1))), salt: 7n };
    const pay = async (withOwnAuth: boolean, tag: string) => {
      const signer = new PolicySigner({ ...signerOpts, dataDir: tmp(`signer-own-${tag}`), policies: [
        { agentId: 'agent-p', contractAddress: u.chain.contractAddress, channelId: pId, payee: hex(PAYEE_ADDR), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000,
          channelFacts: withOwnAuth ? { ...facts, receiverAuthorizer: hex(ownAuth) } : facts },
      ] });
      const url = await listen(track(policySignerServer(signer)));
      const chs = { [u.chain.contractAddress]: { channelId: pId, build: 'jubjub' as const } };
      const client = new x402Client().register(NET, new MidnightBatchClientScheme({ agentId: 'agent-p', signerUrl: url, channels: chs })).registerPolicy(preferCustody('unshielded', chs));
      client.setSpendControls({ allowedAssets: [{ network: NET, asset: u.gate.cfg.asset, maxAmountPerPayment: PRICE.toString() }] });
      return withRequestBinding(wrapFetchWithPayment(fetch, client))(`${apiUrl}/v1/data?own-payee=${tag}`);
    };
    // Without the fact, the client copies the 402's receiverAuthorizer and the server refuses the config.
    const refused = await pay(false, 'a');
    expect(refused.status).toBe(402);
    expect(b64json(refused.headers.get('payment-required')).error).toBe(x402Error('receiver_authorizer_mismatch'));
    // With it, the channelConfig derives the channel and the payment is accepted.
    expect((await pay(true, 'b')).status).toBe(200);
    expect(u.gate.latestVoucher(pId)!.cumulative).toBe(PRICE);
  });

  it('corrective 402: a signer that lost its state adopts the server\'s count (forward) and the request then succeeds', async () => {
    // A fresh signer store: the same key and policy, but it remembers nothing it signed.
    const lost = new PolicySigner({ ...signerOpts, dataDir: tmp('signer-lost') });
    const lostUrl = await listen(track(policySignerServer(lost)));
    const pay = agent('agent-u', 'unshielded', { signer: lostUrl });
    const before = u.gate.latestVoucher(u.channelId)!;
    const r = await pay(`${apiUrl}/v1/data?corrective=1`);
    expect(r.status).toBe(200);
    expect(pay.scheme.correctives).toBe(1);
    expect(pay.scheme.adopted).toBe(1);
    expect(lost.adoptions).toBe(1);
    expect(u.gate.latestVoucher(u.channelId)!.cumulative).toBe(before.cumulative + PRICE);
    // Forward only: offering the signer a state behind its own is refused.
    const behind = await lost.corrective({ agentId: 'agent-u', contractAddress: u.chain.contractAddress, payee: hex(PAYEE_ADDR), channelState: { channelId: fieldToWire(u.channelId), balance: '0', totalClaimed: '0', withdrawRequestedAt: 0, chargedCumulativeAmount: before.cumulative.toString(), receiptHead: fieldToWire(before.receiptHead) }, voucherState: { signedMaxClaimable: before.cumulative.toString(), receiptHead: fieldToWire(before.receiptHead), signature: (await import('@mn-x402/sdk')).sigToWire('jubjub', before.sig) } });
    // A state below the fresh signer's count that is not in its own log is not on its chain: refused, not resent.
    expect(behind).toMatchObject({ action: 'refused' });
    // A voucherState not signed by the channel's key is refused.
    const forged = await lost.corrective({ agentId: 'agent-u', contractAddress: u.chain.contractAddress, payee: hex(PAYEE_ADDR), channelState: { channelId: fieldToWire(u.channelId), balance: '0', totalClaimed: '0', withdrawRequestedAt: 0, chargedCumulativeAmount: (before.cumulative + 10n * PRICE).toString(), receiptHead: fieldToWire(5n) }, voucherState: { signedMaxClaimable: (before.cumulative + 10n * PRICE).toString(), receiptHead: fieldToWire(5n), signature: (await import('@mn-x402/sdk')).sigToWire('jubjub', before.sig) } });
    expect(forged).toMatchObject({ action: 'refused', reason: expect.stringMatching(/not signed/) });
  });

  it('C8 enforced-audit: the client pays a shielded option only if the declared key is the deployment\'s sealed auditor key', async () => {
    const wrong = encKeypair().pk;
    await expect(agent('agent-s', 'shielded', { audit: 'check', sealedKey: async () => wrong })(`${apiUrl}/v1/data?audit=1`)).rejects.toThrow(/enforced-audit: the declared auditor key is not the key sealed/);
    // An option the extension does not cover: refused when required.
    const noDecl = express();
    const rs2 = new x402ResourceServer(new HTTPFacilitatorClient({ url: facUrl })).register(NET, new MidnightBatchServerScheme([s.gate]));
    noDecl.use(paymentMiddleware({ 'GET /v1/data': { accepts: [new MidnightBatchServerScheme([s.gate]).option(s.gate)], description: 'no declaration' } }, rs2));
    noDecl.get('/v1/data', (_q, r) => { r.json({ data: 'ok' }); });
    const url2 = await listen(track(http.createServer(noDecl)));
    await expect(agent('agent-s', 'shielded', { audit: 'require' })(`${url2}/v1/data?audit=2`)).rejects.toThrow(/no enforced-audit declaration covers/);
    // With the right key it pays, and reads the sealed key once, before the first payment only.
    let reads = 0;
    const counting = agent('agent-s', 'shielded', { audit: 'check', sealedKey: async (a) => { reads++; return sealed(a); } });
    for (let i = 0; i < 3; i++) expect((await counting(`${apiUrl}/v1/data?audit=3&i=${i}`)).status).toBe(200);
    expect(reads).toBe(1);
  });

  it('requestBinding \'request\' without the request-binding adapter fails loudly (the stock client does not pass the request)', async () => {
    await expect(agent('agent-u', 'unshielded', { bind: false, binding: 'request' })(`${apiUrl}/v1/data?nobind=1`)).rejects.toThrow(/withRequestBinding/);
  });

  it('with the stock default spend controls the client refuses the unknown Midnight asset (config, not code)', async () => {
    await expect(agent('agent-u', 'unshielded', { spend: false })(`${apiUrl}/v1/data?nospend=1`)).rejects.toThrow();
  });
});
