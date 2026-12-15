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
 * M2s: SDK and services in SHIELDED custody, against the shielded contract in the
 * simulator. Chain reads go through the shielded ChainState (each party decrypts its
 * own records), settlement through the shielded Settlement implementations.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import http from 'node:http';
import path from 'node:path';
import { statSync } from 'node:fs';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  SimShieldedChain, shieldedChainState, shieldedRegistry, shieldedAuditLog, PushEventSource, ChainStateError, RecordKeyring,
  UsedRefundKeys, RefundKeyReuseError, refundKeyFor,
  type ShieldedChainState, type CoinKey,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, funderAuthOf, contractModule } from '@mn-x402/contracts/channel';
import { shieldedModule as SJ, encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import { PayerClient, requestHash, nextReceiptHead, decodePayload, encodePayload, payToWire, type VoucherPayload } from '@mn-x402/sdk';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, ShieldedPayeeSettlement, ShieldedDelegatedSettlement, ChannelManager,
  DripFunder, auditShielded, policySignerServer, listen, type ExportRecord,
} from '../src/index.js';
import { tmp, secret, hex } from './world.js';

const COLOR = new Uint8Array(32).fill(0xc5);
const PRICE = 10n, WINDOW = 900n;
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };
const REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xbb) };
/** SPEC rule 5: every further channel of a treasury gets its own refund key. */
let refundN = 0;
const freshRefund = (): CoinKey => ({ bytes: new Uint8Array(32).fill(0xbb).map((b, i) => (i === 0 ? ++refundN : b)) });

async function shieldedWorld(deposit = 1_000n, price = PRICE, perCallMax = 1_000n, periodBudget = 10n ** 9n) {
  const auditor = encKeypair(), funderEnc = encKeypair(), payeeEnc = encKeypair();
  const chain = await SimShieldedChain.deploy(COLOR, auditor.pk);
  const funderOps = chain.ops({ funderSecret: secret(1) });
  const payeeOps = chain.ops({ payeeSecret: secret(2) });
  const facOps = chain.ops({});
  const scheme = jubjubScheme(987654321n);
  const { channelId } = await funderOps.open({
    nonce: 1n, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), funderEnc: funderEnc.pk, payeeEnc: payeeEnc.pk,
    coin: { nonce: canonicalNonce(), color: COLOR, value: deposit }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: REFUND,
  });
  const stateFor = (recipient: 1 | 2, sk: bigint) => shieldedChainState(chain.contractAddress, chain.eventSource(), chain.access(), { recipient, recordKey: () => sk });
  const funderState = stateFor(1, funderEnc.sk), payeeState = stateFor(2, payeeEnc.sk);
  await Promise.all([funderState.ready(), payeeState.ready()]);
  const signer = new PolicySigner({
    scheme, chain: { [chain.contractAddress]: funderState }, dataDir: tmp('ssigner'),
    policies: [{ agentId: 'agent-1', contractAddress: chain.contractAddress, channelId, payee: hex(PAYOUT.bytes), perCallMax, periodBudget, periodMs: 3_600_000 }],
  });
  const gate = new PayeeGate({
    build: 'jubjub', network: 'midnight:undeployed', contractAddress: chain.contractAddress, asset: hex(COLOR), payTo: hex(PAYOUT.bytes),
    payeeAuth: hex(payeeAuthOf(secret(2))), price, withdrawDelay: WINDOW, dataDir: tmp('spayee'), custody: 'shielded',
  }, payeeState, shieldedRegistry(chain.access(), payeeState, PAYOUT));
  await gate.register(channelId);
  const facilitator = new Facilitator(payeeState, new ShieldedPayeeSettlement(payeeOps, payeeState, PAYOUT), new ProvingQueue(1));
  let n = 0;
  const voucherFor = async (path = `/s/${n++}`) => {
    const nonce = 'cd'.repeat(16) + n.toString(16).padStart(8, '0');
    const rh = requestHash({ method: 'GET', url: path, nonce });
    const r = await signer.sign({ agentId: 'agent-1', contractAddress: chain.contractAddress, channelId: channelId.toString(), payee: hex(PAYOUT.bytes), requestHash: rh.toString(), charge: price.toString() });
    const payload = decodePayload('jubjub', encodePayload({ channelId, cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: rh, requestNonce: nonce, charge: price, sig: r.sig as any }));
    return { payload, req: { method: 'GET', path } };
  };
  const pay = async (k: number) => { for (let i = 0; i < k; i++) { const v = await voucherFor(); await gate.accept(v.payload, v.req); } };
  const settled = (st: ShieldedChainState, claimed: bigint) => st.waitFor(channelId, (v) => v?.claimed === claimed, 5_000);
  const deadline = () => BigInt(chain.now) + 600n + WINDOW;
  return { auditor, funderEnc, payeeEnc, chain, funderOps, payeeOps, facOps, scheme, channelId, funderState, payeeState, stateFor, signer, gate, facilitator, voucherFor, pay, settled, deadline };
}
type SW = Awaited<ReturnType<typeof shieldedWorld>>;
const payoutsTo = (w: SW, k: CoinKey) => w.chain.payouts.filter((p) => !p.contract && p.to === hex(k.bytes)).reduce((a, p) => a + p.value, 0n);

describe('M2s shielded services', () => {
  let w: SW;
  beforeEach(async () => { w = await shieldedWorld(); });

  it('voucher messages are identical in the shielded and unshielded Jubjub builds (one verifier serves both)', () => {
    for (let i = 0; i < 20; i++) {
      const addr = RT.sampleContractAddress(), id = randomField(), cum = BigInt(i * 1_000 + 7), head = randomField();
      const a = { bytes: RT.encodeContractAddress(addr) };
      expect(SJ.pureCircuits.voucherDigest(a, id, cum, head)).toEqual(contractModule('jubjub').pureCircuits.voucherDigest(a, id, cum, head));
    }
  });

  describe('rule 13: shielded chain state', () => {
    it('funder and payee each rebuild the channel from their own records; the opening matches', () => {
      for (const st of [w.funderState, w.payeeState]) expect(st.channel(w.channelId)).toMatchObject({ deposited: 1_000n, claimed: 0n, status: 'Open' });
      expect(w.funderState.opening(w.channelId)!.secret).toBe(w.payeeState.opening(w.channelId)!.secret);
    });
    it('a keyring binds a pending per-channel key to its channel by the secret commitment and ignores channels it is not in', async () => {
      const other = encKeypair(), mine = encKeypair();
      const open = (nonce: bigint, payeeEnc: unknown) => w.funderOps.open({
        nonce, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 77n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: freshRefund(),
      });
      const ring = new RecordKeyring(2).add(mine.sk);
      const { channelId: a } = await open(2n, other.pk);
      const { channelId: b } = await open(3n, mine.pk);
      const st = shieldedChainState(w.chain.contractAddress, w.chain.eventSource(), w.chain.access(), ring.reader());
      await st.ready();
      expect(st.channel(a)).toBeUndefined();          // someone else's channel
      expect(st.channel(w.channelId)).toBeUndefined(); // and the world's channel
      expect(st.channel(b)).toMatchObject({ deposited: 77n, status: 'Open' });
      expect(ring.reader().recordKey(b)).toBe(mine.sk);
    });
    it('SR-01 (open): a channel committed to another payout key is refused at registration (the payee never serves it)', async () => {
      const mine = encKeypair();
      const { channelId } = await w.funderOps.open({
        nonce: 41n, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: mine.pk,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 50n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: { bytes: new Uint8Array(32).fill(0xee) }, refundKey: freshRefund(),
      });
      const st = shieldedChainState(w.chain.contractAddress, w.chain.eventSource(), w.chain.access(), new RecordKeyring(2).add(mine.sk).reader());
      await st.ready();
      expect(st.channel(channelId)).toMatchObject({ deposited: 50n }); // the payee can read the channel ...
      const g = new PayeeGate({ ...w.gate.cfg, dataDir: tmp('reg') }, st, shieldedRegistry(w.chain.access(), st, PAYOUT));
      await expect(g.register(channelId)).rejects.toThrow(/not this payee/); // ... but will not serve it
    });
    it('fails closed on an unknown event version', async () => {
      const src = new PushEventSource();
      src.push(Buffer.from('x402mb/Claimed'.padEnd(32, '\0')).toString('hex'), '07' + '00'.repeat(255));
      const st = shieldedChainState(w.chain.contractAddress, src, w.chain.access(), { recipient: 2, recordKey: () => w.payeeEnc.sk });
      await expect(st.ready()).rejects.toThrow('unknown event version 7');
      expect(() => st.channel(w.channelId)).toThrow(ChainStateError);
    });
    it('a party without the record key cannot follow the channel (fails closed)', async () => {
      const st = w.stateFor(2, w.funderEnc.sk); // wrong key: decrypts garbage that cannot open the commitment
      await st.ready();
      expect(() => st.channel(w.channelId)).toThrow('does not open the ledger state commitment');
      expect(() => st.opening(w.channelId)).toThrow(ChainStateError);
      expect(st.channels()).toEqual([]);
    });
    it('review M-2 / FR-19: one treasury\'s channels carry different funderAuth values (per-channel funder secrets); recovery re-derives them', async () => {
      const { channelId: second } = await w.funderOps.open({
        nonce: 3n, voucherKey: await w.scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: w.payeeEnc.pk,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 400n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: freshRefund(),
      });
      const auth = (id: bigint) => Buffer.from((w.chain.sim as any).channel(id).funderAuth).toString('hex');
      expect(auth(second)).not.toBe(auth(w.channelId));
      // The master's own hash appears in neither channel.
      expect([auth(second), auth(w.channelId)]).not.toContain(Buffer.from(funderAuthOf(secret(1))).toString('hex'));
      // A fresh ops instance with the same master (state lost) still acts as the funder of both.
      const again = w.chain.ops({ funderSecret: secret(1) });
      await w.funderState.waitFor(second, (v) => v !== undefined, 5_000);
      await again.startExit(second, w.deadline(), w.funderState.opening(second)!);
      await w.funderState.waitFor(second, (v) => v?.status === 'Exiting', 5_000);
    });
    it('one channel whose records contradict the ledger fails closed alone; the party\'s other channels keep working (review H-1)', async () => {
      const { channelId: bad } = await w.funderOps.open({
        nonce: 2n, voucherKey: await w.scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: w.payeeEnc.pk,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 500n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: freshRefund(),
      });
      // The payee's view of `bad` cannot open its records (as with a counterparty's inconsistent records).
      const st = shieldedChainState(w.chain.contractAddress, w.chain.eventSource(), w.chain.access(), { recipient: 2, recordKey: (id) => (id === bad ? w.funderEnc.sk : w.payeeEnc.sk) });
      await st.ready();
      expect(() => st.channel(bad)).toThrow(ChainStateError);
      expect(st.quarantinedChannels()).toEqual([bad]);
      await expect(st.waitFor(bad, () => false, 1_000)).rejects.toThrow('does not open');
      // The healthy channel still settles end to end through the same view.
      const fac = new Facilitator(st, new ShieldedPayeeSettlement(w.payeeOps, st, PAYOUT), new ProvingQueue(1));
      await w.pay(3);
      await fac.settle(w.gate.latestVoucher(w.channelId)!);
      await st.waitFor(w.channelId, (v) => v?.claimed === 30n, 5_000);
      expect(st.channels().map((c) => c.channelId)).toEqual([w.channelId]);
    });
  });

  describe('payee-hosted facilitator (the default)', () => {
    let servers: http.Server[] = [];
    afterEach(() => { for (const s of servers) s.close(); servers = []; });
    it('payer SDK -> policy signer -> payee over HTTP, then the payee settles: the payout goes to its key', async () => {
      const signerSrv = policySignerServer(w.signer), api = http.createServer(w.gate.middleware((_q, r) => { r.writeHead(200); r.end('ok'); }));
      servers.push(signerSrv, api);
      const [signerUrl, apiUrl] = await Promise.all([listen(signerSrv), listen(api)]);
      const payer = new PayerClient({ agentId: 'agent-1', signerUrl, network: 'midnight:undeployed', channels: { [w.chain.contractAddress]: { channelId: w.channelId, build: 'jubjub' } } });
      for (let i = 0; i < 30; i++) expect((await payer.fetch(`${apiUrl}/v1/data?i=${i}`)).status).toBe(200);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, 300n);
      await w.settled(w.funderState, 300n);
      expect(payoutsTo(w, PAYOUT)).toBe(300n);
    });
    it('the 402 terms advertise shielded custody and the payout key', () => {
      expect(w.gate.requirements()).toMatchObject({ payTo: payToWire('shielded', 'midnight:undeployed', hex(PAYOUT.bytes)), extra: { custody: 'shielded', voucherScheme: 'jubjub-schnorr', withdrawDelay: 900 } });
    });
    it('the policy signer and the payee stop on ExitStarted; the watcher settles the latest voucher', async () => {
      await w.pay(4);
      const m = new ChannelManager({ chain: w.payeeState, gate: w.gate, facilitator: w.facilitator, settleThreshold: 10n ** 9n, settleIntervalMs: 0, idleCloseMs: 0, disputeWindow: () => WINDOW, now: () => w.chain.now * 1000 });
      m.start(0);
      await w.funderOps.startExit(w.channelId, w.deadline(), w.funderState.opening(w.channelId)!);
      await w.funderState.waitFor(w.channelId, (v) => v?.status === 'Exiting', 5_000);
      await expect(w.signer.sign({ agentId: 'agent-1', contractAddress: w.chain.contractAddress, channelId: w.channelId.toString(), payee: hex(PAYOUT.bytes), requestHash: '1', charge: '10' }))
        .rejects.toThrow(/^channel-not-open/);
      await w.settled(w.payeeState, 40n);
      m.stop();
      expect(payoutsTo(w, PAYOUT)).toBe(40n);
    });
  });

  describe('FR-23 delegated (shared) facilitator: claim-only by default, close is a separate grant', () => {
    const claimGrant = (payoutKey: CoinKey = PAYOUT) => ({ channelId: w.channelId, recordKey: w.payeeEnc.sk, payoutKey, payoutEncKey: 'payee-enc-pk' });
    const delegated = (payoutKey: CoinKey = PAYOUT) => {
      // The facilitator follows the channel with the delegated record key only, on its own ops (no party secrets).
      const st = w.stateFor(2, w.payeeEnc.sk);
      const settlement = new ShieldedDelegatedSettlement(w.facOps, st, [claimGrant(payoutKey)]);
      return { st, settlement, f: new Facilitator(st, settlement, new ProvingQueue(1)) };
    };
    it('a claim-only grant settles and the payout goes to the payee key', async () => {
      const { st, f, settlement } = delegated();
      await st.ready();
      expect(settlement.canClose(w.channelId)).toBe(false);
      await w.pay(7);
      await f.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, 70n);
      expect(payoutsTo(w, PAYOUT)).toBe(70n);
    });
    it('a facilitator cannot redirect funds (its own key does not open the payout commitment)', async () => {
      const evil: CoinKey = { bytes: new Uint8Array(32).fill(0xfa) };
      const { st, f } = delegated(evil);
      await st.ready();
      await w.pay(2);
      await expect(f.settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow('bad payout key');
      expect(payoutsTo(w, evil)).toBe(0n);
    });
    it('the payee can still settle itself after the facilitator stops', async () => {
      const { st, f } = delegated();
      await st.ready();
      await w.pay(3);
      await f.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, 30n);
      st.stop();
      await w.pay(2);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, 50n);
      expect(payoutsTo(w, PAYOUT)).toBe(50n);
    });
    it('a claim-only grant cannot closeByPayee: the service refuses, and the circuit refuses everything the grant holds', async () => {
      const { st, f } = delegated();
      await st.ready();
      await w.pay(4);
      const v = w.gate.latestVoucher(w.channelId)!;
      await expect(f.close(v)).rejects.toThrow(/claim-only grant/);
      // Bypassing the service with the grant's own material: without the payee secret the
      // call cannot be built (the witness has nothing to give), and a guessed secret fails in-circuit.
      const o = st.opening(w.channelId)!;
      await expect(w.facOps.closeByPayee(v, o, PAYOUT, undefined, 'payee-enc-pk')).rejects.toThrow(/payeeSecret/);
      await expect(w.facOps.closeByPayee(v, o, PAYOUT, secret(99), 'payee-enc-pk')).rejects.toThrow('not the payee');
      expect(w.payeeState.channel(w.channelId)).toMatchObject({ status: 'Open', claimed: 0n });
      expect(payoutsTo(w, PAYOUT)).toBe(0n);
    });
    it('with the close grant it can closeByPayee; the final payout still goes to the payee key; revoking returns it to claim-only', async () => {
      const { st, f, settlement } = delegated();
      await st.ready();
      expect(() => new ShieldedDelegatedSettlement(w.facOps, st).grantClose({ channelId: w.channelId, payeeSecret: secret(2) })).toThrow(/needs a claim grant/);
      settlement.grantClose({ channelId: w.channelId, payeeSecret: secret(2) });
      settlement.revokeClose(w.channelId);
      await w.pay(4);
      await expect(f.close(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow(/claim-only grant/);
      settlement.grantClose({ channelId: w.channelId, payeeSecret: secret(2) });
      await f.close(w.gate.latestVoucher(w.channelId)!);
      await w.payeeState.waitFor(w.channelId, (v) => v?.status === 'RefundPending', 5_000);
      expect(payoutsTo(w, PAYOUT)).toBe(40n);
    });
    it('SR-12 delegation check: granting claim-only warns that the payee needs its own exit watcher or the close grant; with the close grant, no warning', async () => {
      const st = w.stateFor(2, w.payeeEnc.sk);
      const settlement = new ShieldedDelegatedSettlement(w.facOps, st);
      expect(settlement.delegate(claimGrant()).warning).toMatch(/claim-only grant.*cannot settle during an exit.*own exit watcher.*close grant/);
      settlement.grantClose({ channelId: w.channelId, payeeSecret: secret(2) });
      expect(settlement.delegate(claimGrant())).toEqual({});
    });
    it('SR-12 on ExitStarted: a claim-only delegate\'s watcher alerts the payee and sends nothing; a close-grant delegate\'s watcher closes (closeByPayee, RefundPending, payout to the payee key)', async () => {
      await w.pay(5);
      const watch = (f: Facilitator, st: ShieldedChainState, alerts: any[], settled: string[]) => new ChannelManager({
        chain: st, gate: w.gate, facilitator: f, settleThreshold: 1n << 120n, settleIntervalMs: 0, idleCloseMs: 0, creditCapFraction: 0,
        disputeWindow: () => WINDOW, now: () => w.chain.now * 1000, onAlert: (a) => alerts.push(a), onSettled: (r) => settled.push(`${r.reason}:${r.kind}`),
      });
      const a = delegated(); await a.st.ready();
      const aAlerts: any[] = [], aSettled: string[] = [];
      const ma = watch(a.f, a.st, aAlerts, aSettled); ma.start(0);
      await w.funderOps.startExit(w.channelId, w.deadline(), w.funderState.opening(w.channelId)!);
      await expect.poll(() => aAlerts.length).toBe(1);
      ma.stop();
      expect(aAlerts[0]).toMatchObject({ channelId: w.channelId, kind: 'exit-needs-payee' });
      expect(aSettled).toEqual([]);
      const b = delegated(); await b.st.ready();
      b.settlement.grantClose({ channelId: w.channelId, payeeSecret: secret(2) });
      const bAlerts: any[] = [], bSettled: string[] = [];
      const mb = watch(b.f, b.st, bAlerts, bSettled);
      await mb.tick(); // the exit is already in its view: the tick closes it
      await w.payeeState.waitFor(w.channelId, (v) => v?.status === 'RefundPending', 5_000);
      expect(bSettled).toEqual(['exiting:close']);
      expect(payoutsTo(w, PAYOUT)).toBe(50n);
    });
    it('a close grant is per channel: another channel\'s payee secret is refused in-circuit', async () => {
      const w2 = await shieldedWorld();
      const other = w2.stateFor(2, w2.payeeEnc.sk); await other.ready();
      await w2.pay(1);
      const s2 = new ShieldedDelegatedSettlement(w2.facOps, other, [{ channelId: w2.channelId, recordKey: w2.payeeEnc.sk, payoutKey: PAYOUT, payoutEncKey: 'x' }]);
      s2.grantClose({ channelId: w2.channelId, payeeSecret: secret(77) });
      await expect(new Facilitator(other, s2, new ProvingQueue(1)).close(w2.gate.latestVoucher(w2.channelId)!)).rejects.toThrow('not the payee');
    });
  });

  describe('SR-06 exit liveness, shielded', () => {
    it('ExitStarted withheld from the payee\'s view: the ledger timer (shielded registry) sees the exit and the watcher settles', async () => {
      let stalled = false;
      const isExit = (e: { name: string }) => Buffer.from(e.name, 'hex').toString('utf8').includes('ExitStarted');
      const st = shieldedChainState(w.chain.contractAddress, { start: (on) => w.chain.events.start((e) => { if (stalled || isExit(e)) { stalled = true; } else on(e); }) },
        w.chain.access(), { recipient: 2, recordKey: () => w.payeeEnc.sk });
      await st.ready();
      const settled: string[] = [];
      const m = new ChannelManager({
        chain: st, gate: w.gate, facilitator: new Facilitator(st, new ShieldedPayeeSettlement(w.payeeOps, st, PAYOUT), new ProvingQueue(2, 1)),
        settleThreshold: 1n << 120n, settleIntervalMs: 0, idleCloseMs: 0, creditCapFraction: 0, disputeWindow: () => WINDOW, now: () => w.chain.now * 1000,
        registry: shieldedRegistry(w.chain.access(), st, PAYOUT), ledgerCheckMs: 0, onSettled: (r) => settled.push(r.reason),
      });
      await w.pay(9);
      await w.funderOps.startExit(w.channelId, w.deadline(), w.funderState.opening(w.channelId)!);
      expect(st.channel(w.channelId)!.status).toBe('Open');
      await m.tick();
      expect(settled).toEqual(['exit-ledger']);
      await w.funderState.waitFor(w.channelId, (v) => v?.claimed === 90n, 5_000);
      expect(payoutsTo(w, PAYOUT)).toBe(90n);
    });
  });

  describe('SR-08 key-compromise drill, shielded', () => {
    it('the attacker signs past the policy signer, the colluding payee claims the maximum; kill switch -> startExit -> finalizeExit; loss = deposited - L', async () => {
      await w.pay(12);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, 120n);
      await w.pay(5);
      const L = w.signer.latestSigned(w.channelId);
      const deposited = w.funderState.channel(w.channelId)!.deposited;
      const rogue = async (cumulative: bigint) => {
        const rh = requestHash({ method: 'GET', url: '/rogue', nonce: 'ef'.repeat(16) });
        const receiptHead = nextReceiptHead(L.receiptHead, rh, cumulative - L.latestSignedCumulative);
        const sig = await w.scheme.sign(w.chain.contractAddress, w.channelId, cumulative, receiptHead);
        return { channelId: w.channelId, cumulative, receiptHead, requestHash: rh, requestNonce: 'ef'.repeat(16), charge: cumulative - L.latestSignedCumulative, sig } as VoucherPayload;
      };
      await expect(w.facilitator.settle(await rogue(deposited + 1n))).rejects.toThrow(/cumulative/);
      await w.facilitator.settle(await rogue(deposited));
      await w.settled(w.payeeState, deposited);
      const t0 = performance.now();
      w.signer.revoke('agent-1');
      await expect(w.voucherFor()).rejects.toThrow(/revoked/);
      await w.funderOps.startExit(w.channelId, w.deadline(), w.funderState.opening(w.channelId)!);
      const responseMs = performance.now() - t0;
      w.chain.now = Number(w.deadline());
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      const loss = payoutsTo(w, PAYOUT) - L.latestSignedCumulative;
      console.log(`shielded SR-08: deposited=${deposited} L=${L.latestSignedCumulative} loss=${loss} refund=${payoutsTo(w, REFUND)} response=${responseMs.toFixed(1)} ms + dispute window ${WINDOW} s`);
      expect(loss).toBe(deposited - L.latestSignedCumulative);
      expect(payoutsTo(w, PAYOUT) + payoutsTo(w, REFUND)).toBe(deposited);
    });
  });

  describe('SPEC rule 5: a fresh refund key per channel (review L-2, second layer behind SR-15)', () => {
    const openWith = (refundKey: CoinKey, payoutKey: CoinKey = PAYOUT) => w.funderOps.open({
      nonce: BigInt(++refundN) * 1000n, voucherKey: { x: 0n, y: 0n } as any, payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: w.payeeEnc.pk,
      coin: { nonce: canonicalNonce(), color: COLOR, value: 10n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey, refundKey,
    });
    it('the SDK refuses a refund key already used for another channel, and the payout key; a fresh key opens', async () => {
      await expect(openWith(REFUND)).rejects.toThrow(RefundKeyReuseError);
      await expect(openWith(freshRefund(), PAYOUT).then(() => openWith(PAYOUT))).rejects.toThrow(/refund key is the payout key/);
    });
    it('a shared, durable registry carries the rule across ops instances (another contract, a restart)', async () => {
      const file = path.join(tmp('refund-keys'), 'used.json');
      const reg = new UsedRefundKeys(file);
      const k = freshRefund();
      const ops1 = w.chain.ops({ funderSecret: secret(1), refundKeys: reg });
      await ops1.open({ nonce: 9_001n, voucherKey: await w.scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: w.payeeEnc.pk,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 10n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: k });
      const ops2 = w.chain.ops({ funderSecret: secret(1), refundKeys: new UsedRefundKeys(file) }); // restarted treasury
      await expect(ops2.open({ nonce: 9_002n, voucherKey: await w.scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), funderEnc: w.funderEnc.pk, payeeEnc: w.payeeEnc.pk,
        coin: { nonce: canonicalNonce(), color: COLOR, value: 10n }, disputeWindow: WINDOW, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: k })).rejects.toThrow(RefundKeyReuseError);
      expect(statSync(file).mode & 0o777).toBe(0o600);
    });
    it('refundKeyFor derives distinct, reproducible keys per channel index, with their encryption keys', () => {
      const m = new Uint8Array(32).fill(5);
      const [a, b, a2] = [refundKeyFor(m, 0, 'undeployed'), refundKeyFor(m, 1, 'undeployed'), refundKeyFor(m, 0, 'undeployed')];
      expect(hex(a.key.bytes)).not.toBe(hex(b.key.bytes));
      expect(hex(a2.key.bytes)).toBe(hex(a.key.bytes));
      expect(a.encPk).toBe(a2.encPk);
      expect(hex(a.key.bytes)).toBe(String(a.secretKeys.coinPublicKey));
    });
  });

  describe('treasury jobs', () => {
    it('drip funding: three shielded top-ups (headroom from the signer), each merged into the channel coin', async () => {
      const w2 = await shieldedWorld(100n);
      const drip = new DripFunder({
        chain: w2.funderState, channelId: w2.channelId, latestSigned: async (id) => w2.signer.latestSigned(id).latestSignedCumulative,
        topUp: (id, amount) => w2.funderOps.topUp(id, { nonce: canonicalNonce(), color: COLOR, value: amount }, w2.funderState.opening(id)!),
        threshold: 30n, increment: 100n, ceiling: 400n,
      });
      for (let round = 0; round < 4; round++) {
        while (w2.signer.latestSigned(w2.channelId).latestSignedCumulative + 30n <= w2.funderState.channel(w2.channelId)!.deposited) await w2.pay(1);
        await drip.tick();
      }
      expect(drip.samples.filter((x) => x.action === 'top-up').length).toBe(3);
      expect(w2.payeeState.channel(w2.channelId)!.deposited).toBe(400n);
      // The payee can claim against the topped-up deposit.
      await w2.facilitator.settle(w2.gate.latestVoucher(w2.channelId)!);
      await w2.settled(w2.payeeState, w2.gate.latestVoucher(w2.channelId)!.cumulative);
    });
    it('closeByPayee leaves the remainder RefundPending; the treasury withdraws it to the refund key with no deadline', async () => {
      await w.pay(25);
      await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
      await w.funderState.waitFor(w.channelId, (v) => v?.status === 'RefundPending', 5_000);
      expect(payoutsTo(w, PAYOUT)).toBe(250n);
      await expect(w.facilitator.settle(w.gate.latestVoucher(w.channelId)!)).rejects.toThrow(/refund pending/);
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      const v = await w.funderState.waitFor(w.channelId, (x) => x?.status === 'Closed', 5_000);
      expect(v).toMatchObject({ claimed: 250n, refunded: 750n });
      expect(payoutsTo(w, REFUND)).toBe(750n);
    });
    it('party recovery: the funder loses its local state mid-lifecycle, rebuilds it from its records on chain and completes the refund', async () => {
      await w.pay(12);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.funderOps.topUp(w.channelId, { nonce: canonicalNonce(), color: COLOR, value: 500n }, (await w.settled(w.funderState, 120n), w.funderState.opening(w.channelId)!));
      await w.funderState.waitFor(w.channelId, (v) => v?.deposited === 1_500n, 5_000);
      w.funderState.stop(); // local state gone
      const rebuilt = w.stateFor(1, w.funderEnc.sk); // only the record key (the funder's own secret) is kept
      await rebuilt.ready();
      expect(rebuilt.channel(w.channelId)).toMatchObject({ deposited: 1_500n, claimed: 120n, status: 'Open' });
      await w.funderOps.startExit(w.channelId, w.deadline(), rebuilt.opening(w.channelId)!);
      await rebuilt.waitFor(w.channelId, (v) => v?.status === 'Exiting', 5_000);
      w.chain.now = Number(w.deadline());
      await w.funderOps.finalizeExit(w.channelId, rebuilt.opening(w.channelId)!, REFUND);
      await rebuilt.waitFor(w.channelId, (v) => v?.status === 'Closed', 5_000);
      expect(payoutsTo(w, REFUND)).toBe(1_380n);
    });
  });

  describe('FR-20 / FR-21 / FR-22 audit viewer, shielded mode (auditor secret key only)', () => {
    const lifecycle = async () => {
      await w.pay(10);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.funderState, 100n);
      await w.funderOps.topUp(w.channelId, { nonce: canonicalNonce(), color: COLOR, value: 200n }, w.funderState.opening(w.channelId)!);
      await w.payeeState.waitFor(w.channelId, (v) => v?.deposited === 1_200n, 5_000);
      await w.pay(5);
      await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
      await w.funderState.waitFor(w.channelId, (v) => v?.status === 'RefundPending', 5_000);
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      await w.funderState.waitFor(w.channelId, (v) => v?.status === 'Closed', 5_000);
    };
    it('rebuilds the channel and matches the harness ground truth exactly; zero discrepancies, export verified', async () => {
      await lifecycle();
      const log = await shieldedAuditLog(w.chain.eventSource(), w.chain.access(), w.auditor.sk);
      const rep = await auditShielded({ contractAddress: w.chain.contractAddress, log, exports: { payee: w.gate.exportReceipts() as ExportRecord[], signer: w.signer.exportLog() as ExportRecord[] } });
      expect(rep.discrepancies).toEqual([]);
      const truth = [['open', 1_000n], ['claim', 100n], ['toppedUp', 200n], ['closedByPayee', 50n], ['closedByExit', 1_050n]];
      expect(rep.channels[0].timeline.map((t) => [t.action, t.amount])).toEqual(truth);
      expect(rep.channels[0].final).toMatchObject({ deposited: 1_200n, claimed: 150n, refunded: 1_050n, status: 'Closed' });
      expect(rep.channels[0].exports.payee).toEqual({ records: 15, verifiedUpToAnchor: 15, unanchored: 0 });
    });
    it('flags a removed, an added and a reordered payment in an export', async () => {
      await lifecycle();
      const log = await shieldedAuditLog(w.chain.eventSource(), w.chain.access(), w.auditor.sk);
      const base = w.gate.exportReceipts() as ExportRecord[];
      for (const [name, recs] of Object.entries({
        removed: [...base.slice(0, 4), ...base.slice(5)],
        added: [...base.slice(0, 4), { ...base[4], requestHash: base[4].requestHash + 1n }, ...base.slice(4)],
        reordered: [base[0], base[2], base[1], ...base.slice(3)],
      })) {
        const rep = await auditShielded({ contractAddress: w.chain.contractAddress, log, exports: { [name]: recs } });
        expect(rep.discrepancies.length, name).toBe(1);
      }
    });
    it('C4 (enforced-audit): a gap in the record sequence is reported, and so is a last record behind the ledger', async () => {
      await lifecycle();
      const log = await shieldedAuditLog(w.chain.eventSource(), w.chain.access(), w.auditor.sk);
      expect(log.length).toBe(5);
      // A record withheld from the auditor's feed in the middle: the sequence numbers jump.
      const gap = await auditShielded({ contractAddress: w.chain.contractAddress, log: log.filter((_e, i) => i !== 1) });
      expect(gap.discrepancies.filter((d) => d.check === 'record sequence').length).toBeGreaterThan(0);
      expect(gap.discrepancies.find((d) => d.check === 'record sequence')!.detail).toBe('expected seq 1, got 2');
      // The last record withheld: the feed ends before the ledger's sequence number.
      const tail = await auditShielded({ contractAddress: w.chain.contractAddress, log: log.slice(0, -1) });
      expect(tail.discrepancies.map((d) => d.check)).toContain('last record seq matches the public ledger');
      // Positive control: the full feed has none.
      expect((await auditShielded({ contractAddress: w.chain.contractAddress, log })).discrepancies).toEqual([]);
    });
    it('the auditor key reads every record; a party key reads none of the auditor records', async () => {
      await lifecycle();
      await expect(shieldedAuditLog(w.chain.eventSource(), w.chain.access(), w.payeeEnc.sk).then((l) => auditShielded({ contractAddress: w.chain.contractAddress, log: l })))
        .resolves.toMatchObject({ discrepancies: expect.arrayContaining([expect.objectContaining({ check: 'record matches event' })]) });
    });
  });
});

/**
 * Amount width, shielded build, end to end (policy signer, wire format, payee gate, facilitator, the contract and the
 * Compact runtime's Zswap handling in the simulator). Deposits at 2^64 - 1, 2^64 and 2^128 - 1, paid in equal charges.
 * The shielded contract has no 64-bit VM arithmetic: every amount moves as a coin value (Uint<128>). The simulator
 * does not run the ledger's Zswap balancing, which works in i128 (a coin of 2^127 or more cannot balance), so the
 * 2^128 - 1 case shows the contract and the services carry the full width only. See docs/audit/amount-width.md.
 */
describe('amount width, shielded build', () => {
  const U128_MAX = (1n << 128n) - 1n;
  const CASES: Array<[string, bigint, bigint]> = [['2^64 - 1', (1n << 64n) - 1n, 3n], ['2^64', 1n << 64n, 4n], ['2^128 - 1', U128_MAX, 3n]];
  describe.each(CASES)('deposit %s', (_name, D, n) => {
    const P = D / n;
    const world = () => shieldedWorld(D, P, P, 2n * D);

    it('open -> claim -> claim the whole deposit -> close: every unit to the payout key, nothing refunded', async () => {
      const w = await world();
      expect(w.payeeState.channel(w.channelId)!.deposited).toBe(D);
      await w.pay(1);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, P);
      await w.pay(Number(n - 1n));
      const last = w.gate.latestVoucher(w.channelId)!;
      expect(last.cumulative).toBe(D);
      await w.facilitator.settle(last);
      await w.settled(w.payeeState, D);
      await expect(w.voucherFor()).rejects.toThrow(/over-cap/);
      await w.facilitator.close(last);
      const v = await w.funderState.waitFor(w.channelId, (x) => x?.status === 'RefundPending' || x?.status === 'Closed', 5_000);
      expect(v).toMatchObject({ deposited: D, claimed: D });
      expect(payoutsTo(w, PAYOUT)).toBe(D);
      expect(payoutsTo(w, REFUND)).toBe(0n);
    });

    it('open -> claim -> close with a remainder -> withdraw: the payee gets the cumulative, the funder exactly deposited - cumulative', async () => {
      const w = await world();
      await w.pay(1);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, P);
      await w.pay(1);
      await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
      await w.funderState.waitFor(w.channelId, (x) => x?.status === 'RefundPending', 5_000);
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      const v = await w.funderState.waitFor(w.channelId, (x) => x?.status === 'Closed', 5_000);
      expect(v).toMatchObject({ deposited: D, claimed: 2n * P, refunded: D - 2n * P });
      expect(payoutsTo(w, PAYOUT)).toBe(2n * P);
      expect(payoutsTo(w, REFUND)).toBe(D - 2n * P);
    });

    it('open -> pay -> exit: the payee closes during the exit at any width (no 64-bit VM arithmetic in the shielded build)', async () => {
      const w = await world();
      await w.pay(2);
      await w.funderOps.startExit(w.channelId, w.deadline(), w.funderState.opening(w.channelId)!);
      await w.payeeState.waitFor(w.channelId, (x) => x?.status === 'Exiting', 5_000);
      await w.facilitator.close(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' });
      await w.funderState.waitFor(w.channelId, (x) => x?.status === 'RefundPending', 5_000);
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      const v = await w.funderState.waitFor(w.channelId, (x) => x?.status === 'Closed', 5_000);
      expect(v).toMatchObject({ claimed: 2n * P, refunded: D - 2n * P });
      expect(payoutsTo(w, PAYOUT)).toBe(2n * P);
      expect(payoutsTo(w, REFUND)).toBe(D - 2n * P);
    });

    it('open -> claim -> exit: after the deadline the funder gets exactly deposited - claimed', async () => {
      const w = await world();
      await w.pay(1);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await w.settled(w.payeeState, P);
      const deadline = w.deadline();
      await w.funderOps.startExit(w.channelId, deadline, w.funderState.opening(w.channelId)!);
      w.chain.now = Number(deadline) + 1;
      await w.funderOps.finalizeExit(w.channelId, w.funderState.opening(w.channelId)!, REFUND);
      const v = await w.funderState.waitFor(w.channelId, (x) => x?.status === 'Closed', 5_000);
      expect(v).toMatchObject({ claimed: P, refunded: D - P });
      expect(payoutsTo(w, REFUND)).toBe(D - P);
    });
  });
});
