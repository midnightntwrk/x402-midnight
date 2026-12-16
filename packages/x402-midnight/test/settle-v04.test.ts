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
 * Spec v0.4 "POST /settle" and "Voucher Management" on the facilitator scheme, against the contract simulator:
 * settlement_pending with the transaction id and the core's one retry on the same transaction; the retry refusals
 * (cumulative_below_claimed, channel_closed, channel_busy) with extra.channelStates[]; batch capacity
 * (maxClaimChannels) and /supported; voucherManager "facilitator" refused; the server's adoption rules for
 * channelStates[]; RemoteSettlement retrying only settlement_pending. Also the 128-bit requestNonce minimum on the
 * request path.
 */
import { describe, it, expect } from 'vitest';
import { InMemoryPendingSettlementStore, x402Facilitator } from '@x402/core/facilitator';
import type { PaymentRequirements, SettleResponse } from '@x402/core/types';
import { reportSubmitted } from '@mn-x402/chain';
import { fieldToWire, x402Error, voucherPayloadFromWire, WireError, type Voucher } from '@mn-x402/sdk';
import type { Facilitator } from '@mn-x402/services';
import {
  MidnightBatchFacilitatorScheme, RemoteSettlement, RemoteSettleError, adoptChannelStates, settlePayload, SETTLEMENT_PENDING, NETWORKS,
} from '../src/index.js';
import { makeWorld, type World } from '../../../services/test/world.js';

const NET = NETWORKS.local;

/** A world with `n` accepted vouchers on its channel; returns the latest. */
async function accepted(w: World, n: number): Promise<Voucher> {
  let v: Voucher | undefined;
  for (let i = 0; i < n; i++) {
    const { payload, req } = await w.voucherFor();
    await w.gate.accept(payload, req);
    v = payload;
  }
  return v!;
}

/** The facilitator with its settle and close held until `release()`; each reports `txId` as submitted first. */
function held(f: Facilitator, txId: string, failWith?: Error) {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const wrap = <T>(run: () => Promise<T>) => async () => { reportSubmitted(txId); await gate; if (failWith) throw failWith; return run(); };
  const t = Object.create(f) as Facilitator;
  t.settle = (v, o) => wrap(() => f.settle(v, o))();
  t.close = (v, o) => wrap(() => f.close(v, o))();
  return { target: t, release };
}

const call = (scheme: MidnightBatchFacilitatorScheme, req: PaymentRequirements, payload: unknown) =>
  scheme.settle({ x402Version: 2, accepted: req, payload: payload as Record<string, unknown> }, req);
const claimReq = (w: World) => ({ ...w.gate.requirements(), amount: '0' }) as unknown as PaymentRequirements;

describe('POST /settle (spec v0.4)', () => {
  it('settlement_pending carries the transaction id; the retry waits on the same transaction and succeeds; presented again it is refused', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 3);
    const h = held(w.facilitator, 'tx-pending-1');
    const scheme = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: h.target }, [], {}, { settleBudgetMs: 50 });
    const req = claimReq(w);
    const body = settlePayload('jubjub', 'claim', v);
    const first = await call(scheme, req, body);
    expect(first).toMatchObject({ success: false, errorReason: SETTLEMENT_PENDING, transaction: 'tx-pending-1', network: NET });
    expect((first.extra as any).channelStates).toEqual([{ channelId: fieldToWire(w.channelId), status: 'open', balance: '1000', totalClaimed: '0', withdrawRequestedAt: 0 }]);

    // Concurrent duplicate while in flight: channel_busy, not merged into the other call.
    const older = settlePayload('jubjub', 'claim', { ...v });
    expect(await call(scheme, req, older)).toMatchObject({ success: false, errorReason: SETTLEMENT_PENDING }); // same payload: the pending one
    const v2 = await accepted(w, 1);
    const busy = await call(scheme, req, settlePayload('jubjub', 'claim', v2));
    expect(busy).toMatchObject({ success: false, errorReason: x402Error('channel_busy'), transaction: '' });
    expect((busy.extra as any).channelStates[0].channelId).toBe(fieldToWire(w.channelId));

    h.release();
    const retry = await call(scheme, req, body);
    expect(retry).toMatchObject({ success: true, amount: v.cumulative.toString(), extra: { channelStates: [{ status: 'open', totalClaimed: v.cumulative.toString() }] } });
    expect(w.state.channel(w.channelId)!.claimed).toBe(v.cumulative);

    // A confirmed claim presented again (its response lost): refused, never answered as success.
    const again = await call(scheme, req, body);
    expect(again).toMatchObject({ success: false, errorReason: x402Error('cumulative_below_claimed'), extra: { channelStates: [{ totalClaimed: v.cumulative.toString() }] } });
  });

  it('a pending settlement that then fails answers transaction_failed on the retry, and the store forgets it', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const store = new InMemoryPendingSettlementStore();
    const h = held(w.facilitator, 'tx-doomed', new Error('dropped from the pool'));
    const scheme = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: h.target }, [], {}, { settleBudgetMs: 30, pendingStore: store });
    const req = claimReq(w), body = settlePayload('jubjub', 'claim', v);
    expect(await call(scheme, req, body)).toMatchObject({ errorReason: SETTLEMENT_PENDING, transaction: 'tx-doomed' });
    h.release();
    expect(await call(scheme, req, body)).toMatchObject({ success: false, errorReason: x402Error('transaction_failed'), transaction: 'tx-doomed' });
    // Nothing pending any more, nothing in flight: a fresh settle runs (here through the real facilitator).
    const real = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator }, [], {}, { pendingStore: store });
    expect(await call(real, req, body)).toMatchObject({ success: true });
  });

  it('a pending settlement this process no longer follows is finished from the chain (restart, shared store)', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const store = new InMemoryPendingSettlementStore();
    const h = held(w.facilitator, 'tx-before-restart');
    const before = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: h.target }, [], {}, { settleBudgetMs: 30, pendingStore: store });
    const req = claimReq(w), body = settlePayload('jubjub', 'claim', v);
    expect(await call(before, req, body)).toMatchObject({ errorReason: SETTLEMENT_PENDING });
    h.release();
    await w.state.waitFor(w.channelId, (c) => c?.claimed === v.cumulative, 5_000);
    const after = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator }, [], {}, { settleBudgetMs: 500, pendingStore: store });
    expect(await call(after, req, body)).toMatchObject({ success: true, transaction: 'tx-before-restart' });
    expect(await call(after, req, body)).toMatchObject({ success: false, errorReason: x402Error('cumulative_below_claimed') });
  });

  it('close on a closed channel is channel_closed with its state, never success', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const scheme = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator });
    const req = claimReq(w), body = settlePayload('jubjub', 'close', v);
    expect(await call(scheme, req, body)).toMatchObject({ success: true });
    // The close leaves the remainder RefundPending for the funder's own finalizeExit: already closed for the payee.
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    expect(await call(scheme, req, body)).toMatchObject({ success: false, errorReason: x402Error('channel_closed'), extra: { channelStates: [{ status: 'refund_pending' }] } });
    await w.funder.finalizeExit(w.channelId);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    expect(await call(scheme, req, body)).toMatchObject({ success: false, errorReason: x402Error('channel_closed'), extra: { channelStates: [{ status: 'closed' }] } });
    expect(await call(scheme, req, settlePayload('jubjub', 'claim', v))).toMatchObject({ success: false, errorReason: x402Error('channel_closed') });
  });

  it('batch capacity: claims[] above maxClaimChannels is refused whole; /supported advertises only maxClaimChannels above 1', async () => {
    const w = await makeWorld('jubjub');
    const v1 = await accepted(w, 1);
    const id2 = await w.open(2n, 1_000n);
    await w.gate.register(id2);
    const { payload, req: r } = await w.voucherFor(undefined, w.newSigner({ channelId: id2 }), id2);
    await w.gate.accept(payload, r);
    const one = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator });
    const req = claimReq(w), batch = settlePayload('jubjub', 'claim', [v1, payload]);
    expect(await call(one, req, batch)).toMatchObject({ success: false, errorReason: x402Error('payload') });
    expect(w.state.channel(w.channelId)!.claimed).toBe(0n);
    const supported = (s: MidnightBatchFacilitatorScheme) => new x402Facilitator().register(NET, s).getSupported().kinds[0];
    expect(supported(one).extra).toBeUndefined();
    const four = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator }, [], {}, { maxClaimChannels: 4 });
    expect(supported(four).extra).toEqual({ maxClaimChannels: 4 });
    expect(await call(four, req, batch)).toMatchObject({ success: true, amount: (v1.cumulative + payload.cumulative).toString() });
    expect(() => new MidnightBatchFacilitatorScheme({}, [], {}, { maxClaimChannels: 0 })).toThrow(/maxClaimChannels/);
  });

  it('voucherManager "facilitator" is refused with extra, on verify and settle; "server" and absent are accepted', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 1);
    const scheme = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator });
    const base = claimReq(w);
    const withVm = (vm: unknown) => ({ ...base, extra: { ...base.extra, voucherManager: vm } }) as PaymentRequirements;
    const body = settlePayload('jubjub', 'claim', v);
    for (const vm of ['facilitator', 'Server', 1]) {
      expect(await call(scheme, withVm(vm), body)).toMatchObject({ success: false, errorReason: x402Error('extra') });
      expect(await scheme.verify({ x402Version: 2, accepted: withVm(vm), payload: body as any }, withVm(vm))).toMatchObject({ isValid: false, invalidReason: x402Error('extra') });
    }
    expect(await scheme.verify({ x402Version: 2, accepted: withVm('server'), payload: body as any }, withVm('server'))).toMatchObject({ isValid: true });
    expect(await call(scheme, withVm('server'), body)).toMatchObject({ success: true });
  });
});

describe('the server side of /settle (spec v0.4)', () => {
  const id = (n: bigint) => fieldToWire(n);
  const entry = (n: bigint, o: Record<string, unknown> = {}) => ({ channelId: id(n), status: 'open', balance: '100', totalClaimed: '40', withdrawRequestedAt: 0, ...o });
  const resp = (xs: unknown, network = NET): Pick<SettleResponse, 'network' | 'extra'> => ({ network, extra: { channelStates: xs } });

  it('adopts channelStates[] only when it names exactly the submitted channels, for this network, each consistent', () => {
    expect(adoptChannelStates(resp([entry(1n), entry(2n)]), NET, [1n, 2n])).toHaveLength(2);
    expect(adoptChannelStates(resp([entry(1n)]), 'midnight:preprod', [1n])).toBeUndefined();
    expect(adoptChannelStates(resp([entry(2n), entry(1n)]), NET, [1n, 2n])).toBeUndefined();
    expect(adoptChannelStates(resp([entry(1n), entry(1n)]), NET, [1n, 1n])).toBeUndefined();
    expect(adoptChannelStates(resp([entry(1n)]), NET, [1n, 2n])).toBeUndefined();
    expect(adoptChannelStates(resp([entry(1n, { totalClaimed: '101' })]), NET, [1n])).toBeUndefined();
    expect(adoptChannelStates(resp([entry(1n, { status: 'pending' })]), NET, [1n])).toBeUndefined();
    expect(adoptChannelStates(resp(undefined), NET, [1n])).toBeUndefined();
  });

  it('RemoteSettlement retries only settlement_pending, once, with the identical payload', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 1);
    const calls: string[] = [];
    const answers: SettleResponse[] = [
      { success: false, errorReason: SETTLEMENT_PENDING, transaction: 'tx-1', network: NET },
      { success: true, transaction: 'tx-1', network: NET, amount: '10' },
    ];
    const client = { settle: async (p: unknown) => { calls.push(JSON.stringify(p)); return answers.shift()!; } };
    const r = await new RemoteSettlement(client as any, w.gate.requirements() as unknown as PaymentRequirements).settle(v);
    expect(r.txId).toBe('tx-1');
    expect(calls).toHaveLength(2);
    expect(calls[0]).toBe(calls[1]);

    // Any other refusal is not retried; its adoptable channel states come with the error.
    const refusals: string[] = [];
    const refusing = { settle: async (p: unknown) => { refusals.push(JSON.stringify(p)); return { success: false, errorReason: x402Error('cumulative_below_claimed'), transaction: '', network: NET, extra: { channelStates: [entry(v.channelId, { totalClaimed: String(v.cumulative), balance: '1000' })] } } as SettleResponse; } };
    const e = await new RemoteSettlement(refusing as any, w.gate.requirements() as unknown as PaymentRequirements).settle(v).catch((x) => x);
    expect(e).toBeInstanceOf(RemoteSettleError);
    expect(e.reason).toBe(x402Error('cumulative_below_claimed'));
    expect(e.channelStates?.[0].totalClaimed).toBe(String(v.cumulative));
    expect(refusals).toHaveLength(1);
    // settlement_pending twice: one retry only, then the error.
    const pendingTwice = { settle: async () => ({ success: false, errorReason: SETTLEMENT_PENDING, transaction: 'tx-2', network: NET }) as SettleResponse };
    await expect(new RemoteSettlement(pendingTwice as any, w.gate.requirements() as unknown as PaymentRequirements).settle(v)).rejects.toMatchObject({ reason: SETTLEMENT_PENDING, transaction: 'tx-2' });
  });
});

describe('requestNonce: at least 128 bits on the request path (spec v0.4)', () => {
  it('a 16-hex-character nonce is refused; 32 and 64 are accepted', async () => {
    const w = await makeWorld('jubjub');
    const { payload } = await w.voucherFor();
    const g = w.gate;
    const { toWirePayload } = await import('../src/index.js');
    const cfg = { payer: '00'.repeat(32), payerAuthorizer: '00'.repeat(32), receiver: g.requirements().payTo, receiverAuthorizer: g.cfg.payeeAuth, token: g.cfg.asset, withdrawDelay: 900, salt: fieldToWire(1n) };
    const wire = (nonce: string) => ({ ...toWirePayload('jubjub', payload, cfg), receipt: { ...toWirePayload('jubjub', payload, cfg).receipt, requestNonce: nonce } });
    expect(() => voucherPayloadFromWire('jubjub', wire('ab'.repeat(8)))).toThrow(WireError);
    expect(() => voucherPayloadFromWire('jubjub', wire('ab'.repeat(15) + 'a'))).toThrow(/at least 128 bits/);
    expect(voucherPayloadFromWire('jubjub', wire('ab'.repeat(16))).payload.requestNonce).toBe('ab'.repeat(16));
    expect(voucherPayloadFromWire('jubjub', wire('ab'.repeat(32))).payload.requestNonce).toBe('ab'.repeat(32));
    expect(() => voucherPayloadFromWire('jubjub', wire('ab'.repeat(33)))).toThrow(WireError);
  });
});
