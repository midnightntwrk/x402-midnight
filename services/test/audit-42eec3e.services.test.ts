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
 * Audit of 42eec3e (unshielded close split, option A): each test asserts the property a finding said was broken.
 * Since the fix, the payee side submits no refund by default (the funder submits its own, FunderChannels); the
 * tests that exercised the payee's refund now turn on the opt-in `payeeRefunds` and check the same property there.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { ChannelManager, Facilitator, ProvingQueue, UnshieldedSettlement, type Settlement } from '../src/index.js';
import { makeWorld, WINDOW, type World } from './world.js';

describe.each(['jubjub'] as const)('audit 42eec3e (%s)', (build) => {
  let w: World;
  beforeEach(async () => { w = await makeWorld(build); });
  const accept = async (n: number, id = w.channelId, s = w.signer) => {
    for (let i = 0; i < n; i++) { const v = await w.voucherFor(undefined, s, id); await w.gate.accept(v.payload, v.req); }
  };

  it('A1 SR-06: the funder\'s refund (finalizeExit) after an exit close is not paid from the exit reserve wallet', async () => {
    const ordinary = new UnshieldedSettlement(w.anyone, w.payee);
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    const reserveUse: string[] = [];
    const reserve: Settlement = {
      custody: 'unshielded',
      settle: (v) => { reserveUse.push('claim'); return real.settle(v); },
      close: (v) => { reserveUse.push('close'); return real.close(v); },
      finalize: (id) => { reserveUse.push('finalize'); return real.finalize(id); },
    };
    const fac = new Facilitator(w.state, ordinary, new ProvingQueue(2, 1), { attempts: 0, delayMs: 1 }, reserve);
    await accept(4);
    await w.funder.startExit(w.channelId, w.deadline());
    await fac.close(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' });
    // The reserve exists to land the payee's exit close. Today it also pays for the funder's refund.
    expect(reserveUse).toEqual(['close']);
  });

  it('A1 (opt-in payeeRefunds): the manager\'s refund after an exit close is not paid from the exit reserve wallet either', async () => {
    const ordinary = new UnshieldedSettlement(w.anyone, w.payee);
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    const reserveUse: string[] = [];
    const reserve: Settlement = {
      custody: 'unshielded',
      settle: (v) => { reserveUse.push('claim'); return real.settle(v); },
      close: (v) => { reserveUse.push('close'); return real.close(v); },
      finalize: (id) => { reserveUse.push('finalize'); return real.finalize(id); },
    };
    const fac = new Facilitator(w.state, ordinary, new ProvingQueue(2, 1), { attempts: 0, delayMs: 1 }, reserve);
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: fac, settleThreshold: 1n << 100n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => w.chain.now * 1000, payeeRefunds: true });
    await accept(4);
    await w.funder.startExit(w.channelId, w.deadline());
    await m.tick(); // exit close
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    await m.tick(); await m.refunds!.idle(); // opt-in refund
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    expect(reserveUse).toEqual(['close']);
  });

  it('A2: the manager\'s refund retry does not take the exit (priority) lane', async () => {
    let fails = 1;
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    const flaky: Settlement = { custody: 'unshielded', settle: (v) => real.settle(v), close: (v) => real.close(v),
      finalize: async (id) => { if (fails-- > 0) throw new Error('could not balance dust'); return real.finalize(id); } };
    const q = new ProvingQueue(2, 1);
    const lanes: Array<[string, string]> = [];
    const run = q.run.bind(q);
    q.run = ((label: string, fn: any, lane: any = 'normal') => { lanes.push([label.split(' ')[0], lane]); return run(label, fn, lane); }) as typeof q.run;
    const fac = new Facilitator(w.state, flaky, q, { attempts: 0, delayMs: 1 });
    await accept(3);
    await fac.close(w.gate.latestVoucher(w.channelId)!); // RefundPending
    let t = 0;
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: fac, settleThreshold: 1n << 100n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => t, payeeRefunds: { baseDelayMs: 1 } });
    await m.tick(); await m.refunds!.idle(); // fails once
    t = 10;
    await m.tick(); await m.refunds!.idle(); // the retry lands
    const finalizeLanes = lanes.filter(([l]) => l === 'finalize').map(([, lane]) => lane);
    expect(finalizeLanes).toEqual(['normal', 'normal']);
    expect(finalizeLanes).not.toContain('exit');
  });

  it('A3: a slow refund on one channel does not hold up another channel\'s exit close in the same tick', async () => {
    const id2 = await w.open(2n, 1_000n);
    await w.gate.register(id2);
    const s2 = w.newSigner({ channelId: id2 });
    await accept(3);
    await accept(2, id2, s2);
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    let release!: () => void; const gate = new Promise<void>((r) => { release = r; });
    let n = 0;
    const closes: bigint[] = [];
    const s: Settlement = { custody: 'unshielded', settle: (v) => real.settle(v),
      close: (v) => { closes.push(v.channelId); return real.close(v); },
      finalize: async (id) => { n++; await gate; return real.finalize(id); } }; // a refund that hangs until released
    const fac = new Facilitator(w.state, s, new ProvingQueue(4, 1), { attempts: 0, delayMs: 1 });
    await fac.close(w.gate.latestVoucher(w.channelId)!); // channel 1: RefundPending
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    await w.funder.startExit(id2, w.deadline());         // channel 2: Exiting (no subscription: the tick must see it)
    await w.state.waitFor(id2, (c) => c?.status === 'Exiting', 5_000);
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: fac, settleThreshold: 1n << 100n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => w.chain.now * 1000, payeeRefunds: true });
    const t = m.tick();
    await new Promise((r) => setTimeout(r, 200));
    const closedInTime = closes.includes(id2);
    expect(n).toBe(1); // the refund was started first, and is still running
    release(); await t; await m.refunds!.idle();
    expect(closedInTime).toBe(true); // before the fix: false; the tick awaited channel 1's finalize before reaching channel 2
  });

  it('A4: a refund that keeps failing is not retried on every tick without backoff', async () => {
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    let attempts = 0, failing = true;
    const s: Settlement = { custody: 'unshielded', settle: (v) => real.settle(v), close: (v) => real.close(v),
      finalize: async (id) => { attempts++; if (failing) throw new Error('node rejected (170)'); return real.finalize(id); } };
    const fac = new Facilitator(w.state, s, new ProvingQueue(1), { attempts: 0, delayMs: 1 });
    await accept(2);
    await fac.close(w.gate.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    attempts = 0;
    const logs: any[] = [];
    let t = 0;
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: fac, settleThreshold: 1n << 100n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => t, payeeRefunds: { attempts: 3, baseDelayMs: 1_000, maxDelayMs: 60_000 }, log: (e: any) => logs.push(e) });
    for (let i = 0; i < 20; i++) { await m.tick(); await m.refunds!.idle(); }
    expect(attempts).toBe(1); // backing off: one attempt in 20 ticks at the same time
    for (let i = 0; i < 20; i++) { t += 60_000; await m.tick(); await m.refunds!.idle(); }
    expect(attempts).toBe(3); // capped
    expect(logs.filter((e) => e.event === 'refund-failed').map((e) => e.reason)).toEqual(Array(3).fill('node rejected (170)'));
    expect(logs.at(-1)).toMatchObject({ level: 'alert', event: 'refund-gave-up', channelId: String(w.channelId), attempts: 3 });
    expect(w.state.channel(w.channelId)?.status).toBe('RefundPending'); // nothing lost: only the committed refund address can be paid
  });

  it('A5: a funder-forced exit on a channel with nothing unsettled costs the payee one transaction, not two', async () => {
    await accept(2);
    await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!); // payee is fully claimed
    await w.state.waitFor(w.channelId, (c) => c?.claimed === 20n, 5_000);
    const before = w.chain.payouts.length;
    const txs: string[] = [];
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: w.facilitator, settleThreshold: 1n << 100n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, now: () => w.chain.now * 1000, onSettled: (r: any) => { txs.push(r.txId); if (r.refund?.txId) txs.push(r.refund.txId); }, onRefunded: () => txs.push('refund') });
    m.start(0);
    await w.funder.startExit(w.channelId, w.deadline());
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000); // the refund is the funder's
    await expect.poll(() => txs.length).toBeGreaterThan(0);
    await new Promise((r) => setTimeout(r, 50));
    m.stop();
    void before;
    expect(txs.length).toBe(1); // closeByPayee at claimed only; before the fix also finalizeExit, both paid by the payee
  });
});
