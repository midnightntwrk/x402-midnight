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
 * Option A, the funder's own refund: after a payee close that leaves a remainder (RefundPending), FunderChannels
 * submits finalizeExit from the funder's wallet, found from chain state as well as from the event, with exponential
 * backoff, an attempt cap, a logged reason per failure and an alert-level log on giving up.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import type { TxOutcome } from '@mn-x402/chain';
import { FunderChannels, unshieldedFunderBackend, type FunderBackend } from '../src/index.js';
import { makeWorld, type World } from './world.js';

const REFUND = 'bb'.repeat(32);

describe.each(['jubjub', 'p256'] as const)('funder refunds (%s)', (build) => {
  let w: World;
  beforeEach(async () => { w = await makeWorld(build); });
  const accept = async (n: number) => { for (let i = 0; i < n; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); } };
  const refunds = () => w.chain.payouts.filter((p) => p.to === REFUND);

  /** FunderChannels over the world's funder wallet, owning the world's channel; `fail` makes finalizeExit fail. */
  const funderWith = (o: { fail?: () => string | undefined; now?: () => number; policy?: Record<string, number> } = {}) => {
    const base = unshieldedFunderBackend(w.funder, w.state, { funderRefund: new Uint8Array(32).fill(0xbb), revision: w.chain.revision });
    const calls: bigint[] = [];
    const backend: FunderBackend = { ...base, finalizeExit: async (id) => { calls.push(id); const f = o.fail?.(); if (f) throw new Error(f); return base.finalizeExit(id); } };
    const logs: Array<Record<string, unknown>> = [], landed: Array<[bigint, TxOutcome]> = [];
    const f = new FunderChannels({
      signer: {} as any, backends: { [w.chain.contractAddress]: backend }, vendors: {}, disputeWindow: 300n, deposit: () => 0n, exitDeadline: () => 0n,
      log: (e) => logs.push(e), now: o.now, refundPolicy: o.policy, onRefunded: (_c, id, r) => landed.push([id, r]),
    });
    f.adopt({ slot: 's', contractAddress: w.chain.contractAddress, payee: 'aa'.repeat(32), channelId: w.channelId, openedTx: '', agents: [] },
      { slot: 's', contract: w.chain.contractAddress, payee: 'aa'.repeat(32), agents: [] } as any);
    return { f, calls, logs, landed };
  };

  it('a payee close with a remainder: the funder submits finalizeExit from its own wallet; found from chain state, no event needed', async () => {
    const { f, calls, landed } = funderWith();
    await accept(3);
    const close = await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    expect(refunds()).toEqual([]); // the payee's close paid no refund
    f.refundTick(); // a timer pass over chain state (no subscription)
    await f.refunds(w.chain.contractAddress).idle();
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    expect(calls).toEqual([w.channelId]);
    expect(landed.map(([id]) => id)).toEqual([w.channelId]);
    expect(refunds().map((p) => p.amount)).toEqual([1_000n - 30n]);
    expect(landed[0][1].txId).not.toBe(close.txId);
    f.refundTick(); await f.refunds(w.chain.contractAddress).idle();
    expect(calls).toHaveLength(1); // Closed: dropped
  });

  it('the RefundPending event starts the refund at once (startRefunds), without waiting for the timer', async () => {
    const { f, calls } = funderWith();
    f.startRefunds(0);
    await accept(2);
    await w.funder.startExit(w.channelId, w.deadline());
    await w.facilitator.close(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' });
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    f.stopRefunds();
    expect(calls).toEqual([w.channelId]);
    expect(refunds().map((p) => p.amount)).toEqual([1_000n - 20n]);
  });

  it('failures back off exponentially up to the cap, each logged with its reason; giving up is an alert, and the channel stays RefundPending', async () => {
    let t = 0;
    const { f, calls, logs } = funderWith({ fail: () => 'could not balance dust', now: () => t, policy: { attempts: 3, baseDelayMs: 1_000, maxDelayMs: 1_500 } });
    await accept(1);
    await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    const pass = async () => { f.refundTick(); await f.refunds(w.chain.contractAddress).idle(); };
    await pass(); expect(calls).toHaveLength(1);
    t = 999; await pass(); expect(calls).toHaveLength(1); // first backoff: 1,000 ms
    t = 1_000; await pass(); expect(calls).toHaveLength(2);
    t = 2_499; await pass(); expect(calls).toHaveLength(2); // second backoff: 2,000 ms, capped at 1,500
    t = 2_500; await pass(); expect(calls).toHaveLength(3);
    t = 1e9; await pass(); await pass(); expect(calls).toHaveLength(3); // the cap
    expect(logs.filter((e) => e.event === 'refund-failed')).toEqual([1, 2, 3].map((attempt) => expect.objectContaining({ who: 'funder', attempt, reason: 'could not balance dust' })));
    expect(logs.filter((e) => e.level === 'alert')).toEqual([expect.objectContaining({ event: 'refund-gave-up', channelId: String(w.channelId), attempts: 3 })]);
    expect(w.state.channel(w.channelId)?.status).toBe('RefundPending');
    expect(refunds()).toEqual([]);
  });

  it('a refund that loses the race (someone else\'s finalizeExit landed first) is not retried or alerted', async () => {
    let raced = false;
    const { f, calls, logs } = funderWith({ fail: () => (raced ? 'channel not exiting' : undefined) });
    await accept(1);
    await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    await w.anyone.finalizeExit(w.channelId); // anyone may submit it; it pays only the committed refund address
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
    raced = true;
    await f.refunds(w.chain.contractAddress).poke(w.channelId); // nothing to do: Closed
    expect(calls).toEqual([]);
    f.refundTick(); await f.refunds(w.chain.contractAddress).idle();
    expect(calls).toEqual([]);
    expect(logs.filter((e) => e.level === 'alert')).toEqual([]);
    expect(refunds().map((p) => p.amount)).toEqual([1_000n - 10n]);
  });
});
