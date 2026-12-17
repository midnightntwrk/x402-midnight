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
 * Spec v0.5 against the reference services, the gaps closed before the audit freeze (docs/audit/plan.md, *Spec and
 * code*):
 *   gap 1  an Exiting channel is refused with withdrawal_pending, with the exiting snapshot; the channel manager
 *          acts on a facilitator's withdrawal_pending as an exit it has seen;
 *   gap 2  a facilitator whose DUST is still short after the contention retries throws FacilitatorInsufficientBalance;
 *   gap 5  the channel total (2^127 - 1): the chain ops and the treasury refuse a deposit past it, the gate refuses to
 *          serve a channel past it;
 *   gap 6  the revision check: once for a frozen deployment, before every claim, close and deposit otherwise.
 * The wire codes of the x402 facilitator are in packages/x402-midnight/test/spec-gaps-v05.test.ts.
 */
import { describe, it, expect } from 'vitest';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  SimShieldedChain, shieldedChainState, ChannelTotalExceeded, CHANNEL_TOTAL_MAX, TxFailedError, type CoinKey, type TxOutcome,
} from '@mn-x402/chain';
import { payeeAuthOf } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import {
  ContractRevisionError, expectedVerifierKeys, manifestContractOf, revisionGuard, setRevisionWarningSink, type RevisionSource,
} from '@mn-x402/contracts/verifier-keys';
import { MAX_AMOUNT, fieldToWire, x402Error, type Voucher } from '@mn-x402/sdk';
import {
  ChannelManager, Facilitator, FacilitatorInsufficientBalance, ProvingQueue, UnshieldedSettlement, VoucherRejected, X402_CODES,
  shieldedFunderBackend, unshieldedFunderBackend, isFacilitatorInsufficientBalance, type Settlement, type SettlementPort, type SettleResult,
} from '../src/index.js';
import { makeWorld, secret, hex, REFUND_ADDR, WINDOW, type World } from './world.js';

setRevisionWarningSink(() => undefined);

const accept = async (w: World, n = 1) => { for (let i = 0; i < n; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); } return w.gate.latestVoucher(w.channelId)!; };
const counting = (src: RevisionSource) => { const n = { reads: 0 }; return { n, src: { ...src, deployment: () => { n.reads++; return src.deployment(); } } as RevisionSource }; };
const FROZEN = { authority: { committee: 0, threshold: 1, counter: 0n } };
/** The wallet's DUST failure, as midnight-js reports it (TxFailedError kind 'dust-contention'). */
const dustShort = () => new TxFailedError('balanceTx rejected the transaction (circuit \'claim\')', null, [{ class: 'Wallet.InsufficientFunds', message: 'Insufficient Funds: could not balance dust' }]);

describe('gap 1: withdrawal_pending at the payee gate (spec v0.5, Pending withdrawals)', () => {
  it('an Exiting channel is refused with withdrawal_pending, a refund-pending one with channel_closed; the snapshot says "exiting"', async () => {
    const w = await makeWorld('jubjub');
    await accept(w, 1);
    const next = await w.voucherFor();
    const deadline = w.deadline();
    await w.funder.startExit(w.channelId, deadline);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Exiting', 5_000);
    const e = await w.gate.accept(next.payload, next.req).catch((x) => x);
    expect(e).toBeInstanceOf(VoucherRejected);
    expect(X402_CODES[(e as VoucherRejected).code]).toBe(x402Error('withdrawal_pending'));
    expect(w.gate.exitingState(w.channelId)).toMatchObject({ channelId: fieldToWire(w.channelId), status: 'exiting', withdrawRequestedAt: Number(deadline - WINDOW), balance: '1000' });
    await w.facilitator.close(w.gate.latestVoucher(w.channelId)!, { lane: 'exit' });
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    const after = await w.gate.accept(next.payload, next.req).catch((x) => x);
    expect(X402_CODES[(after as VoucherRejected).code]).toBe(x402Error('channel_closed'));
  });

  const exitRefusingPort = (w: World, closes: Array<{ v: Voucher; lane?: string }>): SettlementPort => ({
    name: 'remote facilitator http://127.0.0.1:9/test',
    settle: async () => {
      throw Object.assign(new Error('shared facilitator claim failed: withdrawal_pending'), {
        reason: x402Error('withdrawal_pending'),
        channelStates: [{ channelId: fieldToWire(w.channelId), status: 'exiting', balance: '1000', totalClaimed: '0', withdrawRequestedAt: 1_000 }],
      });
    },
    close: async (v, o) => { closes.push({ v, lane: o?.lane }); return { txId: 'tx-close', status: 'SucceedEntirely', totalMs: 1, kind: 'close', channelId: v.channelId, cumulative: v.cumulative, queueWaitMs: 0, queueDepthAtEnqueue: 0, contentionRetries: 0, contentionDelayMs: 0 } as SettleResult; },
  });

  it('a facilitator\'s withdrawal_pending for a channel the chain shows Open: no close, a warning naming the facilitator', async () => {
    const w = await makeWorld('jubjub');
    await accept(w, 2);
    const closes: Array<{ v: Voucher; lane?: string }> = [];
    const logs: Array<Record<string, unknown>> = [];
    const m = new ChannelManager({ chain: w.state, gate: w.gate, registry: w.chain.registry(), facilitator: exitRefusingPort(w, closes), settleThreshold: 1n, settleIntervalMs: 0, idleCloseMs: 0, disputeWindow: () => WINDOW, onError: () => undefined, log: (e) => logs.push(e) });
    expect(await m.settle(w.channelId, 'threshold')).toBeUndefined();
    await new Promise((r) => setTimeout(r, 50));
    expect(closes).toEqual([]);
    expect(logs).toEqual([expect.objectContaining({ level: 'warning', event: 'withdrawal-pending-unconfirmed', facilitator: 'remote facilitator http://127.0.0.1:9/test', channelId: fieldToWire(w.channelId), chainStatus: 'Open' })]);
    expect(w.state.channel(w.channelId)!.status).toBe('Open');
  });

  it('a facilitator\'s withdrawal_pending for a channel the ledger shows exiting (the event view lagging): closes at once', async () => {
    const w = await makeWorld('jubjub');
    await accept(w, 2);
    await w.funder.startExit(w.channelId, w.deadline());
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Exiting', 5_000);
    // The manager's event view has not caught up: it still says Open, so the manager tries an ordinary claim.
    const lagging = Object.create(w.state) as typeof w.state;
    lagging.channel = (id: bigint) => { const c = w.state.channel(id); return c && { ...c, status: 'Open' as const, exitDeadline: undefined }; };
    const closes: Array<{ v: Voucher; lane?: string }> = [];
    const logs: Array<Record<string, unknown>> = [];
    const m = new ChannelManager({ chain: lagging, gate: w.gate, registry: w.chain.registry(), facilitator: exitRefusingPort(w, closes), settleThreshold: 1n, settleIntervalMs: 0, idleCloseMs: 0, disputeWindow: () => WINDOW, onError: () => undefined, log: (e) => logs.push(e) });
    expect(await m.settle(w.channelId, 'threshold')).toBeUndefined();
    await new Promise((r) => setTimeout(r, 50));
    expect(closes).toEqual([{ v: w.gate.latestVoucher(w.channelId), lane: 'exit' }]);
    expect(logs.filter((e) => e.level === 'warning')).toEqual([]);
    // A claim is not tried again on a channel known to be exiting.
    expect(await m.settle(w.channelId, 'threshold')).toBeUndefined();
  });
});

describe('gap 2: a facilitator short of DUST (spec v0.5, Facilitator Interface)', () => {
  const facilitatorWith = (w: World, settle: Settlement['settle'], attempts = 2) =>
    new Facilitator(w.state, { custody: 'unshielded', settle, close: settle }, new ProvingQueue(1), { attempts, delayMs: 1 });

  it('DUST still short after the contention retries is FacilitatorInsufficientBalance; the voucher stays with the payee', async () => {
    const w = await makeWorld('jubjub');
    const v = await accept(w, 2);
    let calls = 0;
    const e = await facilitatorWith(w, async () => { calls++; throw dustShort(); }).settle(v).catch((x) => x);
    expect(calls).toBe(3); // the first attempt and two contention retries
    expect(e).toBeInstanceOf(FacilitatorInsufficientBalance);
    expect(isFacilitatorInsufficientBalance(e)).toBe(true);
    expect((e as FacilitatorInsufficientBalance).cause).toBeInstanceOf(TxFailedError);
    expect(w.gate.latestVoucher(w.channelId)).toEqual(v);
    expect(w.state.channel(w.channelId)!.claimed).toBe(0n);
  });

  it('contention that clears within the retries settles; any other failure is not a balance failure', async () => {
    const w = await makeWorld('jubjub');
    const v = await accept(w, 1);
    let n = 0;
    const settled = await facilitatorWith(w, async (x) => { if (n++ === 0) throw dustShort(); return w.anyone.claim(x); }).settle(v);
    expect(settled.contentionRetries).toBe(1);
    const other = await facilitatorWith(w, async () => { throw new TxFailedError('claim: node refused', 134); }).settle(await accept(w, 1)).catch((x) => x);
    expect(isFacilitatorInsufficientBalance(other)).toBe(false);
  });
});

describe('gap 5: a channel total of at most 2^127 - 1 (spec v0.5, Encoding)', () => {
  it('the limit is the wire format\'s', () => { expect(CHANNEL_TOTAL_MAX).toBe(MAX_AMOUNT); });

  it('the chain ops refuse an open above the limit before anything is submitted', async () => {
    const w = await makeWorld('jubjub');
    const args = { nonce: 77n, voucherKey: await w.scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: new Uint8Array(32).fill(0xaa), funderRefund: REFUND_ADDR, disputeWindow: WINDOW };
    await expect(w.funder.open({ ...args, amount: MAX_AMOUNT + 1n })).rejects.toBeInstanceOf(ChannelTotalExceeded);
    await expect(w.funder.openMany!([{ ...args, amount: 1n }, { ...args, nonce: 78n, amount: MAX_AMOUNT + 1n }])).rejects.toBeInstanceOf(ChannelTotalExceeded);
    expect((await w.funder.open({ ...args, amount: MAX_AMOUNT })).channelId).toBeTypeOf('bigint');
  });

  it('the unshielded treasury refuses an open or top-up past the limit; exactly the limit is accepted', async () => {
    const w = await makeWorld('jubjub');
    const backend = unshieldedFunderBackend(w.funder, w.state, { funderRefund: REFUND_ADDR, revision: w.chain.revision });
    const vendor = { payee: hex(new Uint8Array(32).fill(0xaa)), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: new Uint8Array(32).fill(0xaa) };
    const voucherKey = await w.scheme.voucherKey();
    await expect(backend.open({ vendor, voucherKey, amount: MAX_AMOUNT + 1n, disputeWindow: WINDOW })).rejects.toBeInstanceOf(ChannelTotalExceeded);
    const { channelId } = await backend.open({ vendor, voucherKey, amount: MAX_AMOUNT - 10n, disputeWindow: WINDOW });
    // The backend's own deposits count before the chain state reports them.
    await backend.topUp(channelId, 4n);
    await expect(backend.topUp(channelId, 7n)).rejects.toBeInstanceOf(ChannelTotalExceeded);
    await expect(backend.topUpMany!([{ channelId, amount: 7n }])).rejects.toBeInstanceOf(ChannelTotalExceeded);
    await backend.topUpMany!([{ channelId, amount: 6n }]);
    await w.state.waitFor(channelId, (c) => c?.deposited === MAX_AMOUNT, 5_000);
    await expect(backend.topUp(channelId, 1n)).rejects.toBeInstanceOf(ChannelTotalExceeded);
    expect(w.state.channel(channelId)!.deposited).toBe(MAX_AMOUNT);
  });

  it('the shielded treasury and the shielded ops refuse a top-up past the limit', async () => {
    const COLOR = new Uint8Array(32).fill(0xc5), PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };
    const auditor = encKeypair(), funderEnc = encKeypair(), payeeEnc = encKeypair();
    const chain = await SimShieldedChain.deploy(COLOR, auditor.pk);
    const state = shieldedChainState(chain.contractAddress, chain.eventSource(), chain.access(), { recipient: 1, recordKey: () => funderEnc.sk });
    await state.ready();
    let refundN = 0;
    const ops = chain.ops({ funderSecret: secret(1) });
    const coin = (value: bigint) => ({ nonce: canonicalNonce(), color: COLOR, value });
    const backend = shieldedFunderBackend(ops, state, {
      funderEnc: funderEnc.pk, coin, refundKey: () => ({ key: { bytes: new Uint8Array(32).fill(0xbb).map((b, i) => (i === 0 ? ++refundN : b)) } }),
      channelSecret: () => randomField(), revision: chain.revision,
    });
    const vendor = { payee: hex(PAYOUT.bytes), payeeAuth: payeeAuthOf(secret(2)), payoutKey: PAYOUT, payeeEnc: payeeEnc.pk };
    await expect(backend.open({ vendor, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), amount: MAX_AMOUNT + 1n, disputeWindow: WINDOW })).rejects.toBeInstanceOf(ChannelTotalExceeded);
    const { channelId } = await backend.open({ vendor, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), amount: MAX_AMOUNT - 5n, disputeWindow: WINDOW });
    await expect(backend.topUp(channelId, 6n)).rejects.toBeInstanceOf(ChannelTotalExceeded);
    await expect(ops.topUp(channelId, coin(6n), state.opening(channelId)!)).rejects.toBeInstanceOf(ChannelTotalExceeded);
    await backend.topUp(channelId, 5n);
    expect((await state.waitFor(channelId, (c) => c?.deposited === MAX_AMOUNT, 5_000))?.deposited).toBe(MAX_AMOUNT);
  });

  it('the gate refuses to serve a channel past the limit (channel_config); vouchers it already accepted still settle', async () => {
    const w = await makeWorld('jubjub');
    const v = await accept(w, 2);
    // The contract accepts it (raw ops, no treasury): deposited = 1000 + 2^127 - 1.
    await w.funder.topUp(w.channelId, MAX_AMOUNT);
    await w.state.waitFor(w.channelId, (c) => c !== undefined && c.deposited > MAX_AMOUNT, 5_000);
    const next = await w.voucherFor();
    const e = await w.gate.accept(next.payload, next.req).catch((x) => x);
    expect(e).toBeInstanceOf(VoucherRejected);
    expect(X402_CODES[(e as VoucherRejected).code]).toBe(x402Error('channel_config'));
    await w.facilitator.settle(v); // the payee's earned vouchers are unaffected: a claim is one transfer of at most the cumulative
    expect(w.state.channel(w.channelId)!.claimed).toBe(v.cumulative);
  });
});

describe('gap 6: how often the revision check runs (spec v0.5, Maintenance authority)', () => {
  it('one-key: the facilitator checks before every claim and close, and refuses once the keys change', async () => {
    const w = await makeWorld('jubjub');
    const { n, src } = counting(w.chain.revision);
    const f = new Facilitator(w.state, new UnshieldedSettlement(w.anyone, w.payee), new ProvingQueue(1), undefined, undefined, src);
    await f.verifyRevision();
    await f.settle(await accept(w, 1));
    await f.settle(await accept(w, 1));
    expect(n.reads).toBe(3);
    w.chain.deployed = { verifierKeys: { ...expectedVerifierKeys(manifestContractOf('jubjub')), claim: '00'.repeat(32) } };
    const v = await accept(w, 1);
    await expect(f.settle(v)).rejects.toBeInstanceOf(ContractRevisionError);
    await expect(f.close(v)).rejects.toBeInstanceOf(ContractRevisionError);
    expect(w.state.channel(w.channelId)!.claimed).toBeLessThan(v.cumulative);
  });

  it('frozen: one passed check stands, for the facilitator and for the funder\'s deposits', async () => {
    const w = await makeWorld('jubjub');
    w.chain.deployed = FROZEN;
    const fac = counting(w.chain.revision);
    const f = new Facilitator(w.state, new UnshieldedSettlement(w.anyone, w.payee), new ProvingQueue(1), undefined, undefined, fac.src);
    await expect(f.verifyRevision()).resolves.toMatchObject({ status: 'frozen' });
    await f.settle(await accept(w, 1));
    await f.close(await accept(w, 1));
    expect(fac.n.reads).toBe(1);
    const fund = counting(w.chain.revision);
    const backend = unshieldedFunderBackend(w.funder, w.state, { funderRefund: REFUND_ADDR, revision: fund.src });
    const vendor = { payee: hex(new Uint8Array(32).fill(0xaa)), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: new Uint8Array(32).fill(0xaa) };
    const { channelId } = await backend.open({ vendor, voucherKey: await w.scheme.voucherKey(), amount: 10n, disputeWindow: WINDOW });
    await backend.topUp(channelId, 1n);
    await backend.topUp(channelId, 1n);
    expect(fund.n.reads).toBe(1);
  });

  it('one-key deposits are checked every time; a failed check is never cached', async () => {
    const w = await makeWorld('jubjub');
    const fund = counting(w.chain.revision);
    const backend = unshieldedFunderBackend(w.funder, w.state, { funderRefund: REFUND_ADDR, revision: fund.src });
    await backend.topUp(w.channelId, 1n);
    await backend.topUp(w.channelId, 1n);
    expect(fund.n.reads).toBe(2);
    const guard = revisionGuard(fund.src);
    w.chain.deployed = { authority: { committee: 0, threshold: 0, counter: 0n } };
    await expect(guard.check()).rejects.toBeInstanceOf(ContractRevisionError);
    w.chain.deployed = FROZEN;
    await expect(guard.check()).resolves.toMatchObject({ status: 'frozen' });
    expect(guard.frozen?.status).toBe('frozen');
  });
});

// Keep the type imports used (TxOutcome documents the Settlement shape the stubs return).
export type { TxOutcome };
