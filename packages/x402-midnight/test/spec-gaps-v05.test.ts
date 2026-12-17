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
 * Spec v0.5 error codes on the wire, the gaps closed before the audit freeze (docs/audit/plan.md, *Spec and code*):
 *   gap 1  withdrawal_pending, with `extra.channelState.status: "exiting"`, at /verify, at /settle and in the server's 402;
 *   gap 2  facilitator_insufficient_balance when the facilitator's DUST is short;
 *   gap 4  scheme, network_mismatch, custody_mismatch, voucher_scheme_mismatch, withdraw_delay_out_of_range,
 *          claim_transaction and close_transaction;
 *   gap 5  a channel past 2^127 - 1 is not served at /verify (channel_config), but its vouchers still settle.
 */
import { describe, it, expect } from 'vitest';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import { TxFailedError } from '@mn-x402/chain';
import { funderAuthOf, payeeAuthOf } from '@mn-x402/contracts/channel';
import { setRevisionWarningSink } from '@mn-x402/contracts/verifier-keys';
import { fieldToWire, keyToWireHex, payToWire, x402Error, MAX_AMOUNT, type Voucher, type VoucherPayload } from '@mn-x402/sdk';
import { Facilitator, ProvingQueue, X402_CODES, type Settlement } from '@mn-x402/services';
import { MidnightBatchFacilitatorScheme, MidnightBatchServerScheme, settlePayload, toWirePayload, NETWORKS } from '../src/index.js';
import { makeWorld, secret, hex, PAYEE_ADDR, WINDOW, type World } from '../../../services/test/world.js';

setRevisionWarningSink(() => undefined);
const NET = NETWORKS.local;

async function accepted(w: World, n: number): Promise<VoucherPayload> {
  let v!: VoucherPayload;
  for (let i = 0; i < n; i++) { const { payload, req } = await w.voucherFor(); await w.gate.accept(payload, req); v = payload; }
  return v;
}
const claimReq = (w: World, extra: Record<string, unknown> = {}, over: Record<string, unknown> = {}) =>
  ({ ...w.gate.requirements(), amount: '0', ...over, extra: { ...w.gate.requirements().extra, ...extra } }) as unknown as PaymentRequirements;
const body = (req: PaymentRequirements, payload: unknown, accepted: Record<string, unknown> = {}) =>
  ({ x402Version: 2, accepted: { ...req, ...accepted }, payload: payload as Record<string, unknown> }) as PaymentPayload;
/** A request-path `voucher` payload as the client sends it, with the channel's config. */
const wireVoucher = async (w: World, p: VoucherPayload) => toWirePayload(w.build, p, {
  payer: hex(funderAuthOf(secret(1))), payerAuthorizer: keyToWireHex(w.build, await w.scheme.voucherKey()), receiver: payToWire('unshielded', NET, hex(PAYEE_ADDR)),
  receiverAuthorizer: hex(payeeAuthOf(secret(2))), token: w.gate.cfg.asset, withdrawDelay: Number(WINDOW), salt: fieldToWire(1n),
});
const schemeOf = (w: World, target: Facilitator = w.facilitator) =>
  new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: target }, [], { [w.chain.contractAddress]: w.chain.registry() });

describe('gap 1: withdrawal_pending on the wire (spec v0.5, Pending withdrawals)', () => {
  it('/verify (voucher and claim) and /settle (claim) refuse an Exiting channel with its snapshot; close is accepted', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const next = (await w.voucherFor()).payload;
    const scheme = schemeOf(w), req = claimReq(w);
    expect(await scheme.verify(body(req, await wireVoucher(w, next)), req)).toMatchObject({ isValid: true });
    const deadline = w.deadline();
    await w.funder.startExit(w.channelId, deadline);
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Exiting', 5_000);
    const snapshot = { channelId: fieldToWire(w.channelId), status: 'exiting', withdrawRequestedAt: Number(deadline - WINDOW), balance: '1000', totalClaimed: '0' };

    expect(await scheme.verify(body(req, await wireVoucher(w, next)), req)).toMatchObject({ isValid: false, invalidReason: x402Error('withdrawal_pending'), extra: { channelState: snapshot } });
    expect(await scheme.verify(body(req, settlePayload('jubjub', 'claim', v)), req)).toMatchObject({ isValid: false, invalidReason: x402Error('withdrawal_pending'), extra: { channelState: snapshot } });
    const settled = await scheme.settle(body(req, settlePayload('jubjub', 'claim', v)), req);
    expect(settled).toMatchObject({ success: false, errorReason: x402Error('withdrawal_pending'), extra: { channelState: snapshot, channelStates: [{ status: 'exiting', withdrawRequestedAt: snapshot.withdrawRequestedAt }] } });
    expect(await scheme.verify(body(req, settlePayload('jubjub', 'close', v)), req)).toMatchObject({ isValid: true });
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'close', v, 'exit')), req)).toMatchObject({ success: true });
    await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
    expect(await scheme.verify(body(req, await wireVoucher(w, next)), req)).toMatchObject({ isValid: false, invalidReason: x402Error('channel_closed') });
  });

  it('the resource server\'s 402 for an Exiting channel carries channelState with status "exiting" in the matching option', async () => {
    const w = await makeWorld('jubjub');
    await accepted(w, 1);
    const next = (await w.voucherFor()).payload;
    await w.funder.startExit(w.channelId, w.deadline());
    await w.state.waitFor(w.channelId, (c) => c?.status === 'Exiting', 5_000);
    const server = new MidnightBatchServerScheme([w.gate], { requestIds: false });
    const req = w.gate.requirements() as unknown as PaymentRequirements;
    const out = await server.enrichPaymentRequiredResponse({ requirements: [req], paymentPayload: body(req, await wireVoucher(w, next)), error: X402_CODES['channel-exiting'] });
    expect(X402_CODES['channel-exiting']).toBe(x402Error('withdrawal_pending'));
    expect(out?.[0].extra).toMatchObject({ contractAddress: w.chain.contractAddress, channelState: w.gate.exitingState(w.channelId) });
    expect((out?.[0].extra as any).channelState.status).toBe('exiting');
  });
});

describe('gap 2 and gap 4: settlement failures (spec v0.5, Error Codes)', () => {
  const failing = (w: World, error: () => Error, attempts = 1) => {
    const s: Settlement = { custody: 'unshielded', settle: async () => { throw error(); }, close: async () => { throw error(); } };
    return new Facilitator(w.state, s, new ProvingQueue(1), { attempts, delayMs: 1 }, undefined, w.chain.revision);
  };
  const dustShort = () => new TxFailedError('balanceTx rejected the transaction (circuit \'claim\')', null, [{ class: 'Wallet.InsufficientFunds', message: 'Insufficient Funds: could not balance dust' }]);

  it('DUST short after the retries: facilitator_insufficient_balance, for claim and close; the voucher stays valid', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const scheme = schemeOf(w, failing(w, dustShort)), req = claimReq(w);
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'claim', v)), req)).toMatchObject({ success: false, errorReason: x402Error('facilitator_insufficient_balance'), extra: { channelStates: [{ status: 'open', totalClaimed: '0' }] } });
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'close', v)), req)).toMatchObject({ success: false, errorReason: x402Error('facilitator_insufficient_balance') });
    // Nobody signs again: the same voucher settles once a facilitator can pay.
    expect(await schemeOf(w).settle(body(req, settlePayload('jubjub', 'claim', v)), req)).toMatchObject({ success: true, amount: v.cumulative.toString() });
  });

  it('any other failure: claim_transaction for a claim, close_transaction for a close', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 1);
    const scheme = schemeOf(w, failing(w, () => new TxFailedError('claim: node refused', 134))), req = claimReq(w);
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'claim', v)), req)).toMatchObject({ success: false, errorReason: x402Error('claim_transaction') });
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'close', v)), req)).toMatchObject({ success: false, errorReason: x402Error('close_transaction') });
  });

  it('scheme, network, custody, voucherScheme and withdrawDelay are checked against the requirement and the deployment', async () => {
    const w = await makeWorld('jubjub');
    const v: Voucher = await accepted(w, 1);
    const scheme = schemeOf(w), req = claimReq(w), claim = settlePayload('jubjub', 'claim', v);
    const both = async (r: PaymentRequirements, p: PaymentPayload, code: string) => {
      expect(await scheme.verify(p, r)).toMatchObject({ isValid: false, invalidReason: x402Error(code) });
      expect(await scheme.settle(p, r)).toMatchObject({ success: false, errorReason: x402Error(code) });
    };
    await both(req, body(req, claim, { scheme: 'exact' }), 'scheme');
    await both(req, body(req, claim, { network: 'midnight:preprod' }), 'network_mismatch');
    const shielded = claimReq(w, { custody: 'shielded' });
    await both(shielded, body(shielded, claim), 'custody_mismatch');
    const p256 = claimReq(w, { voucherScheme: 'p256-ecdsa' });
    await both(p256, body(p256, claim), 'voucher_scheme_mismatch');
    const short = claimReq(w, { withdrawDelay: 60 });
    await both(short, body(short, claim), 'withdraw_delay_out_of_range');
    const long = claimReq(w, { withdrawDelay: 2_592_001 });
    await both(long, body(long, claim), 'withdraw_delay_out_of_range');
    const slow = claimReq(w, {}, { maxTimeoutSeconds: 901 });
    await both(slow, body(slow, claim), 'withdraw_delay_out_of_range');
    expect(w.state.channel(w.channelId)!.claimed).toBe(0n);
    expect(await scheme.settle(body(req, claim), req)).toMatchObject({ success: true });
  });
});

describe('gap 5: a channel past 2^127 - 1 (spec v0.5, Encoding)', () => {
  it('/verify refuses its vouchers with channel_config; a claim of a voucher already accepted still settles', async () => {
    const w = await makeWorld('jubjub');
    const v = await accepted(w, 2);
    const next = (await w.voucherFor()).payload;
    await w.funder.topUp(w.channelId, MAX_AMOUNT); // the contract accepts it; the reference treasury would not
    await w.state.waitFor(w.channelId, (c) => c !== undefined && c.deposited > MAX_AMOUNT, 5_000);
    const scheme = schemeOf(w), req = claimReq(w);
    expect(await scheme.verify(body(req, await wireVoucher(w, next)), req)).toMatchObject({ isValid: false, invalidReason: x402Error('channel_config') });
    expect(await scheme.settle(body(req, settlePayload('jubjub', 'claim', v)), req)).toMatchObject({ success: true, amount: v.cumulative.toString() });
  });
});
