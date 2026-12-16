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
 * Audit of 42eec3e: POST /settle for a close spanned two transactions (close, then finalizeExit) in one flight, so
 * settlement_pending named the refund and the core's retry failed though the close had landed. Since the fix a close's
 * settlement covers only the close: the funder submits its own refund.
 */
import { describe, it, expect } from 'vitest';
import type { PaymentRequirements } from '@x402/core/types';
import { reportSubmitted } from '@mn-x402/chain';
import { fieldToWire } from '@mn-x402/sdk';
import { Facilitator, ProvingQueue, UnshieldedSettlement, type Settlement } from '@mn-x402/services';
import { MidnightBatchFacilitatorScheme, RemoteSettlement, settlePayload, SETTLEMENT_PENDING, NETWORKS } from '../src/index.js';
import { makeWorld } from '../../../services/test/world.js';

const call = (scheme: MidnightBatchFacilitatorScheme, req: PaymentRequirements, payload: unknown) =>
  scheme.settle({ x402Version: 2, accepted: req, payload: payload as Record<string, unknown> }, req);

describe('audit 42eec3e: x402 close flight', () => {
  it('B1: settlement_pending for a close names the close transaction, the retry reports the close, and no refund is submitted', async () => {
    const w = await makeWorld('jubjub');
    for (let i = 0; i < 3; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); }
    const v = w.gate.latestVoucher(w.channelId)!;
    const real = new UnshieldedSettlement(w.anyone, w.payee);
    let release!: () => void; const gate = new Promise<void>((r) => { release = r; });
    const finalized: bigint[] = [];
    let closeTx = '';
    const s: Settlement = { custody: 'unshielded', settle: (x) => real.settle(x),
      close: async (x) => { reportSubmitted('tx-close'); await gate; const r = await real.close(x); closeTx = r.txId; return r; }, // a slow close
      finalize: async (id) => { finalized.push(id); reportSubmitted('tx-refund'); return real.finalize(id); } };
    const fac = new Facilitator(w.state, s, new ProvingQueue(2), { attempts: 0, delayMs: 1 });
    const scheme = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: fac as any }, [], {}, { settleBudgetMs: 50 });
    const req = { ...w.gate.requirements(), amount: '0' } as unknown as PaymentRequirements;
    const body = settlePayload('jubjub', 'close', v);
    const first = await call(scheme, req, body);
    expect(first).toMatchObject({ errorReason: SETTLEMENT_PENDING, transaction: 'tx-close' });
    release();
    const retry = await call(scheme, req, body);
    expect({ success: retry.success, transaction: retry.transaction }).toEqual({ success: true, transaction: closeTx });
    expect(w.state.channel(w.channelId)?.status).toBe('RefundPending'); // the close landed; the refund is the funder's
    expect(finalized).toEqual([]);
  });

  it('B1: RemoteSettlement does not throw on a close that landed but is still settlement_pending at the facilitator', async () => {
    const w = await makeWorld('jubjub');
    const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req);
    const net = NETWORKS.local;
    const states = [{ channelId: fieldToWire(w.channelId), status: 'refund_pending', balance: '1000', totalClaimed: String(v.payload.cumulative), withdrawRequestedAt: 0 }];
    const pendingLanded = { settle: async () => ({ success: false, errorReason: SETTLEMENT_PENDING, transaction: 'tx-close', network: net, extra: { channelStates: states } }) };
    const r = await new RemoteSettlement(pendingLanded as any, w.gate.requirements() as unknown as PaymentRequirements).close(v.payload);
    expect(r).toMatchObject({ kind: 'close', txId: 'tx-close' });
    // Not landed (the channel still open): still an error.
    const pendingOpen = { settle: async () => ({ success: false, errorReason: SETTLEMENT_PENDING, transaction: 'tx-close', network: net, extra: { channelStates: [{ ...states[0], status: 'open' }] } }) };
    await expect(new RemoteSettlement(pendingOpen as any, w.gate.requirements() as unknown as PaymentRequirements).close(v.payload)).rejects.toMatchObject({ reason: SETTLEMENT_PENDING });
  });
});
