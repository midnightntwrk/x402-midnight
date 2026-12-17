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
 * Amount width, unshielded builds (Jubjub and P-256), end to end through the services: policy signer (SQLite TEXT
 * counters), the wire format (decimal strings), the payee gate (receipt chain), the facilitator and the contract in
 * the simulator. Deposits at 2^64 - 1, 2^64 and 2^127 - 2, paid in equal charges so the cumulative reaches the deposit
 * exactly; every payout, refund and counter is checked to the unit.
 *
 * Contract revision v0.4.0, option A: closeByPayee pays only the payee and leaves any remainder RefundPending; the
 * facilitator then submits finalizeExit in its own transaction. No call sends twice, so the Impact VM's 64-bit add
 * (which used to cap a close with both a payout and a refund below 2^64, SR-04c) no longer applies.
 *
 * The simulator runs the contract and the Compact runtime, not the ledger. Ledger 9 balances each transaction in
 * i128 (an unshielded value of 2^127 or more is a malformed transaction). Spec v0.5 caps wire amounts at 2^127 - 1, so
 * the top case is just below that cap; the contract alone is exercised at 2^128 - 1 in contracts/test/security.test.ts. See
 * docs/audit/amount-width.md.
 */
import { describe, it, expect } from 'vitest';
import { BUILDS } from '@mn-x402/contracts/channel';
import { amountFromWire, amountToWire, nextReceiptHead, voucherVerifier, MAX_AMOUNT } from '@mn-x402/sdk';
import { makeWorld, hex, PAYEE_ADDR, REFUND_ADDR, type World } from './world.js';

const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;
const U127_MAX = (1n << 127n) - 1n;
/** Deposit and the number of equal charges that sum to it. */
// The top case is the wire format's largest amount (spec v0.5): every voucher crosses the wire. The contract alone is
// exercised at 2^128 - 1 in contracts/test/security.test.ts (SR-04b).
const CASES: Array<[string, bigint, bigint]> = [['2^64 - 1', U64_MAX, 3n], ['2^64', 1n << 64n, 4n], ['2^127 - 2', U127_MAX - 1n, 3n]]; // 2^127 - 1 is prime: the largest deposit below it that 3 equal charges reach

const paidTo = (w: World, addr: Uint8Array) => w.chain.payouts.filter((p) => p.to === hex(addr)).reduce((a, p) => a + p.amount, 0n);
const pay = async (w: World, k: bigint) => { for (let i = 0n; i < k; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); } };

describe('amount width: the wire format and the receipt chain carry 128 bits', () => {
  it('decimal amounts round-trip at 2^64 - 1, 2^64 and 2^127 - 1; 2^127 and 2^128 - 1 are refused (spec v0.5, Encoding)', () => {
    for (const x of [U64_MAX, 1n << 64n, U127_MAX]) expect(amountFromWire(amountToWire(x), 'x')).toBe(x);
    expect(U127_MAX).toBe(MAX_AMOUNT);
    for (const x of [1n << 127n, U128_MAX, 1n << 128n]) expect(() => amountFromWire(x.toString(), 'x')).toThrow(/exceeds 2\^127 - 1/);
  });
  it('a receipt step over a 2^128 - 1 charge differs from one over 2^64 - 1 (no truncation in the hash input)', () => {
    expect(nextReceiptHead(0n, 5n, U128_MAX)).not.toBe(nextReceiptHead(0n, 5n, U64_MAX));
    expect(nextReceiptHead(0n, 5n, 1n << 64n)).not.toBe(nextReceiptHead(0n, 5n, 0n));
  });
});

describe.each(BUILDS)('amount width, unshielded %s build', (build) => {
  describe.each(CASES)('deposit %s', (_name, D, n) => {
    const P = D / n;
    const world = () => makeWorld(build, { deposit: D, price: P, perCallMax: P, periodBudget: 2n * D });

    it('open -> claim -> claim the whole deposit -> close: every unit to the payee, nothing lost, nothing refunded', async () => {
      const w = await world();
      expect(w.state.channel(w.channelId)!.deposited).toBe(D);
      await pay(w, 1n);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      expect(w.state.channel(w.channelId)!.claimed).toBe(P);
      await pay(w, n - 1n);
      const last = w.gate.latestVoucher(w.channelId)!;
      expect(last.cumulative).toBe(D);
      expect(voucherVerifier(build, w.chain.contractAddress, await w.scheme.voucherKey())(last)).toBe(true);
      await w.facilitator.settle(last);
      expect(w.state.channel(w.channelId)!.claimed).toBe(D);
      // The signer's counters survive a restart at full width, and it refuses to sign past the deposit.
      const restarted = w.newSigner();
      expect(restarted.latestSigned(w.channelId).latestSignedCumulative).toBe(D);
      await expect(w.voucherFor(undefined, restarted)).rejects.toThrow(/over-cap/);
      await w.facilitator.close(last);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(w.state.channel(w.channelId)).toMatchObject({ deposited: D, claimed: D, refunded: 0n, status: 'Closed' });
      expect(paidTo(w, PAYEE_ADDR)).toBe(D);
      expect(paidTo(w, REFUND_ADDR)).toBe(0n);
    });

    it('open -> claim -> close with a remainder: the payee gets the cumulative; the funder\'s finalizeExit, in its own transaction, the rest', async () => {
      const w = await world();
      await pay(w, 1n);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await pay(w, 1n);
      const r = await w.facilitator.close(w.gate.latestVoucher(w.channelId)!);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
      expect(paidTo(w, REFUND_ADDR)).toBe(0n); // the close paid only the payee
      const fin = await w.funder.finalizeExit(w.channelId); // the funder submits its own refund
      expect(fin.txId).not.toBe(r.txId);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 2n * P, refunded: D - 2n * P, status: 'Closed' });
      expect(paidTo(w, PAYEE_ADDR)).toBe(2n * P);
      expect(paidTo(w, REFUND_ADDR)).toBe(D - 2n * P);
      expect(paidTo(w, PAYEE_ADDR) + paidTo(w, REFUND_ADDR)).toBe(D);
    });

    it('open -> claim -> exit: after the deadline the funder gets exactly deposited - claimed', async () => {
      const w = await world();
      await pay(w, 1n);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await pay(w, 1n); // signed and accepted but never settled: the payee's loss on a unilateral exit, by design
      const deadline = w.deadline();
      await w.funder.startExit(w.channelId, deadline);
      w.chain.now = Number(deadline) + 1;
      await w.anyone.finalizeExit(w.channelId);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: P, refunded: D - P, status: 'Closed' });
      expect(paidTo(w, PAYEE_ADDR)).toBe(P);
      expect(paidTo(w, REFUND_ADDR)).toBe(D - P);
    });

    it('open -> pay -> exit: the payee settles during the exit at any width (closeByPayee), and the funder gets the rest', async () => {
      const w = await world();
      await pay(w, 2n); // two charges signed and accepted, none claimed yet
      const v = w.gate.latestVoucher(w.channelId)!;
      await w.funder.startExit(w.channelId, w.deadline());
      await expect(w.facilitator.settle(v)).rejects.toThrow(/exiting|claim is refused|not open/i); // claim is refused while Exiting
      await w.facilitator.close(v, { lane: 'exit' });
      await w.state.waitFor(w.channelId, (c) => c?.status === 'RefundPending', 5_000);
      await w.funder.finalizeExit(w.channelId);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 2n * P, refunded: D - 2n * P, status: 'Closed' });
      expect(paidTo(w, PAYEE_ADDR)).toBe(2n * P);
      expect(paidTo(w, REFUND_ADDR)).toBe(D - 2n * P);
    });

    it('open -> exit with nothing claimed: the funder gets the whole deposit back', async () => {
      const w = await world();
      const deadline = w.deadline();
      await w.funder.startExit(w.channelId, deadline);
      w.chain.now = Number(deadline) + 1;
      await w.anyone.finalizeExit(w.channelId);
      await w.state.waitFor(w.channelId, (c) => c?.status === 'Closed', 5_000);
      expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 0n, refunded: D, status: 'Closed' });
      expect(paidTo(w, REFUND_ADDR)).toBe(D);
    });
  });
});
