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
 * the simulator. Deposits at 2^64 - 1, 2^64 and 2^128 - 1, paid in equal charges so the cumulative reaches the deposit
 * exactly; every payout, refund and counter is checked to the unit.
 *
 * The simulator runs the contract and the Compact runtime, not the ledger. Ledger 9 balances each transaction in
 * i128 (an unshielded value of 2^127 or more is a malformed transaction), so the 2^128 - 1 case shows the contract
 * and the services carry the full width, not that the ledger would accept those transfers. See
 * docs/audit/amount-width.md.
 */
import { describe, it, expect } from 'vitest';
import { BUILDS } from '@mn-x402/contracts/channel';
import { amountFromWire, amountToWire, nextReceiptHead, voucherVerifier } from '@mn-x402/sdk';
import { makeWorld, hex, PAYEE_ADDR, REFUND_ADDR, type World } from './world.js';

const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;
/** Deposit and the number of equal charges that sum to it. */
const CASES: Array<[string, bigint, bigint]> = [['2^64 - 1', U64_MAX, 3n], ['2^64', 1n << 64n, 4n], ['2^128 - 1', U128_MAX, 3n]];

/**
 * Unshielded closeByPayee sends the payout and the refund in one call. The standard library adds the second amount to
 * the call's per-token output total with the Impact VM's `add`, which is 64-bit (checked u64 in ledger 9's onchain-vm),
 * so with both amounts non-zero each, and their sum, must be below 2^64.
 */
const closeFitsVm = (payout: bigint, refund: bigint) => payout === 0n || refund === 0n || payout + refund < 1n << 64n;
const paidTo = (w: World, addr: Uint8Array) => w.chain.payouts.filter((p) => p.to === hex(addr)).reduce((a, p) => a + p.amount, 0n);
const pay = async (w: World, k: bigint) => { for (let i = 0n; i < k; i++) { const v = await w.voucherFor(); await w.gate.accept(v.payload, v.req); } };

describe('amount width: the wire format and the receipt chain carry 128 bits', () => {
  it('decimal amounts round-trip at 2^64 - 1, 2^64 and 2^128 - 1; 2^128 is refused', () => {
    for (const x of [U64_MAX, 1n << 64n, U128_MAX]) expect(amountFromWire(amountToWire(x), 'x')).toBe(x);
    expect(() => amountFromWire((1n << 128n).toString(), 'x')).toThrow(/exceeds 128 bits/);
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

    it('open -> claim -> close with a remainder: the payee gets the cumulative, the funder exactly deposited - cumulative', async () => {
      const w = await world();
      await pay(w, 1n);
      await w.facilitator.settle(w.gate.latestVoucher(w.channelId)!);
      await pay(w, 1n);
      const v = w.gate.latestVoucher(w.channelId)!;
      if (closeFitsVm(P, D - 2n * P)) {
        await w.facilitator.close(v);
      } else {
        // Payout P and refund D - 2P in one call overflow the VM's 64-bit add: the close fails and changes nothing.
        await expect(w.facilitator.close(v)).rejects.toThrow(/u64|overflow/i);
        expect(w.state.channel(w.channelId)).toMatchObject({ claimed: P, status: 'Open' });
        // What works: claim up to the voucher first (one send), then close with nothing left to pay (one send: the refund).
        await w.facilitator.settle(v);
        await w.facilitator.close(v);
      }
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

    it('open -> pay -> exit: the payee\'s exit settlement (closeByPayee) lands only when it fits the VM\'s 64-bit add', async () => {
      const w = await world();
      await pay(w, 2n); // two charges signed and accepted, none claimed yet
      const v = w.gate.latestVoucher(w.channelId)!;
      const deadline = w.deadline();
      await w.funder.startExit(w.channelId, deadline);
      await expect(w.facilitator.settle(v)).rejects.toThrow(/exiting|claim is refused|not open/i); // claim is refused while Exiting
      if (closeFitsVm(2n * P, D - 2n * P)) {
        await w.facilitator.close(v, { lane: 'exit' });
        expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 2n * P, refunded: D - 2n * P, status: 'Closed' });
        expect(paidTo(w, PAYEE_ADDR)).toBe(2n * P);
      } else {
        // deposited - claimed >= 2^64 with both parts non-zero: the close overflows the VM's add and the payee has no
        // other way to settle during the exit. After the deadline the funder's finalizeExit refunds everything
        // unclaimed, so the payee loses the 2P it served. No value is truncated or lost to the ledger: it goes to the
        // funder. See docs/audit/amount-width.md.
        await expect(w.facilitator.close(v, { lane: 'exit' })).rejects.toThrow(/u64|overflow/i);
        w.chain.now = Number(deadline) + 1;
        await w.anyone.finalizeExit(w.channelId);
        expect(w.state.channel(w.channelId)).toMatchObject({ claimed: 0n, refunded: D, status: 'Closed' });
        expect(paidTo(w, PAYEE_ADDR)).toBe(0n);
        expect(paidTo(w, REFUND_ADDR)).toBe(D);
      }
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
