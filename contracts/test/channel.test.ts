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
 * Channel contract: SPEC requirements, invariants and adversarial cases, in the
 * compact-runtime simulator, for both builds (Jubjub default, P-256 KMS/HSM).
 *
 * Covered here (contract-level): FR-01, FR-02, FR-03, FR-05, FR-06, FR-07, FR-16,
 * invariants 1-7, and the SPEC test-plan adversarial list. On-chain lifecycles
 * live in bench/src/m2-lifecycle.ts.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  BUILDS, contractModule, schemeFor, payeeAuthOf, funderAuthOf, decodeSimulatorEvent,
  decodeChannelEvent, decodeIndexerEvent, EventDecodeError, EVENT_VERSION,
  type BuildName, type VoucherScheme, type ChannelEvent,
} from '../src/channel.js';
import { witnesses, type ChannelPrivateState } from '../src/witnesses.js';

const COIN = '0'.repeat(64);
const COLOR = new Uint8Array(32).fill(0xc0);
const COLOR_HEX = Buffer.from(COLOR).toString('hex');
const NOW = 1_800_000_000; // simulator block time, Unix seconds
const WINDOW = 300n;       // dispute window (5 min, SPEC test value)
const DEPOSIT = 1_000_000n;

const secret = (n: number) => new Uint8Array(32).fill(n);
const FUNDER: ChannelPrivateState = { funderSecret: secret(1) };
const PAYEE: ChannelPrivateState = { payeeSecret: secret(2) };
const NOBODY: ChannelPrivateState = {};
const MALLORY: ChannelPrivateState = { funderSecret: secret(9), payeeSecret: secret(9) };
const PAYEE_ADDR = { bytes: new Uint8Array(32).fill(0xaa) };
const REFUND_ADDR = { bytes: new Uint8Array(32).fill(0xbb) };
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

interface Payout { to: string; amount: bigint }
interface CallOut { result: any; events: ChannelEvent[]; payouts: Payout[]; received: bigint }

/** One deployed channel contract in the simulator, with a running token balance. */
class Sim {
  readonly contract: any;
  readonly mod: any;
  readonly address = RT.sampleContractAddress();
  state: any;
  balance = 0n;

  private constructor(readonly build: BuildName) {
    this.mod = contractModule(build);
    this.contract = new this.mod.Contract(witnesses);
  }

  static async deploy(build: BuildName): Promise<Sim> {
    const s = new Sim(build);
    const ctor = await s.contract.initialState(RT.createConstructorContext(NOBODY, COIN), COLOR);
    s.state = ctor.currentContractState;
    return s;
  }

  async call(circuit: string, ps: ChannelPrivateState, args: unknown[], time = NOW): Promise<CallOut> {
    const ctx = RT.createCircuitContext({
      circuitId: circuit, contractAddress: this.address, coinPublicKeyOrZswapState: COIN,
      contractState: this.state, privateState: ps, time,
    });
    const r = await this.contract.circuits[circuit](ctx, ...args);
    const qc = r.context.callContext.currentQueryContext;
    this.state = qc.state;
    const eff = qc.effects;
    const payouts: Payout[] = [];
    for (const [[token, to], amount] of eff.claimedUnshieldedSpends) {
      expect(token.raw).toBe(COLOR_HEX);
      payouts.push({ to: to.address, amount });
    }
    payouts.sort((x, y) => x.to.localeCompare(y.to)); // effects are a map: order is not meaningful
    let received = 0n;
    for (const [token, amount] of eff.unshieldedInputs) { expect(token.raw).toBe(COLOR_HEX); received += amount; }
    this.balance += received - payouts.reduce((a, p) => a + p.amount, 0n);
    const events = (r.context.events ?? []).map(decodeSimulatorEvent).filter(Boolean) as ChannelEvent[];
    return { result: r.result, events, payouts, received };
  }

  channel(id: bigint) { return this.mod.ledger(this.state).channels.lookup(id); }
  has(id: bigint) { return this.mod.ledger(this.state).channels.member(id); }
}

describe.each(BUILDS)('channel contract (%s build)', (build) => {
  let sim: Sim;
  let scheme: VoucherScheme;
  let id: bigint;

  const open = async (nonce = 1n, amount = DEPOSIT, key?: unknown, s = sim) =>
    s.call('open', FUNDER, [nonce, key ?? await scheme.voucherKey(), payeeAuthOf(PAYEE.payeeSecret!), PAYEE_ADDR, REFUND_ADDR, amount, WINDOW]);
  const voucher = (cum: bigint, head: bigint, channelId = id, addr = sim.address, sch = scheme) =>
    sch.sign(addr, channelId, cum, head);
  const claim = async (cum: bigint, head: bigint, ps = NOBODY, sig?: unknown, time = NOW) =>
    sim.call('claim', ps, [id, cum, head, sig ?? await voucher(cum, head)], time);
  const deadline = () => BigInt(NOW) + 600n + WINDOW; // dispute bound 10 min out (SPEC rule 7)

  beforeEach(async () => {
    sim = await Sim.deploy(build);
    scheme = schemeFor(build);
    id = (await open()).result;
  });

  // ---- FR-01 -----------------------------------------------------------------
  describe('FR-01 open', () => {
    it('stores the channel, receives the deposit and emits ChannelOpened', async () => {
      const ch = sim.channel(id);
      expect(hex(ch.funderAuth)).toBe(hex(funderAuthOf(FUNDER.funderSecret!)));
      expect(hex(ch.payeeAuth)).toBe(hex(payeeAuthOf(PAYEE.payeeSecret!)));
      expect(hex(ch.payeeAddress.bytes)).toBe(hex(PAYEE_ADDR.bytes));
      expect(hex(ch.funderRefund.bytes)).toBe(hex(REFUND_ADDR.bytes));
      expect([ch.deposited, ch.claimed, ch.receiptHead, ch.disputeWindow, ch.status]).toEqual([DEPOSIT, 0n, 0n, WINDOW, 0]);
      expect(sim.balance).toBe(DEPOSIT);
      const s2 = await Sim.deploy(build);
      const out = await open(7n, 500n, undefined, s2);
      expect(out.received).toBe(500n);
      expect(out.events).toEqual([{ type: 'ChannelOpened', channelId: out.result, deposited: 500n }]);
    });
    it('derives distinct channel ids per nonce and refuses a duplicate', async () => {
      const id2 = (await open(2n)).result;
      expect(id2).not.toBe(id);
      await expect(open(1n)).rejects.toThrow('channel exists');
    });
    it('requires the funder secret, a non-zero deposit and dispute window', async () => {
      await expect(sim.call('open', NOBODY, [5n, await scheme.voucherKey(), payeeAuthOf(PAYEE.payeeSecret!), PAYEE_ADDR, REFUND_ADDR, 1n, WINDOW]))
        .rejects.toThrow('funderSecret is not available');
      await expect(open(5n, 0n)).rejects.toThrow('zero deposit');
      await expect(sim.call('open', FUNDER, [6n, await scheme.voucherKey(), payeeAuthOf(PAYEE.payeeSecret!), PAYEE_ADDR, REFUND_ADDR, 1n, 0n]))
        .rejects.toThrow('zero dispute window');
    });
  });

  // ---- FR-02 -----------------------------------------------------------------
  describe('FR-02 topUp', () => {
    it('adds to the deposit and emits ToppedUp', async () => {
      const out = await sim.call('topUp', FUNDER, [id, 250n]);
      expect(sim.channel(id).deposited).toBe(DEPOSIT + 250n);
      expect(out.received).toBe(250n);
      expect(out.events).toEqual([{ type: 'ToppedUp', channelId: id, deposited: DEPOSIT + 250n }]);
    });
    it('is funder-only and only while Open', async () => {
      await expect(sim.call('topUp', MALLORY, [id, 1n])).rejects.toThrow('not the funder');
      await sim.call('startExit', FUNDER, [id, deadline()]);
      await expect(sim.call('topUp', FUNDER, [id, 1n])).rejects.toThrow('channel not open');
    });
  });

  // ---- FR-03 / FR-05 ---------------------------------------------------------
  describe('FR-03 / FR-05 claim', () => {
    it('is permissionless and pays only the delta to the payee address', async () => {
      const a = await claim(100n, 11n, NOBODY);
      expect(a.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: 100n }]);
      const b = await claim(250n, 12n, MALLORY);
      expect(b.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: 150n }]);
      expect(b.events).toEqual([{ type: 'Claimed', channelId: id, cumulative: 250n, receiptHead: 12n }]);
      expect([sim.channel(id).claimed, sim.channel(id).receiptHead]).toEqual([250n, 12n]);
    });
    it('voucherDigest binds every voucher field', async () => {
      const d = (a: string, i: bigint, c: bigint, h: bigint) => sim.mod.pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(a) }, i, c, h);
      const base = d(sim.address, id, 10n, 5n);
      expect(d(sim.address, id, 10n, 5n)).toEqual(base);
      for (const other of [d(RT.sampleContractAddress(), id, 10n, 5n), d(sim.address, id + 1n, 10n, 5n), d(sim.address, id, 11n, 5n), d(sim.address, id, 10n, 6n)]) {
        expect(other).not.toEqual(base);
      }
    });
  });

  // ---- FR-06 -----------------------------------------------------------------
  describe('FR-06 closeByPayee', () => {
    it('settles a final voucher and pays only the payee; the remainder waits RefundPending for finalizeExit (option A)', async () => {
      await claim(100n, 1n);
      const out = await sim.call('closeByPayee', PAYEE, [id, 400n, 2n, await voucher(400n, 2n)]);
      expect(out.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: 300n }]);
      // One event: the final voucher's anchor rides on ChannelClosed, close kind 3 (decoded as RefundPending).
      expect(out.events).toEqual([{ type: 'RefundPending', channelId: id, pending: DEPOSIT - 400n, claimed: 400n, receiptHead: 2n }]);
      expect(sim.channel(id).status).toBe(3);
      expect(sim.balance).toBe(DEPOSIT - 400n);
      const fin = await sim.call('finalizeExit', NOBODY, [id]);
      expect(fin.payouts).toEqual([{ to: hex(REFUND_ADDR.bytes), amount: DEPOSIT - 400n }]);
      expect(fin.events).toEqual([{ type: 'ChannelClosed', channelId: id, refunded: DEPOSIT - 400n, claimed: 400n, by: 'exit' }]);
      expect([sim.channel(id).status, sim.channel(id).receiptHead]).toEqual([2, 2n]);
      expect(sim.balance).toBe(0n);
    });
    it('closes without a signature when cumulative == claimed: nothing to pay, the remainder waits RefundPending', async () => {
      await claim(100n, 1n);
      const junk = await voucher(1n, 1n, id, RT.sampleContractAddress());
      const out = await sim.call('closeByPayee', PAYEE, [id, 100n, 1n, junk]);
      expect(out.payouts).toEqual([]);
      expect(out.events).toEqual([{ type: 'RefundPending', channelId: id, pending: DEPOSIT - 100n, claimed: 100n, receiptHead: 1n }]);
      expect([sim.channel(id).status, sim.channel(id).receiptHead]).toEqual([3, 1n]);
    });
    it('is payee-only, checks the final voucher, and refuses cumulative below claimed', async () => {
      await claim(100n, 1n);
      await expect(sim.call('closeByPayee', MALLORY, [id, 100n, 1n, await voucher(100n, 1n)])).rejects.toThrow('not the payee');
      await expect(sim.call('closeByPayee', FUNDER, [id, 100n, 1n, await voucher(100n, 1n)])).rejects.toThrow('payeeSecret is not available');
      await expect(sim.call('closeByPayee', PAYEE, [id, 99n, 1n, await voucher(99n, 1n)])).rejects.toThrow('cumulative below claimed');
      await expect(sim.call('closeByPayee', PAYEE, [id, 200n, 2n, await voucher(200n, 3n)])).rejects.toThrow('bad voucher signature');
      await expect(sim.call('closeByPayee', PAYEE, [id, DEPOSIT + 1n, 2n, await voucher(DEPOSIT + 1n, 2n)])).rejects.toThrow('cumulative above deposit');
    });
    it('settles exactly the whole deposit: one payout, no refund', async () => {
      const out = await sim.call('closeByPayee', PAYEE, [id, DEPOSIT, 3n, await voucher(DEPOSIT, 3n)]);
      expect(out.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: DEPOSIT }]);
      expect(out.events).toEqual([{ type: 'ChannelClosed', channelId: id, refunded: 0n, claimed: DEPOSIT, by: 'payee', receiptHead: 3n }]);
      expect(sim.balance).toBe(0n);
    });
  });

  // ---- FR-07 -----------------------------------------------------------------
  describe('FR-07 exit', () => {
    it('funder starts an exit; claim is refused while Exiting; the payee settles with closeByPayee until finalize, even past the deadline (SR-12)', async () => {
      await claim(50n, 1n);
      const out = await sim.call('startExit', FUNDER, [id, deadline()]);
      expect(out.events).toEqual([{ type: 'ExitStarted', channelId: id, exitDeadline: deadline() }]);
      expect([sim.channel(id).status, sim.channel(id).exitDeadline]).toEqual([1, deadline()]);
      await expect(claim(100n, 2n)).rejects.toThrow('channel not open');
      const close = await sim.call('closeByPayee', PAYEE, [id, 200n, 3n, await voucher(200n, 3n)], Number(deadline()) + 3600);
      expect(close.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: 150n }]);
      expect([sim.channel(id).claimed, sim.channel(id).status]).toEqual([200n, 3]);
      const fin = await sim.call('finalizeExit', NOBODY, [id], Number(deadline()) + 3600);
      expect(fin.payouts).toEqual([{ to: hex(REFUND_ADDR.bytes), amount: DEPOSIT - 200n }]);
      expect(sim.channel(id).status).toBe(2);
    });
    it('anyone finalizes after the deadline; the funder gets exactly deposited - claimed', async () => {
      await claim(123n, 1n);
      await sim.call('startExit', FUNDER, [id, deadline()]);
      await expect(sim.call('finalizeExit', NOBODY, [id], Number(deadline()) - 1)).rejects.toThrow('exit deadline not reached');
      const out = await sim.call('finalizeExit', NOBODY, [id], Number(deadline()));
      expect(out.payouts).toEqual([{ to: hex(REFUND_ADDR.bytes), amount: DEPOSIT - 123n }]);
      expect(out.events).toEqual([{ type: 'ChannelClosed', channelId: id, refunded: DEPOSIT - 123n, claimed: 123n, by: 'exit' }]);
      expect(sim.channel(id).status).toBe(2);
    });
    it('rejects an exit by a non-funder, a too-short dispute bound, and a second exit', async () => {
      await expect(sim.call('startExit', MALLORY, [id, deadline()])).rejects.toThrow('not the funder');
      await expect(sim.call('startExit', FUNDER, [id, WINDOW])).rejects.toThrow('deadline not after dispute window');
      await expect(sim.call('startExit', FUNDER, [id, BigInt(NOW) + WINDOW - 1n])).rejects.toThrow('dispute window too short');
      await sim.call('startExit', FUNDER, [id, deadline()]);
      await expect(sim.call('startExit', FUNDER, [id, deadline() + 1n])).rejects.toThrow('channel not open');
    });
    it('finalizeExit requires an exit in progress', async () => {
      await expect(sim.call('finalizeExit', NOBODY, [id], Number(deadline()) + 1)).rejects.toThrow('channel not exiting');
    });
  });

  // ---- SR-12 (review M-1) ------------------------------------------------------------
  describe('SR-12 exit-time settlement', () => {
    const CLOSE_GRANT: ChannelPrivateState = { payeeSecret: secret(2) }; // a delegate given the payee secret (close grant)
    const json = () => JSON.stringify(sim.channel(id), (_k, v) => (typeof v === 'bigint' ? `${v}` : v));
    const exiting = async () => { await claim(100n, 1n); await sim.call('startExit', FUNDER, [id, deadline()]); };
    it('claim is refused while Exiting, whoever submits it (claim-only delegate, payee, funder), and nothing changes', async () => {
      await exiting();
      const before = json();
      for (const who of [NOBODY, PAYEE, FUNDER, CLOSE_GRANT]) await expect(claim(300n, 2n, who)).rejects.toThrow('channel not open');
      expect(json()).toBe(before);
    });
    it('the funder cannot settle during an exit: no claim, and closeByPayee needs the payee secret', async () => {
      await exiting();
      await expect(sim.call('closeByPayee', FUNDER, [id, 300n, 2n, await voucher(300n, 2n)])).rejects.toThrow('payeeSecret is not available');
      await expect(sim.call('closeByPayee', MALLORY, [id, 300n, 2n, await voucher(300n, 2n)])).rejects.toThrow('not the payee');
    });
    it('the payee and a close-grant delegate settle during an exit with closeByPayee', async () => {
      await exiting();
      const out = await sim.call('closeByPayee', CLOSE_GRANT, [id, 300n, 2n, await voucher(300n, 2n)]);
      expect(out.payouts).toEqual([{ to: hex(PAYEE_ADDR.bytes), amount: 200n }]);
      expect(sim.channel(id).status).toBe(3); // RefundPending: finalizeExit pays the funder, with no deadline
      expect((await sim.call('finalizeExit', NOBODY, [id])).payouts).toEqual([{ to: hex(REFUND_ADDR.bytes), amount: DEPOSIT - 300n }]);
    });
    it('a claim-only delegate claims before an exit but cannot settle during one', async () => {
      await claim(100n, 1n, NOBODY);
      expect(sim.channel(id).claimed).toBe(100n);
      await sim.call('startExit', FUNDER, [id, deadline()]);
      await expect(claim(200n, 2n, NOBODY)).rejects.toThrow('channel not open');
      await expect(sim.call('closeByPayee', NOBODY, [id, 200n, 2n, await voucher(200n, 2n)])).rejects.toThrow('payeeSecret is not available');
    });
    it('M-1 griefing fails: during the exit the funder cannot land claimed + 1 to invalidate the payee settlement, which then lands', async () => {
      await exiting();
      // The funder holds the voucher key: it signs claimed + 1 and races the payee's settlement.
      await expect(claim(101n, 99n, FUNDER)).rejects.toThrow('channel not open');
      await expect(claim(101n, 99n, NOBODY)).rejects.toThrow('channel not open');
      expect([sim.channel(id).claimed, sim.channel(id).status]).toEqual([100n, 1]);
      const out = await sim.call('closeByPayee', PAYEE, [id, 400n, 3n, await voucher(400n, 3n)], Number(deadline()) - 1);
      expect(out.payouts[0]).toEqual({ to: hex(PAYEE_ADDR.bytes), amount: 300n });
    });
    it('closeByPayee is refused once finalizeExit has run', async () => {
      await exiting();
      await sim.call('finalizeExit', NOBODY, [id], Number(deadline()));
      await expect(sim.call('closeByPayee', PAYEE, [id, 300n, 2n, await voucher(300n, 2n)], Number(deadline()) + 1)).rejects.toThrow('channel closed');
    });
  });

  // ---- FR-16 / SPEC build rule 7 ---------------------------------------------------
  describe('FR-16 events', () => {
    it('every state-changing call emits exactly one Misc event, encoding v1', async () => {
      const raw: any[] = [];
      const spy = async (c: string, ps: ChannelPrivateState, args: unknown[], time?: number) => {
        const ctx = RT.createCircuitContext({ circuitId: c, contractAddress: sim.address, coinPublicKeyOrZswapState: COIN, contractState: sim.state, privateState: ps, time: time ?? NOW });
        const r = await sim.contract.circuits[c](ctx, ...args);
        sim.state = r.context.callContext.currentQueryContext.state;
        expect(r.context.events.length, c).toBe(1);
        raw.push(r.context.events[0]);
      };
      const id2 = (await open(2n)).result;
      await spy('topUp', FUNDER, [id, 1n]);
      await spy('claim', NOBODY, [id, 10n, 1n, await voucher(10n, 1n)]);
      await spy('startExit', FUNDER, [id, deadline()]);
      await spy('finalizeExit', NOBODY, [id], Number(deadline()));
      await spy('closeByPayee', PAYEE, [id2, 5n, 2n, await voucher(5n, 2n, id2)]);
      for (const ev of raw) {
        const full = new Uint8Array(288); full.set(ev.data.content.value[0]);
        expect(new TextDecoder().decode(full.slice(0, 7))).toBe('x402mb/');
        expect(full[32]).toBe(EVENT_VERSION); // payload byte 0
      }
    });
    it('claim events carry the anchored receiptHead (FR-16)', async () => {
      const out = await claim(10n, 0x1234n);
      expect(out.events).toEqual([{ type: 'Claimed', channelId: id, cumulative: 10n, receiptHead: 0x1234n }]);
    });
  });

  // ---- Invariants ------------------------------------------------------------
  describe('invariants', () => {
    it('1: claimed <= deposited always, and claimed never decreases', async () => {
      let last = 0n;
      const steps: Array<() => Promise<unknown>> = [
        () => claim(10n, 1n), () => sim.call('topUp', FUNDER, [id, 5n]), () => claim(DEPOSIT + 5n, 2n),
        () => claim(DEPOSIT, 3n), () => sim.call('topUp', FUNDER, [id, 7n]), () => claim(DEPOSIT + 12n, 4n),
      ];
      for (const step of steps) {
        await step().catch(() => undefined);
        const ch = sim.channel(id);
        expect(ch.claimed <= ch.deposited).toBe(true);
        expect(ch.claimed >= last).toBe(true);
        last = ch.claimed;
      }
      expect(last).toBe(DEPOSIT + 12n);
    });
    it('2: only a valid voucherKey signature raises claimed', async () => {
      const good = await voucher(100n, 1n) as any;
      const forged = build === 'jubjub' ? { ...good, response: good.response + 1n } : { ...good, s: good.s + 1n };
      await expect(claim(100n, 1n, NOBODY, forged)).rejects.toThrow('bad voucher signature');
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, id, sim.address, schemeFor(build)))).rejects.toThrow('bad voucher signature');
      expect(sim.channel(id).claimed).toBe(0n);
    });
    it('3: payee value goes only to payeeAddress and refunds only to funderRefund, whoever submits', async () => {
      const all: Payout[] = [];
      all.push(...(await claim(10n, 1n, MALLORY)).payouts);
      all.push(...(await claim(20n, 2n, FUNDER)).payouts);
      await sim.call('startExit', FUNDER, [id, deadline()]);
      all.push(...(await sim.call('finalizeExit', MALLORY, [id], Number(deadline()))).payouts);
      expect(all.map((p) => p.to)).toEqual([hex(PAYEE_ADDR.bytes), hex(PAYEE_ADDR.bytes), hex(REFUND_ADDR.bytes)]);
      expect(all.reduce((a, p) => a + p.amount, 0n)).toBe(DEPOSIT);
    });
    it('4: RefundPending admits only finalizeExit; Closed is terminal', async () => {
      await sim.call('closeByPayee', PAYEE, [id, 50n, 1n, await voucher(50n, 1n)]);
      const refusedAll = async (fin: boolean) => {
        await expect(claim(60n, 2n)).rejects.toThrow('channel not open');
        await expect(sim.call('topUp', FUNDER, [id, 1n])).rejects.toThrow('channel not open');
        await expect(sim.call('startExit', FUNDER, [id, deadline()])).rejects.toThrow('channel not open');
        await expect(sim.call('closeByPayee', PAYEE, [id, 50n, 1n, await voucher(50n, 1n)])).rejects.toThrow('channel closed');
        if (fin) await expect(sim.call('finalizeExit', NOBODY, [id], Number(deadline()))).rejects.toThrow('channel not exiting');
      };
      expect(sim.channel(id).status).toBe(3);
      await refusedAll(false);
      await sim.call('finalizeExit', NOBODY, [id]);
      expect(sim.channel(id).status).toBe(2);
      await refusedAll(true);
    });
    it('5: contract balance >= sum(deposited - claimed) over non-closed channels', async () => {
      const ids = [id, (await open(2n, 5_000n)).result, (await open(3n, 7_000n)).result];
      const check = () => {
        const owed = ids.filter((i) => sim.channel(i).status !== 2)
          .reduce((a, i) => a + sim.channel(i).deposited - sim.channel(i).claimed, 0n);
        expect(sim.balance >= owed).toBe(true);
        expect(sim.balance).toBe(owed); // exact: nothing else moves this token
      };
      check();
      await sim.call('claim', NOBODY, [ids[1], 1_000n, 1n, await voucher(1_000n, 1n, ids[1])]); check();
      await sim.call('topUp', FUNDER, [ids[2], 3_000n]); check();
      await sim.call('closeByPayee', PAYEE, [ids[1], 2_000n, 2n, await voucher(2_000n, 2n, ids[1])]); check();
      await sim.call('startExit', FUNDER, [ids[2], deadline()]); check();
      await sim.call('finalizeExit', NOBODY, [ids[2]], Number(deadline())); check();
      await claim(DEPOSIT, 9n); check();
    });
    it('6: a voucher from another channel or deployment never verifies', async () => {
      const other = (await open(2n)).result;
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, other))).rejects.toThrow('bad voucher signature');
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, id, RT.sampleContractAddress()))).rejects.toThrow('bad voucher signature');
      const second = await Sim.deploy(build);
      const secondId = (await open(1n, DEPOSIT, await scheme.voucherKey(), second)).result;
      expect(secondId).toBe(id); // same funder, payee and nonce: same id, different contract
      await expect(second.call('claim', NOBODY, [id, 100n, 1n, await voucher(100n, 1n)])).rejects.toThrow('bad voucher signature');
    });
    it('7: on-chain receiptHead always equals the head inside the highest claimed voucher', async () => {
      await claim(100n, 0xaaan);
      await claim(90n, 0xbbbn).catch(() => undefined);   // lower: rejected
      await claim(100n, 0xcccn).catch(() => undefined);  // equal: rejected
      expect(sim.channel(id).receiptHead).toBe(0xaaan);
      await claim(300n, 0xdddn);
      expect(sim.channel(id).receiptHead).toBe(0xdddn);
      await sim.call('closeByPayee', PAYEE, [id, 300n, 0xeeen, await voucher(300n, 0xeeen)]);
      expect(sim.channel(id).receiptHead).toBe(0xdddn); // no-settle close keeps the claimed head
    });
  });

  // ---- SPEC test-plan adversarial list ----------------------------------------
  describe('adversarial', () => {
    it('forged signature', async () => {
      const g = await voucher(100n, 1n) as any;
      const forged = build === 'jubjub' ? { ...g, response: g.response + 1n } : { ...g, r: g.r + 1n };
      await expect(claim(100n, 1n, NOBODY, forged)).rejects.toThrow('bad voucher signature');
    });
    it('wrong key', async () => {
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, id, sim.address, schemeFor(build)))).rejects.toThrow('bad voucher signature');
    });
    it('replayed voucher', async () => {
      const v = await voucher(100n, 1n);
      await claim(100n, 1n, NOBODY, v);
      await expect(claim(100n, 1n, NOBODY, v)).rejects.toThrow('cumulative not above claimed');
    });
    it('lower cumulative', async () => {
      await claim(200n, 1n);
      await expect(claim(150n, 2n)).rejects.toThrow('cumulative not above claimed');
    });
    it('cumulative above deposit', async () => {
      await expect(claim(DEPOSIT + 1n, 1n)).rejects.toThrow('cumulative above deposit');
    });
    it('voucher from another channel', async () => {
      const other = (await open(2n)).result;
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, other))).rejects.toThrow('bad voucher signature');
    });
    it('voucher from another deployment', async () => {
      await expect(claim(100n, 1n, NOBODY, await voucher(100n, 1n, id, RT.sampleContractAddress()))).rejects.toThrow('bad voucher signature');
    });
    it('tampered receiptHead', async () => {
      await expect(claim(100n, 2n, NOBODY, await voucher(100n, 1n))).rejects.toThrow('bad voucher signature');
    });
    it('claim after close', async () => {
      await sim.call('closeByPayee', PAYEE, [id, 0n, 0n, await voucher(1n, 1n)]);
      await expect(claim(100n, 1n)).rejects.toThrow('channel not open');
    });
    it('finalizeExit before deadline', async () => {
      await sim.call('startExit', FUNDER, [id, deadline()]);
      await expect(sim.call('finalizeExit', NOBODY, [id], Number(deadline()) - 60)).rejects.toThrow('exit deadline not reached');
    });
    it('non-funder startExit', async () => {
      await expect(sim.call('startExit', MALLORY, [id, deadline()])).rejects.toThrow('not the funder');
      await expect(sim.call('startExit', PAYEE, [id, deadline()])).rejects.toThrow('funderSecret is not available');
    });
    it('non-payee closeByPayee', async () => {
      await expect(sim.call('closeByPayee', MALLORY, [id, 0n, 0n, await voucher(1n, 1n)])).rejects.toThrow('not the payee');
    });
    it('identity point as voucherKey', async () => {
      const identity = build === 'jubjub' ? RT.ecMulGenerator(0n) : { x: 0n, y: 0n, identity: true };
      const s2 = await Sim.deploy(build);
      const id2 = (await open(1n, DEPOSIT, identity, s2)).result;
      const msg = build === 'jubjub'
        ? 'JubjubPoint identity is not a permitted jubjubSchnorrVerify verification key'
        : 'Secp256r1Point identity is not a permitted secp256r1EcdsaVerify verification key';
      await expect(s2.call('claim', NOBODY, [id2, 100n, 1n, await scheme.sign(s2.address, id2, 100n, 1n)])).rejects.toThrow(msg);
    });
  });
});

// ---- Misc event decoder (encoding v1; build-independent) ------------------------
describe('event decoder', () => {
  const name = (n: string) => { const b = new Uint8Array(32); b.set(new TextEncoder().encode(n)); return b; };
  const payload = (version: number, fill: (p: Uint8Array) => void = () => {}) => {
    const p = new Uint8Array(256); p[0] = version; fill(p); return p;
  };
  it('decodes v1 fields little-endian at their packed offsets', () => {
    const c = payload(1, (p) => { p[1] = 0x05; p[33] = 0x22; p[48] = 0x01; p[49] = 0x33; p[80] = 0x02; });
    expect(decodeChannelEvent(name('x402mb/Claimed'), c)).toEqual({ type: 'Claimed', channelId: 5n, cumulative: (1n << 120n) | 0x22n, receiptHead: (2n << 248n) | 0x33n });
    const x = payload(1, (p) => { p[33] = 0x10; p[40] = 0x01; p[41] = 0xff; });
    expect(decodeChannelEvent(name('x402mb/ExitStarted'), x)).toEqual({ type: 'ExitStarted', channelId: 0n, exitDeadline: (1n << 56n) | 0x10n });
    const p = payload(1, (p) => { p[1] = 0x01; p[2] = 0x02; p[33] = 0x10; p[49] = 0x20; p[65] = 0x30; p[96] = 0x40; p[97] = 1; });
    expect(decodeChannelEvent(name('x402mb/ChannelClosed'), p)).toEqual({
      type: 'ChannelClosed', channelId: 0x0201n, refunded: 0x10n, claimed: 0x20n, by: 'payee', receiptHead: (0x40n << 248n) | 0x30n,
    });
    expect(decodeChannelEvent(name('x402mb/ChannelClosed'), payload(1, (p) => { p[97] = 2; }))).toEqual({
      type: 'ChannelClosed', channelId: 0n, refunded: 0n, claimed: 0n, by: 'exit',
    });
  });
  it('rejects unknown versions', () => {
    for (const v of [0, 2, 255]) {
      expect(() => decodeChannelEvent(name('x402mb/Claimed'), payload(v))).toThrow(EventDecodeError);
      expect(() => decodeChannelEvent(name('x402mb/Claimed'), payload(v))).toThrow(`unknown event version ${v}`);
    }
  });
  it('rejects an unknown x402mb/ event name and an unknown close kind', () => {
    expect(() => decodeChannelEvent(name('x402mb/Drained'), payload(1))).toThrow('unknown event x402mb/Drained');
    expect(() => decodeChannelEvent(name('x402mb/ChannelClosed'), payload(1, (p) => { p[97] = 4; }))).toThrow('unknown close kind 4');
    expect(decodeChannelEvent(name('x402mb/ChannelClosed'), payload(1, (p) => { p[97] = 3; p[33] = 5; p[49] = 6; p[65] = 7; })))
      .toMatchObject({ type: 'RefundPending', pending: 5n, claimed: 6n, receiptHead: 7n });
  });
  it('ignores events from other contracts (no x402mb/ prefix)', () => {
    expect(decodeChannelEvent(name('ChannelOpened'), payload(1))).toBeNull();
    expect(decodeChannelEvent(name('other/Claimed'), payload(9))).toBeNull();
  });
  it('decodes the indexer form (hex, trailing zeros trimmed)', () => {
    const p = payload(1, (p) => { p[1] = 7; p[33] = 9; });
    const trimmed = Buffer.from(p).toString('hex').replace(/(00)+$/, '');
    expect(decodeIndexerEvent({ name: Buffer.from(name('x402mb/ToppedUp')).toString('hex'), payload: trimmed }))
      .toEqual({ type: 'ToppedUp', channelId: 7n, deposited: 9n });
  });
});
