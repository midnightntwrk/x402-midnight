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
 * M1.5 shielded-custody spike (channel-shielded-jubjub) in the simulator:
 * open -> claim -> claim -> startExit -> finalizeExit, the encrypted records
 * against ground truth, and the SPEC tampering cases. On-chain visibility and the
 * leak scan are bench/src/m2s-lifecycle.ts.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { payeeAuthOf } from '../src/channel.js';
import { ShieldedChannelSimulator } from '../src/shielded-simulator.js';
import {
  shieldedModule as SJ, shieldedWitnesses, encKeypair, canonicalNonce, randomField, stateCommitment, keyCommitment, refundCommitment,
  recordKeyOf, recordBase, decryptRecord, decodeAuditRecord, decodePartyRecord, keyDigest,
  type ChannelState, type CoinKey,
} from '../src/shielded.js';
import type { ShieldedSimPrivateState as ShieldedPrivateState } from '../src/shielded-simulator.js';

const COIN = '0'.repeat(64);
const COLOR = new Uint8Array(32).fill(0xc5);
const NOW = 1_800_000_000;
const WINDOW = 300n;
const DEPOSIT = 765_432n;
const V5 = new RT.CompactTypeVector(5, RT.CompactTypeField);
const secret = (n: number) => new Uint8Array(32).fill(n);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

const auditor = encKeypair();
const funderEnc = encKeypair();
const payeeEnc = encKeypair();
const voucherSk = RT.sampleJubjubSchnorrSk();
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };
const RSALT = 55_555n; // the funder-only refund salt (SR-15)
const REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xbb) };

class ShieldedSim extends ShieldedChannelSimulator {
  static async deploy() {
    const s = new ShieldedSim();
    const c = await s.contract.initialState(RT.createConstructorContext({ channels: {} }, COIN), COLOR, auditor.pk);
    s.state = c.currentContractState;
    return s;
  }
  override call(circuit: string, ps: ShieldedPrivateState, args: unknown[], time = NOW) { return super.call(circuit, ps, args, time); }
}

const sign = (addr: string, id: bigint, cum: bigint, head: bigint) =>
  RT.jubjubSchnorrSign(V5, SJ.pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(addr) }, id, cum, head), voucherSk);

describe('shielded custody spike (Jubjub)', () => {
  let sim: ShieldedSim;
  let id: bigint;
  let chSecret: bigint;
  let nonce0: Uint8Array;
  let funder: () => ShieldedPrivateState;
  let payee: (st: ChannelState, payoutKey?: CoinKey) => ShieldedPrivateState;

  beforeEach(async () => {
    sim = await ShieldedSim.deploy();
    chSecret = randomField();
    nonce0 = canonicalNonce();
    const st0: ChannelState = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
    funder = () => ({ funderSecret: secret(1), channels: { pending: { secret: chSecret, state: st0, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n } } });
    payee = (st, payoutKey = PAYOUT) => ({ payeeSecret: secret(2), channels: { [id.toString()]: { secret: chSecret, state: st, payoutKey, coinIndex: 7n } } });
    const out = await sim.call('open', funder(), [1n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk,
      { nonce: nonce0, color: COLOR, value: DEPOSIT }, WINDOW]);
    id = out.result;
  });

  it('open: deposit goes to a contract-owned output; the ledger holds commitments only', async () => {
    const ch = sim.channel(id);
    expect(ch.stateCommit).toBe(stateCommitment({ deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 }, chSecret, 0n));
    expect(ch.payoutCommit).toBe(keyCommitment(PAYOUT, chSecret, 1));
    expect(ch.refundCommit).toBe(refundCommitment(REFUND, RSALT));
    // SR-15: the channel secret (which the payee holds) does not open the refund commitment.
    expect(ch.refundCommit).not.toBe(keyCommitment(REFUND, chSecret, 2));
    // No plaintext amount, nonce or key anywhere in the serialized contract state.
    const blob = Buffer.from(sim.state.serialize ? sim.state.serialize() : JSON.stringify(sim.state, (_k, v) => (typeof v === 'bigint' ? v.toString(16) : v))).toString('hex');
    for (const needle of [hex(PAYOUT.bytes), hex(REFUND.bytes), hex(nonce0)]) expect(blob.includes(needle)).toBe(false);
  });

  it('open records decrypt to ground truth: auditor sees amounts and full keys, the parties see state and the channel secret', async () => {
    const a = decodeAuditRecord(sim.read(id, 0n, 0, auditor.sk));
    expect(a).toMatchObject({ action: 'open', amount: DEPOSIT, deposited: DEPOSIT, claimed: 0n, cumulative: 0n, receiptHead: 0n });
    expect([hex(a.payoutKey!), hex(a.refundKey!)]).toEqual([hex(PAYOUT.bytes), hex(REFUND.bytes)]);
    for (const [who, sk] of [[1, funderEnc.sk], [2, payeeEnc.sk]] as const) {
      const p = decodePartyRecord(sim.read(id, 0n, who, sk));
      expect(p).toMatchObject({ action: 'open', deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, channelSecret: chSecret });
      expect(hex(p.coinNonce)).toBe(hex(nonce0));
    }
    // A wrong key decrypts to garbage.
    expect(decodeAuditRecord(sim.read(id, 0n, 0, payeeEnc.sk)).amount).not.toBe(DEPOSIT);
  });

  it('claim -> claim -> startExit -> finalizeExit: payouts, change continuity, records and events', async () => {
    // The payee rebuilds its state from its own encrypted record only.
    const fromRecord = (seq: bigint): ChannelState => {
      const p = decodePartyRecord(sim.read(id, seq, 2, payeeEnc.sk));
      return { deposited: p.deposited, claimed: p.claimed, receiptHead: p.receiptHead, coinNonce: p.coinNonce };
    };
    const c1 = await sim.call('claim', payee(fromRecord(0n)), [id, 100_000n, 11n, sign(sim.address, id, 100_000n, 11n)]);
    expect(c1.outputs).toEqual([{ value: 100_000n, to: hex(PAYOUT.bytes), contract: false }, { value: DEPOSIT - 100_000n, to: sim.address, contract: true }]);
    expect(c1.events).toEqual(['x402mb/Claimed']);
    const s1 = fromRecord(1n);
    expect(sim.channel(id).stateCommit).toBe(stateCommitment(s1, chSecret, 1n));
    expect(s1).toMatchObject({ claimed: 100_000n, receiptHead: 11n });
    expect(decodeAuditRecord(sim.read(id, 1n, 0, auditor.sk))).toMatchObject({ action: 'claim', amount: 100_000n, claimed: 100_000n, cumulative: 100_000n, receiptHead: 11n, payoutKeyDigest: keyDigest(PAYOUT) });

    const c2 = await sim.call('claim', payee(s1), [id, 300_000n, 12n, sign(sim.address, id, 300_000n, 12n)]);
    expect(c2.outputs.map((o) => o.value)).toEqual([200_000n, DEPOSIT - 300_000n]);
    const s2 = fromRecord(2n);
    // The funder learns the new coin and state from ITS record, too.
    const f2 = decodePartyRecord(sim.read(id, 2n, 1, funderEnc.sk));
    expect(hex(f2.coinNonce)).toBe(hex(s2.coinNonce));

    const deadline = BigInt(NOW) + 600n + WINDOW;
    const fState = (st: ChannelState): ShieldedPrivateState => ({ funderSecret: secret(1), channels: { [id.toString()]: { secret: chSecret, state: st, refundKey: REFUND, refundSalt: RSALT, coinIndex: 9n } } });
    const x = await sim.call('startExit', fState(s2), [id, deadline]);
    expect(x.events).toEqual(['x402mb/ExitStarted']);
    expect(decodeAuditRecord(sim.read(id, 3n, 0, auditor.sk))).toMatchObject({ action: 'exitStarted', amount: 0n, claimed: 300_000n });
    await expect(sim.call('finalizeExit', fState(s2), [id], Number(deadline) - 1)).rejects.toThrow('exit deadline not reached');
    const fin = await sim.call('finalizeExit', fState(s2), [id], Number(deadline));
    expect(fin.outputs).toEqual([{ value: DEPOSIT - 300_000n, to: hex(REFUND.bytes), contract: false }]);
    expect(sim.channel(id).status).toBe(2);
    expect(decodeAuditRecord(sim.read(id, 4n, 0, auditor.sk))).toMatchObject({ action: 'closedByExit', amount: DEPOSIT - 300_000n, deposited: DEPOSIT, claimed: 300_000n, refundKeyDigest: keyDigest(REFUND) });
    // The auditor's records reconcile: sum of claim deltas = final claimed; refund = deposited - claimed.
    const audit = [0n, 1n, 2n, 3n, 4n].map((q) => decodeAuditRecord(sim.read(id, q, 0, auditor.sk)));
    const claims = audit.filter((r) => r.action === 'claim').reduce((acc, r) => acc + r.amount, 0n);
    expect(claims).toBe(300_000n);
    expect(audit[4].amount).toBe(DEPOSIT - claims);
  });

  // Party views rebuilt from their OWN records only.
  const view = (seq: bigint, who: 1 | 2, sk: bigint): ChannelState => {
    const p = decodePartyRecord(sim.read(id, seq, who, sk));
    return { deposited: p.deposited, claimed: p.claimed, receiptHead: p.receiptHead, coinNonce: p.coinNonce };
  };
  const funderAt = (st: ChannelState, refundKey: CoinKey | undefined = REFUND): ShieldedPrivateState =>
    ({ funderSecret: secret(1), channels: { [id.toString()]: { secret: chSecret, state: st, payoutKey: PAYOUT, refundKey, refundSalt: RSALT, coinIndex: 3n } } });

  describe('M2s: topUp, closeByPayee / RefundPending', () => {
    it('topUp merges the deposit into the channel coin; claims can then reach the new deposit', async () => {
      await sim.call('claim', payee(view(0n, 2, payeeEnc.sk)), [id, 100_000n, 1n, sign(sim.address, id, 100_000n, 1n)]);
      const t = await sim.call('topUp', funderAt(view(1n, 1, funderEnc.sk)), [id, { nonce: canonicalNonce(), color: COLOR, value: 50_000n }]);
      expect(t.events).toEqual(['x402mb/ToppedUp']);
      expect(t.outputs.filter((o) => o.contract).map((o) => o.value)).toContain(DEPOSIT + 50_000n - 100_000n);
      const s2 = view(2n, 2, payeeEnc.sk);
      expect(s2).toMatchObject({ deposited: DEPOSIT + 50_000n, claimed: 100_000n });
      expect(decodeAuditRecord(sim.read(id, 2n, 0, auditor.sk))).toMatchObject({ action: 'toppedUp', amount: 50_000n, deposited: DEPOSIT + 50_000n });
      const all = DEPOSIT + 50_000n;
      const c = await sim.call('claim', payee(s2), [id, all, 2n, sign(sim.address, id, all, 2n)]);
      expect(c.outputs).toEqual([{ value: all - 100_000n, to: hex(PAYOUT.bytes), contract: false }]);
      // Fully drained: no coin left to merge into.
      await expect(sim.call('topUp', funderAt(view(3n, 1, funderEnc.sk)), [id, { nonce: canonicalNonce(), color: COLOR, value: 1n }])).rejects.toThrow('channel drained');
    });
    it('closeByPayee pays the final delta, leaves the remainder RefundPending; the funder withdraws it with no deadline', async () => {
      const c = await sim.call('closeByPayee', payee(view(0n, 2, payeeEnc.sk)), [id, 200_000n, 5n, sign(sim.address, id, 200_000n, 5n)]);
      expect(c.events).toEqual(['x402mb/RefundPending']);
      expect(c.outputs).toEqual([{ value: 200_000n, to: hex(PAYOUT.bytes), contract: false }, { value: DEPOSIT - 200_000n, to: sim.address, contract: true }]);
      expect(sim.channel(id).status).toBe(3);
      expect(decodeAuditRecord(sim.read(id, 1n, 0, auditor.sk))).toMatchObject({ action: 'closedByPayee', amount: 200_000n, claimed: 200_000n, receiptHead: 5n });
      await expect(sim.call('claim', payee(view(1n, 2, payeeEnc.sk)), [id, 300_000n, 6n, sign(sim.address, id, 300_000n, 6n)])).rejects.toThrow('channel not open');
      const f = await sim.call('finalizeExit', funderAt(view(1n, 1, funderEnc.sk)), [id]);
      expect(f.outputs).toEqual([{ value: DEPOSIT - 200_000n, to: hex(REFUND.bytes), contract: false }]);
      expect(f.events).toEqual(['x402mb/ChannelClosed']);
      expect(sim.channel(id).status).toBe(2);
    });
    it('closeByPayee with cumulative == claimed pays nothing and checks no signature', async () => {
      const junk = sign(RT.sampleContractAddress(), id, 9n, 9n);
      const c = await sim.call('closeByPayee', payee(view(0n, 2, payeeEnc.sk)), [id, 0n, 0n, junk]);
      expect(c.outputs).toEqual([]);
      expect(sim.channel(id).status).toBe(3);
    });
  });

  describe('M2s decision 2: delegated (shared) shielded facilitator', () => {
    // The payee delegates ONE channel: the facilitator gets the opening (from the payee's
    // record for this channel) and the payee's payout coin public key. No payee secret,
    // no spending key.
    const delegate = (st: ChannelState, payoutKey: CoinKey = PAYOUT): ShieldedPrivateState =>
      ({ channels: { [id.toString()]: { secret: chSecret, state: st, payoutKey, coinIndex: 4n } } });
    it('a delegated facilitator settles and the payout goes to the payee key', async () => {
      const c = await sim.call('claim', delegate(view(0n, 2, payeeEnc.sk)), [id, 70_000n, 3n, sign(sim.address, id, 70_000n, 3n)]);
      expect(c.outputs[0]).toEqual({ value: 70_000n, to: hex(PAYOUT.bytes), contract: false });
    });
    it('a facilitator cannot redirect funds to its own key', async () => {
      await expect(sim.call('claim', delegate(view(0n, 2, payeeEnc.sk), { bytes: new Uint8Array(32).fill(0xfa) }), [id, 70_000n, 3n, sign(sim.address, id, 70_000n, 3n)]))
        .rejects.toThrow('bad payout key');
    });
    it('the payee can still settle itself after the facilitator stops', async () => {
      await sim.call('claim', delegate(view(0n, 2, payeeEnc.sk)), [id, 70_000n, 3n, sign(sim.address, id, 70_000n, 3n)]);
      const c = await sim.call('claim', payee(view(1n, 2, payeeEnc.sk)), [id, 90_000n, 4n, sign(sim.address, id, 90_000n, 4n)]);
      expect(c.outputs[0]).toEqual({ value: 20_000n, to: hex(PAYOUT.bytes), contract: false });
    });
  });

  describe('M2s decision 4: payee-built finalizeExit', () => {
    it('the payee holds the opening but not the refund key, so it cannot build finalizeExit', async () => {
      const c = await sim.call('closeByPayee', payee(view(0n, 2, payeeEnc.sk)), [id, 10n, 1n, sign(sim.address, id, 10n, 1n)]);
      expect(c.events).toEqual(['x402mb/RefundPending']);
      const st = view(1n, 2, payeeEnc.sk);
      // v0.4.0 reads the funder-only refund salt first (it also binds the records' ephemeral scalar), then the refund key.
      await expect(sim.call('finalizeExit', payee(st), [id])).rejects.toThrow('refundSalt is not available');
      await expect(sim.call('finalizeExit', { ...payee(st), channels: { [id.toString()]: { ...payee(st).channels[id.toString()], refundSalt: 1n } } } as any, [id])).rejects.toThrow('refundKey is not available');
      // Guessing a key fails the commitment; the payee cannot redirect the refund either.
      await expect(sim.call('finalizeExit', { ...payee(st), channels: { [id.toString()]: { secret: chSecret, state: st, refundKey: PAYOUT, coinIndex: 1n } } }, [id]))
        .rejects.toThrow('refundSalt is not available');
      // Even with the right refund key, a salt guessed without the funder's secret fails the commitment (SR-15).
      await expect(sim.call('finalizeExit', { ...payee(st), channels: { [id.toString()]: { secret: chSecret, state: st, refundKey: REFUND, refundSalt: chSecret, coinIndex: 1n } } }, [id]))
        .rejects.toThrow('bad refund key');
    });
  });

  describe('tampering (SPEC shielded test 4)', () => {
    it('a wrong state opening is rejected (payee claims it was owed more)', async () => {
      const lie = { deposited: DEPOSIT * 2n, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
      await expect(sim.call('claim', payee(lie), [id, 900_000n, 1n, sign(sim.address, id, 900_000n, 1n)])).rejects.toThrow('bad state opening');
    });
    it('a wrong channel secret is rejected', async () => {
      const ps = payee({ deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 });
      const bad = { ...ps, channels: { [id.toString()]: { ...ps.channels[id.toString()], secret: chSecret + 1n } } };
      await expect(sim.call('claim', bad, [id, 1n, 1n, sign(sim.address, id, 1n, 1n)])).rejects.toThrow('bad channel secret');
    });
    it('a payee cannot redirect the payout to another key', async () => {
      const st = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
      await expect(sim.call('claim', payee(st, { bytes: new Uint8Array(32).fill(0xee) }), [id, 1n, 1n, sign(sim.address, id, 1n, 1n)])).rejects.toThrow('bad payout key');
    });
    it('a payee cannot spend the channel coin beyond cumulative: amount is fixed by the voucher, capped at deposited', async () => {
      const st = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
      await expect(sim.call('claim', payee(st), [id, DEPOSIT + 1n, 1n, sign(sim.address, id, DEPOSIT + 1n, 1n)])).rejects.toThrow('cumulative above deposit');
      await expect(sim.call('claim', payee(st), [id, 500n, 1n, sign(sim.address, id, 400n, 1n)])).rejects.toThrow('bad voucher signature');
      const ok = await sim.call('claim', payee(st), [id, 500n, 1n, sign(sim.address, id, 500n, 1n)]);
      expect(ok.outputs[0]).toEqual({ value: 500n, to: hex(PAYOUT.bytes), contract: false });
    });
    it('no prover-chosen entropy can make a record decrypt to a wrong amount', async () => {
      const st = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
      for (const e of [1n, 2n, 123456789n]) {
        const s2 = await ShieldedSim.deploy();
        sim = s2;
        const o = await s2.call('open', { ...funder(), fixedEntropy: e }, [1n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk,
          { nonce: nonce0, color: COLOR, value: DEPOSIT }, WINDOW]);
        id = o.result;
        const c = await s2.call('claim', { ...payee(st), fixedEntropy: e }, [id, 4_242n, 1n, sign(s2.address, id, 4_242n, 1n)]);
        expect(c.outputs[0].value).toBe(4_242n);
        expect(decodeAuditRecord(s2.read(id, 1n, 0, auditor.sk)).amount).toBe(4_242n);
      }
    });
    it('claim is open to anyone holding the opening but pays only the committed payout key; payee-only and funder-only circuits stay gated', async () => {
      const st = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: nonce0 };
      const stranger = { channels: { [id.toString()]: { secret: chSecret, state: st, payoutKey: PAYOUT, coinIndex: 7n } } } as ShieldedPrivateState;
      const c = await sim.call('claim', stranger, [id, 1n, 1n, sign(sim.address, id, 1n, 1n)]);
      expect(c.outputs[0]).toEqual({ value: 1n, to: hex(PAYOUT.bytes), contract: false });
      const s1 = { ...st, claimed: 1n, receiptHead: 1n, coinNonce: decodePartyRecord(sim.read(id, 1n, 2, payeeEnc.sk)).coinNonce };
      await expect(sim.call('closeByPayee', { ...payee(s1), payeeSecret: secret(9) }, [id, 1n, 1n, sign(sim.address, id, 1n, 1n)])).rejects.toThrow('not the payee');
      await expect(sim.call('startExit', { ...funder(), funderSecret: secret(9) }, [id, BigInt(NOW) + 600n + WINDOW])).rejects.toThrow('not the funder');
      await expect(sim.call('topUp', { ...funder(), funderSecret: secret(9) }, [id, { nonce: canonicalNonce(), color: COLOR, value: 5n }])).rejects.toThrow('not the funder');
    });
  });
});
