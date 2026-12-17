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
 * M4 security suites in the simulator (SPEC "Security requirements").
 *
 *   SR-01  malicious witnesses: for every exported shielded circuit and every witness it reads, one
 *          value changed at a time. Witnesses return what the caller's private state holds, so a
 *          malicious witness implementation IS a private state with one value changed.
 *   SR-02  coin binding: another channel's coin, another color; (wrong mt_index: on chain, see bench)
 *   SR-03  value conservation across a full lifecycle; no step creates or loses value
 *   SR-04  ranges and wraparound at 0, 1, max-1, max and at or above the type bound / field modulus
 *   SR-05  commitment completeness: each field of the state opening, the salt secret, each key
 *
 * Every rejected call must also leave the ledger untouched (the simulator only commits a call
 * that ran to completion; the test checks the state commitment and seq anyway).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { payeeAuthOf, jubjubScheme, p256Scheme, contractModule } from '../src/channel.js';
import { ChannelSimulator } from '../src/simulator.js';
import { ShieldedChannelSimulator } from '../src/shielded-simulator.js';
import {
  shieldedModule as SJ, encKeypair, canonicalNonce, randomField, decodeAuditRecord, decodePartyRecord, decryptRecord, stateCommitment,
  ephemeralScalarOf, ephemeralScalarOfFunder, type ChannelState, type CoinKey,
} from '../src/shielded.js';
import type { ShieldedSimPrivateState as ShieldedPrivateState } from '../src/shielded-simulator.js';

const COIN = '0'.repeat(64);
const COLOR = new Uint8Array(32).fill(0xc5);
const NOW = 1_800_000_000;
const WINDOW = 300n;
const DEPOSIT = 765_432n;
const U128_MAX = (1n << 128n) - 1n;
const V5 = new RT.CompactTypeVector(5, RT.CompactTypeField);
const secret = (n: number) => new Uint8Array(32).fill(n);
const flip = (b: Uint8Array) => { const c = Uint8Array.from(b); c[0] ^= 0x01; return c; };

const auditor = encKeypair(), funderEnc = encKeypair(), payeeEnc = encKeypair();
const voucherSk = RT.sampleJubjubSchnorrSk();
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };
const REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xbb) };
/** The funder-only refund salt (SR-15). */
const RSALT = 77_777n;

class Sim extends ShieldedChannelSimulator {
  static async deploy() {
    const s = new Sim();
    const c = await s.contract.initialState(RT.createConstructorContext({ channels: {} }, COIN), COLOR, auditor.pk);
    s.state = c.currentContractState;
    return s;
  }
  override call(circuit: string, ps: ShieldedPrivateState, args: unknown[], time = NOW) { return super.call(circuit, ps, args, time); }
}
const sign = (addr: string, id: bigint, cum: bigint, head: bigint) =>
  RT.jubjubSchnorrSign(V5, SJ.pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(addr) }, id, cum, head), voucherSk);

/** One shielded channel with honest private states for funder and payee, rebuilt from the parties' records. */
async function shielded(deposit = DEPOSIT, nonce = 1n, sim?: Sim) {
  sim ??= await Sim.deploy();
  const chSecret = randomField();
  const st0: ChannelState = { deposited: deposit, claimed: 0n, receiptHead: 0n, coinNonce: canonicalNonce() };
  const open = await sim.call('open', { funderSecret: secret(1), channels: { pending: { secret: chSecret, state: st0, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n } } },
    [nonce, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk, { nonce: st0.coinNonce, color: COLOR, value: deposit }, WINDOW]);
  const id: bigint = open.result;
  const s = sim;
  /** The channel state as of the ledger's current seq, from the payee's own record (or the last one written). */
  const state = (): ChannelState => {
    for (let seq = BigInt(s.channel(id).seq); seq >= 0n; seq--) {
      try {
        const p = decodePartyRecord(s.read(id, seq, 2, payeeEnc.sk));
        if (p.channelSecret === chSecret) return { deposited: p.deposited, claimed: p.claimed, receiptHead: p.receiptHead, coinNonce: p.coinNonce };
      } catch { /* no party record at this seq (startExit, finalizeExit) */ }
    }
    throw new Error('no party record');
  };
  const entry = (over: Partial<{ secret: bigint; state: ChannelState; payoutKey: CoinKey; refundKey: CoinKey; refundSalt: bigint; coinIndex: bigint }> = {}) =>
    ({ secret: chSecret, state: state(), payoutKey: PAYOUT, refundKey: REFUND, coinIndex: 0n, ...over });
  // Only the funder holds the refund salt (SR-15).
  const funder = (over: Parameters<typeof entry>[0] = {}, extra: Partial<ShieldedPrivateState> = {}): ShieldedPrivateState =>
    ({ funderSecret: secret(1), channels: { [id.toString()]: entry({ refundSalt: RSALT, ...over }) }, ...extra });
  const payee = (over: Parameters<typeof entry>[0] = {}, extra: Partial<ShieldedPrivateState> = {}): ShieldedPrivateState =>
    ({ payeeSecret: secret(2), channels: { [id.toString()]: entry(over) }, ...extra });
  const snapshot = () => { const c = s.channel(id); return `${c.stateCommit}:${c.seq}:${c.status}`; };
  return { sim, id, chSecret, state, funder, payee, snapshot };
}
type W = Awaited<ReturnType<typeof shielded>>;

/** A rejected call must name the failing check and leave the channel untouched. */
async function rejects(w: W, p: Promise<unknown>, re: RegExp) {
  const before = w.snapshot();
  await expect(p).rejects.toThrow(re);
  expect(w.snapshot()).toBe(before);
}

describe('SR-01 / SR-05 malicious witnesses, shielded build (one value changed at a time)', () => {
  let w: W;
  beforeEach(async () => { w = await shielded(); });

  // Every circuit that opens the channel state, with an honest call to compare against.
  const circuits = {
    topUp: (w: W, ps: ShieldedPrivateState) => w.sim.call('topUp', ps, [w.id, { nonce: canonicalNonce(), color: COLOR, value: 1_000n }]),
    claim: (w: W, ps: ShieldedPrivateState) => { const cum = w.state().claimed + 100n; return w.sim.call('claim', ps, [w.id, cum, 77n, sign(w.sim.address, w.id, cum, 77n)]); },
    closeByPayee: (w: W, ps: ShieldedPrivateState) => { const cum = w.state().claimed + 100n; return w.sim.call('closeByPayee', ps, [w.id, cum, 77n, sign(w.sim.address, w.id, cum, 77n)]); },
    startExit: (w: W, ps: ShieldedPrivateState) => w.sim.call('startExit', ps, [w.id, BigInt(NOW) + 600n + WINDOW]),
  } as const;
  const honest = { topUp: (w: W) => w.funder(), claim: (w: W) => w.payee(), closeByPayee: (w: W) => w.payee(), startExit: (w: W) => w.funder() } as const;

  for (const [name, run] of Object.entries(circuits) as Array<[keyof typeof circuits, (w: W, ps: ShieldedPrivateState) => Promise<unknown>]>) {
    describe(name, () => {
      const base = (w: W) => honest[name](w);
      const withEntry = (w: W, over: object) => { const ps = base(w); const k = w.id.toString(); return { ...ps, channels: { [k]: { ...ps.channels[k], ...over } } }; };
      it('channelSecret: secret + 1 is rejected (bad channel secret)', async () => {
        await rejects(w, run(w, withEntry(w, { secret: w.chSecret + 1n })), /bad channel secret/);
      });
      for (const [field, change] of [
        ['deposited + 1', (st: ChannelState) => ({ ...st, deposited: st.deposited + 1n })],
        ['deposited - 1', (st: ChannelState) => ({ ...st, deposited: st.deposited - 1n })],
        ['claimed + 1', (st: ChannelState) => ({ ...st, claimed: st.claimed + 1n })],
        ['receiptHead + 1', (st: ChannelState) => ({ ...st, receiptHead: st.receiptHead + 1n })],
        ['coinNonce one bit flipped', (st: ChannelState) => ({ ...st, coinNonce: flip(st.coinNonce) })],
      ] as const) {
        it(`channelState.${field} is rejected (bad state opening)`, async () => {
          await rejects(w, run(w, withEntry(w, { state: change(w.state()) })), /bad state opening/);
        });
      }
      if (name === 'claim' || name === 'closeByPayee') {
        it('payoutKey: another key (one bit flipped) is rejected (bad payout key): no redirect', async () => {
          await rejects(w, run(w, withEntry(w, { payoutKey: { bytes: flip(PAYOUT.bytes) } })), /bad payout key/);
        });
      }
      if (name === 'topUp' || name === 'startExit') {
        it('funderSecret: another secret is rejected (not the funder)', async () => {
          await rejects(w, run(w, { ...base(w), funderSecret: flip(secret(1)) }), /not the funder/);
        });
      }
      if (name === 'closeByPayee') {
        it('payeeSecret: another secret is rejected (not the payee)', async () => {
          await rejects(w, run(w, { ...base(w), payeeSecret: flip(secret(2)) }), /not the payee/);
        });
      }
      it('ephemeralEntropy: any value keeps every record correct', async () => {
        await run(w, { ...base(w), fixedEntropy: 123456789n });
        const seq = BigInt(w.sim.channel(w.id).seq);
        expect(decodeAuditRecord(w.sim.read(w.id, seq, 0, auditor.sk)).deposited).toBe(w.state().deposited);
      });
      it('after an honest claim, channelState.claimed - 1 is rejected (bad state opening)', async () => {
        await w.sim.call('claim', w.payee(), [w.id, 50n, 5n, sign(w.sim.address, w.id, 50n, 5n)]);
        await rejects(w, run(w, withEntry(w, { state: { ...w.state(), claimed: w.state().claimed - 1n } })), /bad state opening/);
      });
      it('the honest call still succeeds after every rejected one', async () => {
        await expect(run(w, base(w))).resolves.toBeTruthy();
      });
    });
  }

  describe('finalizeExit (from RefundPending)', () => {
    beforeEach(async () => { const cum = 100n; await w.sim.call('closeByPayee', w.payee(), [w.id, cum, 77n, sign(w.sim.address, w.id, cum, 77n)]); });
    const run = (ps: ShieldedPrivateState) => w.sim.call('finalizeExit', ps, [w.id]);
    it('channelSecret + 1 is rejected', async () => { await rejects(w, run(w.funder({ secret: w.chSecret + 1n })), /bad channel secret/); });
    it('each state field changed is rejected', async () => {
      for (const st of [{ ...w.state(), deposited: w.state().deposited + 1n }, { ...w.state(), claimed: w.state().claimed - 1n }, { ...w.state(), coinNonce: flip(w.state().coinNonce) }, { ...w.state(), receiptHead: 1n }]) {
        await rejects(w, run(w.funder({ state: st })), /bad state opening/);
      }
    });
    it('refundKey: another key is rejected (bad refund key): the refund cannot be redirected', async () => {
      await rejects(w, run(w.funder({ refundKey: { bytes: flip(REFUND.bytes) } })), /bad refund key/);
      await rejects(w, run(w.payee({ refundKey: PAYOUT })), /refundSalt is not available/); // the payee has no refund salt (SR-15)
      await rejects(w, run(w.funder({ refundSalt: RSALT + 1n })), /bad refund key/);
      await rejects(w, run(w.payee({ refundKey: REFUND, refundSalt: w.chSecret })), /bad refund key/);
    });
    it('honest: the remainder goes to the committed refund key', async () => {
      const out = await run(w.funder());
      expect(out.outputs.filter((o) => !o.contract)).toEqual([{ value: DEPOSIT - 100n, to: Buffer.from(REFUND.bytes).toString('hex'), contract: false }]);
    });
  });

  describe('finalizeExit (from Exiting, after the deadline)', () => {
    const deadline = BigInt(NOW) + 600n + WINDOW;
    beforeEach(async () => {
      await w.sim.call('claim', w.payee(), [w.id, 100n, 7n, sign(w.sim.address, w.id, 100n, 7n)]);
      await w.sim.call('startExit', w.funder(), [w.id, deadline]);
    });
    const run = (ps: ShieldedPrivateState, t = Number(deadline) + 1) => w.sim.call('finalizeExit', ps, [w.id], t);
    it('before the deadline it is refused', async () => { await rejects(w, run(w.funder(), Number(deadline) - 1), /deadline|exit/i); });
    it('channelSecret + 1, each state field changed and another refund key are rejected', async () => {
      await rejects(w, run(w.funder({ secret: w.chSecret + 1n })), /bad channel secret/);
      for (const st of [{ ...w.state(), deposited: w.state().deposited + 1n }, { ...w.state(), claimed: w.state().claimed - 1n }, { ...w.state(), claimed: w.state().claimed + 1n }, { ...w.state(), coinNonce: flip(w.state().coinNonce) }, { ...w.state(), receiptHead: w.state().receiptHead + 1n }]) {
        await rejects(w, run(w.funder({ state: st })), /bad state opening/);
      }
      await rejects(w, run(w.funder({ refundKey: { bytes: flip(REFUND.bytes) } })), /bad refund key/);
    });
    it('honest: the remainder (deposited - claimed) goes to the committed refund key', async () => {
      const out = await run(w.funder());
      expect(out.outputs.filter((o) => !o.contract)).toEqual([{ value: DEPOSIT - 100n, to: Buffer.from(REFUND.bytes).toString('hex'), contract: false }]);
    });
  });

  // Review L-1, contract revision v0.4.0: r = transientHash(tag, checked secret, channelId, seq, entropy). The caller
  // supplies only the entropy, so it cannot make r 0, 1 or any value the public knows without publishing the secret.
  it('the caller\'s entropy cannot choose r: entropy 0 and 1 give neither the identity nor G, and the records decrypt only with the recipient key (review L-1)', async () => {
    for (const [i, entropy] of [0n, 1n].entries()) {
      const cum = 100n * BigInt(i + 1), seq = BigInt(i + 1);
      await w.sim.call('claim', w.payee({}, { fixedEntropy: entropy }), [w.id, cum, 9n, sign(w.sim.address, w.id, cum, 9n)]);
      const R = w.sim.ephemeral(w.id, seq);
      expect(R).not.toEqual({ x: 0n, y: 1n });
      expect(R).not.toEqual(RT.ecMulGenerator(1n));
      expect(decodeAuditRecord(w.sim.read(w.id, seq, 0, auditor.sk))).toMatchObject({ action: 'claim', claimed: cum });
      const anyone = decryptRecord(w.sim.record(w.id, seq, 0), R, 424242n);
      expect(anyone[2]).not.toBe(w.state().deposited);
      const publicKeyRead = decryptRecord(w.sim.record(w.id, seq, 0), w.sim.ledger().auditorKey, 1n);
      expect(publicKeyRead[2]).not.toBe(w.state().deposited);
    }
  });

  it('r is bound to the checked secret: claim uses the channel secret, topUp and startExit the funder secret, finalizeExit the refund salt (review L-1)', async () => {
    const e = 777n;
    await w.sim.call('topUp', w.funder({}, { fixedEntropy: e }), [w.id, { nonce: canonicalNonce(), color: COLOR, value: 5n }]);
    expect(w.sim.ephemeral(w.id, 1n)).toEqual(RT.ecMulGenerator(ephemeralScalarOfFunder(secret(1), w.id, 1n, e)));
    await w.sim.call('claim', w.payee({}, { fixedEntropy: e }), [w.id, 100n, 9n, sign(w.sim.address, w.id, 100n, 9n)]);
    expect(w.sim.ephemeral(w.id, 2n)).toEqual(RT.ecMulGenerator(ephemeralScalarOf(w.chSecret, w.id, 2n, e)));
    const deadline = BigInt(NOW) + 600n + WINDOW;
    await w.sim.call('startExit', w.funder({}, { fixedEntropy: e }), [w.id, deadline]);
    expect(w.sim.ephemeral(w.id, 3n)).toEqual(RT.ecMulGenerator(ephemeralScalarOfFunder(secret(1), w.id, 3n, e)));
    await w.sim.call('finalizeExit', w.funder({}, { fixedEntropy: e }), [w.id], Number(deadline) + 1);
    expect(w.sim.ephemeral(w.id, 4n)).toEqual(RT.ecMulGenerator(ephemeralScalarOf(RSALT, w.id, 4n, e)));
  });

  it('repeated entropy still gives a fresh r per call (seq is in the hash), so no two calls share a keystream (review L-1)', async () => {
    await w.sim.call('claim', w.payee({}, { fixedEntropy: 5n }), [w.id, 100n, 9n, sign(w.sim.address, w.id, 100n, 9n)]);
    await w.sim.call('claim', w.payee({}, { fixedEntropy: 5n }), [w.id, 200n, 10n, sign(w.sim.address, w.id, 200n, 10n)]);
    expect(w.sim.ephemeral(w.id, 1n)).not.toEqual(w.sim.ephemeral(w.id, 2n));
  });

  it('a stale pending entry next to real channels is never used (review L-5): open must be given a private state holding only its new entry', async () => {
    const pending = { secret: w.chSecret, state: { deposited: 10n, claimed: 0n, receiptHead: 0n, coinNonce: canonicalNonce() }, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n };
    const openArgs = (st: ChannelState) => [5n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk, { nonce: st.coinNonce, color: COLOR, value: 10n }, WINDOW];
    // Mixed with channel A's entry, pending is refused: A's secret cannot be reused for a new channel.
    await expect(w.sim.call('open', { funderSecret: secret(1), channels: { ...w.funder().channels, pending } }, openArgs(pending.state))).rejects.toThrow(/not available/);
    // Alone, it opens; and A's own entry is still served with a stale pending entry beside it.
    await expect(w.sim.call('open', { funderSecret: secret(1), channels: { pending } }, openArgs(pending.state))).resolves.toBeTruthy();
    await expect(w.sim.call('claim', { ...w.payee(), channels: { ...w.payee().channels, pending } }, [w.id, 10n, 1n, sign(w.sim.address, w.id, 10n, 1n)])).resolves.toBeTruthy();
  });

});

describe('SR-01 malicious witnesses, unshielded build (the only witnesses are the funder and payee secrets)', () => {
  const scheme = jubjubScheme(777n);
  let sim: ChannelSimulator, id: bigint;
  beforeEach(async () => {
    sim = await ChannelSimulator.deploy('jubjub', COLOR);
    id = (await sim.call('open', { funderSecret: secret(1) }, [1n, await scheme.voucherKey(), payeeAuthOf(secret(2)), { bytes: secret(0xaa) }, { bytes: secret(0xbb) }, 1_000n, WINDOW], NOW)).result;
  });
  const same = async (p: Promise<unknown>, re: RegExp) => { const before = JSON.stringify(sim.channel(id), (_k, v) => (typeof v === 'bigint' ? `${v}` : v)); await expect(p).rejects.toThrow(re); expect(JSON.stringify(sim.channel(id), (_k, v) => (typeof v === 'bigint' ? `${v}` : v))).toBe(before); };
  it('topUp and startExit: another funder secret is rejected (not the funder); a missing one cannot be supplied', async () => {
    await same(sim.call('topUp', { funderSecret: flip(secret(1)) }, [id, 5n], NOW), /not the funder/);
    await same(sim.call('startExit', { funderSecret: flip(secret(1)) }, [id, BigInt(NOW) + 600n + WINDOW], NOW), /not the funder/);
    await same(sim.call('topUp', {}, [id, 5n], NOW), /funderSecret is not available/);
  });
  it('closeByPayee: another payee secret is rejected (not the payee); claim and finalizeExit read no witness', async () => {
    await same(sim.call('closeByPayee', { payeeSecret: flip(secret(2)) }, [id, 0n, 0n, await scheme.sign(sim.address, id, 0n, 0n)], NOW), /not the payee/);
    await same(sim.call('closeByPayee', { funderSecret: secret(1) }, [id, 0n, 0n, await scheme.sign(sim.address, id, 0n, 0n)], NOW), /payeeSecret is not available/);
  });
  it('open: the funder secret is the funder\'s free choice; it fixes funderAuth and the channel id, which bind every later funder call', async () => {
    const other = await sim.call('open', { funderSecret: secret(9) }, [1n, await scheme.voucherKey(), payeeAuthOf(secret(2)), { bytes: secret(0xaa) }, { bytes: secret(0xbb) }, 1_000n, WINDOW], NOW);
    expect(other.result).not.toBe(id);
    await expect(sim.call('topUp', { funderSecret: secret(1) }, [other.result, 5n], NOW)).rejects.toThrow(/not the funder/);
  });
});

describe('SR-02 coin binding, shielded build', () => {
  it('claim, topUp, closeByPayee and finalizeExit refuse another channel\'s coin (its state and secret)', async () => {
    const a = await shielded(DEPOSIT, 1n);
    const b = await shielded(500_000n, 2n, a.sim);
    const bState = b.state();
    const cum = 100n;
    // B's opening against A's commitments.
    await rejects(a, a.sim.call('claim', a.payee({ state: bState }), [a.id, cum, 1n, sign(a.sim.address, a.id, cum, 1n)]), /bad state opening/);
    await rejects(a, a.sim.call('claim', a.payee({ secret: b.chSecret, state: bState }), [a.id, cum, 1n, sign(a.sim.address, a.id, cum, 1n)]), /bad channel secret/);
    await rejects(a, a.sim.call('topUp', a.funder({ state: bState }), [a.id, { nonce: canonicalNonce(), color: COLOR, value: 5n }]), /bad state opening/);
    await rejects(a, a.sim.call('closeByPayee', a.payee({ state: bState }), [a.id, cum, 1n, sign(a.sim.address, a.id, cum, 1n)]), /bad state opening/);
    await a.sim.call('closeByPayee', a.payee(), [a.id, cum, 1n, sign(a.sim.address, a.id, cum, 1n)]);
    await rejects(a, a.sim.call('finalizeExit', a.funder({ state: bState }), [a.id]), /bad state opening/);
  });
  it('a coin of another color is refused at open and topUp; the held coin\'s color is the sealed tokenColor, not a witness', async () => {
    const a = await shielded();
    const other = new Uint8Array(32).fill(0x0d);
    await rejects(a, a.sim.call('topUp', a.funder(), [a.id, { nonce: canonicalNonce(), color: other, value: 5n }]), /wrong token/);
    const st0: ChannelState = { deposited: 10n, claimed: 0n, receiptHead: 0n, coinNonce: canonicalNonce() };
    await expect(a.sim.call('open', { funderSecret: secret(1), channels: { pending: { secret: randomField(), state: st0, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n } } },
      [9n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk, { nonce: st0.coinNonce, color: other, value: 10n }, WINDOW])).rejects.toThrow(/wrong token/);
  });
});

describe('SR-01 open: the deposit coin nonce (review finding H-1)', () => {
  it('a non-canonical nonce is refused at open: the party records carry it as a field, so the payee could never open the state', async () => {
    const sim = await Sim.deploy();
    const nonce = new Uint8Array(32).fill(0xee);
    // The round trip that the party record relies on loses this nonce.
    expect(Buffer.from(RT.upgradeFromTransient(RT.degradeToTransient(nonce))).equals(Buffer.from(nonce))).toBe(false);
    const st0: ChannelState = { deposited: 1_000n, claimed: 0n, receiptHead: 0n, coinNonce: nonce };
    await expect(sim.call('open', { funderSecret: secret(1), channels: { pending: { secret: randomField(), state: st0, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n } } },
      [1n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), funderEnc.pk, payeeEnc.pk, { nonce, color: COLOR, value: 1_000n }, WINDOW])).rejects.toThrow(/non-canonical coin nonce/);
  });
  it('a canonical nonce opens, and the payee rebuilds the exact state commitment from its record', async () => {
    const w = await shielded();
    const c = w.sim.channel(w.id);
    expect(stateCommitment(w.state(), w.chSecret, 0n)).toBe(c.stateCommit);
  });
});

describe('SR-12 exit-time settlement, shielded build (review M-1)', () => {
  let w: W;
  const deadline = BigInt(NOW) + 600n + WINDOW;
  beforeEach(async () => {
    w = await shielded();
    await w.sim.call('claim', w.payee(), [w.id, 100n, 1n, sign(w.sim.address, w.id, 100n, 1n)]);
    await w.sim.call('startExit', w.funder(), [w.id, deadline]);
  });
  // A claim-only delegate holds the opening (via that channel's record key) but not the payee secret;
  // a close-grant delegate also holds that channel's payee secret.
  const claimOnly = () => ({ channels: w.payee().channels });
  const closeGrant = () => ({ payeeSecret: secret(2), channels: w.payee().channels });
  const claimTx = (ps: ShieldedPrivateState, cum: bigint) => w.sim.call('claim', ps, [w.id, cum, 9n, sign(w.sim.address, w.id, cum, 9n)]);
  const closeTx = (ps: ShieldedPrivateState, cum: bigint, t = NOW) => w.sim.call('closeByPayee', ps, [w.id, cum, 9n, sign(w.sim.address, w.id, cum, 9n)], t);
  it('claim is refused while Exiting, for the payee, a claim-only delegate, a close-grant delegate and the funder; nothing changes', async () => {
    for (const ps of [w.payee(), claimOnly(), closeGrant(), w.funder()]) await rejects(w, claimTx(ps, 200n), /channel not open/);
  });
  it('the funder cannot settle during an exit: closeByPayee needs that channel\'s payee secret', async () => {
    await rejects(w, closeTx(w.funder(), 200n), /payeeSecret is not available/);
    await rejects(w, closeTx({ ...w.funder(), payeeSecret: secret(1) }, 200n), /not the payee/);
  });
  it('the payee settles during an exit with closeByPayee, even past the deadline (until finalizeExit): payout to the committed key, RefundPending', async () => {
    const out = await closeTx(w.payee(), 300n, Number(deadline) + 60);
    expect(out.outputs.filter((o) => !o.contract)).toEqual([{ value: 200n, to: Buffer.from(PAYOUT.bytes).toString('hex'), contract: false }]);
    expect(w.sim.channel(w.id).status).toBe(3);
  });
  it('a close-grant delegate settles during an exit; a claim-only delegate cannot', async () => {
    await rejects(w, closeTx(claimOnly(), 300n), /payeeSecret is not available/);
    await closeTx(closeGrant(), 300n);
    expect(w.sim.channel(w.id).status).toBe(3);
  });
  it('a claim-only delegate can claim before an exit', async () => {
    const v = await shielded(DEPOSIT, 2n, w.sim);
    await v.sim.call('claim', { channels: v.payee().channels }, [v.id, 50n, 1n, sign(v.sim.address, v.id, 50n, 1n)]);
    expect(v.state().claimed).toBe(50n);
  });
  it('M-1 griefing fails: the funder cannot land claimed + 1 during the exit; the payee\'s settlement lands', async () => {
    await rejects(w, claimTx(w.funder(), 101n), /channel not open/);
    await closeTx(w.payee(), 400n);
    expect(w.state().claimed).toBe(400n);
  });
  it('closeByPayee is refused after finalizeExit', async () => {
    await w.sim.call('finalizeExit', w.funder(), [w.id], Number(deadline));
    await expect(closeTx(w.payee(), 300n, Number(deadline) + 1)).rejects.toThrow(/channel closed/);
  });
});

describe('SR-13 point validity (review S-1): auditorKey at deploy, funderEnc and payeeEnc at open', () => {
  // Jubjub (twisted Edwards, cofactor 8): identity (0, 1); order 2 (0, -1); order 4 (sqrt(-1), 0).
  const P = RT.MAX_FIELD + 1n;
  const pow = (b: bigint, e: bigint) => { let r = 1n; b %= P; while (e > 0n) { if (e & 1n) r = r * b % P; b = b * b % P; e >>= 1n; } return r; };
  const bad = { identity: { x: 0n, y: 1n }, 'order 2': { x: 0n, y: P - 1n }, 'order 4': { x: pow(7n, (P - 1n) / 4n), y: 0n } } as const;
  // The identity fails the explicit check; a small-order point makes the Jubjub arithmetic of the
  // 8P check trap (the runtime holds only prime-order points), so it never gets that far either.
  const refusal = (name: string, who: string) => (name === 'identity' ? new RegExp(`${who} is the identity`) : /unreachable|small order/);
  for (const [name, pt] of Object.entries(bad)) {
    it(`auditorKey = ${name} is refused at deploy`, async () => {
      await expect(ShieldedChannelSimulator.deploy(COLOR, pt)).rejects.toThrow(refusal(name, 'auditor key'));
    });
    for (const which of ['funder', 'payee'] as const) {
      it(`${which}Enc = ${name} is refused at open, and nothing is written`, async () => {
        const sim = await Sim.deploy();
        const st0: ChannelState = { deposited: 10n, claimed: 0n, receiptHead: 0n, coinNonce: canonicalNonce() };
        const keys = which === 'funder' ? [pt, payeeEnc.pk] : [funderEnc.pk, pt];
        const before = sim.state;
        await expect(sim.call('open', { funderSecret: secret(1), channels: { pending: { secret: randomField(), state: st0, payoutKey: PAYOUT, refundKey: REFUND, refundSalt: RSALT, coinIndex: 0n } } },
          [1n, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(secret(2)), ...keys, { nonce: st0.coinNonce, color: COLOR, value: 10n }, WINDOW])).rejects.toThrow(refusal(name, `${which} record key`));
        expect(sim.state).toBe(before); // the simulator commits only a call that ran to completion
      });
    }
  }
  it('valid prime-order keys still open (positive control)', async () => {
    const w = await shielded();
    expect(w.sim.channel(w.id).seq).toBe(0n);
  });
});

describe('SR-14 domain separation (review S-3)', () => {
  it('record base, record slots and the keystream are tagged: the TypeScript mirrors match the ledger and the untagged forms do not', async () => {
    const w = await shielded();
    const V2 = new RT.CompactTypeVector(2, RT.CompactTypeField);
    // The payee record decrypts at the tagged slot with the tagged keystream (decryptRecord), and only there.
    expect(decodePartyRecord(w.sim.read(w.id, 0n, 2, payeeEnc.sk)).channelSecret).toBe(w.chSecret);
    const untaggedBase = RT.transientHash(V2, [w.id, 0n]);
    expect(w.sim.ledger().records.member(RT.transientHash(V2, [untaggedBase, 2n]))).toBe(false);
  });
  it('the channel id and the voucher contract tag are tagged; the voucher message is still identical across the Jubjub builds', async () => {
    const w = await shielded();
    // transientHash<ContractAddress>: a one-field struct hashes as its Bytes<32> field (the pre-SR-14 contract tag).
    const untagged = RT.transientHash(new RT.CompactTypeBytes(32), RT.encodeContractAddress(w.sim.address));
    const msg = SJ.pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(w.sim.address) }, w.id, 5n, 6n);
    expect(msg[1]).not.toBe(untagged);
    expect(contractModule('jubjub').pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(w.sim.address) }, w.id, 5n, 6n)).toEqual(msg);
  });
  it('the tags are the neutral x402:midnight:batch:* strings (v0.2): the voucher message starts with the voucher tag in both Jubjub builds', async () => {
    const w = await shielded();
    const B32 = new RT.CompactTypeBytes(32);
    const tag = (s: string) => { const b = new Uint8Array(32); b.set(new TextEncoder().encode(s)); return RT.transientHash(B32, b); };
    const addr = { bytes: RT.encodeContractAddress(w.sim.address) };
    for (const msg of [SJ.pureCircuits.voucherDigest(addr, w.id, 5n, 6n), contractModule('jubjub').pureCircuits.voucherDigest(addr, w.id, 5n, 6n)]) {
      expect(msg[0]).toBe(tag('x402:midnight:batch:voucher'));
      expect(msg[0]).not.toBe(tag('mn-x402:voucher:v1'));
    }
  });
});

/**
 * enforced-audit C2 (R1: no state change without the record). A structural check over the contract source, shown to
 * catch an omission on a mutated copy, and a runtime check: every state-changing circuit leaves an auditor record at
 * the channel's new sequence number that decrypts with the auditor key to that circuit's action.
 */
const STATE_CHANGING = ['open', 'topUp', 'claim', 'closeByPayee', 'startExit', 'finalizeExit'] as const;
/** Exported impure circuits of a Compact source and how many times each calls writeAudit. */
function writeAuditCalls(src: string): Record<string, number> {
  const out: Record<string, number> = {};
  const re = /^export circuit (\w+)\s*\(/gm;
  const starts = [...src.matchAll(re)].map((m) => ({ name: m[1], at: m.index! }));
  starts.forEach((c, i) => {
    const body = src.slice(c.at, i + 1 < starts.length ? starts[i + 1].at : src.length);
    out[c.name] = (body.match(/\bwriteAudit\(/g) ?? []).length;
  });
  return out;
}
describe('enforced-audit C2: no state change without the auditor record', () => {
  const src = readFileSync(new URL('../src/shielded/channel-shielded-jubjub.compact', import.meta.url), 'utf8');
  it('every exported state-changing circuit calls writeAudit exactly once (source check)', () => {
    const calls = writeAuditCalls(src);
    expect(Object.keys(calls).sort()).toEqual([...STATE_CHANGING].sort());
    for (const c of STATE_CHANGING) expect(calls[c], c).toBe(1);
  });
  it('the source check catches a circuit that forgets writeAudit (mutated copy)', () => {
    const at = src.indexOf('export circuit claim(');
    const next = src.indexOf('export circuit', at + 1);
    const mutated = src.slice(0, at) + src.slice(at, next).replace(/^\s*writeAudit\(.*$/m, '') + src.slice(next);
    expect(writeAuditCalls(mutated).claim).toBe(0);
  });
  it('every state-changing circuit writes an auditor record at the new seq that decrypts to its action (runtime)', async () => {
    const w = await shielded();
    const record = (action: string) => {
      const seq = BigInt(w.sim.channel(w.id).seq);
      const r = decodeAuditRecord(w.sim.read(w.id, seq, 0, auditor.sk));
      expect(r.action, `${action} at seq ${seq}`).toBe(action);
      return seq;
    };
    const seqs = [record('open')];
    await w.sim.call('topUp', w.funder(), [w.id, { nonce: canonicalNonce(), color: COLOR, value: 1_000n }]);
    seqs.push(record('toppedUp'));
    await w.sim.call('claim', w.payee(), [w.id, 100n, 7n, sign(w.sim.address, w.id, 100n, 7n)]);
    seqs.push(record('claim'));
    await w.sim.call('startExit', w.funder(), [w.id, BigInt(NOW) + 600n + WINDOW]);
    seqs.push(record('exitStarted'));
    await w.sim.call('closeByPayee', w.payee(), [w.id, 200n, 8n, sign(w.sim.address, w.id, 200n, 8n)]);
    seqs.push(record('closedByPayee'));
    await w.sim.call('finalizeExit', w.funder(), [w.id]);
    seqs.push(record('closedByExit'));
    expect(seqs).toEqual([0n, 1n, 2n, 3n, 4n, 5n]);
  });
});

describe('SR-03 value conservation, shielded build', () => {
  it('open -> topUp -> claim -> claim -> closeByPayee -> finalizeExit: every unit deposited leaves exactly once, to the committed keys', async () => {
    const w = await shielded();
    const hexK = (k: CoinKey) => Buffer.from(k.bytes).toString('hex');
    let held = DEPOSIT, toPayee = 0n, toFunder = 0n;
    const step = (out: { outputs: Array<{ value: bigint; to: string; contract: boolean }> }, receivedIn = 0n) => {
      const kept = out.outputs.filter((o) => o.contract).map((o) => o.value);
      const paid = out.outputs.filter((o) => !o.contract);
      for (const p of paid) { if (p.to === hexK(PAYOUT)) toPayee += p.value; else if (p.to === hexK(REFUND)) toFunder += p.value; else throw new Error(`value to an uncommitted key ${p.to}`); }
      const paidOut = paid.reduce((x, o) => x + o.value, 0n);
      // Conservation per call: held (+ the coin received) = paid + the one coin the contract keeps under the new
      // commitment (a top-up's deposit coin is merged into it in the same call, so the kept coin is the merged one).
      const next = held + receivedIn - paidOut;
      if (next > 0n) expect(kept.at(-1)).toBe(next);
      held = next;
      expect(w.state().deposited - w.state().claimed).toBe(held);
    };
    step(await w.sim.call('topUp', w.funder(), [w.id, { nonce: canonicalNonce(), color: COLOR, value: 50_000n }]), 50_000n);
    for (const cum of [100_000n, 300_000n]) step(await w.sim.call('claim', w.payee(), [w.id, cum, cum, sign(w.sim.address, w.id, cum, cum)]));
    step(await w.sim.call('closeByPayee', w.payee(), [w.id, 400_000n, 1n, sign(w.sim.address, w.id, 400_000n, 1n)]));
    const fin = await w.sim.call('finalizeExit', w.funder(), [w.id]);
    for (const p of fin.outputs.filter((o) => !o.contract)) { expect(p.to).toBe(hexK(REFUND)); toFunder += p.value; }
    expect(toPayee).toBe(400_000n);
    expect(toFunder).toBe(DEPOSIT + 50_000n - 400_000n);
    expect(toPayee + toFunder).toBe(DEPOSIT + 50_000n);
  });
  it('a lowered claimed (to pay out more than the voucher delta) cannot be supplied: the opening is bound', async () => {
    const w = await shielded();
    await w.sim.call('claim', w.payee(), [w.id, 200_000n, 1n, sign(w.sim.address, w.id, 200_000n, 1n)]);
    await rejects(w, w.sim.call('claim', w.payee({ state: { ...w.state(), claimed: 0n } }), [w.id, 300_000n, 2n, sign(w.sim.address, w.id, 300_000n, 2n)]), /bad state opening/);
  });
});

describe('SR-04 ranges and wraparound', () => {
  describe('shielded build', () => {
    it('claim cumulative at 0, claimed, deposited + 1 refused; 1 and deposited (max) accepted', async () => {
      const w = await shielded();
      const claim = (cum: bigint, ps = w.payee()) => w.sim.call('claim', ps, [w.id, cum, 3n, sign(w.sim.address, w.id, cum, 3n)]);
      await rejects(w, claim(0n), /cumulative not above claimed/);
      await rejects(w, claim(DEPOSIT + 1n), /cumulative above deposit/);
      await claim(1n);
      await rejects(w, claim(1n), /cumulative not above claimed/);
      await claim(DEPOSIT - 1n);
      await claim(DEPOSIT);
      expect(w.state()).toMatchObject({ claimed: DEPOSIT });
    });
    it('a shielded coin holds at most 2^128 - 1 (Uint<128>): a deposit at it is accepted; a top-up past it is refused (no wraparound)', async () => {
      // Compact runtime 0.22.0 (toolchain 0.37.0) no longer refuses coins above 2^64 - 1: ShieldedCoinInfo.value
      // and ledger 9's coins are 128-bit, and the runtime's old 64-bit check was a defect (0.37.0 release notes).
      // The bound is now the type's: deposited is a Uint<128>, and topUp's cast refuses a sum past it.
      const COIN_MAX = (1n << 128n) - 1n;
      const sim = await Sim.deploy();
      await expect(shielded(COIN_MAX + 1n, 9n, sim)).rejects.toThrow(/value: Uint<0\.\.340282366920938463463374607431768211456>/);
      const above64 = await shielded(1n << 64n, 8n, sim);
      expect(above64.state().deposited).toBe(1n << 64n);
      const w = await shielded(COIN_MAX, 1n, sim);
      const before = w.snapshot();
      await expect(w.sim.call('topUp', w.funder(), [w.id, { nonce: canonicalNonce(), color: COLOR, value: 1n }])).rejects.toThrow(/cast from Field or Uint value to smaller Uint value failed/);
      expect(w.snapshot()).toBe(before);
      expect(w.state().deposited).toBe(COIN_MAX);
      const near = await shielded(COIN_MAX - 1n, 2n, sim);
      await near.sim.call('topUp', near.funder(), [near.id, { nonce: canonicalNonce(), color: COLOR, value: 1n }]);
      expect(near.state().deposited).toBe(COIN_MAX);
    });
    it('cumulative at 2^128 and Field inputs at or above the field modulus are refused by the runtime type checks', async () => {
      const w = await shielded();
      await expect(w.sim.call('claim', w.payee(), [w.id, 1n << 128n, 3n, sign(w.sim.address, w.id, 5n, 3n)])).rejects.toThrow();
      await expect(w.sim.call('claim', w.payee(), [w.id, 5n, RT.FIELD_MODULUS, sign(w.sim.address, w.id, 5n, 3n)])).rejects.toThrow();
      await expect(w.sim.call('claim', w.payee(), [w.id + RT.FIELD_MODULUS, 5n, 3n, sign(w.sim.address, w.id, 5n, 3n)])).rejects.toThrow();
      await expect(w.sim.call('startExit', w.funder(), [w.id, 1n << 64n])).rejects.toThrow();
    });
  });

  describe('unshielded build (Jubjub)', () => {
    const scheme = jubjubScheme(424242n);
    const make = async (amount: bigint) => {
      const sim = await ChannelSimulator.deploy('jubjub', COLOR);
      const f = { funderSecret: secret(1) };
      const out = await sim.call('open', f, [1n, await scheme.voucherKey(), payeeAuthOf(secret(2)), { bytes: secret(0xaa) }, { bytes: secret(0xbb) }, amount, WINDOW], NOW);
      return { sim, id: out.result as bigint, f };
    };
    const claim = async (s: Awaited<ReturnType<typeof make>>, cum: bigint) => s.sim.call('claim', {}, [s.id, cum, 3n, await scheme.sign(s.sim.address, s.id, cum, 3n)], NOW);
    it('claim at 0 and deposited + 1 refused; 1, max - 1 and max accepted; claimed never decreases', async () => {
      const s = await make(1_000n);
      await expect(claim(s, 0n)).rejects.toThrow(/cumulative not above claimed/);
      await expect(claim(s, 1_001n)).rejects.toThrow(/cumulative above deposit/);
      await claim(s, 1n); await claim(s, 999n); await claim(s, 1_000n);
      await expect(claim(s, 999n)).rejects.toThrow(/cumulative not above claimed/);
      expect(s.sim.channel(s.id).claimed).toBe(1_000n);
    });
    it('a deposit at the Uint<128> maximum is accepted; a top-up past it is refused (no wraparound)', async () => {
      const s = await make(U128_MAX);
      await expect(s.sim.call('topUp', s.f, [s.id, 1n], NOW)).rejects.toThrow();
      expect(s.sim.channel(s.id).deposited).toBe(U128_MAX);
      const n = await make(U128_MAX - 1n);
      await n.sim.call('topUp', n.f, [n.id, 1n], NOW);
      expect(n.sim.channel(n.id).deposited).toBe(U128_MAX);
    });
    it('Uint<128> at 2^128 and Field at the modulus are refused by the runtime type checks; zero deposit and zero top-up refused', async () => {
      const s = await make(1_000n);
      await expect(claim(s, 1n << 128n)).rejects.toThrow();
      await expect(s.sim.call('claim', {}, [s.id + RT.FIELD_MODULUS, 5n, 3n, await scheme.sign(s.sim.address, s.id, 5n, 3n)], NOW)).rejects.toThrow();
      await expect(s.sim.call('topUp', s.f, [s.id, 0n], NOW)).rejects.toThrow(/zero top-up/);
      await expect(make(0n)).rejects.toThrow(/zero deposit/);
    });
  });
});

/**
 * Amount width (docs/audit/amount-width.md). Coins and transfers are 128-bit, but unshielded closeByPayee sends the
 * payout and the refund in one call and the standard library adds the second to the call's per-token output total
 * with the Impact VM's 64-bit `add` (checked u64). The shielded build moves every amount as a coin value.
 */
describe('SR-04b amount width: 2^64 - 1, 2^64 and 2^128 - 1', () => {
  const U64 = 1n << 64n;
  describe.each([['jubjub', jubjubScheme(515151n)], ['p256', p256Scheme()]] as const)('unshielded %s build', (build, scheme) => {
    const make = async (amount: bigint) => {
      const sim = await ChannelSimulator.deploy(build, COLOR);
      const f = { funderSecret: secret(1) };
      const out = await sim.call('open', f, [1n, await scheme.voucherKey(), payeeAuthOf(secret(2)), { bytes: secret(0xaa) }, { bytes: secret(0xbb) }, amount, WINDOW], NOW);
      return { sim, id: out.result as bigint, f };
    };
    const voucher = async (s: Awaited<ReturnType<typeof make>>, cum: bigint) => [s.id, cum, 3n, await scheme.sign(s.sim.address, s.id, cum, 3n)];
    const paid = (out: { payouts: Array<{ to: string; amount: bigint }> }, b: number) => out.payouts.find((p) => p.to === Buffer.from(secret(b)).toString('hex'))?.amount ?? 0n;

    it.each([U64 - 1n, U64, U128_MAX])('deposit %s: one claim of the whole deposit pays it exactly; an exit refunds it exactly', async (D) => {
      const a = await make(D);
      const c = await a.sim.call('claim', {}, await voucher(a, D), NOW);
      expect(paid(c, 0xaa)).toBe(D);
      expect(a.sim.channel(a.id)).toMatchObject({ deposited: D, claimed: D });
      const b = await make(D);
      const deadline = BigInt(NOW) + 600n + WINDOW;
      await b.sim.call('startExit', b.f, [b.id, deadline], NOW);
      const e = await b.sim.call('finalizeExit', {}, [b.id], Number(deadline) + 1);
      expect(paid(e, 0xbb)).toBe(D);
    });
    it.each([U64 - 1n, U64, U128_MAX])('deposit %s: closeByPayee pays only the payee (one send); finalizeExit pays the remainder (one send)', async (D) => {
      const s = await make(D);
      const c = await s.sim.call('closeByPayee', { payeeSecret: secret(2) }, await voucher(s, 5n), NOW);
      expect([paid(c, 0xaa), paid(c, 0xbb)]).toEqual([5n, 0n]);
      const f = await s.sim.call('finalizeExit', {}, [s.id], NOW);
      expect([paid(f, 0xaa), paid(f, 0xbb)]).toEqual([0n, D - 5n]);
    });
  });

  describe('shielded build', () => {
    it.each([U64 - 1n, U64, U128_MAX])('deposit %s: claim, close and withdraw move exact coin values, and the audit record holds them', async (D) => {
      const w = await shielded(D);
      const P = D / 3n;
      const c = await w.sim.call('claim', w.payee(), [w.id, P, 7n, sign(w.sim.address, w.id, P, 7n)]);
      expect(c.outputs.filter((o) => !o.contract).map((o) => o.value)).toEqual([P]);
      const audit = decodeAuditRecord(w.sim.read(w.id, BigInt(w.sim.channel(w.id).seq), 0, auditor.sk));
      expect(audit).toMatchObject({ action: 'claim', amount: P, deposited: D, claimed: P, cumulative: P });
      const k = await w.sim.call('closeByPayee', w.payee(), [w.id, 2n * P, 8n, sign(w.sim.address, w.id, 2n * P, 8n)]);
      expect(k.outputs.filter((o) => !o.contract).map((o) => o.value)).toEqual([P]);
      const f = await w.sim.call('finalizeExit', w.funder(), [w.id]);
      expect(f.outputs.filter((o) => !o.contract)).toEqual([{ value: D - 2n * P, to: Buffer.from(REFUND.bytes).toString('hex'), contract: false }]);
    });
    it.each([U64 - 1n, U64, U128_MAX])('deposit %s: an exit with nothing claimed refunds the whole coin', async (D) => {
      const w = await shielded(D);
      const deadline = BigInt(NOW) + 600n + WINDOW;
      await w.sim.call('startExit', w.funder(), [w.id, deadline]);
      const f = await w.sim.call('finalizeExit', w.funder(), [w.id], Number(deadline) + 1);
      expect(f.outputs.filter((o) => !o.contract).map((o) => o.value)).toEqual([D]);
    });
  });
});

/**
 * SR-04c: the funder exploit of the 64-bit limit of unshielded closeByPayee, and its fix (contract revision v0.4.0,
 * option A; docs/audit/unshielded-close-split.md). Before the fix, closeByPayee sent the payout and the refund in one
 * call, and the standard library added the second to the call's output total with the Impact VM's 64-bit add: a funder
 * could top up to deposited - claimed >= 2^64, start an exit, and keep everything the payee had served. Now the close
 * pays only the payee and leaves the remainder RefundPending; finalizeExit pays it, from any caller, with no deadline.
 */
describe('SR-04c funder exploit of the unshielded close limit, fixed by option A', () => {
  // ChannelStatus { Open, Exiting, Closed, RefundPending } = 0, 1, 2, 3
  const U64 = 1n << 64n;
  const I128_MAX = (1n << 127n) - 1n;
  const D0 = 1_000n;
  describe.each([['jubjub', jubjubScheme(616161n)], ['p256', p256Scheme()]] as const)('unshielded %s build', (build, scheme) => {
    const payeePs = { payeeSecret: secret(2) };
    const hexOf = (b: number) => Buffer.from(secret(b)).toString('hex');
    const paid = (out: { payouts: Array<{ to: string; amount: bigint }> }, b: number) => out.payouts.filter((p) => p.to === hexOf(b)).reduce((a, p) => a + p.amount, 0n);
    /** A channel of `amount` where the payee has served 100 and then 300 (signed vouchers, nothing claimed). */
    const served = async (amount = D0) => {
      const sim = await ChannelSimulator.deploy(build, COLOR);
      const f = { funderSecret: secret(1) };
      const out = await sim.call('open', f, [1n, await scheme.voucherKey(), payeeAuthOf(secret(2)), { bytes: secret(0xaa) }, { bytes: secret(0xbb) }, amount, WINDOW], NOW);
      const id = out.result as bigint;
      const v = async (cum: bigint, head: bigint) => [id, cum, head, await scheme.sign(sim.address, id, cum, head)];
      return { sim, f, id, v, v100: await v(100n, 11n), v300: await v(300n, 33n) };
    };
    const deadline = BigInt(NOW) + 600n + WINDOW;
    /** Top up to deposited - claimed = 2^64, then start the exit (one transaction is enough for the funder). */
    const attacked = async () => {
      const s = await served();
      await s.sim.call('topUp', s.f, [s.id, U64 - D0], NOW);
      await s.sim.call('startExit', s.f, [s.id, deadline], NOW);
      return s;
    };

    it('attack: the payee gets its 300 during the exit, and the funder gets exactly the rest', async () => {
      const s = await attacked();
      const c = await s.sim.call('closeByPayee', payeePs, s.v300, NOW);
      expect([paid(c, 0xaa), paid(c, 0xbb)]).toEqual([300n, 0n]);
      expect(s.sim.channel(s.id)).toMatchObject({ claimed: 300n, deposited: U64, status: 3 });
      const e = await s.sim.call('finalizeExit', {}, [s.id], NOW);
      expect([paid(e, 0xaa), paid(e, 0xbb)]).toEqual([0n, U64 - 300n]);
      expect(paid(c, 0xaa) + paid(e, 0xbb)).toBe(U64);
      expect(s.sim.channel(s.id)).toMatchObject({ claimed: 300n, status: 2 });
    });

    it('also after the deadline, before anyone finalizes: the payee\'s close lands', async () => {
      const s = await attacked();
      const c = await s.sim.call('closeByPayee', payeePs, s.v300, Number(deadline) + 1);
      expect(paid(c, 0xaa)).toBe(300n);
    });

    it('from RefundPending: topUp, startExit, claim and a second closeByPayee are refused, and nothing changes', async () => {
      const s = await attacked();
      await s.sim.call('closeByPayee', payeePs, s.v100, NOW);
      const before = s.sim.channel(s.id);
      await expect(s.sim.call('topUp', s.f, [s.id, 1n], NOW)).rejects.toThrow(/channel not open/);
      await expect(s.sim.call('startExit', s.f, [s.id, deadline + 1n], NOW)).rejects.toThrow(/channel not open/);
      await expect(s.sim.call('claim', {}, s.v300, NOW)).rejects.toThrow(/channel not open/);
      await expect(s.sim.call('closeByPayee', payeePs, s.v300, NOW)).rejects.toThrow(/channel closed/);
      expect(s.sim.channel(s.id)).toEqual(before);
    });

    it.each([['anyone', {}], ['the funder', { funderSecret: secret(1) }], ['the payee', { payeeSecret: secret(2) }]] as const)(
      'finalizeExit from RefundPending, by %s, with no deadline: exactly deposited - cumulative to the committed address, exactly once', async (_who, ps) => {
        const s = await served();
        await s.sim.call('closeByPayee', payeePs, s.v300, NOW); // from Open: no exit, so no deadline exists
        const e = await s.sim.call('finalizeExit', ps, [s.id], NOW);
        expect(e.payouts).toEqual([{ to: hexOf(0xbb), amount: D0 - 300n }]);
        expect(e.events).toEqual([{ type: 'ChannelClosed', channelId: s.id, refunded: D0 - 300n, claimed: 300n, by: 'exit' }]);
        await expect(s.sim.call('finalizeExit', ps, [s.id], NOW)).rejects.toThrow(/channel not exiting/);
        expect(s.sim.balance).toBe(0n);
      });

    it('a close with no remainder goes straight to Closed (close kind 1), and finalizeExit is refused', async () => {
      const s = await served(300n);
      const c = await s.sim.call('closeByPayee', payeePs, s.v300, NOW);
      expect(c.payouts).toEqual([{ to: hexOf(0xaa), amount: 300n }]);
      expect(c.events).toEqual([{ type: 'ChannelClosed', channelId: s.id, refunded: 0n, claimed: 300n, by: 'payee', receiptHead: 33n }]);
      expect(s.sim.channel(s.id).status).toBe(2);
      await expect(s.sim.call('finalizeExit', {}, [s.id], NOW)).rejects.toThrow(/channel not exiting/);
    });

    it('a payout of 2^64 or more lands as a single send, with a remainder pending', async () => {
      const s = await served(U64 + D0);
      const c = await s.sim.call('closeByPayee', payeePs, await s.v(U64 + 1n, 44n), NOW);
      expect(c.payouts).toEqual([{ to: hexOf(0xaa), amount: U64 + 1n }]);
      expect(paid(await s.sim.call('finalizeExit', {}, [s.id], NOW), 0xbb)).toBe(D0 - 1n);
    });

    it('2^127 - 1 end to end: open, claim, close with a remainder, finalize, every unit accounted for', async () => {
      const s = await served(I128_MAX);
      const half = I128_MAX / 2n;
      const c1 = await s.sim.call('claim', {}, await s.v(half, 1n), NOW);
      const c2 = await s.sim.call('closeByPayee', payeePs, await s.v(half + U64, 2n), NOW);
      const f = await s.sim.call('finalizeExit', {}, [s.id], NOW);
      expect([paid(c1, 0xaa), paid(c2, 0xaa), paid(f, 0xbb)]).toEqual([half, U64, I128_MAX - half - U64]);
      expect(paid(c1, 0xaa) + paid(c2, 0xaa) + paid(f, 0xbb)).toBe(I128_MAX);
      expect(s.sim.channel(s.id)).toMatchObject({ claimed: half + U64, status: 2 });
      expect(s.sim.balance).toBe(0n);
    });

    it('2^127 - 1 by exit: the whole deposit back to the funder after the deadline', async () => {
      const s = await served(I128_MAX);
      await s.sim.call('startExit', s.f, [s.id, deadline], NOW);
      expect(paid(await s.sim.call('finalizeExit', {}, [s.id], Number(deadline) + 1), 0xbb)).toBe(I128_MAX);
    });
  });
});
