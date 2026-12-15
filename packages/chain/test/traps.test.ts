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
 * Pre-M3 fix (b): the WASM-trap retry is limited to the shielded mt_index candidate
 * search, capped and logged; a trap anywhere else fails loudly. Traps are injected
 * through the simulators' fault hooks with midnight-js's real message text.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { payeeAuthOf } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import { SimChain } from '../src/channel-ops.js';
import { SimShieldedChain, shieldedChainState, type CoinKey } from '../src/shielded.js';
import { WasmTrapError, setTrapLogger, trapLog, type TrapEvent } from '../src/traps.js';

const TRAP = "Unexpected error executing scoped transaction '<unnamed>': RuntimeError: unreachable";
const COLOR = new Uint8Array(32).fill(0xc5);
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };
const REFUND: CoinKey = { bytes: new Uint8Array(32).fill(0xbb) };
const secret = (n: number) => new Uint8Array(32).fill(n);

async function shielded(windowSize: number) {
  const auditor = encKeypair(), funderEnc = encKeypair(), payeeEnc = encKeypair();
  const chain = await SimShieldedChain.deploy(COLOR, auditor.pk);
  chain.txWindowSize = windowSize;
  const funder = chain.ops({ funderSecret: secret(1) });
  const { channelId } = await funder.open({
    nonce: 1n, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), payeeAuth: payeeAuthOf(secret(2)), funderEnc: funderEnc.pk, payeeEnc: payeeEnc.pk,
    coin: { nonce: canonicalNonce(), color: COLOR, value: 1_000n }, disputeWindow: 300n, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: REFUND,
  });
  const st = shieldedChainState(chain.contractAddress, chain.eventSource(), chain.access(), { recipient: 1, recordKey: () => funderEnc.sk });
  await st.ready();
  const topUp = () => funder.topUp(channelId, { nonce: canonicalNonce(), color: COLOR, value: 5n }, st.opening(channelId)!);
  return { chain, funder, channelId, st, topUp };
}

/** Trap when a spend runs with one of these candidate indices. */
const trapOnCandidates = (bad: number[]) => (_c: string, ps: any) => {
  const ch: any = Object.values(ps.channels ?? {})[0];
  if (ch && bad.includes(Number(ch.coinIndex))) throw new Error(TRAP);
};

describe('WASM traps (pre-M3 fix b)', () => {
  let seen: TrapEvent[];
  beforeEach(() => { seen = []; setTrapLogger((e) => seen.push(e)); });
  afterEach(() => { delete process.env.MN_MT_INDEX_MAX_CANDIDATES; });

  it('inside the mt_index candidate search: a trap moves to the next candidate, and each one is logged with its context', async () => {
    const w = await shielded(3);
    w.chain.fault = trapOnCandidates([0, 1]);
    const before = trapLog.length;
    await expect(w.topUp()).resolves.toMatchObject({ status: 'SucceedEntirely' });
    expect(seen.map((e) => [e.where, e.circuit, e.candidate, e.attempt])).toEqual([
      ['mt-index-candidate', 'topUp', 0, 1], ['mt-index-candidate', 'topUp', 1, 2],
    ]);
    expect(seen[0]).toMatchObject({ channelId: w.channelId.toString(), window: [0, 3] });
    expect(seen[0].message).toContain('RuntimeError: unreachable');
    expect(trapLog.length - before).toBe(2);
  });

  it('every candidate traps: the search fails with the count, after exactly the window', async () => {
    const w = await shielded(3);
    w.chain.fault = trapOnCandidates([0, 1, 2]);
    await expect(w.topUp()).rejects.toThrow(/no mt_index candidate in \[0, 3\) worked \(3 tried, 3 WASM traps\)/);
    expect(seen.length).toBe(3);
  });

  it('the candidate search is capped: a window wider than the cap is refused before any attempt', async () => {
    const w = await shielded(3);
    process.env.MN_MT_INDEX_MAX_CANDIDATES = '2';
    let calls = 0;
    w.chain.fault = () => { calls++; };
    await expect(w.topUp()).rejects.toThrow(/wider than the cap 2/);
    expect(calls).toBe(0);
  });

  it('outside the candidate search (shielded startExit, no coin spent): a trap is logged and thrown as WasmTrapError, never retried', async () => {
    const w = await shielded(3);
    let calls = 0;
    w.chain.fault = (c) => { if (c === 'startExit') { calls++; throw new Error(TRAP); } };
    const err = await w.funder.startExit(w.channelId, 1_800_000_000n + 900n, w.st.opening(w.channelId)!).catch((e) => e);
    expect(err).toBeInstanceOf(WasmTrapError);
    expect(err.message).toMatch(/WASM trap outside the mt_index candidate search \(startExit, channel \d+\)/);
    expect(calls).toBe(1);
    expect(seen).toMatchObject([{ where: 'outside', circuit: 'startExit', channelId: w.channelId.toString() }]);
  });

  it('outside the candidate search (shielded open): fails loudly', async () => {
    const w = await shielded(1);
    w.chain.fault = (c) => { if (c === 'open') throw new Error(TRAP); };
    const e = encKeypair();
    await expect(w.funder.open({
      nonce: 9n, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), payeeAuth: payeeAuthOf(secret(2)), funderEnc: e.pk, payeeEnc: e.pk,
      coin: { nonce: canonicalNonce(), color: COLOR, value: 1n }, disputeWindow: 300n, channelSecret: randomField(), payoutKey: PAYOUT, refundKey: { bytes: new Uint8Array(32).fill(0xbc) },
    })).rejects.toBeInstanceOf(WasmTrapError);
    expect(seen).toMatchObject([{ where: 'outside', circuit: 'open' }]);
  });

  it('unshielded ops: a trap in claim fails loudly; ordinary errors are untouched', async () => {
    const chain = await SimChain.deploy('jubjub');
    const anyone = chain.ops({});
    chain.fault = (c) => { if (c === 'claim') throw new Error(TRAP); };
    const v = { channelId: 7n, cumulative: 1n, receiptHead: 0n, sig: null };
    const err = await anyone.claim(v).catch((e) => e);
    expect(err).toBeInstanceOf(WasmTrapError);
    expect(seen).toMatchObject([{ where: 'outside', circuit: 'claim', channelId: '7' }]);
    chain.fault = () => { throw new Error('some other failure'); };
    const other = await anyone.claim(v).catch((e) => e);
    expect(other).not.toBeInstanceOf(WasmTrapError);
    expect(seen.length).toBe(1);
  });
});
