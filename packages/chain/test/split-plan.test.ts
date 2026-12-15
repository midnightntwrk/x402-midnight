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
 * The NIGHT split planner (split-plan.ts) and the transaction limit (tx-limit.ts): the rules behind
 * scripts/preprod-setup.ts split, after the 2026-11-24 Preprod setup incident.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { chooseCoin } from '@midnightntwrk/wallet-sdk-capabilities';
import { planSplit, predictUtxoCount, selectSmallestFirst } from '../src/split-plan.js';
import { setTxLimit, countSubmission, txSubmitted, TxLimitExceeded, resetTxLimit, txLimitSet } from '../src/tx-limit.js';

const T = 1_000_000n; // 1 tNIGHT
const fifth = 833_333_333n;

describe('NIGHT split planner', () => {
  it('matches the SDK coin selection: smallest coin first', () => {
    const coins = [4_166_666_667n, fifth, 9000n * T].map((value) => ({ type: 'night', value }));
    expect(chooseCoin(coins as any, 'night' as any)?.value).toBe(fifth);
    expect(selectSmallestFirst([4_166_666_667n, fifth], fifth)).toEqual({ spent: [fifth], change: 0n });
  });

  it('reproduces the incident: one output of total/6 at a time stops growing at 2 UTXOs', () => {
    expect(predictUtxoCount([5000n * T], [fifth])).toBe(2);
    expect(predictUtxoCount([fifth, 5000n * T - fifth], [fifth])).toBe(2);
  });

  it('one transaction with n−1 equal outputs leaves n UTXOs, from one UTXO or from the post-incident pair', () => {
    expect(planSplit([5000n * T], 6)).toEqual({ amount: fifth, outputs: 5, predicted: 6, ok: true });
    expect(planSplit([fifth, 5000n * T - fifth], 6)).toMatchObject({ amount: fifth, outputs: 5, predicted: 6, ok: true });
  });

  it('refuses a plan that would not give exactly n', () => {
    // Seven coins of 1: amount 1, the 5 outputs spend 5 coins with no change, leaving 7.
    const bad = planSplit([1n, 1n, 1n, 1n, 1n, 1n, 1n], 6);
    expect(bad.predicted).toBe(7);
    expect(bad.ok).toBe(false);
    expect(planSplit([5n], 6).ok).toBe(false); // amount 0
    expect(() => planSplit([5000n * T], 1)).toThrow();
  });
});

describe('transaction limit', () => {
  afterEach(() => resetTxLimit());

  it('is unset until a script sets it; MN_TX_LIMIT overrides the default', () => {
    expect(txLimitSet()).toBe(false);
    expect(setTxLimit(5, {})).toBe(5);
    expect(setTxLimit(5, { MN_TX_LIMIT: '2' })).toBe(2);
    expect(() => setTxLimit(5, { MN_TX_LIMIT: 'x' })).toThrow();
  });

  it('refuses the submission past the limit, before it is sent', () => {
    setTxLimit(2, {});
    countSubmission('a');
    countSubmission('b');
    expect(() => countSubmission('c')).toThrow(TxLimitExceeded);
    expect(txSubmitted()).toBe(2);
    setTxLimit(0, {});
    expect(() => countSubmission('d')).toThrow(/transaction limit reached/);
  });
});
