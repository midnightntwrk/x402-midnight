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

/** SPEC rule 5: the treasury reads a refund paid to a fresh per-channel key from the landed transaction. */
import { describe, it, expect } from 'vitest';
import * as ledger from '@midnightntwrk/ledger-v9';
import { refundKeyFor, shieldedReceivedBy } from '../src/shielded.js';

describe('shieldedReceivedBy (fresh refund keys)', () => {
  it('counts what an offer pays the key holder, in the given color, and nothing for another key or color', () => {
    const rk = refundKeyFor(new Uint8Array(32).fill(3), 0, 'undeployed'), other = refundKeyFor(new Uint8Array(32).fill(3), 1, 'undeployed');
    const color = 'aa'.repeat(32);
    const out = ledger.ZswapOutput.new({ type: color, nonce: 'bb'.repeat(32), value: 1234n } as any, 0, rk.secretKeys.coinPublicKey, rk.encPk);
    const tx = { guaranteedOffer: ledger.ZswapOffer.fromOutput(out, color, 1234n) };
    expect(shieldedReceivedBy(tx, rk.secretKeys, color)).toBe(1234n);
    expect(shieldedReceivedBy(tx, other.secretKeys, color)).toBe(0n);
    expect(shieldedReceivedBy(tx, rk.secretKeys, 'cc'.repeat(32))).toBe(0n);
  });
});
