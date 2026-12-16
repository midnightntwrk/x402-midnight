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
 * DUST contention as it really arrives (review finding P-1 in docs/audit/review-findings.md): midnight-js 5 wraps
 * the wallet's balanceTx failure in a ProviderFailedError whose own message never names DUST; the wallet's failure
 * is only on the sanitized `cause`. The forms below were recorded on the local devnet on 2026-11-30 with a payee
 * holding one DUST coin settling two channels at once (bench/src/repro-one-dust-coin.ts, then m2s-lifecycle d).
 */
import { describe, it, expect } from 'vitest';
import { ProviderFailedError } from '@midnightntwrk/midnight-js-contracts';
import { txFailed, providerCauses, isDustContention, TxFailedError } from '../src/channel-ops.js';

// The recorded sanitized cause chain (class: message), exactly as midnight-js rebuilt it.
const RECORDED_OUTER = '(FiberFailure) Wallet.InsufficientFunds: Insufficient Funds: could not balance dust';
const RECORDED_INNER = 'Wallet.InsufficientFunds: Insufficient Funds: could not balance dust';
const contention = () => new ProviderFailedError('balanceTx', 'claim', new Error(RECORDED_OUTER, { cause: new Error(RECORDED_INNER) }));

describe('DUST contention behind a ProviderFailedError', () => {
  it('the outer message alone never names DUST: the old message-only check could not fire', () => {
    const e = contention();
    expect(e.message).toMatch(/^balanceTx rejected the transaction \(circuit 'claim'\)/);
    expect(/could not balance dust/i.test(e.message)).toBe(false);
  });

  it('txFailed carries the sanitized cause (class and message) and classifies it as contention', () => {
    const f = txFailed('claim', contention());
    expect(f).toBeInstanceOf(TxFailedError);
    expect(f.kind).toBe('dust-contention');
    expect(f.causes).toEqual([
      { class: '(FiberFailure) Wallet.InsufficientFunds', message: 'Insufficient Funds: could not balance dust' },
      { class: 'Wallet.InsufficientFunds', message: 'Insufficient Funds: could not balance dust' },
    ]);
    expect(f.message).toContain('<- (FiberFailure) Wallet.InsufficientFunds: Insufficient Funds: could not balance dust');
    expect(JSON.parse(JSON.stringify(f)).causes).toHaveLength(2); // what the settle-error log line prints
  });

  it('matches on the class first, the message as a fallback; other failures are not contention', () => {
    expect(isDustContention('x', [{ class: 'Wallet.InsufficientFunds', message: 'Insufficient Funds: dust' }])).toBe(true);
    expect(isDustContention('x', [{ class: 'SomethingElse', message: 'could not balance dust' }])).toBe(true);
    expect(isDustContention('x', [{ class: 'Wallet.InsufficientFunds', message: 'Insufficient Funds: could not balance night' }])).toBe(false);
    const other = txFailed('claim', new ProviderFailedError('submitTx', 'claim', new Error('RpcError: 1010: Invalid Transaction: Custom error: 138')));
    expect(other.kind).toBe('other');
    expect(other.nodeError).toBe(138); // the node error code is read from the cause too
  });

  it('copies a cause only from a ProviderFailedError (any other cause is not sanitized)', () => {
    const raw = new Error('outer', { cause: new Error('could not balance dust 00ff00ff00ff00ff00ff00ff00ff00ff') });
    expect(providerCauses(raw)).toEqual([]);
    expect(txFailed('claim', raw).causes).toEqual([]);
  });
});

describe('the node error code on the cause chain', () => {
  it('txFailed reads it from the cause chain, as a real submission delivers it (devnet, 2026-12-16)', async () => {
    // The shape seen on the devnet: the outer error is redacted; the wallet's rethrown error and the RpcError carry the code.
    const rpc = new Error('RpcError: 1010: Invalid Transaction: Custom error: 104');
    const wallet = new Error('(FiberFailure) SubmissionError: Transaction submission error (node: Custom error: 104)', { cause: rpc });
    const outer = new Error("submitTx rejected the transaction (circuit 'claim'). The provider's own failure is on `cause`", { cause: wallet });
    const { causeChainCode } = await import('../src/channel-ops.js');
    expect(causeChainCode(outer)).toBe(104);
    expect(txFailed('claim', outer).nodeError).toBe(104);
    expect(txFailed('claim', new Error('plain', { cause: new Error('no code here') })).nodeError).toBeNull();
  });
});
