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
 * Fee policy (M1 condition 4): overhead estimate from (stubbed) live parameters,
 * and rebalance-and-resubmit on 138 BalanceCheckOverspend.
 */
import { describe, it, expect } from 'vitest';
import { retryingCore, type FeeRecord } from '../src/wallet.js';
import { onSubmitted } from '../src/submitted.js';
import { estimateOverhead, nextOverhead, nodeErrorCode, FEE_FLOOR_SPECK, MAX_ATTEMPTS } from '../src/fees.js';

const live = { get: async () => ({ params: {} as any, height: 1 }) };
/** Fake proven tx: real fees 5e12 with proofs, 1e12 with proofs erased. */
const unbound = (id = 'u') => ({
  id,
  feesWithMargin: () => 5_000_000_000_000n,
  eraseProofs: () => ({ feesWithMargin: () => 1_000_000_000_000n }),
});
/** A fake balanced transaction: the core remembers balanced transactions by the digest of their bytes. */
const fake = (o: Record<string, unknown>) => ({ ...o, serialize: () => Buffer.from(JSON.stringify(o)) });
const err138 = new Error('Transaction submission error | 1010: Invalid Transaction: Custom error: 138');

describe('fee policy', () => {
  it('estimates the overhead as the proof-fee gap the wallet dry run misses, plus the floor', async () => {
    const est = await estimateOverhead(unbound(), live);
    expect(est.overheadSpeck).toBe(4_000_000_000_000n + FEE_FLOOR_SPECK);
  });

  it('parses the node error code from SDK error text', () => {
    expect(nodeErrorCode(err138)).toBe(138);
    expect(nodeErrorCode(new Error('Custom error: 170'))).toBe(170);
    expect(nodeErrorCode(new Error('no code'))).toBeNull();
  });

  it('nextOverhead grows even from zero', () => {
    expect(nextOverhead(0n)).toBe(FEE_FLOOR_SPECK);
    expect(nextOverhead(10n)).toBe(20n + FEE_FLOOR_SPECK);
    expect(nextOverhead(-50n)).toBe(FEE_FLOOR_SPECK);
  });

  it('on 138, rebalances the same unbound tx with a larger overhead and resubmits', async () => {
    const balanced: Array<{ id: string; overhead: bigint }> = [];
    let submits = 0;
    const feeLog: FeeRecord[] = [];
    const { balanceTx, submitTx } = retryingCore(live, feeLog,
      async (u: any, overhead) => { balanced.push({ id: u.id, overhead }); return fake({ finalized: balanced.length }); },
      async () => { submits++; if (submits === 1) throw err138; return 'tx-2'; });
    const fin = await balanceTx(unbound());
    const txId = await submitTx(fin);
    expect(txId).toBe('tx-2');
    expect(balanced.map((b) => b.id)).toEqual(['u', 'u']);
    expect(balanced[1].overhead).toBe(nextOverhead(balanced[0].overhead));
    expect(feeLog.map((f) => f.outcome)).toEqual(['retry-138', 'submitted']);
  });

  it('reports each transaction id as it is sent, before the node answers (settlement_pending), the replacement too', async () => {
    let submits = 0;
    const seen: string[] = [];
    const { balanceTx, submitTx } = retryingCore(live, [],
      async (_u: any, overhead) => ({ ...fake({ overhead: String(overhead) }), identifiers: () => ['seg', `tx-${overhead}`] }),
      async () => { submits++; if (submits === 1) throw err138; expect(seen).toHaveLength(2); return 'final'; });
    await onSubmitted((id) => seen.push(id), async () => submitTx(await balanceTx(unbound())));
    expect(seen).toHaveLength(2);
    expect(seen[0]).not.toBe(seen[1]);
    expect(seen.every((x) => x.startsWith('tx-'))).toBe(true);
  });

  it('carries the node error code into the message of the error it rethrows (a 104 read only from the error chain)', async () => {
    const deep = Object.assign(new Error('Transaction is invalid and was rejected by the node'), { data: { rpc: '1010: Invalid Transaction: Custom error: 104' } });
    const core = retryingCore(live, [], async () => fake({}), async () => { throw deep; });
    const e: any = await core.submitTx(await core.balanceTx(unbound())).catch((x) => x);
    expect(e.message).toBe('Transaction is invalid and was rejected by the node (node: Custom error: 104)');
    expect(e.cause).toBe(deep);
    const plain = retryingCore(live, [], async () => fake({}), async () => { throw new Error('Custom error: 170'); });
    await expect(plain.submitTx(await plain.balanceTx(unbound()))).rejects.toThrow(/^Custom error: 170$/); // already carried: unchanged
  });

  it('does not retry other errors, and gives up after MAX_ATTEMPTS', async () => {
    const other = retryingCore(live, [], async () => fake({}), async () => { throw new Error('Custom error: 170'); });
    await expect(other.submitTx(await other.balanceTx(unbound()))).rejects.toThrow('170');
    let n = 0;
    const always = retryingCore(live, [], async () => fake({ n: Math.random() }), async () => { n++; throw err138; });
    await expect(always.submitTx(await always.balanceTx(unbound()))).rejects.toThrow('138');
    expect(n).toBe(MAX_ATTEMPTS);
  });
});

describe('releasing the reservation of a transaction that will never land', () => {
  const run = (submitErrs: Error[]) => {
    const reverted: unknown[] = [], feeLog: FeeRecord[] = [];
    let n = 0;
    const p = retryingCore(live, feeLog, async (u: any) => fake({ u: u.id, n: n + 1 }),
      async () => { const e = submitErrs[n++]; if (e) throw e; return `tx-${n}`; },
      async (tx) => { reverted.push(tx); });
    return { p, reverted, feeLog };
  };

  it('reverts the transaction a 138 replaced, then submits the rebalanced one', async () => {
    const { p, reverted, feeLog } = run([err138]);
    const fin = await p.balanceTx(unbound());
    expect(await p.submitTx(fin)).toBe('tx-2');
    expect(reverted).toHaveLength(1);
    expect((reverted[0] as any).n).toBe(1); // the first balance, not the rebalanced one that landed
    expect(feeLog.map((f) => f.outcome)).toEqual(['retry-138', 'reverted', 'submitted']);
  });

  it('reverts a transaction the node refused (a stale backend, an invalid transaction)', async () => {
    for (const e of [new Error('1002: Verification Error: … root should be in the arena'), new Error('Custom error: 170')]) {
      const { p, reverted } = run([e]);
      await expect(p.submitTx(await p.balanceTx(unbound()))).rejects.toThrow();
      expect(reverted).toHaveLength(1);
    }
  });

  it('keeps the reservation after a lost connection: the transaction may still land', async () => {
    const { p, reverted } = run([new Error('Transaction submission failed | disconnected from wss://rpc.stagenet.shielded.tools/: 1000:: Normal Closure')]);
    await expect(p.submitTx(await p.balanceTx(unbound()))).rejects.toThrow();
    expect(reverted).toHaveLength(0);
  });
});
