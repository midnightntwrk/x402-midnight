/**
 * Fee policy (M1 condition 4): overhead estimate from (stubbed) live parameters,
 * and rebalance-and-resubmit on 138 BalanceCheckOverspend.
 */
import { describe, it, expect } from 'vitest';
import { retryingProviders, type FeeRecord } from '../src/wallet.js';
import { estimateOverhead, nextOverhead, nodeErrorCode, FEE_FLOOR_SPECK, MAX_ATTEMPTS } from '../src/fees.js';

const live = { get: async () => ({ params: {} as any, height: 1 }) };
/** Fake proven tx: real fees 5e12 with proofs, 1e12 with proofs erased. */
const unbound = (id = 'u') => ({
  id,
  feesWithMargin: () => 5_000_000_000_000n,
  eraseProofs: () => ({ feesWithMargin: () => 1_000_000_000_000n }),
});
const keys = { coinPublicKey: 'c', encryptionPublicKey: 'e' };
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
    const { walletProvider, midnightProvider } = retryingProviders(keys, live, feeLog,
      async (u: any, overhead) => { balanced.push({ id: u.id, overhead }); return { finalized: balanced.length }; },
      async () => { submits++; if (submits === 1) throw err138; return 'tx-2'; });
    const fin = await (walletProvider as any).balanceTx({ version: 'v9', tx: unbound() });
    const txId = await (midnightProvider as any).submitTx(fin);
    expect(txId).toBe('tx-2');
    expect(balanced.map((b) => b.id)).toEqual(['u', 'u']);
    expect(balanced[1].overhead).toBe(nextOverhead(balanced[0].overhead));
    expect(feeLog.map((f) => f.outcome)).toEqual(['retry-138', 'submitted']);
  });

  it('does not retry other errors, and gives up after MAX_ATTEMPTS', async () => {
    const other = retryingProviders(keys, live, [], async () => ({}), async () => { throw new Error('Custom error: 170'); });
    await expect((other.midnightProvider as any).submitTx(await (other.walletProvider as any).balanceTx({ version: 'v9', tx: unbound() }))).rejects.toThrow('170');
    let n = 0;
    const always = retryingProviders(keys, live, [], async () => ({}), async () => { n++; throw err138; });
    await expect((always.midnightProvider as any).submitTx(await (always.walletProvider as any).balanceTx({ version: 'v9', tx: unbound() }))).rejects.toThrow('138');
    expect(n).toBe(MAX_ATTEMPTS);
  });
});

describe('releasing the reservation of a transaction that will never land', () => {
  const run = (submitErrs: Error[]) => {
    const reverted: unknown[] = [], feeLog: FeeRecord[] = [];
    let n = 0;
    const p = retryingProviders(keys, live, feeLog, async (u: any) => ({ u, n: n + 1 }),
      async () => { const e = submitErrs[n++]; if (e) throw e; return `tx-${n}`; },
      async (tx) => { reverted.push(tx); });
    return { p, reverted, feeLog };
  };

  it('reverts the transaction a 138 replaced, then submits the rebalanced one', async () => {
    const { p, reverted, feeLog } = run([err138]);
    const fin = await (p.walletProvider as any).balanceTx({ version: 'v9', tx: unbound() });
    expect(await (p.midnightProvider as any).submitTx(fin)).toBe('tx-2');
    expect(reverted).toHaveLength(1);
    expect((reverted[0] as any).n).toBe(1); // the first balance, not the rebalanced one that landed
    expect(feeLog.map((f) => f.outcome)).toEqual(['retry-138', 'reverted', 'submitted']);
  });

  it('reverts a transaction the node refused (a stale backend, an invalid transaction)', async () => {
    for (const e of [new Error('1002: Verification Error: … root should be in the arena'), new Error('Custom error: 170')]) {
      const { p, reverted } = run([e]);
      await expect((p.midnightProvider as any).submitTx(await (p.walletProvider as any).balanceTx({ version: 'v9', tx: unbound() }))).rejects.toThrow();
      expect(reverted).toHaveLength(1);
    }
  });

  it('keeps the reservation after a lost connection: the transaction may still land', async () => {
    const { p, reverted } = run([new Error('Transaction submission failed | disconnected from wss://rpc.stagenet.shielded.tools/: 1000:: Normal Closure')]);
    await expect((p.midnightProvider as any).submitTx(await (p.walletProvider as any).balanceTx({ version: 'v9', tx: unbound() }))).rejects.toThrow();
    expect(reverted).toHaveLength(0);
  });
});
