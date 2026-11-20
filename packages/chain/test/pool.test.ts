import { describe, it, expect } from 'vitest';
import { pooledChannelOps, type ChannelOps } from '../src/channel-ops.js';

/** A fake party whose instance refuses concurrent use, like a locked LevelDB store. */
function fake(name: string, log: string[]): ChannelOps {
  let busy = false;
  const op = async () => {
    if (busy) throw new Error(`${name}: Database failed to open`);
    busy = true; log.push(name);
    await new Promise((r) => setTimeout(r, 20));
    busy = false;
    return { txId: name, status: 'SucceedEntirely', totalMs: 20 };
  };
  return { contractAddress: 'c', open: op as any, topUp: op, claim: op, closeByPayee: op, startExit: op, finalizeExit: op };
}

describe('pooledChannelOps (M2 lifecycle (d): one private store per concurrent call)', () => {
  it('never runs two calls on one instance; extra calls wait for a free one', async () => {
    const log: string[] = [];
    const pool = pooledChannelOps([fake('a', log), fake('b', log)]);
    const v = { channelId: 1n, cumulative: 1n, receiptHead: 0n, sig: null };
    const out = await Promise.all([pool.claim(v), pool.claim(v), pool.claim(v), pool.closeByPayee(v)]);
    expect(out.every((o) => o.status === 'SucceedEntirely')).toBe(true);
    expect(log.length).toBe(4);
    expect(new Set(log)).toEqual(new Set(['a', 'b']));
  });
  it('the unpooled instance fails under the same load (the defect it fixes)', async () => {
    const one = fake('solo', []);
    const v = { channelId: 1n, cumulative: 1n, receiptHead: 0n, sig: null };
    await expect(Promise.all([one.claim(v), one.claim(v)])).rejects.toThrow('Database failed to open');
  });
});
