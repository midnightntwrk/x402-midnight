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
