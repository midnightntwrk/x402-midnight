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

/** Recoverable channel secrets: derivation, the master-seed rule, and the journal (bench/src/recovery-test.ts runs the crash end to end). */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ChannelKeyring, ChannelJournal, harnessMaster, LOCAL_HARNESS_MASTER } from '../src/channel-keys.js';

const M = Buffer.alloc(32, 7);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('ChannelKeyring', () => {
  it('a fresh keyring with the same master and run re-derives every secret exactly', () => {
    const a = new ChannelKeyring(M, 'run-1'), b = new ChannelKeyring(Buffer.from(M), 'run-1');
    const n = a.nonce('d', 0);
    expect(b.nonce('d', 0)).toBe(n);
    const ca = a.channel(n), cb = b.channel(n);
    expect(hex(cb.payeeSecret)).toBe(hex(ca.payeeSecret));
    expect(cb.channelSecret).toBe(ca.channelSecret);
    expect([cb.funderRecordSk, cb.payeeRecordSk]).toEqual([ca.funderRecordSk, ca.payeeRecordSk]);
    expect(hex(b.refundKey(n, 'undeployed').key.bytes)).toBe(hex(a.refundKey(n, 'undeployed').key.bytes));
    expect(b.refundKey(n, 'undeployed').seed).toBe(a.refundKey(n, 'undeployed').seed);
    expect(hex(b.partySecret('funder', 'm2s'))).toBe(hex(a.partySecret('funder', 'm2s')));
    expect(b.walletSeed('refund-address', 'jubjub')).toBe(a.walletSeed('refund-address', 'jubjub'));
  });

  it('every channel, run and role gets its own secrets', () => {
    const k = new ChannelKeyring(M, 'run-1');
    const n0 = k.nonce('d', 0), n1 = k.nonce('d', 1), other = k.nonce('a', 0);
    expect(new Set([n0, n1, other]).size).toBe(3);
    expect(hex(k.channel(n0).payeeSecret)).not.toBe(hex(k.channel(n1).payeeSecret));
    expect(hex(k.refundKey(n0, 'undeployed').key.bytes)).not.toBe(hex(k.refundKey(n1, 'undeployed').key.bytes));
    expect(k.channel(n0).funderRecordSk).not.toBe(k.channel(n0).payeeRecordSk);
    expect(hex(k.partySecret('funder', 'x'))).not.toBe(hex(k.partySecret('payee', 'x')));
    expect(new ChannelKeyring(M, 'run-2').nonce('d', 0)).not.toBe(n0);
    expect(new ChannelKeyring(Buffer.alloc(32, 8), 'run-1').nonce('d', 0)).not.toBe(n0);
  });

  it('record keys are jubjub scalars (nonzero, below the subgroup order)', () => {
    const k = new ChannelKeyring(M, 'r');
    for (let i = 0; i < 20; i++) {
      const c = k.channel(k.nonce('s', i));
      for (const sk of [c.funderRecordSk, c.payeeRecordSk]) { expect(sk > 0n).toBe(true); expect(sk < 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n).toBe(true); }
    }
  });
});

describe('harnessMaster', () => {
  it('is required off the local devnet, and the public local master is refused there', () => {
    expect(() => harnessMaster('preprod', {})).toThrow(/MN_HARNESS_MASTER is not set/);
    expect(() => harnessMaster('preprod', { MN_HARNESS_MASTER: LOCAL_HARNESS_MASTER })).toThrow(/public local master/);
    expect(() => harnessMaster('preprod', { MN_HARNESS_MASTER: 'abcd' })).toThrow(/32 bytes/);
    expect(hex(harnessMaster('preprod', { MN_HARNESS_MASTER: hex(M) }))).toBe(hex(M));
    expect(hex(harnessMaster('local', {}))).toBe(LOCAL_HARNESS_MASTER);
  });
});

describe('ChannelJournal', () => {
  it('records the intent before the open and the id after; a reader merges them', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'journal-'));
    const j = new ChannelJournal(dir, { run: 'r', network: 'preprod', harness: 'm2s' });
    const base = { lifecycle: 'd', kind: 'shielded', build: 'jubjub', contract: 'ab', funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_PAYEE_SEED', gateDir: 'payee', funderSecret: { role: 'funder', scope: 'm2s' }, payeeSecret: 'channel' } as const;
    const i0 = j.allocate('d'), i1 = j.allocate('d');
    expect([i0, i1, j.allocate('a')]).toEqual([0, 1, 0]);
    j.intent({ scope: 'd', index: i0, ...base });
    j.markOpened('d', i0, 42n);
    j.intent({ scope: 'd', index: i1, ...base }); // a crash before this open landed: no id
    const { header, channels } = ChannelJournal.read(dir);
    expect(header).toEqual({ run: 'r', network: 'preprod', harness: 'm2s' });
    expect(channels.map((c) => [c.index, c.channelId])).toEqual([[0, 42n], [1, undefined]]);
    // Nothing secret is journaled: no nonce, no secret bytes.
    expect(readFileSync(path.join(dir, 'channels.jsonl'), 'utf8')).not.toMatch(/nonce|[0-9a-f]{64}/);
  });

  it('the crash hook is ignored off the local devnet', () => {
    const prev = process.env.MN_CRASH_AFTER_OPENS;
    process.env.MN_CRASH_AFTER_OPENS = '1';
    try {
      const j = new ChannelJournal(mkdtempSync(path.join(os.tmpdir(), 'journal-')), { run: 'r', network: 'preprod', harness: 'm2' });
      expect(() => j.markOpened('x', 0, 1n)).not.toThrow(); // still alive
    } finally { if (prev === undefined) delete process.env.MN_CRASH_AFTER_OPENS; else process.env.MN_CRASH_AFTER_OPENS = prev; }
  });
});
