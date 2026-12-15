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
 * Recoverable channel secrets (spec v0.4, Security and Trust: "Each party MUST store, durably and before the channel
 * opens, every secret it needs to end the channel").
 *
 * A harness run derives every secret it needs to close, exit or spend a refund from ONE sealed master seed
 * (MN_HARNESS_MASTER) plus the run's label and, per channel, the channel's open nonce. The nonce itself is derived
 * from (scope, index), and a journal records each (scope, index) durably BEFORE the open is submitted, so a fresh
 * process holding only the master can rebuild every channel's secrets after a crash, find the channel, and end it.
 *
 * Voucher signing keys are not covered: they are not needed to end a channel (a close at the claimed total needs no
 * new signature, and a settling close uses a voucher the payee already holds).
 */
import { createHash } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import path from 'node:path';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { refundKeyFor, type RefundKey } from './shielded.js';

/** The jubjub prime-order subgroup's order: record (encryption) secret keys are scalars below it. */
const JUBJUB_ORDER = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;
/** Local devnet only: a fixed, public master, so local runs need no sealed file. Never used off the local devnet. */
export const LOCAL_HARNESS_MASTER = '10ca1000000000000000000000000000000000000000000000000000000000ff';

/** The master seed: MN_HARNESS_MASTER (64 hex) from a sealed env file; required off the local devnet. */
export function harnessMaster(network: string, env: NodeJS.ProcessEnv = process.env): Uint8Array {
  const v = env.MN_HARNESS_MASTER;
  if (!v) {
    if (network === 'local') return Buffer.from(LOCAL_HARNESS_MASTER, 'hex');
    throw new Error(`MN_HARNESS_MASTER is not set: off the local devnet every channel secret is derived from the sealed master seed (scripts/gen-harness-master.ts), so a stopped run can still end its channels`);
  }
  if (!/^[0-9a-fA-F]{64}$/.test(v)) throw new Error('MN_HARNESS_MASTER must be 32 bytes, hex');
  if (network !== 'local' && v.toLowerCase() === LOCAL_HARNESS_MASTER) throw new Error('the public local master cannot be used off the local devnet');
  return Buffer.from(v, 'hex');
}

const part = (x: string | number | bigint | Uint8Array): Buffer => {
  const b = x instanceof Uint8Array ? Buffer.from(x) : Buffer.from(typeof x === 'string' ? `s:${x}` : `n:${x.toString()}`, 'utf8');
  const len = Buffer.alloc(4); len.writeUInt32BE(b.length);
  return Buffer.concat([len, b]);
};

/** Everything one channel needs to be ended, re-derivable from (master, run, nonce). */
export interface ChannelSecrets {
  readonly nonce: bigint;
  /** This channel's own payee secret (closeByPayee). */
  readonly payeeSecret: Uint8Array;
  /** The shielded channel secret (the opening; with the funder secret it derives the refund salt). */
  readonly channelSecret: bigint;
  /** Record (encryption) secret keys: with them a party rebuilds the channel's openings from the chain. */
  readonly funderRecordSk: bigint;
  readonly payeeRecordSk: bigint;
}

export class ChannelKeyring {
  constructor(private readonly master: Uint8Array, readonly run: string) {
    if (master.length !== 32) throw new Error('the master seed is 32 bytes');
    if (!run) throw new Error('a run label is required');
  }

  /** 32 bytes for (label, ...parts), domain-separated and bound to this run. */
  bytes(label: string, ...parts: Array<string | number | bigint | Uint8Array>): Buffer {
    const h = createHash('sha256').update('x402mb/harness-key/v1').update(part(label)).update(part(this.master)).update(part(this.run));
    for (const p of parts) h.update(part(p));
    return h.digest();
  }
  field(label: string, ...parts: Array<string | number | bigint>): bigint { return RT.degradeToTransient(this.bytes(label, ...parts)); }
  scalar(label: string, ...parts: Array<string | number | bigint>): bigint {
    const s = BigInt('0x' + this.bytes(label, ...parts).toString('hex')) % JUBJUB_ORDER;
    return s === 0n ? 1n : s;
  }

  /** The open nonce of the `index`-th channel in `scope` (e.g. a lifecycle, a build or a mode). */
  nonce(scope: string, index: number): bigint { return this.field('nonce', scope, index); }
  /** A party-level secret (a funder secret, or a payee secret shared by a stack's channels), per scope. */
  partySecret(role: string, scope = ''): Buffer { return this.bytes('party-secret', role, scope); }
  /** A wallet seed (hex) for an address the run pays to (an unshielded payee or refund address), per scope. */
  walletSeed(role: string, scope = ''): string { return this.bytes('wallet-seed', role, scope).toString('hex'); }

  channel(nonce: bigint): ChannelSecrets {
    return {
      nonce,
      payeeSecret: this.bytes('payee-secret', nonce),
      channelSecret: this.field('channel-secret', nonce),
      funderRecordSk: this.scalar('funder-record', nonce),
      payeeRecordSk: this.scalar('payee-record', nonce),
    };
  }

  /** The treasury's fresh refund key for the channel with this nonce (refundKeyFor over a run-bound refund master). */
  refundKey(nonce: bigint, networkId: string): RefundKey {
    const idx = this.bytes('refund-index', nonce).readUInt32BE(0) & 0x7fffffff;
    return refundKeyFor(this.bytes('refund-master'), idx, networkId);
  }
}

/** One durable journal line: written before an open is submitted ('intent') and after it lands ('opened'). */
export interface JournalIntent {
  readonly event: 'intent';
  readonly scope: string; readonly index: number; readonly lifecycle: string;
  readonly kind: 'shielded' | 'unshielded'; readonly build: 'jubjub' | 'p256';
  readonly contract: string;
  /** Which sealed seed opens each wallet that ends the channel (never the seed itself). */
  readonly funderSeedEnv: string; readonly payeeSeedEnv: string;
  /** The payee gate's data directory (relative to the run dir): its receipts hold the latest voucher. */
  readonly gateDir: string;
  /** Unshielded: which derived wallet seeds the payee and refund addresses come from (role, scope). Party secrets likewise. */
  readonly payeeAddress?: { role: string; scope: string }; readonly refundAddress?: { role: string; scope: string };
  readonly funderSecret: { role: string; scope: string };
  /** A party-level payee secret, or 'channel' for this channel's own (ChannelKeyring.channel(nonce).payeeSecret). */
  readonly payeeSecret: { role: string; scope: string } | 'channel';
  /** Shielded: the record keys and the refund key are per channel (derived from the nonce). */
}
export interface JournalOpened { readonly event: 'opened'; readonly scope: string; readonly index: number; readonly channelId: string }
export type JournalLine = JournalIntent | JournalOpened;

/**
 * The run's channel journal (`channels.jsonl` in the run dir) and its run header (`run.json`). Every line is fsynced
 * before the call returns. MN_CRASH_AFTER_OPENS=N (local devnet only) kills the process with SIGKILL right after the
 * N-th 'opened' line, for the recovery test.
 */
export class ChannelJournal {
  readonly file: string;
  private opened = 0;
  private readonly next = new Map<string, number>();
  private readonly crashAfter: number | undefined;
  constructor(readonly dir: string, header?: { run: string; network: string; harness: string }) {
    mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'channels.jsonl');
    if (header) ChannelJournal.writeDurably(path.join(dir, 'run.json'), JSON.stringify(header) + '\n', 'w');
    const c = process.env.MN_CRASH_AFTER_OPENS;
    this.crashAfter = c !== undefined && header?.network === 'local' ? Number(c) : undefined;
  }
  private static writeDurably(file: string, text: string, flags: 'a' | 'w') {
    const fd = openSync(file, flags);
    try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  }
  /** The next channel index in `scope` (0, 1, ...). */
  allocate(scope: string): number { const i = this.next.get(scope) ?? 0; this.next.set(scope, i + 1); return i; }
  intent(l: Omit<JournalIntent, 'event'>): void { ChannelJournal.writeDurably(this.file, JSON.stringify({ event: 'intent', ...l }) + '\n', 'a'); }
  markOpened(scope: string, index: number, channelId: bigint): void {
    ChannelJournal.writeDurably(this.file, JSON.stringify({ event: 'opened', scope, index, channelId: channelId.toString() }) + '\n', 'a');
    if (this.crashAfter !== undefined && ++this.opened >= this.crashAfter) process.kill(process.pid, 'SIGKILL');
  }
  static read(dir: string): { header: { run: string; network: string; harness: string }; channels: Array<JournalIntent & { channelId?: bigint }> } {
    const header = JSON.parse(readFileSync(path.join(dir, 'run.json'), 'utf8'));
    const file = path.join(dir, 'channels.jsonl');
    const lines: JournalLine[] = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
    const byKey = new Map<string, JournalIntent & { channelId?: bigint }>();
    for (const l of lines) {
      const k = `${l.scope}#${l.index}`;
      if (l.event === 'intent') byKey.set(k, { ...l });
      else { const i = byKey.get(k); if (i) byKey.set(k, { ...i, channelId: BigInt(l.channelId) }); }
    }
    return { header, channels: [...byKey.values()] };
  }
}
