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
 * The policy signer's shared store (SQLite through node:sqlite, WAL, synchronous=FULL): the per-channel
 * sequencer state, the voucher log (FR-22 export and write-ahead log), agent budgets, revocations,
 * per-vendor blocks, per-channel voucher keys and the slot routes. Several signer instances may open the
 * same file (one host or a shared volume); every mutation is one IMMEDIATE transaction, so SQLite's
 * database lock serializes writers across processes.
 *
 * One writer per channel: a lease row per channel carries a fencing token that increments on every change
 * of holder. An instance signs only after acquiring the lease, and its commit succeeds only if the token is
 * still the one it acquired (checked inside the commit transaction, at the store). An instance that paused
 * past its lease and lost it to another therefore cannot write: its signature is discarded before it reaches
 * an agent. The voucher table's UNIQUE(channel, cumulative) and the seq compare-and-swap are a second layer:
 * no cumulative value is ever reused or skipped.
 *
 * Key material (PoC): voucher secret keys are kept in this file (mode 600), one per channel. Production
 * keeps them in a KMS/HSM and stores only a key reference here (HANDOFF "Production gaps").
 */
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync, existsSync } from 'node:fs';
import path from 'node:path';
import { jsonReplacer, jsonReviver } from './store.js';

export class StaleLeaseError extends Error {}
export class SequenceConflictError extends Error {}
/** A policy check that can only be decided at commit time (shared state another instance may have changed). */
export class CommitRefusal extends Error {
  constructor(readonly code: 'revoked' | 'blocked' | 'over-budget' | 'channel-retired', detail: string) { super(`${code}: ${detail}`); }
}

export type Attribution = 'v1' | 'v2' | 'any';
export type ChannelRowStatus = 'active' | 'retired';

export interface ChannelRow {
  readonly ckey: string;
  readonly contract: string;
  readonly channelId: bigint;
  readonly payee: string;
  readonly attribution: Attribution;
  readonly status: ChannelRowStatus;
  readonly last: bigint;
  readonly head: bigint;
  readonly seq: number;
  readonly keyId?: string;
}

export interface KeyRow { readonly keyId: string; readonly build: string; readonly secret: string; readonly publicKey: string; readonly ckey?: string }

export interface AgentRow { readonly revoked: boolean; readonly periodStart: number; readonly periodSpent: bigint }

export interface Lease { readonly token: number }

export const channelKey = (contract: string, channelId: bigint) => `${contract.toLowerCase()}:${channelId}`;

/** A channel's x402 facts as the signer stores them (see `setFacts`). */
export interface ChannelFactsRow { readonly payer: string; readonly salt: bigint; readonly receiverAuthorizer?: string }

export class SignerStore {
  readonly db: DatabaseSync;

  constructor(readonly file: string, readonly instance: string, private readonly now: () => number = Date.now) {
    mkdirSync(path.dirname(file), { recursive: true });
    const fresh = !existsSync(file);
    this.db = new DatabaseSync(file);
    if (fresh) chmodSync(file, 0o600);
    this.db.exec(`
      PRAGMA busy_timeout = 10000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS channels (ckey TEXT PRIMARY KEY, contract TEXT NOT NULL, channel_id TEXT NOT NULL, payee TEXT NOT NULL,
        attribution TEXT NOT NULL, status TEXT NOT NULL, last TEXT NOT NULL, head TEXT NOT NULL, seq INTEGER NOT NULL, key_id TEXT);
      CREATE TABLE IF NOT EXISTS vouchers (ckey TEXT NOT NULL, seq INTEGER NOT NULL, cumulative TEXT NOT NULL, agent_id TEXT NOT NULL,
        fence INTEGER NOT NULL, instance TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (ckey, seq), UNIQUE (ckey, cumulative));
      CREATE TABLE IF NOT EXISTS leases (ckey TEXT PRIMARY KEY, holder TEXT, token INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, revoked INTEGER NOT NULL, period_start INTEGER NOT NULL, period_spent TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS blocks (agent_id TEXT NOT NULL, payee TEXT NOT NULL, PRIMARY KEY (agent_id, payee));
      CREATE TABLE IF NOT EXISTS keys (key_id TEXT PRIMARY KEY, build TEXT NOT NULL, secret TEXT NOT NULL, public_key TEXT NOT NULL, ckey TEXT UNIQUE);
      CREATE TABLE IF NOT EXISTS routes (slot TEXT PRIMARY KEY, ckey TEXT NOT NULL, since_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS channel_facts (ckey TEXT PRIMARY KEY, payer TEXT NOT NULL, salt TEXT NOT NULL);
    `);
    // A per-channel payee secret's payeeAuth (x402 receiverAuthorizer); added after the table first shipped.
    if (!(this.db.prepare('PRAGMA table_info(channel_facts)').all() as any[]).some((c) => c.name === 'receiver_auth')) {
      this.db.exec('ALTER TABLE channel_facts ADD COLUMN receiver_auth TEXT');
    }
  }

  close() { this.db.close(); }

  /** One IMMEDIATE transaction (takes the database write lock up front). */
  tx<T>(f: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try { const r = f(); this.db.exec('COMMIT'); return r; } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }

  // ---- channels -------------------------------------------------------------------------

  private toChannel(r: any): ChannelRow | undefined {
    if (!r) return undefined;
    return {
      ckey: r.ckey, contract: r.contract, channelId: BigInt(r.channel_id), payee: r.payee, attribution: r.attribution, status: r.status,
      last: BigInt(r.last), head: BigInt(r.head), seq: Number(r.seq), ...(r.key_id ? { keyId: r.key_id } : {}),
    };
  }

  channel(ckey: string): ChannelRow | undefined { return this.toChannel(this.db.prepare('SELECT * FROM channels WHERE ckey = ?').get(ckey)); }
  channels(): ChannelRow[] { return this.db.prepare('SELECT * FROM channels ORDER BY rowid').all().map((r) => this.toChannel(r)!); }
  channelById(channelId: bigint): ChannelRow | undefined {
    return this.toChannel(this.db.prepare('SELECT * FROM channels WHERE channel_id = ? ORDER BY rowid LIMIT 1').get(channelId.toString()));
  }

  /** Creates the channel row if missing (pinned per-agent channels); returns the row. */
  ensureChannel(c: { contract: string; channelId: bigint; payee: string; attribution: Attribution }): ChannelRow {
    const ckey = channelKey(c.contract, c.channelId);
    this.tx(() => {
      this.db.prepare(`INSERT OR IGNORE INTO channels (ckey, contract, channel_id, payee, attribution, status, last, head, seq, key_id)
        VALUES (?, ?, ?, ?, ?, 'active', '0', '0', 0, NULL)`).run(ckey, c.contract.toLowerCase(), c.channelId.toString(), c.payee.toLowerCase(), c.attribution);
    });
    return this.channel(ckey)!;
  }

  /**
   * The x402 channel facts only the funder side knows: its auth hash (`payer`) and the open nonce (`salt`), plus the
   * channel's payeeAuth when the payee gave this channel its own payee secret (`receiverAuthorizer`).
   */
  setFacts(ckey: string, f: ChannelFactsRow) {
    this.tx(() => {
      this.db.prepare('INSERT INTO channel_facts (ckey, payer, salt, receiver_auth) VALUES (?, ?, ?, ?) ON CONFLICT(ckey) DO UPDATE SET payer = excluded.payer, salt = excluded.salt, receiver_auth = excluded.receiver_auth')
        .run(ckey, f.payer.toLowerCase(), f.salt.toString(), f.receiverAuthorizer?.toLowerCase() ?? null);
    });
  }
  facts(ckey: string): ChannelFactsRow | undefined {
    const r: any = this.db.prepare('SELECT * FROM channel_facts WHERE ckey = ?').get(ckey);
    return r ? { payer: r.payer, salt: BigInt(r.salt), ...(r.receiver_auth ? { receiverAuthorizer: r.receiver_auth } : {}) } : undefined;
  }

  /**
   * Corrective 402 at the signer: moves the channel forward to a voucher it signed but no longer has (state loss).
   * Never backward: the log holds one voucher per cumulative (UNIQUE), so re-signing a cumulative already signed is
   * refused; a resource server behind it gets the vouchers it missed resent by the client. Returns whether it moved.
   */
  adopt(ckey: string, cumulative: bigint, head: bigint): boolean {
    return this.tx(() => {
      const ch: any = this.db.prepare('SELECT * FROM channels WHERE ckey = ?').get(ckey);
      if (!ch || BigInt(ch.last) >= cumulative) return false;
      this.db.prepare('UPDATE channels SET last = ?, head = ?, seq = ? WHERE ckey = ?').run(cumulative.toString(), head.toString(), Number(ch.seq) + 1, ckey);
      return true;
    });
  }

  setChannelStatus(ckey: string, status: ChannelRowStatus) {
    this.tx(() => { this.db.prepare('UPDATE channels SET status = ? WHERE ckey = ?').run(status, ckey); });
  }

  // ---- keys -----------------------------------------------------------------------------

  addKey(k: { keyId: string; build: string; secret: string; publicKey: string }) {
    this.tx(() => { this.db.prepare('INSERT INTO keys (key_id, build, secret, public_key, ckey) VALUES (?, ?, ?, ?, NULL)').run(k.keyId, k.build, k.secret, k.publicKey); });
  }

  key(keyId: string): KeyRow | undefined {
    const r: any = this.db.prepare('SELECT * FROM keys WHERE key_id = ?').get(keyId);
    return r ? { keyId: r.key_id, build: r.build, secret: r.secret, publicKey: r.public_key, ...(r.ckey ? { ckey: r.ckey } : {}) } : undefined;
  }

  /**
   * Binds an unbound key to a new channel (one key per channel, never shared): refuses a key already bound
   * to any channel, a public key already registered for another key, and a channel that already has a key.
   */
  bindKey(keyId: string, c: { contract: string; channelId: bigint; payee: string; attribution: Attribution }): ChannelRow {
    const ckey = channelKey(c.contract, c.channelId);
    this.tx(() => {
      const k: any = this.db.prepare('SELECT * FROM keys WHERE key_id = ?').get(keyId);
      if (!k) throw new Error(`unknown voucher key ${keyId}`);
      if (k.ckey) throw new Error(`voucher key ${keyId} is already bound to channel ${k.ckey}: one key per channel`);
      const dup: any = this.db.prepare('SELECT key_id FROM keys WHERE public_key = ? AND key_id <> ?').get(k.public_key, keyId);
      if (dup) throw new Error(`voucher key ${keyId} has the same public key as ${dup.key_id}: one key per channel`);
      const ch: any = this.db.prepare('SELECT * FROM channels WHERE ckey = ?').get(ckey);
      if (ch?.key_id) throw new Error(`channel ${ckey} already has voucher key ${ch.key_id}`);
      if (ch && BigInt(ch.seq) > 0n) throw new Error(`channel ${ckey} already has signed vouchers under another key`);
      this.db.prepare(`INSERT INTO channels (ckey, contract, channel_id, payee, attribution, status, last, head, seq, key_id)
        VALUES (?, ?, ?, ?, ?, 'active', '0', '0', 0, ?)
        ON CONFLICT(ckey) DO UPDATE SET key_id = excluded.key_id, attribution = excluded.attribution, payee = excluded.payee`)
        .run(ckey, c.contract.toLowerCase(), c.channelId.toString(), c.payee.toLowerCase(), c.attribution, keyId);
      this.db.prepare('UPDATE keys SET ckey = ? WHERE key_id = ?').run(ckey, keyId);
    });
    return this.channel(ckey)!;
  }

  /** Erases a channel's key material (compromise or rotation); the channel can no longer be signed for. */
  destroyKey(ckey: string) {
    this.tx(() => { this.db.prepare(`UPDATE keys SET secret = '' WHERE ckey = ?`).run(ckey); });
  }

  // ---- routes ---------------------------------------------------------------------------

  route(slot: string): string | undefined { return (this.db.prepare('SELECT ckey FROM routes WHERE slot = ?').get(slot) as any)?.ckey; }
  routes(): Array<{ slot: string; ckey: string; sinceMs: number }> {
    return this.db.prepare('SELECT * FROM routes ORDER BY slot').all().map((r: any) => ({ slot: r.slot, ckey: r.ckey, sinceMs: Number(r.since_ms) }));
  }
  setRoute(slot: string, ckey: string) {
    this.tx(() => {
      this.db.prepare('INSERT INTO routes (slot, ckey, since_ms) VALUES (?, ?, ?) ON CONFLICT(slot) DO UPDATE SET ckey = excluded.ckey, since_ms = excluded.since_ms').run(slot, ckey, this.now());
    });
  }

  // ---- agents, revocations, blocks -----------------------------------------------------

  agent(agentId: string): AgentRow | undefined {
    const r: any = this.db.prepare('SELECT * FROM agents WHERE agent_id = ?').get(agentId);
    return r ? { revoked: !!r.revoked, periodStart: Number(r.period_start), periodSpent: BigInt(r.period_spent) } : undefined;
  }
  setRevoked(agentId: string, revoked: boolean) {
    this.tx(() => {
      // period_start 0: the agent's first voucher opens a fresh period on the policy clock.
      this.db.prepare(`INSERT INTO agents (agent_id, revoked, period_start, period_spent) VALUES (?, ?, 0, '0')
        ON CONFLICT(agent_id) DO UPDATE SET revoked = excluded.revoked`).run(agentId, revoked ? 1 : 0);
    });
  }
  revoked(): string[] { return this.db.prepare('SELECT agent_id FROM agents WHERE revoked = 1 ORDER BY agent_id').all().map((r: any) => r.agent_id); }

  setBlocked(agentId: string, payee: string, blocked: boolean) {
    this.tx(() => {
      if (blocked) this.db.prepare('INSERT OR IGNORE INTO blocks (agent_id, payee) VALUES (?, ?)').run(agentId, payee.toLowerCase());
      else this.db.prepare('DELETE FROM blocks WHERE agent_id = ? AND payee = ?').run(agentId, payee.toLowerCase());
    });
  }
  isBlocked(agentId: string, payee: string): boolean { return !!this.db.prepare('SELECT 1 FROM blocks WHERE agent_id = ? AND payee = ?').get(agentId, payee.toLowerCase()); }
  blocks(): Array<{ agentId: string; payee: string }> { return this.db.prepare('SELECT * FROM blocks ORDER BY agent_id, payee').all().map((r: any) => ({ agentId: r.agent_id, payee: r.payee })); }

  // ---- leases ---------------------------------------------------------------------------

  /** Takes or renews the channel's lease. A new holder gets the next fencing token. Undefined while another holder's lease is live. */
  acquire(ckey: string, leaseMs: number): Lease | undefined {
    return this.tx(() => {
      const now = this.now();
      const l: any = this.db.prepare('SELECT * FROM leases WHERE ckey = ?').get(ckey);
      if (!l) {
        this.db.prepare('INSERT INTO leases (ckey, holder, token, expires_ms) VALUES (?, ?, 1, ?)').run(ckey, this.instance, now + leaseMs);
        return { token: 1 };
      }
      if (l.holder === this.instance && Number(l.expires_ms) > now) {
        this.db.prepare('UPDATE leases SET expires_ms = ? WHERE ckey = ?').run(now + leaseMs, ckey);
        return { token: Number(l.token) };
      }
      if (l.holder && l.holder !== this.instance && Number(l.expires_ms) > now) return undefined;
      const token = Number(l.token) + 1;
      this.db.prepare('UPDATE leases SET holder = ?, token = ?, expires_ms = ? WHERE ckey = ?').run(this.instance, token, now + leaseMs, ckey);
      return { token };
    });
  }

  /** Releases the lease if this instance still holds it with `token` (the token stays, so the next holder gets token + 1). */
  release(ckey: string, token: number) {
    this.tx(() => { this.db.prepare('UPDATE leases SET holder = NULL, expires_ms = 0 WHERE ckey = ? AND holder = ? AND token = ?').run(ckey, this.instance, token); });
  }

  lease(ckey: string): { holder?: string; token: number; expiresMs: number } | undefined {
    const l: any = this.db.prepare('SELECT * FROM leases WHERE ckey = ?').get(ckey);
    return l ? { ...(l.holder ? { holder: l.holder } : {}), token: Number(l.token), expiresMs: Number(l.expires_ms) } : undefined;
  }

  // ---- the sequenced write --------------------------------------------------------------

  /**
   * Commits one signed voucher: fencing check, sequence compare-and-swap, the policy checks that depend on
   * state other instances share (revocation, block, period budget, channel status), the voucher row, the
   * channel's new last/head and the agent's spend, in one transaction. Throws without writing anything
   * otherwise; the caller then discards the signature.
   */
  commit(w: {
    ckey: string; token: number; leaseMs: number; expectSeq: number; agentId: string; payee: string; charge: bigint;
    cumulative: bigint; receiptHead: bigint; periodMs: number; periodBudget: bigint; now: number; record: (periodStart: number, periodSpent: bigint, seq: number) => object;
  }): { seq: number; periodStart: number; periodSpent: bigint; record: object } {
    return this.tx(() => {
      const now = w.now, wall = this.now();
      const l: any = this.db.prepare('SELECT * FROM leases WHERE ckey = ?').get(w.ckey);
      if (!l || l.holder !== this.instance || Number(l.token) !== w.token) {
        throw new StaleLeaseError(`lease on ${w.ckey} lost (token ${w.token}, now ${l?.token} held by ${l?.holder ?? 'nobody'})`);
      }
      const ch: any = this.db.prepare('SELECT * FROM channels WHERE ckey = ?').get(w.ckey);
      if (!ch || Number(ch.seq) !== w.expectSeq || BigInt(ch.last) + w.charge !== w.cumulative) {
        throw new SequenceConflictError(`channel ${w.ckey} moved: seq ${ch?.seq} != ${w.expectSeq}`);
      }
      if (ch.status !== 'active') throw new CommitRefusal('channel-retired', w.ckey);
      const a: any = this.db.prepare('SELECT * FROM agents WHERE agent_id = ?').get(w.agentId);
      if (a?.revoked) throw new CommitRefusal('revoked', w.agentId);
      if (this.db.prepare('SELECT 1 FROM blocks WHERE agent_id = ? AND payee = ?').get(w.agentId, w.payee.toLowerCase())) throw new CommitRefusal('blocked', `${w.agentId} at ${w.payee}`);
      // Same rule as v0.1.0-poc: a period lasts periodMs from the first voucher in it.
      const fresh = !a || now - Number(a.period_start) >= w.periodMs;
      const spent = fresh ? 0n : BigInt(a.period_spent);
      if (spent + w.charge > w.periodBudget) throw new CommitRefusal('over-budget', `${spent} + ${w.charge} > ${w.periodBudget}`);
      const periodStart = fresh ? now : Number(a.period_start), periodSpent = spent + w.charge, seq = w.expectSeq + 1;
      const record = w.record(periodStart, periodSpent, seq);
      this.db.prepare('INSERT INTO vouchers (ckey, seq, cumulative, agent_id, fence, instance, record) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(w.ckey, seq, w.cumulative.toString(), w.agentId, w.token, this.instance, JSON.stringify(record, jsonReplacer));
      this.db.prepare('UPDATE channels SET last = ?, head = ?, seq = ? WHERE ckey = ?').run(w.cumulative.toString(), w.receiptHead.toString(), seq, w.ckey);
      this.db.prepare(`INSERT INTO agents (agent_id, revoked, period_start, period_spent) VALUES (?, 0, ?, ?)
        ON CONFLICT(agent_id) DO UPDATE SET period_start = excluded.period_start, period_spent = excluded.period_spent`).run(w.agentId, periodStart, periodSpent.toString());
      this.db.prepare('UPDATE leases SET expires_ms = ? WHERE ckey = ?').run(wall + w.leaseMs, w.ckey);
      return { seq, periodStart, periodSpent, record };
    });
  }

  // ---- the log --------------------------------------------------------------------------

  /** Voucher records, in signing order (per channel: cumulative order). */
  vouchers<T>(filter: { ckey?: string; afterCumulative?: bigint } = {}): T[] {
    const rows: any[] = filter.ckey
      ? this.db.prepare('SELECT record, cumulative FROM vouchers WHERE ckey = ? ORDER BY seq').all(filter.ckey)
      : this.db.prepare('SELECT record, cumulative FROM vouchers ORDER BY rowid').all();
    return rows.filter((r) => filter.afterCumulative === undefined || BigInt(r.cumulative) > filter.afterCumulative).map((r) => JSON.parse(r.record, jsonReviver));
  }

  /** Writer evidence per voucher: which instance wrote it under which fencing token. */
  writers(ckey: string): Array<{ seq: number; cumulative: bigint; fence: number; instance: string }> {
    return this.db.prepare('SELECT seq, cumulative, fence, instance FROM vouchers WHERE ckey = ? ORDER BY seq').all(ckey)
      .map((r: any) => ({ seq: Number(r.seq), cumulative: BigInt(r.cumulative), fence: Number(r.fence), instance: r.instance }));
  }
}
