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
 * Request ids a resource server issues for the server-id request binding (spec "Request binding by server id"): a
 * fallback for clients whose scheme code cannot see the HTTP request. Each id is issued for one request (method, path
 * and query, SHA-256 of the body), expires after `ttlMs` (the requirement's maxTimeoutSeconds), and pays for one
 * voucher: a retry of that same voucher passes, any other voucher with the id is refused.
 *
 * Ids live in memory: a restarted server refuses the ids it issued before (`request_id_unknown`), and the client pays
 * again on a fresh 402. Nothing is lost: an id is marked paid only when its voucher is accepted.
 */
import { randomBytes } from 'node:crypto';

/** The request an id was issued for. */
export interface IssuedFor { readonly method: string; readonly path: string; readonly bodyHash: string }

/** Why an id does not pay for a request (each is refused with `request_id_unknown`). */
export class RequestIdRefused extends Error {
  constructor(readonly reason: 'unknown' | 'expired' | 'other-request' | 'already-paid', detail: string) { super(`${reason}: ${detail}`); }
}

interface Issued { readonly facts: IssuedFor; readonly at: number; paidBy?: string }

export class RequestIds {
  private readonly ids = new Map<string, Issued>();
  private readonly now: () => number;
  /** Issued, and refused by reason (for reports). */
  issued = 0;
  readonly refused: Record<RequestIdRefused['reason'], number> = { unknown: 0, expired: 0, 'other-request': 0, 'already-paid': 0 };

  constructor(private readonly o: { ttlMs: number; now?: () => number }) { this.now = o.now ?? Date.now; }

  /** A fresh id for this request: 32 lowercase hex characters (128 random bits). */
  issue(facts: IssuedFor): string {
    this.prune();
    const id = randomBytes(16).toString('hex');
    this.ids.set(id, { facts: { ...facts, method: facts.method.toUpperCase() }, at: this.now() });
    this.issued++;
    return id;
  }

  /**
   * Throws RequestIdRefused unless `id` was issued for this request, has not expired, and is unpaid or paid by this same
   * voucher (`voucher`: a key that identifies one voucher, so a retry passes). No side effects.
   */
  check(id: string, facts: IssuedFor, voucher: string): void {
    const e = this.ids.get(id);
    const refuse = (reason: RequestIdRefused['reason'], detail: string) => { this.refused[reason]++; throw new RequestIdRefused(reason, detail); };
    if (!e) return refuse('unknown', `request id ${id} was not issued by this server`);
    if (this.now() - e.at > this.o.ttlMs) return refuse('expired', `request id ${id} expired`);
    const f = e.facts;
    if (f.method !== facts.method.toUpperCase() || f.path !== facts.path || f.bodyHash !== facts.bodyHash) {
      return refuse('other-request', `request id ${id} was issued for ${f.method} ${f.path}, not ${facts.method.toUpperCase()} ${facts.path} with this body`);
    }
    if (e.paidBy !== undefined && e.paidBy !== voucher) return refuse('already-paid', `request id ${id} already paid for another voucher`);
  }

  /** Marks `id` paid by `voucher` (called when the voucher is accepted). */
  pay(id: string, voucher: string): void {
    const e = this.ids.get(id);
    if (e) e.paidBy ??= voucher;
  }

  /** Whether `id` was issued here (expired or not): a resent entry's id need not be outstanding. */
  has(id: string): boolean { return this.ids.has(id); }

  /** Forgets ids past twice their lifetime (expired ones are kept a while, so they are refused as expired, not unknown). */
  private prune() {
    const cut = this.now() - 2 * this.o.ttlMs;
    for (const [id, e] of this.ids) if (e.at < cut) this.ids.delete(id);
  }
}
