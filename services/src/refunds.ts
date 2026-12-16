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
 * Unshielded RefundPending refunds (contract revision v0.4.0, option A): after a payee close that leaves a remainder,
 * finalizeExit pays it to the channel's committed refund address in its own transaction. Anyone may submit it; the
 * funder is responsible for it (FunderChannels), and the payee side submits it only when opted in (ChannelManager
 * `payeeRefunds`). Nothing is lost while a channel waits in RefundPending: the funds can go only to the committed
 * refund address.
 *
 * RefundRetrier submits finalizeExit for a channel without blocking its caller, one attempt in flight per channel,
 * with exponential backoff between failed attempts and an attempt cap. Each failure is logged with its reason; giving
 * up is logged at alert level.
 */
import type { TxOutcome } from '@mn-x402/chain';

export interface RefundPolicy {
  /** Attempts per channel before giving up (default 6). */
  readonly attempts: number;
  /** Delay after the first failure (default 30 s); doubles after each further failure. */
  readonly baseDelayMs: number;
  /** Longest delay between attempts (default 30 min). */
  readonly maxDelayMs: number;
}

export const DEFAULT_REFUND_POLICY: RefundPolicy = { attempts: 6, baseDelayMs: 30_000, maxDelayMs: 30 * 60_000 };

export interface RefundRetrierOptions {
  /** Submits finalizeExit for the channel. */
  readonly submit: (channelId: bigint) => Promise<TxOutcome>;
  /** The channel's current status from chain state ('RefundPending' to act). */
  readonly status: (channelId: bigint) => string | undefined;
  readonly policy?: Partial<RefundPolicy>;
  readonly now?: () => number;
  /** Structured log: 'refund-submitted', 'refund-failed' (with reason), and 'refund-gave-up' at level 'alert'. */
  readonly log?: (e: Record<string, unknown>) => void;
  readonly onRefunded?: (channelId: bigint, r: TxOutcome) => void;
  /** Who submits (for the log): 'funder' or 'payee'. */
  readonly who: 'funder' | 'payee';
}

interface Entry { attempts: number; nextAt: number; inFlight?: Promise<void>; gaveUp: boolean; done: boolean }

export class RefundRetrier {
  readonly policy: RefundPolicy;
  private readonly entries = new Map<bigint, Entry>();
  private readonly now: () => number;

  constructor(private readonly o: RefundRetrierOptions) {
    this.policy = { ...DEFAULT_REFUND_POLICY, ...o.policy };
    if (!(this.policy.attempts >= 1)) throw new Error('refund attempts must be >= 1');
    this.now = o.now ?? Date.now;
  }

  /** Attempts made for a channel so far, and whether the retrier gave up on it. */
  stateOf(channelId: bigint): { attempts: number; gaveUp: boolean; done: boolean } | undefined {
    const e = this.entries.get(channelId);
    return e && { attempts: e.attempts, gaveUp: e.gaveUp, done: e.done };
  }

  /**
   * Starts finalizeExit for the channel when it is RefundPending, no attempt is in flight, the backoff has elapsed
   * and the cap is not reached. Never waits for the transaction: the returned promise is the attempt, for tests.
   */
  poke(channelId: bigint): Promise<void> | undefined {
    if (this.o.status(channelId) !== 'RefundPending') return undefined;
    let e = this.entries.get(channelId);
    if (!e) { e = { attempts: 0, nextAt: 0, gaveUp: false, done: false }; this.entries.set(channelId, e); }
    if (e.inFlight || e.gaveUp || e.done || this.now() < e.nextAt) return e.inFlight;
    const entry = e;
    entry.attempts++;
    const attempt = entry.attempts;
    entry.inFlight = this.o.submit(channelId).then((r) => {
      entry.done = true;
      this.o.log?.({ event: 'refund-submitted', who: this.o.who, channelId: String(channelId), attempt, txId: r.txId });
      this.o.onRefunded?.(channelId, r);
    }, (err) => {
      const reason = String((err as Error)?.message ?? err).slice(0, 300);
      // Lost a race (someone else's finalizeExit landed first): nothing left to do.
      if (this.o.status(channelId) === 'Closed') { entry.done = true; this.o.log?.({ event: 'refund-not-needed', who: this.o.who, channelId: String(channelId), attempt, reason }); return; }
      this.o.log?.({ event: 'refund-failed', who: this.o.who, channelId: String(channelId), attempt, reason });
      if (attempt >= this.policy.attempts) {
        entry.gaveUp = true;
        this.o.log?.({ level: 'alert', event: 'refund-gave-up', who: this.o.who, channelId: String(channelId), attempts: attempt, reason,
          note: 'the channel stays RefundPending; the funds can go only to its committed refund address (submit finalizeExit by hand)' });
        return;
      }
      entry.nextAt = this.now() + Math.min(this.policy.baseDelayMs * 2 ** (attempt - 1), this.policy.maxDelayMs);
    }).finally(() => { entry.inFlight = undefined; });
    return entry.inFlight;
  }

  /** Clears the give-up and backoff for a channel (an operator retry). */
  reset(channelId: bigint) { this.entries.delete(channelId); }

  /** Waits for every attempt in flight (tests, shutdown). */
  async idle() { await Promise.all([...this.entries.values()].map((e) => e.inFlight)); }
}
