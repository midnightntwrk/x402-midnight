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
 * Drip funder (FR-12), a treasury job. Headroom = deposited - latest signed
 * cumulative, with the latest signed cumulative read from the policy signer's
 * read-only endpoint (GET /channels/:id) and deposited from chain state. When
 * headroom falls below the threshold it tops up by a fixed increment, never past
 * the channel ceiling. It never uses deposited - claimed: claimed lags spend.
 * cumulative - claimed (unsettled credit) is reported as a metric only.
 */
import type { ChainState, TxOutcome } from '@mn-x402/chain';

export interface DripOptions {
  readonly chain: ChainState;
  /** The funder's topUp (funder-only), e.g. `(id, a) => ops.topUp(id, a)`; shielded: builds the deposit coin. */
  readonly topUp: (channelId: bigint, amount: bigint) => Promise<TxOutcome>;
  readonly channelId: bigint;
  /** Reads the policy signer's latest signed cumulative for the channel. */
  readonly latestSigned: (channelId: bigint) => Promise<bigint>;
  /** Top up when headroom falls below this (a floor when `burn` sizing is on). */
  readonly threshold: bigint;
  /** Top-up amount (a floor when `burn` sizing is on). */
  readonly increment: bigint;
  readonly ceiling: bigint;
  /**
   * Sizing from the channel's combined burn (shared channels: every agent of the pair). The burn rate is the
   * latest signed cumulative's growth over `windowMs`; the threshold covers `leadMs` of burn (a top-up's time to
   * land) times `safety`, the increment `refillMs` of burn. Both never go below the fixed values above.
   */
  readonly burn?: { readonly leadMs: number; readonly refillMs: number; readonly safety?: number; readonly windowMs?: number };
  readonly now?: () => number;
}

export interface DripSample {
  readonly deposited: bigint;
  readonly latestSigned: bigint;
  readonly headroom: bigint;
  /** latestSigned - claimed: metric only. */
  readonly unsettled: bigint;
  readonly action: 'none' | 'top-up' | 'at-ceiling' | 'not-open';
  readonly txId?: string;
  /** The sizing in force for this tick (burn sizing: from the measured rate, per hour). */
  readonly threshold?: bigint;
  readonly increment?: bigint;
  readonly burnPerHour?: bigint;
}

export class DripFunder {
  readonly samples: DripSample[] = [];
  private busy = false;
  private readonly seen: Array<{ t: number; signed: bigint }> = [];

  constructor(private readonly o: DripOptions) {}

  /** HTTP reader for PolicySigner's GET /channels/:id. */
  static signerReader(signerUrl: string) {
    return async (id: bigint) => {
      const r = await fetch(new URL(`/channels/${id}`, signerUrl));
      if (!r.ok) throw new Error(`policy signer GET /channels/${id}: ${r.status}`);
      return BigInt(((await r.json()) as any).latestSignedCumulative);
    };
  }

  /** Fixed sizing, or burn sizing from the signed cumulative's growth (never below the fixed floors). */
  private sizing(signed: bigint): { threshold: bigint; increment: bigint; burnPerHour?: bigint } {
    const b = this.o.burn;
    if (!b) return { threshold: this.o.threshold, increment: this.o.increment };
    const now = (this.o.now ?? Date.now)();
    this.seen.push({ t: now, signed });
    const windowMs = b.windowMs ?? 3_600_000;
    while (this.seen.length > 2 && now - this.seen[1].t >= windowMs) this.seen.shift();
    const first = this.seen[0], dt = now - first.t;
    if (dt <= 0) return { threshold: this.o.threshold, increment: this.o.increment };
    const perMs = Number(signed - first.signed) / dt;
    const max = (a: bigint, x: number) => (BigInt(Math.ceil(x)) > a ? BigInt(Math.ceil(x)) : a);
    return {
      threshold: max(this.o.threshold, perMs * b.leadMs * (b.safety ?? 2)),
      increment: max(this.o.increment, perMs * b.refillMs),
      burnPerHour: BigInt(Math.round(perMs * 3_600_000)),
    };
  }

  async tick(): Promise<DripSample | undefined> {
    if (this.busy) return undefined;
    this.busy = true;
    try {
      const view = this.o.chain.channel(this.o.channelId);
      if (!view) return undefined;
      const latestSigned = await this.o.latestSigned(this.o.channelId);
      const { threshold, increment, burnPerHour } = this.sizing(latestSigned);
      const base = { deposited: view.deposited, latestSigned, headroom: view.deposited - latestSigned, unsettled: latestSigned - view.claimed, threshold, increment, ...(burnPerHour !== undefined ? { burnPerHour } : {}) };
      let s: DripSample;
      if (view.status !== 'Open') s = { ...base, action: 'not-open' };
      else if (base.headroom >= threshold) s = { ...base, action: 'none' };
      else if (view.deposited + increment > this.o.ceiling) s = { ...base, action: 'at-ceiling' };
      else {
        const tx = await this.o.topUp(this.o.channelId, increment);
        // Wait for the ToppedUp event so the next tick sees the new deposit (events, not ledger polling).
        await this.o.chain.waitFor(this.o.channelId, (v) => (v?.deposited ?? 0n) >= view.deposited + increment, 300_000);
        s = { ...base, action: 'top-up', txId: tx.txId };
      }
      this.samples.push(s);
      return s;
    } finally { this.busy = false; }
  }
}
