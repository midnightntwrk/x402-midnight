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
 * Funder channel modes (shared channels): which channel an agent pays a vendor through.
 *
 *   'shared' (default)  one channel per (funder, vendor), used by every agent of the funder that may pay that
 *                       vendor; with K > 1 shards for the vendor, K channels, each serving a fixed group of agents
 *   'per-agent'         one channel per (agent, vendor): the v0.1.0-poc behavior
 *
 * A vendor is identified by its payTo (the channel's payee address, hex) on one contract (custody mode). A slot is
 * one channel position in the plan; the policy signer routes an agent's request to its slot's current channel, so a
 * key rotation moves a slot to a new channel without the agents noticing.
 *
 * Shard assignment is rendezvous hashing over (vendor, shard, agentId): deterministic, needs no coordination,
 * and stable when agents join or leave (only the agents of a changed K move). Groups are fixed for a given K but
 * not necessarily equal in size; `planSlots` reports the groups so K can be sized from real demand.
 */
import { createHash, randomBytes } from 'node:crypto';
import { isAgentId } from '@mn-x402/sdk';
import { DurableState } from './store.js';

export type ChannelMode = 'shared' | 'per-agent';

export interface FunderSettings {
  /** Default 'shared'. */
  readonly mode?: ChannelMode;
  /** Shards (channels) per vendor in shared mode, keyed by payee address (hex); default 1. */
  readonly shards?: Readonly<Record<string, number>>;
}

export const DEFAULT_MODE: ChannelMode = 'shared';
export const modeOf = (s: FunderSettings | undefined): ChannelMode => s?.mode ?? DEFAULT_MODE;
export const shardsFor = (s: FunderSettings | undefined, payee: string): number => {
  const k = s?.shards?.[payee.toLowerCase()] ?? s?.shards?.[payee] ?? 1;
  if (!Number.isInteger(k) || k < 1 || k > 64) throw new Error(`shards for ${payee} must be an integer 1-64, got ${k}`);
  return k;
};

/** Rendezvous (highest random weight) shard of an agent at a vendor. */
export function shardOf(agentId: string, payee: string, k: number): number {
  if (k <= 1) return 0;
  let best = 0, bestScore = -1n;
  for (let i = 0; i < k; i++) {
    const h = createHash('sha256').update(`mn-x402:shard:v1\n${payee.toLowerCase()}\n${i}\n${agentId}`).digest();
    const score = h.readBigUInt64BE(0);
    if (score > bestScore) { bestScore = score; best = i; }
  }
  return best;
}

/** The slot an agent's payments to `payee` on `contract` go through. */
export function slotFor(settings: FunderSettings | undefined, contract: string, payee: string, agentId: string): string {
  const c = contract.toLowerCase(), p = payee.toLowerCase();
  if (modeOf(settings) === 'per-agent') return `pa:${c}:${p}:${agentId}`;
  return `sh:${c}:${p}:${shardOf(agentId, p, shardsFor(settings, p))}`;
}

export interface PlannedSlot {
  readonly slot: string;
  readonly contract: string;
  readonly payee: string;
  readonly mode: ChannelMode;
  /** Shard index (shared mode). */
  readonly shard?: number;
  /** The agents routed through this slot (agent ids). */
  readonly agents: readonly string[];
}

/**
 * The channel plan for one contract: one slot per (agent, vendor) in per-agent mode, K slots per vendor in
 * shared mode. `access(agentId)` lists the vendors (payees) an agent may pay; slots with no agent are omitted.
 */
export function planSlots(settings: FunderSettings | undefined, contract: string, agents: readonly string[], access: (agentId: string) => readonly string[]): PlannedSlot[] {
  const mode = modeOf(settings);
  const bySlot = new Map<string, { payee: string; shard?: number; agents: string[] }>();
  for (const a of agents) {
    for (const payee of access(a)) {
      const p = payee.toLowerCase();
      const slot = slotFor(settings, contract, p, a);
      const e = bySlot.get(slot) ?? { payee: p, ...(mode === 'shared' ? { shard: shardOf(a, p, shardsFor(settings, p)) } : {}), agents: [] };
      e.agents.push(a);
      bySlot.set(slot, e);
    }
  }
  return [...bySlot.entries()].sort(([x], [y]) => (x < y ? -1 : 1)).map(([slot, e]) => ({ slot, contract: contract.toLowerCase(), mode, ...e }));
}

/** Attribution a slot's channels require: shared channels carry several agents, so every voucher must name its agent (v2). */
export const attributionFor = (mode: ChannelMode) => (mode === 'shared' ? 'v2' as const : 'any' as const);

/**
 * The funder's agent directory: internal agent name -> pseudonymous agentId (128 random bits, hex), drawn once per
 * funder and kept for the agent's lifetime. The name never leaves the funder; vouchers, payee receipts and on-chain
 * anchors only ever carry the agentId. Durable (a JSON file, mode 600).
 */
export class AgentDirectory {
  private readonly store: DurableState<{ agents: Record<string, string> }>;
  private agents: Record<string, string>;

  constructor(file: string) {
    this.store = new DurableState(file, { agents: {} });
    this.agents = this.store.load().agents;
  }

  /** The agent's id, drawn on first use. */
  idFor(name: string): string {
    const have = this.agents[name];
    if (have) return have;
    let id: string;
    do { id = randomBytes(16).toString('hex'); } while (Object.values(this.agents).includes(id));
    if (!isAgentId(id)) throw new Error('agent id draw failed');
    this.agents = { ...this.agents, [name]: id };
    this.store.save({ agents: this.agents });
    return id;
  }

  /** Reverse lookup for the funder's own reports (agentId -> internal name). */
  nameOf(agentId: string): string | undefined { return Object.entries(this.agents).find(([, id]) => id === agentId)?.[0]; }
  entries(): Array<{ name: string; agentId: string }> { return Object.entries(this.agents).map(([name, agentId]) => ({ name, agentId })); }
}
