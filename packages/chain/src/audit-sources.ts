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
 * What the audit viewer reads, behind one interface (rule 13: the audit viewer service never
 * reads events or ledger fields itself). The indexer implementation serves the CLI and the
 * audit-viewer web page; the simulator implementation serves tests. Read-only: no wallet.
 */
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import { contractModule, type BuildName } from '@mn-x402/contracts/channel';
import { shieldedModule as SJ } from '@mn-x402/contracts/shielded';
import { unshieldedChainState, indexerEventSource, ledgerChannelRegistry, type ObservedEvent, type ChannelRegistry } from './chain-state.js';
import { indexerShieldedAccess, shieldedAuditLog, type AuditedEvent, type SimShieldedChain } from './shielded.js';
import type { SimChain } from './channel-ops.js';
import type { NetworkConfig } from './config.js';
import { readContractState } from './providers.js';

export type Custody = 'unshielded' | 'shielded';
export interface ContractKind { readonly custody: Custody; readonly build: BuildName }

export interface AuditSources {
  /** The contract's custody mode and verifier build, from its ledger shape; undefined if no such contract. */
  detect(address: string): Promise<ContractKind | undefined>;
  /** Every channel event of an unshielded contract, from the earliest block. */
  unshieldedHistory(address: string): Promise<readonly ObservedEvent[]>;
  registry(address: string, build: BuildName): ChannelRegistry;
  /** Every shielded channel event with its auditor record, decrypted with the auditor key. */
  shieldedLog(address: string, auditorSk: bigint): Promise<AuditedEvent[]>;
  /** The auditor public key a shielded deployment sealed (SR-13: checked against the viewer's own key). */
  shieldedAuditorKey(address: string): Promise<{ x: bigint; y: bigint }>;
}

/** Shape-based detection over a contract's ledger state. A build cannot be told apart before its first channel. */
export function detectKind(data: unknown): ContractKind | undefined {
  const parses = (f: () => any) => { try { const l = f(); for (const _ of l.channels) break; return true; } catch { return false; } };
  if (parses(() => SJ.ledger(data))) return { custody: 'shielded', build: 'jubjub' };
  if (parses(() => contractModule('jubjub').ledger(data))) return { custody: 'unshielded', build: 'jubjub' };
  if (parses(() => contractModule('p256').ledger(data))) return { custody: 'unshielded', build: 'p256' };
  return undefined;
}

async function replay(source: ReturnType<typeof indexerEventSource>, address: string) {
  const st = unshieldedChainState(address, source);
  try { await st.ready(); return st.history(); } finally { st.stop(); }
}

export function indexerAuditSources(config: Pick<NetworkConfig, 'indexerHttp' | 'indexerWs'>): AuditSources {
  const pdp = indexerPublicDataProvider(config.indexerHttp, config.indexerWs);
  return {
    async detect(address) {
      const cs: any = await readContractState(pdp, address);
      return cs ? detectKind(cs.data) : undefined;
    },
    unshieldedHistory: (address) => replay(indexerEventSource(pdp, address), address),
    registry: (address, build) => ledgerChannelRegistry(pdp, build, address),
    shieldedLog: (address, sk) => shieldedAuditLog(indexerEventSource(pdp, address), indexerShieldedAccess(pdp, config.indexerHttp, address), sk),
    shieldedAuditorKey: async (address) => (await indexerShieldedAccess(pdp, config.indexerHttp, address).ledger()).auditorKey,
  };
}

/** Simulator deployments as audit sources (tests). */
export function simAuditSources(chains: { unshielded?: readonly SimChain[]; shielded?: readonly SimShieldedChain[] }): AuditSources {
  const u = new Map((chains.unshielded ?? []).map((c) => [c.contractAddress, c]));
  const s = new Map((chains.shielded ?? []).map((c) => [c.contractAddress, c]));
  return {
    async detect(address) {
      if (s.has(address)) return { custody: 'shielded', build: 'jubjub' };
      const c = u.get(address);
      return c ? { custody: 'unshielded', build: c.sim.build } : undefined;
    },
    async unshieldedHistory(address) {
      const st = unshieldedChainState(address, u.get(address)!.eventSource());
      try { await st.ready(); return st.history(); } finally { st.stop(); }
    },
    registry: (address) => u.get(address)!.registry(),
    shieldedLog: (address, sk) => { const c = s.get(address)!; return shieldedAuditLog(c.eventSource(), c.access(), sk); },
    shieldedAuditorKey: async (address) => (await s.get(address)!.access().ledger()).auditorKey,
  };
}
