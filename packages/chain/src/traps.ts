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
 * WASM traps from midnight-js / compact-runtime (`RuntimeError: unreachable`).
 *
 * Exactly one trap is expected and retried: building a shielded spend with a wrong
 * `mt_index` candidate for the channel coin, which midnight-js reports as a trap
 * instead of an error (docs/notes/midnight-js-wrong-mt-index-trap.md). That retry
 * lives in the candidate search in shielded.ts, is capped, and logs every trap with
 * its context. A trap anywhere else is a bug: it is logged and thrown as a
 * WasmTrapError, never retried.
 */

export interface TrapEvent {
  readonly t: string;
  /** 'mt-index-candidate': inside the candidate search (retried); 'outside': anywhere else (fatal). */
  readonly where: 'mt-index-candidate' | 'outside';
  readonly circuit: string;
  readonly channelId?: string;
  /** Candidate search only. */
  readonly candidate?: number;
  readonly window?: readonly [number, number];
  readonly attempt?: number;
  readonly message: string;
}

const TRAP = /RuntimeError: unreachable/;

export const isWasmTrap = (e: unknown): boolean => TRAP.test(String((e as any)?.message ?? e));

export class WasmTrapError extends Error {
  constructor(readonly trap: TrapEvent, readonly cause?: unknown) {
    super(`WASM trap outside the mt_index candidate search (${trap.circuit}${trap.channelId ? `, channel ${trap.channelId}` : ''}): ${trap.message}`);
    this.name = 'WasmTrapError';
  }
}

/** Every trap seen by this process, in order (the harness reports them). */
export const trapLog: TrapEvent[] = [];

let logger: (e: TrapEvent) => void = (e) => console.error(JSON.stringify({ event: 'wasm-trap', ...e }));

/** Route trap events to the caller's log (bench harness). */
export function setTrapLogger(l: (e: TrapEvent) => void) { logger = l; }

export function reportTrap(e: Omit<TrapEvent, 't' | 'message'> & { error: unknown }): TrapEvent {
  const { error, ...rest } = e;
  const ev: TrapEvent = { t: new Date().toISOString(), ...rest, message: String((error as any)?.message ?? error).slice(0, 400) };
  trapLog.push(ev);
  logger(ev);
  return ev;
}

/** Rethrow `e` as a WasmTrapError (logged) if it is a trap; otherwise return it unchanged. */
export function trapOutside(e: unknown, circuit: string, channelId?: bigint): unknown {
  if (!isWasmTrap(e)) return e;
  return new WasmTrapError(reportTrap({ where: 'outside', circuit, ...(channelId !== undefined ? { channelId: channelId.toString() } : {}), error: e }), e);
}

/** Cap on candidate mt_index attempts per spend (the coin's creating-tx window is a few outputs). */
export const maxCandidates = () => Number(process.env.MN_MT_INDEX_MAX_CANDIDATES ?? 16);
