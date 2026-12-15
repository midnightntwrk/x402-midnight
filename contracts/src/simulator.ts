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
 * The channel contract in the compact-runtime simulator: one deployment with a
 * running token balance, the payouts of every call, and its raw Misc events.
 * Used by the contract tests and, through packages/chain's simulator backend, by
 * the SDK and service tests.
 */
import * as RT from '@midnight-ntwrk/compact-runtime';
import { contractModule, decodeSimulatorEvent, type BuildName, type ChannelEvent } from './channel.js';
import { witnesses, type ChannelPrivateState } from './witnesses.js';

export const SIM_COIN = '0'.repeat(64);

export interface SimPayout { to: string; amount: bigint }
/** A Misc event as the indexer would serve it: hex name and hex payload. */
export interface RawMiscEvent { name: string; payload: string }
export interface SimCallOut {
  result: any;
  events: ChannelEvent[];
  raw: RawMiscEvent[];
  payouts: SimPayout[];
  received: bigint;
}

export class ChannelSimulator {
  readonly contract: any;
  readonly mod: any;
  readonly address: string = RT.sampleContractAddress();
  readonly colorHex: string;
  state: any;
  balance = 0n;

  private constructor(readonly build: BuildName, readonly color: Uint8Array) {
    this.mod = contractModule(build);
    this.contract = new this.mod.Contract(witnesses);
    this.colorHex = Buffer.from(color).toString('hex');
  }

  static async deploy(build: BuildName, color: Uint8Array): Promise<ChannelSimulator> {
    const s = new ChannelSimulator(build, color);
    const ctor = await s.contract.initialState(RT.createConstructorContext({}, SIM_COIN), color);
    s.state = ctor.currentContractState;
    return s;
  }

  async call(circuit: string, ps: ChannelPrivateState, args: unknown[], time: number): Promise<SimCallOut> {
    const ctx = RT.createCircuitContext({
      circuitId: circuit, contractAddress: this.address, coinPublicKeyOrZswapState: SIM_COIN,
      contractState: this.state, privateState: ps, time,
    });
    const r = await this.contract.circuits[circuit](ctx, ...args);
    const qc = r.context.callContext.currentQueryContext;
    this.state = qc.state;
    const eff = qc.effects;
    const payouts: SimPayout[] = [];
    for (const [[token, to], amount] of eff.claimedUnshieldedSpends) {
      if (token.raw !== this.colorHex) throw new Error(`unexpected token ${token.raw}`);
      payouts.push({ to: to.address, amount });
    }
    payouts.sort((x, y) => x.to.localeCompare(y.to)); // effects are a map: order is not meaningful
    let received = 0n;
    for (const [token, amount] of eff.unshieldedInputs) {
      if (token.raw !== this.colorHex) throw new Error(`unexpected token ${token.raw}`);
      received += amount;
    }
    this.balance += received - payouts.reduce((a, p) => a + p.amount, 0n);
    const rawEvents: any[] = r.context.events ?? [];
    const raw = rawEvents.map((ev) => {
      const full = new Uint8Array(288);
      full.set(ev?.data?.content?.value?.[0] ?? new Uint8Array());
      return { name: Buffer.from(full.slice(0, 32)).toString('hex'), payload: Buffer.from(full.slice(32)).toString('hex') };
    });
    const events = rawEvents.map(decodeSimulatorEvent).filter(Boolean) as ChannelEvent[];
    return { result: r.result, events, raw, payouts, received };
  }

  channel(id: bigint) { return this.mod.ledger(this.state).channels.lookup(id); }
  has(id: bigint) { return this.mod.ledger(this.state).channels.member(id); }
}
