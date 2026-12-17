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
 * The shielded channel contract in the compact-runtime simulator: one deployment,
 * with each call's shielded outputs (value, recipient, contract-owned or not) and its
 * raw Misc events as the indexer would serve them (hex name, hex payload).
 */
import * as RT from '@midnight-ntwrk/compact-runtime';
import { shieldedModule as SJ, shieldedWitnesses, recordKeyOf, recordBase, decryptRecord, randomField, type ShieldedPrivateState } from './shielded.js';

export const SHIELDED_SIM_COIN = '0'.repeat(64);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

export interface ShieldedSimOut {
  result: any;
  outputs: Array<{ value: bigint; to: string; contract: boolean }>;
  events: string[];
  raw: Array<{ name: string; payload: string }>;
}

/** Simulator only: fixed entropy for the records' ephemeral scalar instead of fresh entropy per call (vectors, tests). */
export type ShieldedSimPrivateState = ShieldedPrivateState & { readonly fixedEntropy?: bigint };
const simWitnesses = {
  ...shieldedWitnesses,
  ephemeralEntropy: (ctx: { privateState: ShieldedSimPrivateState }): [ShieldedSimPrivateState, bigint] =>
    [ctx.privateState, ctx.privateState.fixedEntropy ?? randomField()],
};

export class ShieldedChannelSimulator {
  readonly contract = new SJ.Contract(simWitnesses as typeof shieldedWitnesses);
  readonly address = RT.sampleContractAddress();
  state: any;

  static async deploy(color: Uint8Array, auditorPk: unknown) {
    const s = new ShieldedChannelSimulator();
    const c = await s.contract.initialState(RT.createConstructorContext({ channels: {} }, SHIELDED_SIM_COIN), color, auditorPk);
    s.state = c.currentContractState;
    return s;
  }

  async call(circuit: string, ps: ShieldedSimPrivateState, args: unknown[], time: number): Promise<ShieldedSimOut> {
    const ctx = RT.createCircuitContext({ circuitId: circuit, contractAddress: this.address, coinPublicKeyOrZswapState: SHIELDED_SIM_COIN, contractState: this.state, privateState: ps, time });
    const r = await this.contract.circuits[circuit](ctx, ...args);
    this.state = r.context.callContext.currentQueryContext.state;
    const z: any = Object.values(r.context.zswapLocalStates ?? {})[0];
    const outputs = (z?.outputs ?? []).map((o: any) => ({ value: o.coinInfo.value, to: hex(o.recipient.is_left ? o.recipient.left.bytes : o.recipient.right.bytes), contract: !o.recipient.is_left }));
    const raw = (r.context.events ?? []).map((e: any) => {
      const full = new Uint8Array(288);
      full.set(e?.data?.content?.value?.[0] ?? new Uint8Array());
      return { name: hex(full.slice(0, 32)), payload: hex(full.slice(32)) };
    });
    const events = raw.map((e: { name: string }) => Buffer.from(e.name, 'hex').toString('utf8').replace(/\0+$/, ''));
    return { result: r.result, outputs, events, raw };
  }

  ledger() { return SJ.ledger(this.state); }
  channel(id: bigint) { return this.ledger().channels.lookup(id); }
  record(id: bigint, seq: bigint, who: 0 | 1 | 2) { return [...this.ledger().records.lookup(recordKeyOf(id, seq, who))] as bigint[]; }
  ephemeral(id: bigint, seq: bigint) { return this.ledger().ephemerals.lookup(recordBase(id, seq)); }
  read(id: bigint, seq: bigint, who: 0 | 1 | 2, sk: bigint) { return decryptRecord(this.record(id, seq, who), this.ephemeral(id, seq), sk); }
}
