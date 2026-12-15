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
 * The two panes of the M3 demo (SPEC "Audit viewer output").
 *
 * Public observer: what anyone reads from the stock indexer for a channel contract, with
 * no key at all: every contract event (Misc channel events decoded with the PUBLIC event
 * codec, plus the standard shielded/unshielded token events), the transactions that
 * carried them (hash, block, fee, entry point) and their unshielded outputs.
 *
 * Auditor: the audit viewer's reconstruction (FR-21): unshielded from the public events,
 * shielded with the auditor secret key only, both reconciled with the ledger and the
 * signer/payee exports.
 */
import { decodeIndexerEvent } from '@mn-x402/contracts/channel';
import { decodeShieldedEvent } from '@mn-x402/contracts/shielded';
import { SPECK_PER_DUST } from '@mn-x402/chain';
import type { AuditReport } from '@mn-x402/services';

export interface ObserverTx {
  readonly hash: string;
  readonly height: number;
  readonly timestamp: string;
  readonly feeDust: number;
  readonly entryPoints: string[];
  readonly events: Array<Record<string, unknown>>;
  readonly unshieldedOutputs: Array<{ owner: string; tokenType: string; value: string }>;
}

export interface ObserverView {
  readonly contractAddress: string;
  readonly custody: 'unshielded' | 'shielded';
  readonly transactions: ObserverTx[];
}

async function gql(indexerHttp: string, query: string) {
  const r = await fetch(indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query }) });
  const j: any = await r.json();
  if (j.errors) throw new Error(JSON.stringify(j.errors).slice(0, 400));
  return j.data;
}

const str = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);

/** Everything a key-less observer gets from the indexer for one contract. */
export async function publicObserverView(indexerHttp: string, contractAddress: string, custody: 'unshielded' | 'shielded'): Promise<ObserverView> {
  const events: any[] = [];
  for (let offset = 0; ; offset += 100) {
    const page = (await gql(indexerHttp, `{ contractEvents(filter: { contractAddress: "${contractAddress}" }, limit: 100, offset: ${offset}) {
      id __typename
      ... on MiscContractEvent { name payload }
      ... on UnshieldedReceiveEvent { recipient { kind userAddress contractAddress } tokenType amount }
      ... on UnshieldedSpendEvent { sender { kind userAddress contractAddress } tokenType amount }
      ... on ShieldedReceiveEvent { commitment }
      ... on ShieldedSpendEvent { nullifier }
      transaction { hash block { height timestamp } ... on RegularTransaction { fee }
        contractActions { address ... on ContractCall { entryPoint } }
        unshieldedCreatedOutputs { owner tokenType value } } } }`)).contractEvents ?? [];
    events.push(...page);
    if (page.length < 100) break;
  }
  const byTx = new Map<string, ObserverTx>();
  for (const e of events.sort((a, b) => a.id - b.id)) {
    const t = e.transaction;
    let tx = byTx.get(t.hash);
    if (!tx) {
      tx = {
        hash: t.hash, height: t.block?.height, timestamp: t.block?.timestamp, feeDust: Number(BigInt(t.fee ?? 0)) / Number(SPECK_PER_DUST),
        entryPoints: (t.contractActions ?? []).filter((a: any) => a.address === contractAddress && a.entryPoint).map((a: any) => a.entryPoint),
        events: [], unshieldedOutputs: (t.unshieldedCreatedOutputs ?? []).map((o: any) => ({ owner: o.owner, tokenType: o.tokenType, value: String(o.value) })),
      };
      byTx.set(t.hash, tx);
    }
    if (e.__typename === 'MiscContractEvent') {
      const decoded = custody === 'unshielded' ? decodeIndexerEvent({ name: e.name, payload: e.payload }) : decodeShieldedEvent(e.name, e.payload);
      tx.events.push({ kind: 'channel', ...(JSON.parse(JSON.stringify(decoded ?? { undecodable: e.name }, str))) });
    } else {
      const { id: _i, __typename, transaction: _t, ...fields } = e;
      const party = (a: any) => (a ? a.userAddress ?? a.contractAddress : undefined);
      tx.events.push({ kind: __typename, ...fields, ...(fields.recipient ? { recipient: party(fields.recipient) } : {}), ...(fields.sender ? { sender: party(fields.sender) } : {}) });
    }
  }
  return { contractAddress, custody, transactions: [...byTx.values()] };
}

/** One auditor-pane row per action, from the audit viewer's report. */
export const auditorRows = (rep: AuditReport) => rep.channels.flatMap((c) => c.timeline.map((t) => ({ channelId: c.channelId.toString(), ...JSON.parse(JSON.stringify(t, str)) })));
