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
 * leak-scan.ts -- SPEC shielded test 2. Pulls every transaction, contract action,
 * ledger-state snapshot and event for the given contracts from the indexer and searches
 * the raw bytes (and the decoded transaction text) for every amount used, as u64 / u128 /
 * Field in both endiannesses and as decimal, and for every payout key. Run on a
 * shielded lifecycle it must find nothing; run on an unshielded one (positive control)
 * it must find the amounts.
 */
import * as ledger from '@midnightntwrk/ledger-v9';

export type Scope = string;
export interface TxRef { label: string; txId: string; scope: Scope }
export interface Needle { what: string; hex?: string; dec?: string; text?: string }
export interface Hit { dump: string; scope: Scope; needle: string }

const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);

async function gql(indexerHttp: string, query: string) {
  const r = await fetch(indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query }) });
  const j: any = await r.json();
  if (j.errors) throw new Error(JSON.stringify(j.errors).slice(0, 400));
  return j.data;
}

export async function collectDumps(indexerHttp: string, txs: readonly TxRef[], contracts: ReadonlyArray<{ address: string; scope: Scope }>) {
  const dumps: Record<string, any> = {};
  for (const t of txs) {
    const d = (await gql(indexerHttp, `{ transactions(offset: { identifier: "${t.txId}" }) { hash raw ... on RegularTransaction { zswapStartIndex zswapEndIndex fee }
      contractActions { address state zswapState ... on ContractCall { entryPoint } } zswapLedgerEvents { id raw } } }`)).transactions[0];
    if (!d) { dumps[t.label] = { scope: t.scope, missing: true }; continue; }
    try { d.decoded = ledger.Transaction.deserialize('signature', 'proof', 'binding', Buffer.from(d.raw, 'hex')).toString(); } catch (e) { d.decoded = `deserialize failed: ${e}`; }
    dumps[t.label] = { scope: t.scope, ...d };
  }
  for (const c of contracts) {
    dumps[`${c.scope}:final-state`] = { scope: c.scope, ...(await gql(indexerHttp, `{ contractAction(address: "${c.address}") { state zswapState } }`)).contractAction };
    const events: any[] = [];
    for (let offset = 0; ; offset += 100) {
      const page = (await gql(indexerHttp, `{ contractEvents(filter: { contractAddress: "${c.address}" }, limit: 100, offset: ${offset}) { id raw } }`)).contractEvents ?? [];
      events.push(...page);
      if (page.length < 100) break;
    }
    dumps[`${c.scope}:events`] = { scope: c.scope, events };
  }
  return dumps;
}

/**
 * True when none of the value's low 4 bytes is zero. Test amounts must be like this
 * (SPEC shielded test 2): a value with zero bytes encodes to long zero runs that also
 * occur in unrelated data, so its needles would be weak or match by accident. With every
 * amount zero-free in its low 4 bytes, every amount is scanned and no size threshold applies.
 */
export const zeroFreeLow4 = (v: bigint) => v > 0n && [0n, 1n, 2n, 3n].every((i) => ((v >> (8n * i)) & 0xffn) !== 0n);

export function needlesFor(amounts: Record<string, bigint>, keys: Record<string, Uint8Array | string>, fields: Record<string, bigint> = {}): Needle[] {
  const bad = Object.entries(amounts).filter(([, v]) => !zeroFreeLow4(v)).map(([k, v]) => `${k}=${v}`);
  if (bad.length) throw new Error(`leak scan: test amounts must have no zero byte in their low 4 bytes: ${bad.join(', ')}`);
  const enc = (v: bigint, n: number) => { const be = v.toString(16).padStart(n * 2, '0'); return { be, le: Buffer.from(be, 'hex').reverse().toString('hex') }; };
  const out: Needle[] = [];
  for (const [what, v] of Object.entries(amounts)) {
    for (const n of [8, 16, 32]) { const e = enc(v, n); out.push({ what: `${what} u${n * 8} BE`, hex: e.be }, { what: `${what} u${n * 8} LE`, hex: e.le }); }
    out.push({ what: `${what} decimal`, dec: v.toString() });
  }
  for (const [what, k] of Object.entries(keys)) out.push({ what, hex: (typeof k === 'string' ? k : Buffer.from(k).toString('hex')).toLowerCase() });
  for (const [what, f] of Object.entries(fields)) { const e = enc(f, 32); out.push({ what: `${what} LE`, hex: e.le }, { what: `${what} BE`, hex: e.be }); }
  return out;
}

export function scan(dumps: Record<string, any>, needles: readonly Needle[]): Hit[] {
  const hits: Hit[] = [];
  for (const [label, d] of Object.entries(dumps)) {
    const blob = JSON.stringify(d, big).toLowerCase();
    for (const n of needles) {
      const found = n.hex ? blob.includes(n.hex) : n.text ? blob.includes(n.text.toLowerCase()) : new RegExp(`(^|[^0-9a-f])${n.dec}([^0-9a-f]|$)`).test(blob);
      if (found) hits.push({ dump: label, scope: d.scope, needle: n.what });
    }
  }
  return hits;
}
