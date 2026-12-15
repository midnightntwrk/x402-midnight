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
 * Read-only: every transaction the indexer has for one unshielded address (unshieldedTransactions subscription,
 * replayed from the start), with its block time, the fee paid in DUST and the UTXOs it created and spent there.
 * Used for the Preprod evidence (setup transactions, leftover-funds accounting). Prints JSON lines; never prints
 * the indexer URL (on Preprod it carries the Blockfrost project id).
 *
 *   MN_NETWORK=preprod npx tsx bench/src/address-txs.ts <mn_addr_...> [since ISO time]
 */
import WebSocket from 'ws';
import { createClient } from 'graphql-ws';
import { networkConfig, type NetworkName } from '@mn-x402/chain';

const [address, since] = process.argv.slice(2);
if (!address?.startsWith('mn_addr_')) { console.error('usage: address-txs.ts <mn_addr_...> [since ISO time]'); process.exit(2); }
const cfg = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
const sinceMs = since ? Date.parse(since) : 0;

const client = createClient({ url: cfg.indexerWs, webSocketImpl: WebSocket, retryAttempts: 0 });
const utxo = 'owner value tokenType intentHash outputIndex';
const query = `subscription ($a: UnshieldedAddress!) { unshieldedTransactions(address: $a) {
  __typename
  ... on UnshieldedTransactionsProgress { highestTransactionId }
  ... on UnshieldedTransaction { transaction { id hash block { height timestamp } ... on RegularTransaction { identifiers fee } }
    createdUtxos { ${utxo} } spentUtxos { ${utxo} } } } }`;

const rows: any[] = [];
let highest = -1;
const sum = (us: any[]) => us.filter((u) => u.owner === address).reduce((a, u) => a + BigInt(u.value), 0n);
await new Promise<void>((resolve, reject) => {
  const timer = setTimeout(() => { stop(); reject(new Error('indexer: no complete replay within 120 s')); }, 120_000);
  const done = () => { clearTimeout(timer); stop(); resolve(); };
  const stop = client.subscribe({ query, variables: { a: address } }, {
    next: (m: any) => {
      if (m.errors) { clearTimeout(timer); stop(); reject(new Error(JSON.stringify(m.errors).slice(0, 300))); return; }
      const e = m.data?.unshieldedTransactions;
      if (e?.__typename === 'UnshieldedTransactionsProgress') { highest = e.highestTransactionId; if (rows.at(-1)?.id >= highest || highest === 0) done(); return; }
      if (e?.__typename === 'UnshieldedTransaction') {
        const t = e.transaction;
        rows.push({ id: t.id, hash: t.hash, identifier: t.identifiers?.at(-1), height: t.block.height, time: new Date(Number(t.block.timestamp)).toISOString(),
          feeDust: t.fee != null ? Number(BigInt(t.fee)) / 1e15 : null,
          created: e.createdUtxos.filter((u: any) => u.owner === address).map((u: any) => u.value),
          spent: e.spentUtxos.filter((u: any) => u.owner === address).map((u: any) => u.value),
          net: (sum(e.createdUtxos) - sum(e.spentUtxos)).toString() });
        if (highest >= 0 && t.id >= highest) done();
      }
    },
    error: (err) => { clearTimeout(timer); reject(err instanceof Error ? err : new Error(String((err as any)?.message ?? 'subscription error'))); },
    complete: () => done(),
  });
});
await client.dispose();
for (const r of rows.filter((r) => Date.parse(r.time) >= sinceMs)) console.log(JSON.stringify(r));
process.exit(0);
