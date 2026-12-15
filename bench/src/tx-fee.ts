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

/** Read-only: block time and DUST fee of transactions, by ledger identifier, from the network's indexer. Never prints the URL. */
import { networkConfig, type NetworkName } from '@mn-x402/chain';
const cfg = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
for (const id of process.argv.slice(2)) {
  const r = await fetch(cfg.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: `{ transactions(offset: { identifier: "${id}" }) { hash block { height timestamp } ... on RegularTransaction { fee } } }` }) });
  const j: any = await r.json();
  const t = j?.data?.transactions?.[0];
  console.log(JSON.stringify(t ? { identifier: id, height: t.block.height, time: new Date(Number(t.block.timestamp)).toISOString(), feeDust: t.fee != null ? Number(BigInt(t.fee)) / 1e15 : null }
    : { identifier: id, errors: (j?.errors ?? []).map((e: any) => String(e.message).slice(0, 160)) }));
}
process.exit(0);
