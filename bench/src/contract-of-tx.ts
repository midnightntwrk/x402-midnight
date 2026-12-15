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

/** Read-only: the contract address(es) a transaction (by hash) acted on, from the network's indexer. */
import { networkConfig, type NetworkName } from '@mn-x402/chain';
const cfg = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
const r = await fetch(cfg.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ query: `{ transactions(offset: { hash: "${process.argv[2]}" }) { block { height } contractActions { address __typename } } }` }) });
const j: any = await r.json();
console.log(JSON.stringify(j?.data ?? { errors: (j?.errors ?? []).map((e: any) => String(e.message).slice(0, 160)) }));
process.exit(0);
