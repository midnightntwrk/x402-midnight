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
 * Read-only: which private-state entries a stopped run's stores hold, by NAME only (party secret present or not,
 * channel ids, per-channel fields present). Never prints a value.
 *   MN_NETWORK=preprod npx tsx src/inspect-private-state.ts <run out dir> <contract address> <party>...
 *   MN_STORE_PREFIX=channel-jubjub (unshielded stores; default shielded)
 */
import path from 'node:path';
import { levelPrivateStateProvider } from '@midnightntwrk/midnight-js-level-private-state-provider';
import { privateStatePassword } from '@mn-x402/chain';
const [dir, address, ...parties] = process.argv.slice(2);
const network = process.env.MN_NETWORK ?? 'local';
for (const p of parties) {
  const name = `${process.env.MN_STORE_PREFIX ?? 'shielded'}-${p}`;
  const prov: any = levelPrivateStateProvider({ midnightDbName: path.join(dir, `.state-${p}`), privateStateStoreName: `${name}-private-store`, signingKeyStoreName: `${name}-signing-keys`, accountId: `${name}-${network}`, privateStoragePasswordProvider: () => privateStatePassword(network) } as any);
  try {
    const ps: any = await prov.forContract(address).get(p);
    const ch = ps?.channels ?? {};
    console.log(JSON.stringify({ party: p, found: !!ps, funderSecret: !!ps?.funderSecret, payeeSecret: !!ps?.payeeSecret,
      channels: Object.fromEntries(Object.entries(ch).map(([id, c]: any) => [id, Object.keys(c).filter((k) => c[k] !== undefined)])) }));
  } catch (e) { console.log(JSON.stringify({ party: p, error: String((e as any)?.message ?? e).slice(0, 200) })); }
}
process.exit(0);
