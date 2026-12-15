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
 * verifier-keys.ts -- does a deployed contract run the circuits we compiled? Reads the contract's state from the
 * network's indexer and compares each operation's onchain verifier key, byte for byte, with `<keys dir>/<circuit>.verifier`
 * from a compile (e.g. a tag's source compiled fresh). Read-only: no wallet, nothing sent.
 *
 *   MN_NETWORK=stagenet npx tsx src/verifier-keys.ts <contract address> <compiled keys dir> [<more keys dirs>...]
 *
 * Prints one line per circuit and exits 1 unless every onchain operation matches a compiled key in every keys dir and
 * every compiled circuit is deployed.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import { networkConfig, readContractState, type NetworkName } from '@mn-x402/chain';

const [address, ...dirs] = process.argv.slice(2);
if (!address || !dirs.length) { console.error('usage: verifier-keys.ts <contract address> <keys dir>...'); process.exit(2); }
const N = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex').slice(0, 16);
const name = (op: string | Uint8Array) => (typeof op === 'string' ? op : Buffer.from(op).toString('utf8'));

const cs: any = await readContractState(indexerPublicDataProvider(N.indexerHttp, N.indexerWs), address);
if (!cs) { console.error(`no contract state at ${address}`); process.exit(1); }
const onchain = new Map<string, Uint8Array>((cs.operations() as Array<string | Uint8Array>).map((op) => [name(op), cs.operation(op).verifierKey as Uint8Array]));
let ok = true;
for (const dir of dirs) {
  const compiled = new Map(readdirSync(dir).filter((f) => f.endsWith('.verifier')).map((f) => [f.replace(/\.verifier$/, ''), new Uint8Array(readFileSync(path.join(dir, f)))]));
  console.log(`== ${address} vs ${dir}`);
  for (const c of [...new Set([...onchain.keys(), ...compiled.keys()])].sort()) {
    const a = onchain.get(c), b = compiled.get(c);
    const same = !!a && !!b && a.length === b.length && Buffer.from(a).equals(Buffer.from(b));
    if (!same) ok = false;
    console.log(`${same ? 'SAME' : 'DIFF'}  ${c.padEnd(14)} onchain ${a ? `${a.length} B sha256 ${sha(a)}` : 'absent'}  compiled ${b ? `${b.length} B sha256 ${sha(b)}` : 'absent'}`);
  }
}
console.log(ok ? '== every circuit identical' : '== NOT identical');
process.exit(ok ? 0 : 1);
