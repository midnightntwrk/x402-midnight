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

// contracts/verifier-keys.json: the sha256 of every channel circuit's verifier key for this revision, the expected
// keys the services compare a deployed contract against (revision check). Needs a full-key compile (`npm run compact`
// in contracts/; CI compiles with --skip-zk and has no keys).
//   node scripts/verifier-manifest.mjs           writes the manifest from contracts/src/managed/*/keys
//   node scripts/verifier-manifest.mjs --check   exits 1 unless the compiled keys match the manifest exactly
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const manifestPath = path.join(root, 'contracts/verifier-keys.json');
const BUILDS = ['channel-jubjub', 'channel-p256', 'channel-shielded-jubjub'];
const TOOLCHAIN = '0.37.0';

const builds = {};
for (const b of BUILDS) {
  const dir = path.join(root, 'contracts/src/managed', b, 'keys');
  const files = readdirSync(dir).filter((f) => f.endsWith('.verifier')).sort();
  if (!files.length) throw new Error(`no verifier keys in ${dir}: run npm run compact (full keys) in contracts/`);
  builds[b] = Object.fromEntries(files.map((f) => [f.replace(/\.verifier$/, ''), createHash('sha256').update(readFileSync(path.join(dir, f))).digest('hex')]));
}
const manifest = { revision: 'v0.4.0 (option A)', toolchain: TOOLCHAIN, builds };
const text = JSON.stringify(manifest, null, 2) + '\n';
if (process.argv.includes('--check')) {
  const same = readFileSync(manifestPath, 'utf8') === text;
  console.log(same ? 'verifier manifest: OK (compiled keys match contracts/verifier-keys.json)' : 'verifier manifest: DIFF (compiled keys do not match contracts/verifier-keys.json)');
  process.exit(same ? 0 : 1);
}
writeFileSync(manifestPath, text);
console.log(`wrote ${path.relative(root, manifestPath)}`);
