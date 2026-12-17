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
 * scan-evidence.ts -- the secret and leak filters over a committed evidence folder, before it is committed:
 *   - SR-09's scanner (secret-scan.ts) for every secret a run on that network could have used and that a process can
 *     re-derive: the harness master, the wallet seeds (devnet genesis and bench seeds), and the sealed values when set
 *     (MN_HARNESS_MASTER, MN_PRIVATE_STATE_PASSWORD, MN_SEED);
 *   - patterns that must never be committed: a Blockfrost project id (`project_id=`, `preprod` followed by 32
 *     alphanumerics), PEM private keys, BIP-39-looking mnemonics labelled as such;
 *   - a positive control: the same scan over a copy with a planted secret must find it.
 *
 *   npx tsx src/scan-evidence.ts <folder> [network]      exits 1 on any hit or a failed control
 */
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { harnessMaster, LOCAL_GENESIS_SEED } from '@mn-x402/chain';
import { secretNeedles, scanForSecrets } from './secret-scan.js';
import { BENCH_SEEDS } from './devnet-wallets.js';

const [folder, network = 'local'] = process.argv.slice(2);
/** Every value the sealed Preprod env holds (scripts/sealed-env.ts run): each is searched when set, never printed. */
const SEALED_VARS = ['MN_BLOCKFROST_PROJECT_ID', 'MN_SEED', 'MN_PAYEE_SEED', 'MN_FACILITATOR_SEED', 'MN_HARNESS_MASTER', 'MN_PRIVATE_STATE_PASSWORD'] as const;
if (!folder) { console.error('usage: scan-evidence.ts <folder> [network]'); process.exit(2); }
const secrets: Record<string, Uint8Array | bigint | string> = {
  'harness master': harnessMaster(network),
  'devnet genesis seed': LOCAL_GENESIS_SEED,
  ...Object.fromEntries(Object.entries(BENCH_SEEDS).map(([k, v]) => [`bench seed ${k}`, v])),
  ...Object.fromEntries(SEALED_VARS.filter((k) => process.env[k]).map((k) => [k, process.env[k]!])),
};
const PATTERNS: Array<[string, RegExp]> = [
  // `project_id=<redacted>` is the redaction filter's own output; any other value is a hit.
  ['Blockfrost project id', /project_id=(?!<redacted>)|\b(preprod|mainnet|preview|nightpreprod|nightmainnet)[A-Za-z0-9]{32}\b/],
  ['PEM private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['mnemonic', /"(mnemonic|seedPhrase)"\s*:/i],
];
function* walk(root: string): Generator<string> {
  const st = statSync(root);
  if (st.isFile()) { yield root; return; }
  for (const e of readdirSync(root)) yield* walk(path.join(root, e));
}
const scan = (root: string) => {
  const r = scanForSecrets([root], [], secretNeedles(secrets));
  const patterns: Array<{ file: string; what: string }> = [];
  for (const f of walk(root)) { const t = readFileSync(f, 'latin1'); for (const [what, re] of PATTERNS) if (re.test(t)) patterns.push({ file: path.relative(root, f), what }); }
  return { ...r, patterns };
};
const main = scan(folder);
// The explicit search: each sealed value as is, in lower and upper case, and its first and last 16 characters, matched
// case-insensitively in every file (as text). Counts only.
const explicit = SEALED_VARS.filter((k) => process.env[k]).map((k) => {
  const v = process.env[k]!;
  const forms = [...new Set([v, v.toLowerCase(), v.toUpperCase(), v.slice(0, 16), v.slice(-16)].filter((x) => x.length >= 12).map((x) => x.toLowerCase()))];
  let hits = 0;
  for (const f of walk(folder)) { const t = readFileSync(f, 'latin1').toLowerCase(); for (const x of forms) if (t.includes(x)) hits++; }
  return { variable: k, forms: forms.length, hits };
});
// Positive control: a copy with the harness master planted in one log, and a fake Blockfrost id in another.
const tmp = mkdtempSync(path.join(os.tmpdir(), 'scan-evidence-'));
cpSync(folder, tmp, { recursive: true });
writeFileSync(path.join(tmp, 'planted-secret.log'), `master ${Buffer.from(harnessMaster(network)).toString('hex')}\n`);
writeFileSync(path.join(tmp, 'planted-pattern.log'), `wss://rpc?project_id=x\n`);
const control = scan(tmp);
rmSync(tmp, { recursive: true, force: true });
const controlOk = control.hits.some((h) => h.what === 'harness master') && control.patterns.some((p) => p.what === 'Blockfrost project id');
const out = {
  folder, network, secrets: Object.keys(secrets), files: main.files, bytes: main.bytes,
  hits: main.hits, patternHits: main.patterns, explicitSearch: explicit,
  positiveControl: { found: controlOk, secretHits: control.hits.length, patternHits: control.patterns.length },
};
console.log(JSON.stringify(out, null, 2));
process.exit(main.hits.length === 0 && main.patterns.length === 0 && explicit.every((x) => x.hits === 0) && controlOk ? 0 : 1);
