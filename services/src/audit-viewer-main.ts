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
 * Audit viewer process (FR-21): CLI and localhost web page.
 *
 *   npx tsx services/src/audit-viewer-main.ts keygen            # once: auditor keypair into the env file
 *   npx tsx services/src/audit-viewer-main.ts serve [--port 7410]
 *   npx tsx services/src/audit-viewer-main.ts audit <address>... [--export file]... [--out dir]
 *
 * The auditor secret key is read only from the audit viewer's own env file, sealed at rest
 * (SR-09): `.env.auditor.sealed` (MN_AUDITOR_ENV; passphrase from MN_SECRETS_PASSPHRASE or the
 * macOS Keychain, scripts/sealed-env.ts). A plaintext `.env.auditor` is still read but warned
 * about. The key is never printed, logged or sent anywhere; `keygen` prints the PUBLIC key,
 * which is what a shielded deployment seals. MN_NETWORK (local | stagenet) picks the indexer.
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { networkConfig, indexerAuditSources, readSecretsEnv, writeSealedEnv, type NetworkName } from '@mn-x402/chain';
import { AuditViewer, auditViewerServer, toJson } from './audit-viewer.js';
import { listen } from './http.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const ENV = process.env.MN_AUDITOR_ENV ?? path.resolve(here, '../../.env.auditor');

function readEnv(file: string): Record<string, string> {
  const r = readSecretsEnv(file);
  if (r.env.MN_AUDITOR_SK && !r.sealed) console.error(JSON.stringify({ event: 'warning', what: `the auditor key is in plaintext at ${path.relative(process.cwd(), r.path)}; seal it (scripts/sealed-env.ts seal) and delete the plaintext` }));
  return r.env;
}

const arg = (name: string, d?: string) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : d; };
const args = (name: string) => process.argv.flatMap((a, i) => (a === name ? [process.argv[i + 1]] : []));

async function main() {
  const cmd = process.argv[2];
  if (cmd === 'keygen') {
    if (readEnv(ENV).MN_AUDITOR_SK) { console.log('an auditor key already exists; left as is'); }
    else {
      const out = writeSealedEnv(ENV, { MN_AUDITOR_SK: String(RT.jubjubSampleScalar()) });
      console.log(`wrote ${path.relative(process.cwd(), out)} (sealed, mode 600, git-ignored)`);
    }
    const sk = BigInt(readEnv(ENV).MN_AUDITOR_SK);
    const pk: any = RT.ecMulGenerator(sk);
    console.log(JSON.stringify({ auditorPublicKey: { x: String(pk.x), y: String(pk.y) } }));
    return;
  }
  const env = readEnv(ENV);
  const network = (process.env.MN_NETWORK ?? env.MN_NETWORK ?? 'local') as NetworkName;
  const sk = env.MN_AUDITOR_SK ? BigInt(env.MN_AUDITOR_SK) : undefined;
  const viewer = new AuditViewer(indexerAuditSources(networkConfig(network)), sk, network);
  if (cmd === 'serve') {
    const port = Number(arg('--port', process.env.MN_AUDIT_VIEWER_PORT ?? '7410'));
    const url = await listen(auditViewerServer(viewer), port, '127.0.0.1');
    console.log(JSON.stringify({ event: 'audit-viewer', url, network, hasAuditorKey: sk !== undefined }));
    return;
  }
  if (cmd === 'audit') {
    const addrs = process.argv.slice(3).filter((a, i, all) => /^[0-9a-f]{64}$/i.test(a) && all[i - 1] !== '--export' && all[i - 1] !== '--out');
    const exports = args('--export').map((f) => ({ name: path.basename(f), text: readFileSync(f, 'utf8') }));
    const res = await viewer.audit({ contracts: addrs.map((address) => ({ address })), exports });
    const out = arg('--out');
    if (out) {
      mkdirSync(out, { recursive: true });
      writeFileSync(path.join(out, 'audit-report.json'), toJson(res));
      writeFileSync(path.join(out, 'audit-report.csv'), res.csv);
    }
    console.log(JSON.stringify({ contracts: res.contracts.map((c) => ({ address: c.address, custody: c.custody, channels: c.report.channels.length, discrepancies: c.report.discrepancies.length })), seconds: res.seconds, out }));
    process.exitCode = res.contracts.some((c) => c.report.discrepancies.length) ? 1 : 0;
    return;
  }
  console.error('usage: audit-viewer-main.ts keygen | serve [--port N] | audit <address>... [--export file]... [--out dir]');
  process.exitCode = 2;
}

main().catch((e) => { console.error(String((e as Error)?.stack ?? e)); process.exit(1); });
