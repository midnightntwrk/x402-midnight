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
 * recovery-test.ts -- local devnet only. Kills a harness run with SIGKILL right after it opens its channels
 * (MN_CRASH_AFTER_OPENS), then ends every one of those channels from a FRESH process (close-out.ts) that holds only
 * the master seed, the wallet seeds and the run's journal. Passes only if the run really died by SIGKILL and every
 * journaled channel is closed afterwards (shielded: the refund decrypted at the channel's derived refund key).
 *
 *   npx tsx src/recovery-test.ts [m2s,m2,m3]
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if ((process.env.MN_NETWORK ?? 'local') !== 'local') throw new Error('recovery-test runs on the local devnet only');
const here = path.dirname(fileURLToPath(import.meta.url));
const BENCH = path.resolve(here, '..'), ROOT = path.resolve(BENCH, '..');
const env = { ...process.env, MN_NETWORK: 'local' };
delete (env as any).MN_HARNESS_MASTER; // the local devnet's public master

const CASES = {
  // M2s lifecycle d opens two shielded channels; M2 lifecycle d two unshielded ones; M3 one of each.
  m2s: { cwd: BENCH, args: ['tsx', 'src/m2s-lifecycle.ts', 'd'], crashAfter: 2, outDir: path.join(BENCH, 'out'), prefix: 'm2s-local-', kinds: { shielded: 2 } },
  m2: { cwd: BENCH, args: ['tsx', 'src/m2-lifecycle.ts', 'd', 'jubjub'], crashAfter: 2, outDir: path.join(BENCH, 'out'), prefix: 'm2-local-', kinds: { unshielded: 2 } },
  m3: { cwd: path.join(ROOT, 'm3'), args: ['tsx', 'src/run.ts', '10'], crashAfter: 2, outDir: path.join(ROOT, 'm3', 'out'), prefix: 'm3-local-', kinds: { unshielded: 1, shielded: 1 } },
} as const;
const which = (process.argv[2] ?? 'm2s,m2,m3').split(',') as Array<keyof typeof CASES>;
const failures: string[] = [];
const check = (ok: boolean, what: string, detail?: unknown) => { console.log(JSON.stringify({ event: ok ? 'check-ok' : 'CHECK-FAILED', what, ...(ok ? {} : { detail }) })); if (!ok) failures.push(what); };

for (const name of which) {
  const c = CASES[name];
  const before = new Set(existsSync(c.outDir) ? readdirSync(c.outDir) : []);
  console.log(JSON.stringify({ event: 'run', harness: name, crashAfterOpens: c.crashAfter }));
  const run = spawnSync('npx', c.args, { cwd: c.cwd, env: { ...env, MN_CRASH_AFTER_OPENS: String(c.crashAfter) }, stdio: ['ignore', 'ignore', 'inherit'], timeout: 1_800_000 });
  // npx forwards the child's signal: the harness died by SIGKILL, not by an exit of its own.
  check(run.signal === 'SIGKILL' || run.status === 137, `${name}: the run was killed (SIGKILL) after ${c.crashAfter} opens`, { status: run.status, signal: run.signal });
  const dirs = readdirSync(c.outDir).filter((d) => d.startsWith(c.prefix) && !before.has(d));
  if (dirs.length !== 1) { check(false, `${name}: exactly one new run dir`, dirs); continue; }
  const dir = path.join(c.outDir, dirs[0]);
  const journal = readFileSync(path.join(dir, 'channels.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const opened = journal.filter((l) => l.event === 'opened');
  check(opened.length === c.crashAfter, `${name}: the journal holds ${c.crashAfter} opened channels`, journal);

  // A fresh process: nothing from the killed run's memory.
  const out = spawnSync('npx', ['tsx', 'src/close-out.ts', dir], { cwd: BENCH, env, encoding: 'utf8', timeout: 1_800_000 });
  check(out.status === 0, `${name}: close-out (a fresh process) exited 0`, { status: out.status, tail: String(out.stdout).split('\n').slice(-6) });
  const file = readdirSync(dir).filter((f) => f.startsWith('close-out-')).sort().at(-1);
  if (!file) { check(false, `${name}: close-out report written`); continue; }
  const rep = JSON.parse(readFileSync(path.join(dir, file), 'utf8'));
  const rows: any[] = rep.channels;
  check(rows.length === c.crashAfter && rows.every((r) => r.outcome === 'closed'), `${name}: every journaled channel was closed from the fresh process`, rows.map((r) => ({ scope: r.scope, outcome: r.outcome, status: r.after?.status })));
  for (const [kind, n] of Object.entries(c.kinds)) check(rows.filter((r) => r.kind === kind).length === n, `${name}: ${n} ${kind} channel(s)`);
  const shielded = rows.filter((r) => r.kind === 'shielded');
  check(shielded.every((r) => r.after?.refundDecryptedAtDerivedKey === r.after?.refund && BigInt(r.after.refund) > 0n),
    `${name}: each shielded refund decrypted, whole, at the channel's derived refund key (spendable from the master)`, shielded.map((r) => r.after));
  console.log(JSON.stringify({ event: 'case-done', harness: name, dir, txs: rep.txSubmitted }));
}
console.log(JSON.stringify({ event: 'summary', cases: which, failures, ok: failures.length === 0 }));
process.exit(failures.length ? 1 : 0);
