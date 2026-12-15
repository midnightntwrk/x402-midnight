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
 * secret-scan.ts -- SR-09: no known secret in any service log, container log or store at rest.
 * Given the secrets a run used (party secrets, channel secrets, record keys, the auditor key, the
 * voucher key), searches every file under the given roots (logs, JSONL, JSON state, the LevelDB
 * private-state stores) as raw bytes and as text, and each container's log, for the secret's raw
 * bytes, hex, base64 / base64url and, for numbers, decimal and 32-byte LE/BE hex.
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

export interface SecretNeedle { readonly what: string; readonly bytes?: Buffer; readonly text: string[] }
export interface SecretHit { readonly where: string; readonly what: string; readonly form: string }

const le32 = (n: bigint) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse();

export function secretNeedles(secrets: Record<string, Uint8Array | bigint | string>): SecretNeedle[] {
  return Object.entries(secrets).map(([what, s]) => {
    if (typeof s === 'bigint') {
      const be = Buffer.from(s.toString(16).padStart(64, '0'), 'hex');
      return { what, bytes: le32(s), text: [s.toString(), be.toString('hex'), le32(s).toString('hex'), le32(s).toString('base64')] };
    }
    if (typeof s === 'string') return { what, text: [s] };
    const b = Buffer.from(s);
    return { what, bytes: b, text: [b.toString('hex'), b.toString('base64'), b.toString('base64url')] };
  });
}

function* walk(root: string): Generator<string> {
  let st;
  try { st = statSync(root); } catch { return; }
  if (st.isFile()) { yield root; return; }
  if (!st.isDirectory()) return;
  for (const e of readdirSync(root)) yield* walk(path.join(root, e));
}

/** Scans files under `roots` and the logs of `containers`. Returns every hit (none expected). */
export function scanForSecrets(roots: string[], containers: string[], needles: SecretNeedle[]): { hits: SecretHit[]; files: number; bytes: number; containers: number } {
  const hits: SecretHit[] = [];
  let files = 0, bytes = 0;
  const check = (where: string, buf: Buffer) => {
    const text = buf.toString('latin1');
    for (const n of needles) {
      if (n.bytes && n.bytes.length >= 16 && buf.includes(n.bytes)) hits.push({ where, what: n.what, form: 'raw bytes' });
      for (const t of n.text) if (t.length >= 16 && text.includes(t)) hits.push({ where, what: n.what, form: 'text' });
    }
  };
  for (const r of roots) for (const f of walk(r)) { const b = readFileSync(f); files++; bytes += b.length; check(f, b); }
  for (const c of containers) {
    const r = spawnSync('docker', ['logs', c], { maxBuffer: 1024 * 1024 * 1024 });
    const log = Buffer.concat([r.stdout ?? Buffer.alloc(0), r.stderr ?? Buffer.alloc(0)]).toString('latin1');
    bytes += log.length;
    check(`docker:${c}`, Buffer.from(log, 'latin1'));
  }
  return { hits, files, bytes, containers: containers.length };
}
