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
 * Secrets at rest (SR-09): passphrase-wrapped files. scrypt (N = 2^17, r = 8, p = 1) derives a
 * 256-bit key from the passphrase and a random salt; AES-256-GCM encrypts and authenticates.
 *
 *   mnsealed:v1:<salt b64>:<iv b64>:<ciphertext||tag b64>
 *
 * The passphrase comes from MN_SECRETS_PASSPHRASE or, on macOS, the login Keychain item
 * `mn-x402-secrets` (account `mn-x402-channels`), so it is never stored next to the files.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const PREFIX = 'mnsealed:v1:';
const TAG_BYTES = 16;
const KDF = { N: 1 << 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 } as const;
export const KEYCHAIN = { service: 'mn-x402-secrets', account: 'mn-x402-channels' } as const;

export class SecretsError extends Error {}

/** The secrets passphrase: environment first, then the macOS Keychain. Never logged. */
export function secretsPassphrase(): string {
  const env = process.env.MN_SECRETS_PASSPHRASE;
  let p = env;
  if (!p && process.platform === 'darwin') {
    try { p = execFileSync('security', ['find-generic-password', '-s', KEYCHAIN.service, '-a', KEYCHAIN.account, '-w'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { /* no item */ }
  }
  if (!p) throw new SecretsError('no secrets passphrase: set MN_SECRETS_PASSPHRASE or run `npx tsx scripts/sealed-env.ts keychain-init`');
  if (p.length < 16) throw new SecretsError('the secrets passphrase must be at least 16 characters');
  return p;
}

const key = (pass: string, salt: Buffer) => scryptSync(pass, salt, 32, KDF);

export function seal(plaintext: string | Uint8Array, pass = secretsPassphrase()): string {
  const salt = randomBytes(16), iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key(pass, salt), iv, { authTagLength: TAG_BYTES });
  const ct = Buffer.concat([c.update(typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : Buffer.from(plaintext)), c.final(), c.getAuthTag()]);
  return `${PREFIX}${salt.toString('base64')}:${iv.toString('base64')}:${ct.toString('base64')}`;
}

export function unseal(sealed: string, pass = secretsPassphrase()): Buffer {
  const s = sealed.trim();
  if (!s.startsWith(PREFIX)) throw new SecretsError('not a sealed secret (mnsealed:v1)');
  const [salt, iv, body] = s.slice(PREFIX.length).split(':').map((x) => Buffer.from(x, 'base64'));
  // A shorter body would leave a truncated tag, which GCM would otherwise accept down to 4 bytes.
  if (!body || body.length < TAG_BYTES) throw new SecretsError('cannot unseal: truncated file');
  const d = createDecipheriv('aes-256-gcm', key(pass, salt), iv, { authTagLength: TAG_BYTES });
  d.setAuthTag(body.subarray(body.length - TAG_BYTES));
  try { return Buffer.concat([d.update(body.subarray(0, body.length - TAG_BYTES)), d.final()]); }
  catch { throw new SecretsError('cannot unseal: wrong passphrase or tampered file'); }
}

export const isSealed = (text: string) => text.trim().startsWith(PREFIX);

/** KEY=VALUE lines of an env file, sealed or not. */
export function parseEnv(text: string): Record<string, string> {
  return Object.fromEntries(text.split('\n').map((l) => /^([A-Z0-9_]+)=(.*)$/.exec(l.trim())).filter(Boolean).map((m) => [m![1], m![2]]));
}

/** Reads `<file>.sealed` if present (preferred), else `<file>`; returns its KEY=VALUE pairs. */
export function readSecretsEnv(file: string): { env: Record<string, string>; sealed: boolean; path: string } {
  const sealedPath = file.endsWith('.sealed') ? file : `${file}.sealed`;
  if (existsSync(sealedPath)) return { env: parseEnv(unseal(readFileSync(sealedPath, 'utf8')).toString('utf8')), sealed: true, path: sealedPath };
  if (existsSync(file)) return { env: parseEnv(readFileSync(file, 'utf8')), sealed: false, path: file };
  return { env: {}, sealed: false, path: sealedPath };
}

export function writeSealedEnv(file: string, env: Record<string, string>, pass = secretsPassphrase()) {
  const sealedPath = file.endsWith('.sealed') ? file : `${file}.sealed`;
  writeFileSync(sealedPath, seal(Object.entries(env).map(([k, v]) => `${k}=${v}`).join('\n') + '\n', pass) + '\n', { mode: 0o600 });
  return sealedPath;
}
