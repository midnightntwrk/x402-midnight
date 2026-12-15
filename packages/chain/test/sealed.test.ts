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

/** SR-09: passphrase-wrapped secrets at rest. */
import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, writeFileSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { seal, unseal, readSecretsEnv, writeSealedEnv, isSealed, SecretsError } from '../src/sealed.js';

const PASS = 'test-passphrase-at-least-16-chars';
beforeAll(() => { process.env.MN_SECRETS_PASSPHRASE = PASS; });

describe('SR-09 sealed secrets', () => {
  it('round trip; the sealed text holds no plaintext; each seal is fresh (salt and iv)', () => {
    const secret = 'MN_AUDITOR_SK=123456789012345678901234567890';
    const a = seal(secret), b = seal(secret);
    expect(isSealed(a)).toBe(true);
    expect(a).not.toContain('123456789012345678901234567890');
    expect(a).not.toBe(b);
    expect(unseal(a).toString('utf8')).toBe(secret);
  });
  it('a wrong passphrase or a tampered byte is refused (authenticated encryption)', () => {
    const s = seal('x'.repeat(40));
    expect(() => unseal(s, 'another-passphrase-16chars')).toThrow(SecretsError);
    const parts = s.split(':');
    const body = Buffer.from(parts[4], 'base64'); body[0] ^= 1; parts[4] = body.toString('base64');
    expect(() => unseal(parts.join(':'))).toThrow(/wrong passphrase or tampered/);
  });
  it('a truncated authentication tag is refused, even when its bytes are right', () => {
    // GCM accepts 4-byte tags unless told otherwise: ciphertext (8 bytes) || the first 4 bytes of its tag.
    const parts = seal('12345678').split(':');
    parts[4] = Buffer.from(parts[4], 'base64').subarray(0, 12).toString('base64');
    expect(() => unseal(parts.join(':'))).toThrow(SecretsError);
    parts[4] = '';
    expect(() => unseal(parts.join(':'))).toThrow(SecretsError);
  });
  it('a short passphrase is refused', () => {
    const before = process.env.MN_SECRETS_PASSPHRASE;
    process.env.MN_SECRETS_PASSPHRASE = 'short';
    try { expect(() => seal('x')).toThrow(/at least 16/); } finally { process.env.MN_SECRETS_PASSPHRASE = before; }
  });
  it('env files: the sealed copy is preferred, written with mode 600, and read back', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'sealed-'));
    const file = path.join(dir, '.env.test');
    writeFileSync(file, 'A=plain\n');
    const out = writeSealedEnv(file, { A: 'sealed-value', B: '2' });
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(readFileSync(out, 'utf8')).not.toContain('sealed-value');
    expect(readSecretsEnv(file)).toMatchObject({ sealed: true, env: { A: 'sealed-value', B: '2' } });
  });
});
