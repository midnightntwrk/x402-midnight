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
 * Sealed env files (SR-09). Secrets at rest are passphrase-wrapped (packages/chain/src/sealed.ts);
 * the passphrase lives in MN_SECRETS_PASSPHRASE or the macOS login Keychain, never in the repo.
 *
 *   npx tsx scripts/sealed-env.ts keychain-init          # once: a random passphrase into the Keychain
 *   npx tsx scripts/sealed-env.ts seal .env.stagenet     # writes .env.stagenet.sealed (mode 600)
 *   npx tsx scripts/sealed-env.ts check .env.stagenet.sealed   # prints the variable NAMES only
 *   npx tsx scripts/sealed-env.ts run .env.stagenet.sealed -- <command> [args...]
 *   npx tsx scripts/sealed-env.ts run a.sealed b.sealed -- <command>   # several files, merged; a name in two files is an error
 *
 * `seal` leaves the plaintext file in place: deleting it is the owner's decision.
 * No value is ever printed.
 */
import { spawnSync, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseEnv, readSecretsEnv, writeSealedEnv, KEYCHAIN } from '../packages/chain/src/sealed.js';

const [cmd, file, ...rest] = process.argv.slice(2);
switch (cmd) {
  case 'keychain-init': {
    if (process.platform !== 'darwin') throw new Error('the Keychain is macOS only; set MN_SECRETS_PASSPHRASE instead');
    const exists = (() => { try { execFileSync('security', ['find-generic-password', '-s', KEYCHAIN.service, '-a', KEYCHAIN.account], { stdio: 'ignore' }); return true; } catch { return false; } })();
    if (exists) { console.log(`Keychain item ${KEYCHAIN.service} already exists; left as is`); break; }
    execFileSync('security', ['add-generic-password', '-s', KEYCHAIN.service, '-a', KEYCHAIN.account, '-w', randomBytes(32).toString('base64url')], { stdio: 'ignore' });
    console.log(`stored a new random passphrase in the login Keychain (${KEYCHAIN.service})`);
    break;
  }
  case 'seal': {
    const env = parseEnv(readFileSync(file, 'utf8'));
    const out = writeSealedEnv(file, env);
    console.log(`sealed ${Object.keys(env).length} variable(s) into ${out} (mode 600); the plaintext ${file} is left in place`);
    break;
  }
  case 'check': {
    const { env, sealed, path } = readSecretsEnv(file);
    console.log(JSON.stringify({ path, sealed, variables: Object.keys(env) }));
    break;
  }
  case 'run': {
    const dash = rest.indexOf('--');
    const argv = dash >= 0 ? rest.slice(dash + 1) : rest;
    const files = [file, ...(dash >= 0 ? rest.slice(0, dash) : [])];
    const env: Record<string, string> = {};
    for (const f of files) {
      const r = readSecretsEnv(f);
      if (!r.sealed && !Object.keys(r.env).length) throw new Error(`${r.path}: not found`);
      for (const [k, v] of Object.entries(r.env)) {
        if (k in env) throw new Error(`${k} is set in more than one file`);
        env[k] = v;
      }
    }
    // MN_SEALED_ENV_FILES (the file names, never a value) lets a harness check that its secrets came from sealed files.
    const r = spawnSync(argv[0], argv.slice(1), { stdio: 'inherit', env: { ...process.env, ...env, MN_SEALED_ENV_FILES: files.join(',') } });
    process.exitCode = r.status ?? 1;
    break;
  }
  default:
    console.error('usage: sealed-env.ts keychain-init | seal <file> | check <file.sealed> | run <file.sealed>... -- <command...>');
    process.exitCode = 2;
}
