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
 * Generates the three Preprod wallets the evidence harnesses use (treasury/funder MN_SEED, payee MN_PAYEE_SEED,
 * facilitator MN_FACILITATOR_SEED) straight into a sealed env file. The seeds are never written in plaintext or
 * printed; only the public addresses are. Refuses to overwrite an existing file.
 *
 *   npx tsx scripts/preprod-wallets.ts generate .env.preprod-wallets   # writes .env.preprod-wallets.sealed (mode 600)
 *   npx tsx scripts/preprod-wallets.ts addresses .env.preprod-wallets  # prints the addresses again
 *
 * Offline: no network call.
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { MidnightBech32m, UnshieldedAddress, ShieldedAddress, ShieldedCoinPublicKey, ShieldedEncryptionPublicKey, DustAddress } from '@midnightntwrk/wallet-sdk-address-format';
import * as ledger from '@midnightntwrk/ledger-v9';
import { deriveAddresses } from '../packages/chain/src/wallet.js';
import { readSecretsEnv, writeSealedEnv } from '../packages/chain/src/sealed.js';

const NETWORK_ID = 'preprod';
const ROLES = [['treasury', 'MN_SEED'], ['payee', 'MN_PAYEE_SEED'], ['facilitator', 'MN_FACILITATOR_SEED']] as const;
const [cmd, file] = process.argv.slice(2);
if (!file || !['generate', 'addresses'].includes(cmd)) { console.error('usage: preprod-wallets.ts generate|addresses <file>'); process.exit(2); }
const sealedPath = file.endsWith('.sealed') ? file : `${file}.sealed`;

if (cmd === 'generate') {
  if (existsSync(sealedPath) || existsSync(file)) { console.error(`${sealedPath} (or ${file}) exists; not overwritten`); process.exit(1); }
  writeSealedEnv(file, Object.fromEntries(ROLES.map(([, k]) => [k, randomBytes(32).toString('hex')])));
}
const { env, sealed } = readSecretsEnv(sealedPath);
if (!sealed) { console.error(`${sealedPath} not found`); process.exit(1); }
const out = ROLES.map(([role, k]) => {
  const a = deriveAddresses(env[k], NETWORK_ID);
  const dustPk = ledger.DustSecretKey.fromSeed(a.seeds.dust).publicKey;
  return {
    role, variable: k,
    unshielded: UnshieldedAddress.codec.encode(NETWORK_ID, new UnshieldedAddress(Buffer.from(a.unshieldedAddress))).asString(),
    shielded: MidnightBech32m.encode(NETWORK_ID, new ShieldedAddress(ShieldedCoinPublicKey.fromHexString(a.coinPublicKey), ShieldedEncryptionPublicKey.fromHexString(a.encryptionPublicKey))).asString(),
    dust: DustAddress.encodePublicKey(NETWORK_ID, dustPk),
  };
});
console.log(JSON.stringify({ network: NETWORK_ID, file: sealedPath, wallets: out }, null, 2));
