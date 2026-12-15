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
 * Devnet only: funds a payee wallet with ONE registered NIGHT UTXO (so one DUST coin, one transaction in flight),
 * the shape of the Preprod payee in the 2026-11-24 M2s run. Used to reproduce the concurrent-settle failure.
 *   npx tsx src/repro-one-dust-coin.ts <seed>
 */
import { benchWallet } from './devnet-wallets.js';
const seed = process.argv[2];
if (!/^[0-9a-f]{64}$/.test(seed ?? '')) { console.error('usage: repro-one-dust-coin.ts <64-hex devnet seed>'); process.exit(2); }
const w = await benchWallet(seed, 1, (e) => console.log(JSON.stringify(e)));
const s = await w.dustStatus();
console.log(JSON.stringify({ event: 'ready', nightUtxos: s.nightUtxos.length, dustCoins: (s as any).dustCoinDetail?.length }));
process.exit(0);
