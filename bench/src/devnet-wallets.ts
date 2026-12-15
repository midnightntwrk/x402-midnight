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
 * Bench wallets on the local devnet: each has its own fixed devnet-only seed and is funded from the dev-preset genesis wallet with NIGHT spread over `utxos` UTXOs, each
 * registered for DUST generation, so the wallet can have `utxos` transactions in flight (SPEC rule 11).
 * Idempotent: a wallet that already holds enough registered UTXOs is left as is. Devnet only.
 */
import { openWallet, LOCAL_GENESIS_SEED, NIGHT_TOKEN, type ChainWallet } from '@mn-x402/chain';

/** Fixed devnet-only test seeds (the local chain is disposable; nothing of value). */
export const BENCH_SEEDS = {
  treasury: '5ca1e0000000000000000000000000000000000000000000000000000000c0a1',
  operator: '5ca1e0000000000000000000000000000000000000000000000000000000c0b2',
  operator2: '5ca1e0000000000000000000000000000000000000000000000000000000c0b3',
  treasury2: '5ca1e0000000000000000000000000000000000000000000000000000000c0a2',
} as const;

const PER_UTXO = 1_000_000n * 1_000_000n; // 1,000,000 NIGHT (STAR) each
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function until<T>(what: string, f: () => Promise<T | undefined>, timeoutMs: number, everyMs = 2_000): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = await f();
    if (v !== undefined) return v;
    if (Date.now() > end) throw new Error(`devnet wallet: ${what} not reached within ${timeoutMs / 1000} s`);
    await sleep(everyMs);
  }
}

/**
 * Opens a bench wallet, funding and registering it first when needed. Registering spends (and may merge) the
 * UTXOs it registers, while NIGHT sent to an address that is already registered arrives registered, so: one
 * UTXO, register it, then the rest from the genesis wallet.
 */
export async function benchWallet(seed: string, utxos: number, log: (e: Record<string, unknown>) => void): Promise<ChainWallet> {
  const w = await openWallet('local', seed);
  const status = () => w.dustStatus();
  await sleep(6_000);
  if ((await status()).nightUtxos.length === 0) await sleep(10_000);
  let genesis: ChainWallet | undefined;
  const send = async (n: number) => {
    if (!genesis) { genesis = await openWallet('local', LOCAL_GENESIS_SEED); await genesis.ready(); }
    const before = (await status()).nightUtxos.length;
    for (let i = 0; i < n; i++) log({ event: 'bench-wallet', step: 'funded', seedTag: seed.slice(-4), txId: await genesis.transfer('unshielded', NIGHT_TOKEN, PER_UTXO, { unshieldedAddress: w.unshieldedAddress }) });
    await until('the new NIGHT UTXOs visible', async () => ((await status()).nightUtxos.length >= before + n ? true : undefined), 600_000);
  };
  try {
    if ((await status()).nightUtxos.length === 0) await send(1);
    if ((await status()).nightUtxos.some((u) => !u.registered)) {
      log({ event: 'bench-wallet', step: 'registered', seedTag: seed.slice(-4), txId: await w.registerNightForDust!() });
      await until('registration applied', async () => { const s = await status(); return s.nightUtxos.length && s.nightUtxos.every((u) => u.registered) ? true : undefined; }, 300_000);
    }
    const have = (await status()).nightUtxos.filter((u) => u.registered).length;
    if (have < utxos) await send(utxos - have);
  } finally { await genesis?.stop(); }
  const st = await until(`${utxos} registered NIGHT UTXOs, each with a DUST coin`, async () => {
    const s = await status();
    return s.nightUtxos.filter((u) => u.registered).length >= utxos && s.dustCoins >= utxos ? s : undefined;
  }, 600_000);
  await w.ready();
  log({ event: 'bench-wallet', step: 'ready', seedTag: seed.slice(-4), nightUtxos: st.nightUtxos.length, dustCoins: st.dustCoins, dust: Number(st.dustBalanceSpeck) / 1e15 });
  return w;
}

/** DUST balance of a wallet (for before/after spend accounting), in DUST. */
export const dustOf = async (w: ChainWallet) => Number((await w.dustStatus()).dustBalanceSpeck) / 1e15;
