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
 * Read-only: opens the wallet for MN_SEED (the dev-preset genesis seed on the local devnet), waits until it can pay
 * fees, and prints its balances and DUST state. A first check that the wallet stack talks to the network.
 *
 *   MN_NETWORK=local npx tsx bench/src/wallet-status.ts
 */
import { openWallet, setTxLimit, type NetworkName } from '@mn-x402/chain';

setTxLimit(0); // read-only: submits nothing

const network = (process.env.MN_NETWORK ?? 'local') as NetworkName;
const t0 = Date.now();
const w = await openWallet(network);
await w.ready(Number(process.env.MN_READY_TIMEOUT_MS ?? 600_000));
const dust = await w.dustStatus();
const fmt = (o: Record<string, bigint>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k.slice(0, 12) + '…', v.toString()]));
console.log(JSON.stringify({
  network, syncedInSeconds: Math.round((Date.now() - t0) / 1000),
  unshielded: fmt(await w.unshieldedBalances()), shielded: fmt(await w.shieldedBalances()),
  dust: { coins: dust.dustCoins, balanceSpeck: dust.dustBalanceSpeck.toString(), nightUtxos: dust.nightUtxos.length, registered: dust.nightUtxos.filter((u) => u.registered).length },
}, null, 2));
await w.stop();
process.exit(0);
