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
 * Preprod wallet setup for the evidence runs. Refuses to run unless MN_NETWORK=preprod and the node passes MIP-0008's
 * instance check for midnight:preprod (so it can never act on Mainnet or a wrong chain).
 *
 *   status          read-only: sync the three wallets; NIGHT UTXOs (registered or not) and DUST per wallet
 *   register        registers each wallet's unregistered NIGHT for DUST generation (one tx per wallet; the first
 *                   registration pays its fee from the DUST the NIGHT generated since it arrived, so no DUST is needed)
 *   utxos           read-only, treasury only: each NIGHT UTXO (value, registered, created), pending NIGHT, DUST coins
 *   split <n> [role] one wallet (treasury by default; payee or facilitator): ONE self-transfer with n−1 equal outputs (the change is the n-th), so it holds n NIGHT
 *                   UTXOs (each a DUST coin) and can run transactions in parallel. It submits only if the planner
 *                   (packages/chain/src/split-plan.ts) predicts exactly n, then checks the count once: anything else
 *                   stops it with exit 1, no retry. Each new UTXO arrives registered and generates DUST from zero.
 *
 * Preprod rule (docs/preprod-plan.md): a hard transaction limit per process (status/utxos 0, register 3, split 1;
 * MN_TX_LIMIT overrides), bounded waits, and stop-and-report on any unexpected state instead of retrying.
 *
 * Seeds and the Blockfrost project id come from sealed env files:
 *   npx tsx scripts/sealed-env.ts run .env.preprod-wallets.sealed .env.preprod-blockfrost.sealed .env.preprod-private-state.sealed -- \
 *     env MN_NETWORK=preprod npx tsx scripts/preprod-setup.ts status
 * Needs the local proof server (npm run devnet:up starts one on :16300) for DUST spends; `status` does not.
 * Each wallet's synced state is saved, sealed, in .wallet-state/ (packages/chain/src/wallet-state.ts), so later runs resume
 * from it; `npx tsx scripts/wallet-state.ts discard` deletes it.
 */
import { openWallet, networkConfig, checkChainInstance, NIGHT_TOKEN, setTxLimit, txSubmitted, planSplit, type ChainWallet } from '../packages/chain/src/index.js';

const [cmd, arg, splitRole = 'treasury'] = process.argv.slice(2);
if (!['status', 'utxos', 'register', 'split'].includes(cmd ?? '')) { console.error('usage: preprod-setup.ts status | utxos | register | split <n> [treasury|payee|facilitator]'); process.exit(2); }
const SEED_OF = { treasury: 'MN_SEED', payee: 'MN_PAYEE_SEED', facilitator: 'MN_FACILITATOR_SEED' } as const;
if (!(splitRole in SEED_OF)) { console.error(`split: unknown role ${splitRole}`); process.exit(2); }
if (process.env.MN_NETWORK !== 'preprod') { console.error('MN_NETWORK must be preprod'); process.exit(2); }
const cfg = networkConfig('preprod');
if (cfg.networkId !== 'preprod') throw new Error(`network id ${cfg.networkId}, expected preprod`);
const inst = await checkChainInstance('preprod', cfg.nodeRpc);
const log = (o: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
log({ event: 'instance-ok', chain: inst.chain, genesis: inst.genesis });
const limit = setTxLimit(cmd === 'register' ? 3 : cmd === 'split' ? 1 : 0);
log({ event: 'tx-limit', limit });
const n = Number(arg);
if (cmd === 'split' && (!Number.isInteger(n) || n < 2 || n > 12)) throw new Error('split <n>: 2..12');
const VERIFY_MS = Number(process.env.MN_SPLIT_VERIFY_MS ?? 600_000);

const SYNC_MS = Number(process.env.MN_SYNC_TIMEOUT_MS ?? 6 * 3600_000); // a new wallet's first Preprod sync can take hours
const roles: ReadonlyArray<readonly [string, string]> = cmd === 'split' ? [[splitRole, SEED_OF[splitRole as keyof typeof SEED_OF]]] : cmd === 'utxos' ? [['treasury', 'MN_SEED']] : [['treasury', 'MN_SEED'], ['payee', 'MN_PAYEE_SEED'], ['facilitator', 'MN_FACILITATOR_SEED']];
const t0 = Date.now();
const wallets: Array<[string, ChainWallet]> = await Promise.all(roles.map(async ([role, k]) => {
  const seed = process.env[k];
  if (!seed) throw new Error(`${k} is not set`);
  const w = await openWallet('preprod', seed);
  await w.synced(SYNC_MS); // in parallel: each wallet's first sync can take hours
  log({ event: 'synced', role, seconds: Math.round((Date.now() - t0) / 1000), resumedFromSnapshot: !!w.resumedFromSnapshot });
  return [role, w] as [string, ChainWallet];
}));
const status = async (role: string, w: ChainWallet) => {
  const d = await w.dustStatus();
  log({ event: 'status', role, night: (await w.unshieldedBalances())[NIGHT_TOKEN] ?? 0n, nightUtxos: d.nightUtxos.length,
    registered: d.nightUtxos.filter((u) => u.registered).length, pendingNight: d.pendingNight, dustCoins: d.dustCoins, dust: Number(d.dustBalanceSpeck) / 1e15,
    generating: (d.dustCoinDetail ?? []).filter((c) => !c.decaying).map((c) => +(Number(c.speck) / 1e15).toFixed(3)),
    decaying: (d.dustCoinDetail ?? []).filter((c) => c.decaying).map((c) => +(Number(c.speck) / 1e15).toFixed(3)) });
};
let failed = false;
const stopAndReport = (o: Record<string, unknown>) => { log({ event: 'stopped', ...o }); failed = true; };
for (const [role, w] of wallets) {
  await status(role, w);
  if (cmd === 'utxos') {
    const d = await w.dustStatus();
    log({ event: 'utxos', role, night: d.nightUtxos, pendingNight: d.pendingNight, dustCoins: d.dustCoins });
  }
  if (cmd === 'register') {
    const tx = await w.registerNightForDust!(Number(process.env.MN_REGISTER_WAIT_MS ?? 3600_000));
    log({ event: tx ? 'registered' : 'nothing-to-register', role, txId: tx });
  }
  if (cmd === 'split') {
    await w.ready(SYNC_MS);
    const before = await w.dustStatus();
    const values = before.nightUtxos.map((u) => u.value);
    if (before.pendingNight > 0) { stopAndReport({ role, reason: 'NIGHT held by a transaction in flight', pendingNight: before.pendingNight }); break; }
    if (values.length >= n) { log({ event: 'nothing-to-split', role, nightUtxos: values.length }); break; }
    const plan = planSplit(values, n);
    log({ event: 'split-plan', role, from: values, amount: plan.amount, outputs: plan.outputs, predicted: plan.predicted });
    if (!plan.ok) { stopAndReport({ role, reason: `the planner predicts ${plan.predicted} UTXOs, not ${n}` }); break; }
    const tx = await w.transferMany('unshielded', NIGHT_TOKEN, Array.from({ length: plan.outputs }, () => ({ amount: plan.amount, to: { unshieldedAddress: w.unshieldedAddress } })));
    log({ event: 'split-tx', role, txId: tx });
    // Bounded, read-only wait for the wallet to show the result; then one check, no retry.
    const until = Date.now() + VERIFY_MS;
    let after = await w.dustStatus();
    while ((after.pendingNight > 0 || after.nightUtxos.length === values.length) && Date.now() < until) {
      await new Promise((r) => setTimeout(r, 10_000));
      after = await w.dustStatus();
    }
    const got = after.nightUtxos.length;
    if (got !== n || after.pendingNight > 0) stopAndReport({ role, reason: `expected ${n} NIGHT UTXOs after the split, found ${got} (pending ${after.pendingNight})`, night: after.nightUtxos });
    else log({ event: 'split-ok', role, nightUtxos: got, registered: after.nightUtxos.filter((u) => u.registered).length });
  }
  if (cmd !== 'status') await status(role, w);
}
log({ event: 'done', submitted: txSubmitted(), limit, failed });
for (const [, w] of wallets) await w.stop();
process.exit(failed ? 1 : 0);
