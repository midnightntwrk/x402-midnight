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
 * Settles ONE stranded shielded channel left by a stopped run: the payee's latest voucher from the run's receipts,
 * the channel opening from the payee's encrypted private-state store. One claim; nothing else.
 *
 *   MN_NETWORK=preprod npx tsx src/settle-stranded.ts <run out dir> <contract address> <payee party> <channel id>
 *   (MN_PAYEE_SEED, MN_BLOCKFROST_PROJECT_ID, MN_PRIVATE_STATE_PASSWORD from the sealed env files)
 *
 * Transaction limit 2: the claim, plus at most one resubmission by the wallet's bounded fee retry (error 138). Any
 * other state (no voucher, nothing to claim, a stored opening that does not match) stops before submitting.
 * The run's own store is only read; the claim writes its private state to a new store in the run dir.
 */
import path from 'node:path';
import { levelPrivateStateProvider } from '@midnightntwrk/midnight-js-level-private-state-provider';
import { openWallet, networkShieldedOps, privateStatePassword, setTxLimit, txSubmitted, type NetworkName, type CoinKey } from '@mn-x402/chain';
import { GroupCommitLog } from '@mn-x402/services';
import { fileURLToPath } from 'node:url';

const [dir, address, party, idArg] = process.argv.slice(2);
const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
if (!dir || !address || !party || !idArg) throw new Error('usage: settle-stranded.ts <run out dir> <contract address> <payee party> <channel id>');
setTxLimit(2);
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const id = BigInt(idArg);
const log = (rec: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
const stop = (why: string, detail?: unknown) => { log({ event: 'STOP', why, detail }); process.exit(2); };

// The latest voucher the payee accepted for this channel.
const receipts = new GroupCommitLog<any>(path.join(dir, 'payee', 'payee-receipts.jsonl')).readAll().filter((r) => r.channelId === id);
const last = receipts.at(-1);
if (!last) stop('no receipt for this channel in the run');

// The channel opening, from the payee's own store (read only).
const name = `shielded-${party}`;
const prov: any = levelPrivateStateProvider({ midnightDbName: path.join(dir, `.state-${party}`), privateStateStoreName: `${name}-private-store`, signingKeyStoreName: `${name}-signing-keys`, accountId: `${name}-${NETWORK}`, privateStoragePasswordProvider: () => privateStatePassword(NETWORK) } as any);
const ps: any = await prov.forContract(address).get(party);
const entry = ps?.channels?.[id.toString()];
if (!entry?.secret || !entry?.state || entry.coinIndex === undefined || !entry.payoutKey) stop('the store has no complete opening for this channel', { fields: entry ? Object.keys(entry) : [] });
const claimed: bigint = entry.state.claimed;
log({ event: 'stranded', channelId: id, receipts: receipts.length, voucherCumulative: last.cumulative, storedClaimed: claimed, storedDeposited: entry.state.deposited });
if (!(last.cumulative > claimed)) stop('nothing to claim: the latest voucher does not exceed the stored claimed total');
if (last.cumulative > entry.state.deposited) stop('the voucher exceeds the stored deposit');

const payee = await openWallet(NETWORK, process.env.MN_PAYEE_SEED ?? '0000000000000000000000000000000000000000000000000000000000000002');
await payee.ready();
const payoutKey: CoinKey = { bytes: Buffer.from(entry.payoutKey.bytes) };
if (Buffer.from(payoutKey.bytes).toString('hex') !== payee.coinPublicKey.toLowerCase()) stop("the channel's payout key is not this payee wallet's coin key");
const ops = await networkShieldedOps({ wallet: payee, contractsSrc: CONTRACTS, contractAddress: address, party: {}, partyName: party, stateDir: path.join(dir, `.state-${party}-settle-stranded`) });
const opening = { secret: entry.secret, state: entry.state, seq: 0n, coinWindow: { start: 0, end: 0 }, coinIndex: Number(entry.coinIndex) };
try {
  const r = await ops.claim({ channelId: id, cumulative: last.cumulative, receiptHead: last.receiptHead, sig: last.sig }, opening, payoutKey);
  log({ event: 'tx', label: 'claim (stranded)', channelId: id, txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: r.totalMs, claimedNow: last.cumulative - claimed, submitted: txSubmitted() });
} catch (e: any) {
  log({ event: 'STOP', why: 'claim failed', error: String(e?.message ?? e).slice(0, 600), kind: e?.kind, cause: e?.causes, submitted: txSubmitted() });
  process.exit(2);
}
process.exit(0);
