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
 * The funder's unilateral exit of ONE unshielded channel a run left open: startExit, wait out the dispute window,
 * finalizeExit. The funder secret is read (never printed) from the run's own private-state store; nothing else of the
 * run is used. The refund goes to the channel's funderRefund address, which must be this wallet's.
 *
 *   MN_NETWORK=preprod npx tsx src/exit-stranded.ts <run out dir> <contract address> <funder party>
 *   (MN_SEED, MN_BLOCKFROST_PROJECT_ID, MN_PRIVATE_STATE_PASSWORD from the sealed env files)
 *
 * Transaction limit 2: startExit and finalizeExit. Stops before submitting on any unexpected state (not exactly one
 * open channel, the stored secret does not match the channel's funder, the refund address is not this wallet's), and
 * stops without retrying if either transaction fails. The run's store is only read; the exit writes its private state
 * to a new store in the run dir.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { levelPrivateStateProvider } from '@midnightntwrk/midnight-js-level-private-state-provider';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import { openWallet, networkChannelOps, ledgerChannelRegistry, unshieldedChainState, indexerEventSource, privateStatePassword, setTxLimit, txSubmitted, type NetworkName } from '@mn-x402/chain';
import { funderAuthOf } from '../../contracts/src/channel.js';

const [dir, address, party] = process.argv.slice(2);
const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
if (!dir || !address || !party) throw new Error('usage: exit-stranded.ts <run out dir> <contract address> <funder party>');
setTxLimit(2);
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const BUILD = 'jubjub' as const;
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const log = (rec: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
const stop = (why: string, detail?: unknown): never => { log({ event: 'STOP', why, detail, submitted: txSubmitted() }); process.exit(2); };

// The funder secret, from the run's own store (read only; checked by key name, never printed).
const name = `channel-${BUILD}-${party}`;
const prov: any = levelPrivateStateProvider({ midnightDbName: path.join(dir, `.state-${party}`), privateStateStoreName: `${name}-private-store`, signingKeyStoreName: `${name}-signing-keys`, accountId: `${name}-${NETWORK}`, privateStoragePasswordProvider: () => privateStatePassword(NETWORK) } as any);
const stored: any = await prov.forContract(address).get(party);
if (!stored?.funderSecret) stop('the store holds no funder secret for this party');
const funderSecret = new Uint8Array(stored.funderSecret);
const auth = hex(funderAuthOf(funderSecret));

const funder = await openWallet(NETWORK, process.env.MN_SEED ?? '');
await funder.ready();
const pdp = indexerPublicDataProvider(funder.config.indexerHttp, funder.config.indexerWs);
const registry = ledgerChannelRegistry(pdp, BUILD, address);

// The one channel on this contract whose funder is the stored secret.
const view = unshieldedChainState(address, indexerEventSource(pdp, address));
await view.ready();
const all = view.channels();
const mine = [];
for (const c of all) { const t = await registry.ledgerSnapshot(c.channelId); if (t?.funderAuth === auth) mine.push(t); }
if (mine.length !== 1) stop('expected exactly one channel funded by the stored secret', { channels: all.length, matching: mine.length });
const ch = mine[0]!;
log({ event: 'channel', channelId: ch.channelId, status: ch.status, deposited: ch.deposited, claimed: ch.claimed, disputeWindow: ch.disputeWindow, funderMatches: true });
if (ch.status !== 'Open') stop('the channel is not Open', { status: ch.status });
const wallet = hex(funder.unshieldedAddress);
if (ch.funderRefund.toLowerCase() !== wallet) stop("the channel's refund address is not this wallet's", { refundAddressMatches: false });

const ops = await networkChannelOps({ wallet: funder, build: BUILD, contractsSrc: CONTRACTS, contractAddress: address, party: { funderSecret }, partyName: party, stateDir: path.join(dir, `.state-${party}-exit`) });
const deadline = BigInt(Math.floor(Date.now() / 1000)) + ch.disputeWindow + 180n;
try {
  const r = await ops.startExit(ch.channelId, deadline);
  log({ event: 'tx', label: 'startExit', channelId: ch.channelId, deadline, deadlineIso: new Date(Number(deadline) * 1000).toISOString(), txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: r.totalMs, submitted: txSubmitted() });
} catch (e: any) { stop('startExit failed', { error: String(e?.message ?? e).slice(0, 600) }); }
const exiting = await view.waitFor(ch.channelId, (x: any) => x?.status === 'Exiting', 300_000);
if (exiting?.status !== 'Exiting') stop('the channel did not reach Exiting', { status: exiting?.status });

// Wait out the window with a margin: finalizeExit is refused before the deadline, and it is not retried.
const waitMs = (Number(deadline) + 120) * 1000 - Date.now();
log({ event: 'waiting', untilIso: new Date(Date.now() + waitMs).toISOString(), seconds: Math.round(waitMs / 1000) });
await new Promise((r) => setTimeout(r, Math.max(0, waitMs)));
try {
  const r = await ops.finalizeExit(ch.channelId);
  log({ event: 'tx', label: 'finalizeExit', channelId: ch.channelId, txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: r.totalMs, submitted: txSubmitted() });
} catch (e: any) { stop('finalizeExit failed', { error: String(e?.message ?? e).slice(0, 600) }); }
const after = await view.waitFor(ch.channelId, (x: any) => x?.status === 'Closed', 300_000);
const refund = ch.deposited - ch.claimed;
if (after?.status !== 'Closed' || after.refunded !== refund) stop('the exit did not close the channel and refund the remainder', { status: after?.status, refunded: after?.refunded, expected: refund });
log({ event: 'summary', ok: true, channelId: ch.channelId, claimed: ch.claimed, refunded: after!.refunded, refundTo: 'treasury (the channel funderRefund)', submitted: txSubmitted() });
process.exit(0);
