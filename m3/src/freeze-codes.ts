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
 * freeze-codes.ts -- the spec v0.5 codes closed before the audit freeze, on the stock facilitator wire, on the local
 * devnet only (docs/audit/plan.md, *Spec and code*, gaps 1 and 2):
 *
 *   gap 2  a facilitator whose wallet holds no DUST answers POST /settle with
 *          invalid_batch_settlement_midnight_facilitator_insufficient_balance; the same voucher then settles through a
 *          funded facilitator (nobody signs again).
 *   gap 1  after the funder's startExit, POST /verify of a voucher payload and POST /verify and POST /settle of a claim
 *          answer invalid_batch_settlement_midnight_withdrawal_pending, with extra.channelState.status "exiting"; the
 *          payee then closes through the same facilitator, and the funder submits its own finalizeExit.
 *
 * One unshielded Jubjub channel contract, deployed with MN_DEPLOY_AUTHORITY (frozen for the smoke run) and checked with
 * MN_REQUIRE_FROZEN. withdrawDelay is the conformant 900 s. Every wire request and response is written to
 * m3/out/codes-local-<run>/events.jsonl. No seed is logged: the empty facilitator's seed is random and never written.
 *
 *   MN_NETWORK=local MN_DEPLOY_AUTHORITY=frozen MN_REQUIRE_FROZEN=1 npx tsx src/freeze-codes.ts
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import { x402Facilitator } from '@x402/core/facilitator';
import { HTTPFacilitatorClient } from '@x402/core/server';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import {
  openWallet, contractProviders, networkChannelOps, unshieldedChainState, indexerEventSource, ledgerChannelRegistry, registryRevision, readDeployment,
  deployContractWith, txSubmitted, LOCAL_GENESIS_SEED, type ChainWallet, type TxOutcome,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, funderAuthOf, MANAGED_DIR } from '@mn-x402/contracts/channel';
import { witnesses } from '@mn-x402/contracts/witnesses';
import { checkRevision } from '@mn-x402/contracts/verifier-keys';
import { Facilitator, PayeeGate, ProvingQueue, UnshieldedSettlement, VoucherRejected, X402_CODES, listen } from '@mn-x402/services';
import { MidnightBatchFacilitatorScheme, facilitatorServer, settlePayload, toWirePayload, NETWORKS } from '@mn-x402/x402-midnight';
import { fieldToWire, keyToWireHex, x402Error, type VoucherPayload } from '@mn-x402/sdk';

if ((process.env.MN_NETWORK ?? 'local') !== 'local') { console.error('freeze-codes runs on the local devnet only'); process.exit(2); }
const NET = NETWORKS.local;
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.resolve(here, `../out/codes-local-${RUN}`);
mkdirSync(OUT, { recursive: true });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), network: 'local', ...rec }, big);
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  console.log(line.length > 1200 ? line.slice(0, 1200) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const failures: string[] = [];
const check = (ok: boolean, what: string, detail?: unknown) => { log({ event: ok ? 'check-ok' : 'CHECK-FAILED', what, ...(ok ? {} : { detail }) }); if (!ok) failures.push(what); };
const WINDOW = 900n, PRICE = 100n, DEPOSIT = 10_000n;

async function main() {
  const t0 = Date.now();
  const treasury = await openWallet('local', process.env.MN_SEED ?? LOCAL_GENESIS_SEED);
  // The empty facilitator: a fresh random seed, never funded, so it holds no NIGHT and no DUST. Never logged.
  const empty = await openWallet('local', randomBytes(32).toString('hex'));
  // ready() waits for a DUST coin, which the empty wallet never gets: wait for its DUST sync to catch up instead.
  await treasury.ready();
  await sleep(15_000);
  const emptyDust = await empty.dustStatus();
  log({ event: 'wallets', treasury: hex(treasury.unshieldedAddress), emptyFacilitator: hex(empty.unshieldedAddress), emptyDustCoins: emptyDust.dustCoins, emptyDustSpeck: emptyDust.dustBalanceSpeck, emptyNightUtxos: emptyDust.nightUtxos.length });
  check(emptyDust.dustCoins === 0 && emptyDust.dustBalanceSpeck === 0n, 'the empty facilitator\'s wallet holds no DUST');
  const pdp = indexerPublicDataProvider(treasury.config.indexerHttp, treasury.config.indexerWs);
  const st = (n: string) => path.join(OUT, `.state-${n}`);

  // ---- token and the channel contract (MN_DEPLOY_AUTHORITY) ----
  const T = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'codes-token', stateDir: st('token') });
  const td: any = await deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  const mint: any = await submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [DEPOSIT, { bytes: treasury.unshieldedAddress }] } as any);
  const color = hex(mint.private.result);
  for (let i = 0; i < 100 && ((await treasury.unshieldedBalances())[color] ?? 0n) < DEPOSIT; i++) await sleep(3_000);
  const D = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'codes-deploy', witnesses, stateDir: st('deploy') });
  const dep: any = await deployContractWith(D.providers, { compiledContract: D.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] } as any);
  const address: string = dep.deployTxData.public.contractAddress;
  const registry = ledgerChannelRegistry(pdp, 'jubjub', address);
  const revision = registryRevision(registry, 'channel-jubjub', address);
  const rev = await checkRevision(revision);
  log({ event: 'deployed', address, txId: dep.deployTxData.public.txId, tokenDeployTx: td.deployTxData.public.txId, mintTx: mint.public.txId, color, authority: (await readDeployment(pdp, address))?.authority, revisionStatus: rev.status, requireFrozen: process.env.MN_REQUIRE_FROZEN ?? null });
  check(process.env.MN_REQUIRE_FROZEN !== '1' || rev.status === 'frozen', 'the channel contract is frozen and passes the revision check with MN_REQUIRE_FROZEN=1');

  // ---- parties ----
  const funderSecret = randomBytes(32), payeeSecret = randomBytes(32);
  const payeeAddr = treasury.unshieldedAddress; // the payout address (a devnet test: the treasury's own)
  const ops = (w: ChainWallet, party: object, name: string) => networkChannelOps({ wallet: w, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party, partyName: name, stateDir: st(name) });
  const [funder, payee, anyone, emptyAnyone] = await Promise.all([
    ops(treasury, { funderSecret }, 'funder'), ops(treasury, { payeeSecret }, 'payee'), ops(treasury, {}, 'anyone'), ops(empty, {}, 'empty-anyone'),
  ]);
  const scheme = jubjubScheme(RT.sampleJubjubSchnorrSk());
  const voucherKey = await scheme.voucherKey();
  const nonce = BigInt('0x' + randomBytes(16).toString('hex'));
  const open = await funder.open({ nonce, voucherKey, payeeAuth: payeeAuthOf(payeeSecret), payeeAddress: payeeAddr, funderRefund: treasury.unshieldedAddress, amount: DEPOSIT, disputeWindow: WINDOW });
  const id = open.channelId;
  log({ event: 'open', channelId: id, txId: open.txId, deposit: DEPOSIT, withdrawDelay: WINDOW });
  const state = unshieldedChainState(address, indexerEventSource(pdp, address));
  await state.ready();
  await state.waitFor(id, (v) => v?.status === 'Open', 300_000);
  await sleep(12_000); // the indexer's contract state settles past the open before anything is built on it

  // ---- two facilitators on the stock wire: one with no DUST, one funded ----
  const gate = new PayeeGate({ build: 'jubjub', network: NET, contractAddress: address, asset: color, payTo: hex(payeeAddr), payeeAuth: hex(payeeAuthOf(payeeSecret)), price: PRICE, withdrawDelay: WINDOW, dataDir: path.join(OUT, 'payee'), custody: 'unshielded' }, state, registry);
  await gate.verifyRevision();
  await gate.register(id);
  const req = { ...gate.requirements(), amount: '0' } as unknown as PaymentRequirements;
  const serve = async (f: Facilitator, name: string) => {
    const s = new MidnightBatchFacilitatorScheme({ [address]: f }, [], { [address]: registry });
    await s.verifyRevisions();
    const url = await listen(facilitatorServer(new x402Facilitator().register(NET, s)));
    log({ event: 'facilitator', name, url });
    return new HTTPFacilitatorClient({ url });
  };
  // One contention retry, 5 s apart: the empty wallet stays empty, so the second attempt fails as the first.
  const emptyFac = new Facilitator(state, new UnshieldedSettlement(emptyAnyone), new ProvingQueue(1), { attempts: 1, delayMs: 5_000 }, undefined, revision);
  const funded = new Facilitator(state, new UnshieldedSettlement(anyone, payee), new ProvingQueue(1), undefined, undefined, revision);
  const [emptyWire, fundedWire] = [await serve(emptyFac, 'empty'), await serve(funded, 'funded')];

  const sign = async (cumulative: bigint): Promise<VoucherPayload> => {
    const head = BigInt(cumulative) * 7n + 11n; // the receipt chain is the server's; the facilitator checks status, amounts and signature
    return { channelId: id, cumulative, receiptHead: head, requestHash: 5n, requestNonce: 'ab'.repeat(16), charge: cumulative, sig: await scheme.sign(address, id, cumulative, head) } as unknown as VoucherPayload;
  };
  const body = (payload: unknown) => ({ x402Version: 2, accepted: req, payload: payload as Record<string, unknown> }) as PaymentPayload;
  const wireVoucher = (p: VoucherPayload) => toWirePayload('jubjub', p, {
    payer: hex(funderAuthOf(funderSecret)), payerAuthorizer: keyToWireHex('jubjub', voucherKey), receiver: req.payTo, receiverAuthorizer: hex(payeeAuthOf(payeeSecret)),
    token: color, withdrawDelay: Number(WINDOW), salt: fieldToWire(nonce),
  });
  const wire = async (label: string, c: HTTPFacilitatorClient, op: 'verify' | 'settle', payload: unknown) => {
    const t = Date.now();
    const r: any = op === 'verify' ? await c.verify(body(payload), req) : await c.settle(body(payload), req);
    log({ event: 'wire', label, op, ms: Date.now() - t, request: { type: (payload as any).type }, response: r });
    return r;
  };

  // ---- gap 2: facilitator_insufficient_balance ----
  const v1 = await sign(300n);
  const short = await wire('gap 2: claim through the facilitator with no DUST', emptyWire, 'settle', settlePayload('jubjub', 'claim', v1));
  check(short.success === false && short.errorReason === x402Error('facilitator_insufficient_balance'), 'gap 2: a facilitator with no DUST answers facilitator_insufficient_balance', short);
  check(short.extra?.channelStates?.[0]?.status === 'open' && short.extra.channelStates[0].totalClaimed === '0', 'gap 2: the refusal carries the channel state, unchanged (open, nothing claimed)', short.extra);
  const ok1 = await wire('gap 2: the same voucher through the funded facilitator', fundedWire, 'settle', settlePayload('jubjub', 'claim', v1));
  check(ok1.success === true && ok1.amount === '300', 'gap 2: the same voucher then settles through a funded facilitator (nobody signed again)', ok1);

  // ---- gap 1: withdrawal_pending ----
  const blk: any = await (await fetch(treasury.config.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: '{ block { timestamp } }' }) })).json();
  const deadline = BigInt(Math.floor(Number(blk.data.block.timestamp) / 1000)) + WINDOW + 600n; // block time, past the window
  const exit: TxOutcome = await funder.startExit(id, deadline);
  log({ event: 'start-exit', txId: exit.txId, deadline });
  await state.waitFor(id, (v) => v?.status === 'Exiting', 300_000);
  const v2 = await sign(500n);
  const exitingAt = Number(deadline - WINDOW);
  const vv = await wire('gap 1: verify a voucher payload on the Exiting channel', fundedWire, 'verify', wireVoucher(v2));
  check(vv.isValid === false && vv.invalidReason === x402Error('withdrawal_pending') && vv.extra?.channelState?.status === 'exiting' && vv.extra.channelState.withdrawRequestedAt === exitingAt,
    'gap 1: /verify of a voucher on an Exiting channel answers withdrawal_pending, channelState.status "exiting", withdrawRequestedAt = deadline - withdrawDelay', vv);
  const vc = await wire('gap 1: verify a claim on the Exiting channel', fundedWire, 'verify', settlePayload('jubjub', 'claim', v2));
  check(vc.isValid === false && vc.invalidReason === x402Error('withdrawal_pending') && vc.extra?.channelState?.status === 'exiting', 'gap 1: /verify of a claim answers withdrawal_pending', vc);
  const sc = await wire('gap 1: settle a claim on the Exiting channel', fundedWire, 'settle', settlePayload('jubjub', 'claim', v2));
  check(sc.success === false && sc.errorReason === x402Error('withdrawal_pending') && sc.extra?.channelState?.status === 'exiting' && sc.extra?.channelStates?.[0]?.status === 'exiting',
    'gap 1: /settle of a claim answers withdrawal_pending with channelState and channelStates[]', sc);
  // The payee gate refuses the next request-path voucher the same way (the 402's code).
  const gateCode = await (async () => { try { gate.checkChannelConfig(wireVoucher(v2).channelConfig as any, id); await gate.accept(v2, { method: 'GET', path: '/x' }); return 'accepted'; } catch (e) { return e instanceof VoucherRejected ? X402_CODES[e.code] : String(e); } })();
  log({ event: 'gate', code: gateCode, exitingState: gate.exitingState(id) });
  check(gateCode === x402Error('withdrawal_pending'), 'gap 1: the payee gate refuses a voucher on the Exiting channel with withdrawal_pending', gateCode);

  // ---- close-out: the payee's exit close, then the funder's own refund ----
  const close = await wire('close-out: the payee closes during the exit', fundedWire, 'settle', settlePayload('jubjub', 'close', v2, 'exit'));
  check(close.success === true, 'close-out: closeByPayee during the exit lands', close);
  await state.waitFor(id, (v) => v?.status === 'RefundPending', 300_000);
  const fin = await funder.finalizeExit(id);
  await state.waitFor(id, (v) => v?.status === 'Closed', 300_000);
  const end = state.channel(id);
  log({ event: 'finalize', txId: fin.txId, channel: end });
  check(end?.status === 'Closed' && end.claimed === 500n && end.refunded === DEPOSIT - 500n, 'close-out: Closed; the payee got 500, the funder\'s finalizeExit refunded the rest', end);

  log({ event: 'summary', ok: failures.length === 0, failures, seconds: Math.round((Date.now() - t0) / 1000), txSubmitted: txSubmitted(), out: OUT });
  state.stop?.();
  await Promise.allSettled([treasury.stop(), empty.stop()]);
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { log({ event: 'fatal', error: String((e as Error)?.message ?? e).slice(0, 1500), stack: String((e as Error)?.stack ?? '').slice(0, 1500) }); process.exit(1); });
