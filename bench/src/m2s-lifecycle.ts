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
 * m2s-lifecycle.ts -- M2s (shielded custody) end-to-end lifecycles on a real network,
 * through the real SDK and services over HTTP:
 *   (a) open -> 1,000 paid calls -> 2 settles (payee-hosted) -> closeByPayee (RefundPending)
 *       -> decision 4: payee-built finalizeExit attempts -> treasury withdraws the refund
 *   (b) calls -> revoke -> startExit -> watcher settles on ExitStarted -> the funder loses
 *       its local state, rebuilds it from its records, and finalizes at the deadline
 *   (c) drip funding across 3 shielded top-ups (merged into the channel coin)
 *   (d) two channels settling in the same window (payee wallet contention)
 *   (x) FR-23: a delegated shared facilitator on its own wallet settles with a claim-only
 *       grant, cannot build closeByPayee with it, then the payee settles itself, then the
 *       facilitator closes with the separate close grant
 * Then: the audit viewer (auditor key only) against the harness ground truth, and the leak
 * scan of every channel tx, state snapshot and event, with an unshielded positive control.
 *
 *   MN_NETWORK=local    npx tsx src/m2s-lifecycle.ts [a,b,c,d,x]
 *   MN_NETWORK=preprod (MN_SEED funder, MN_PAYEE_SEED payee, MN_FACILITATOR_SEED shared
 *   facilitator, from a sealed env file; MN_BLOCKFROST_PROJECT_ID)
 *
 * Wallets: funder, payee and the shared facilitator (a third party). Every secret needed to end a channel (funder and
 * payee secrets, channel secrets, record keys, refund keys) is derived from the sealed master seed MN_HARNESS_MASTER,
 * the run label and the channel's nonce, and each open is journaled (channels.jsonl) before it is submitted, so
 * bench/src/close-out.ts can end every channel from a fresh process after a crash. Voucher and auditor keys are
 * generated per run, in memory only (neither is needed to end a channel).
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  setTxLimit, txSubmitted, stopOnFailure, StopAndReport, PREPROD_TX_LIMITS,
  openWallet, contractProviders, networkChannelOps, deriveAddresses, indexerEventSource, shieldedChainState, indexerShieldedAccess,
  networkShieldedOps, shieldedRegistry, shieldedAuditLog, RecordKeyring, LOCAL_GENESIS_SEED, setTrapLogger, trapLog,
  shieldedReceivedBy, ChannelKeyring, ChannelJournal, harnessMaster,
  type ChainWallet, type NetworkName, type ShieldedOps, type TxOutcome, type CoinKey, type RefundKey,
  deployContractWith,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, MANAGED_DIR, schemeFor } from '../../contracts/src/channel.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { encKeypair, canonicalNonce, randomField, shieldedWitnesses, SHIELDED_MANAGED_DIR } from '../../contracts/src/shielded.js';
import { PayerClient, PaymentRefusedError, NETWORK_IDS } from '@mn-x402/sdk';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, ShieldedPayeeSettlement, ShieldedDelegatedSettlement, ChannelManager, DripFunder,
  auditShielded, auditCsv, policySignerServer, listen, type ExportRecord,
} from '@mn-x402/services';
import { collectDumps, needlesFor, scan, zeroFreeLow4, type TxRef } from './leak-scan.js';
import { secretNeedles, scanForSecrets } from './secret-scan.js';

const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
// Preprod rule: a hard transaction limit, and the first failure stops the run (tx-limit.ts).
const TX_LIMIT = setTxLimit(NETWORK === 'local' ? Number.MAX_SAFE_INTEGER : PREPROD_TX_LIMITS.m2s);
const STOP = stopOnFailure(NETWORK);
let stopped: string | undefined;
const LIFECYCLES = (process.argv[2] ?? 'a,b,c,d,x').split(',');
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.resolve(here, `../out/m2s-${NETWORK}-${RUN}`);
mkdirSync(OUT, { recursive: true });
// Before anything is submitted: the master seed (refused off the local devnet without one) and the journal header.
const KEYS = new ChannelKeyring(harnessMaster(NETWORK), RUN);
const JOURNAL = new ChannelJournal(OUT, { run: RUN, network: NETWORK, harness: 'm2s' });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, big);
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  console.log(line.length > 700 ? line.slice(0, 700) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pct = (xs: number[], p: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return +s[Math.min(s.length - 1, Math.floor(s.length * p))].toFixed(2); };
const failures: string[] = [];
const check = (ok: boolean, what: string, detail?: unknown) => { log({ event: ok ? 'check-ok' : 'CHECK-FAILED', what, ...(ok ? {} : { detail }) }); if (!ok) failures.push(what); if (!ok && STOP) { stopped ??= what; throw new StopAndReport(what); } };

// Leak-scan amounts (SPEC shielded test 2): every amount moved, every running deposited and
// claimed total and every refund has no zero byte in its low 4 bytes, so every one is scanned
// with no size threshold. PRICE is chosen so k * PRICE is zero-free for every call count used
// (1, 70, 100, 140, 210, 300, 500, 1,000); deposits so that each refund is too; (c) adds calls
// until its final cumulative and refund are. needlesFor() refuses any other amount.
// MINT covers every deposit: since M4.5 refunds land at fresh per-channel keys (SPEC rule 5), not back in the funder wallet.
const PRICE = 19_088_743n, WINDOW = 900n, MINT = 400_000_000_000n;
const DEPOSIT = { a: 38_177_486_011n, b: 19_088_743_007n, d: 9_544_371_513n, x: 9_544_371_517n, w: 9_544_371_519n, e: 9_544_371_521n } as const;
const DRIP = { increment: 1_336_212_029n, threshold: 35n * PRICE, ceiling: 4n * 1_336_212_029n } as const;
/** The whole cause chain of an error, flattened (SDK errors nest the node's reason). */
const deepError = (e: any): string => {
  const parts: string[] = [];
  for (let x = e, i = 0; x && i < 6; x = x.cause ?? x.error, i++) parts.push(String(x?.message ?? x).replace(/\s+/g, ' ').slice(0, 400));
  try { parts.push(JSON.stringify(e, (_k, v) => (typeof v === 'bigint' ? String(v) : v)).slice(0, 600)); } catch { /* circular */ }
  return parts.join(' <- ');
};

async function main() {
  const funder = await openWallet(NETWORK, process.env.MN_SEED ?? LOCAL_GENESIS_SEED);
  const payee = await openWallet(NETWORK, process.env.MN_PAYEE_SEED ?? '0000000000000000000000000000000000000000000000000000000000000002',
  );
  // The shared facilitator is a third party with its own funded wallet, never the funder's or the payee's.
  const facWallet = await openWallet(NETWORK, process.env.MN_FACILITATOR_SEED ?? '0000000000000000000000000000000000000000000000000000000000000003',
  );
  await Promise.all([funder.ready(), payee.ready(), facWallet.ready()]);
  setTrapLogger((e) => log({ event: 'wasm-trap', ...e }));
  const PAYOUT: CoinKey = { bytes: Buffer.from(payee.coinPublicKey, 'hex') };
  const FUNDER_KEY: CoinKey = { bytes: Buffer.from(funder.coinPublicKey, 'hex') }; // the treasury wallet (mint target)
  // SPEC rule 5: a fresh refund key per channel, derived from the treasury's refund master (SR-15's second layer);
  // here the refund master and the per-channel index come from the harness master and the channel's nonce.
  const refundKeys = new Map<bigint, RefundKey>();
  const txs: Array<TxRef & { proveMs?: number; totalMs?: number; lifecycle?: string }> = [];
  const record = (lifecycle: string, label: string, r: TxOutcome) => { txs.push({ label: `${lifecycle}:${label}:${txs.length}`, txId: r.txId, scope: 'channel', proveMs: r.proveMs, totalMs: r.totalMs, lifecycle }); log({ event: 'tx', lifecycle, label, txId: r.txId, proveMs: r.proveMs, totalMs: r.totalMs }); return r; };

  // ---- shielded test token, minted to the funder ----
  const T = await contractProviders({ wallet: funder, managedDir: path.join(CONTRACTS, 'managed/shielded-test-token'), name: 'stoken', stateDir: path.join(OUT, '.state-token') });
  const td: any = await deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  const minted: any = await submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [MINT, randomBytes(32), { bytes: FUNDER_KEY.bytes }] } as any);
  const colorBytes: Uint8Array = minted.private.result.color;
  const color = hex(colorBytes);
  const balanceOf = async (w: ChainWallet) => (await w.shieldedBalances())[color] ?? 0n;
  const waitBalance = async (w: ChainWallet, atLeast: bigint, ms = 300_000) => {
    const until = Date.now() + ms;
    for (;;) { const b = await balanceOf(w); if (b >= atLeast || Date.now() > until) return b; await sleep(5_000); }
  };
  check((await waitBalance(funder, MINT)) >= MINT, 'shielded test token visible in the funder wallet');

  // ---- channel contract + services ----
  const auditor = encKeypair();
  const dep = await contractProviders({ wallet: funder, managedDir: path.join(CONTRACTS, SHIELDED_MANAGED_DIR), name: 'sdeployer', witnesses: shieldedWitnesses, stateDir: path.join(OUT, '.state-deployer') });
  const dd: any = await deployContractWith(dep.providers, { compiledContract: dep.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: { channels: {} }, args: [colorBytes, auditor.pk] } as any);
  const address: string = dd.deployTxData.public.contractAddress;
  log({ event: 'deployed', address });
  const pdp = indexerPublicDataProvider(funder.config.indexerHttp, funder.config.indexerWs);
  const access = indexerShieldedAccess(pdp, funder.config.indexerHttp, address);
  const funderRing = new RecordKeyring(1), payeeRing = new RecordKeyring(2);
  const stateOf = (ring: RecordKeyring) => shieldedChainState(address, indexerEventSource(pdp, address), access, ring.reader());
  const funderState = stateOf(funderRing), payeeState = stateOf(payeeRing);
  await Promise.all([funderState.ready(), payeeState.ready()]);
  const funderSecret = KEYS.partySecret('funder', 'm2s'), payeeSecret = KEYS.partySecret('payee', 'm2s');
  // A fresh payee secret per channel, so the payee can delegate one channel's close (FR-23).
  const payeeSecrets = new Map<bigint, Uint8Array>();
  const ops = (w: ChainWallet, party: object, name: string): Promise<ShieldedOps> => networkShieldedOps({ wallet: w, contractsSrc: CONTRACTS, contractAddress: address, party, partyName: name, stateDir: path.join(OUT, `.state-${name}`) });
  const funderOps = await ops(funder, { funderSecret }, 'funder');
  const payeeOpsA = await ops(payee, {}, 'payee-a');
  const payeeOpsB = await ops(payee, {}, 'payee-b'); // second private store for same-window settles (d)
  const facOps = await ops(facWallet, {}, 'facilitator');
  const voucherSk = RT.sampleJubjubSchnorrSk();
  const scheme = jubjubScheme(voucherSk);
  const channelSecrets = new Map<bigint, bigint>();
  const signer = new PolicySigner({ scheme, policies: [], chain: { [address]: funderState }, dataDir: path.join(OUT, 'signer') });
  const gate = new PayeeGate({
    build: 'jubjub', network: NETWORK_IDS[NETWORK], contractAddress: address, asset: color, payTo: hex(PAYOUT.bytes),
    payeeAuth: hex(payeeAuthOf(payeeSecret)), price: PRICE, withdrawDelay: WINDOW, dataDir: path.join(OUT, 'payee'), custody: 'shielded',
  }, payeeState, shieldedRegistry(access, payeeState, PAYOUT));
  const queue = new ProvingQueue(2);
  let flip = 0;
  const pooledPayee: ShieldedOps = new Proxy(payeeOpsA, { get: (t, p) => (typeof (t as any)[p] === 'function' ? (...a: any[]) => ((flip++ % 2 ? payeeOpsB : payeeOpsA) as any)[p](...a) : (t as any)[p]) });
  const facilitator = new Facilitator(payeeState, new ShieldedPayeeSettlement(pooledPayee, payeeState, PAYOUT, (id) => payeeSecrets.get(id)), queue);
  const manager = new ChannelManager({
    chain: payeeState, gate, facilitator, settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
    onSettled: (r) => { record(`watcher`, `${r.kind}:${r.reason}`, r); },
    onError: (e, id, reason) => log({ event: 'settle-error', channelId: id, reason, error: deepError(e), cause: (e as any)?.causes }),
  });
  manager.start(5_000);
  const signerSrv = policySignerServer(signer);
  const api = http.createServer(gate.middleware((_q, r) => { r.writeHead(200); r.end('{"data":"ok"}'); }));
  const [signerUrl, apiUrl] = await Promise.all([listen(signerSrv), listen(api)]);

  const truth = new Map<bigint, Array<[string, bigint]>>();
  const T_ = (id: bigint, action: string, amount: bigint) => { const l = truth.get(id) ?? []; l.push([action, amount]); truth.set(id, l); };
  const encKeys = new Map<bigint, { fe: ReturnType<typeof encKeypair>; pe: ReturnType<typeof encKeypair> }>();
  const open = async (lifecycle: string, agentId: string, deposit: bigint) => {
    // Every secret this channel needs to be ended, derived and journaled before the open is submitted.
    const index = JOURNAL.allocate(lifecycle), nonce = KEYS.nonce(lifecycle, index), cs = KEYS.channel(nonce);
    const fe = encKeypair(cs.funderRecordSk), pe = encKeypair(cs.payeeRecordSk), ps = cs.payeeSecret;
    funderRing.add(fe.sk); payeeRing.add(pe.sk);
    const chSecret = cs.channelSecret;
    const rk = KEYS.refundKey(nonce, funder.config.networkId);
    JOURNAL.intent({ scope: lifecycle, index, lifecycle, kind: 'shielded', build: 'jubjub', contract: address, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_PAYEE_SEED',
      gateDir: 'payee', funderSecret: { role: 'funder', scope: 'm2s' }, payeeSecret: 'channel' });
    const r = await funderOps.open({
      nonce, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(ps), funderEnc: fe.pk, payeeEnc: pe.pk,
      coin: { nonce: canonicalNonce(), color: colorBytes, value: deposit }, disputeWindow: WINDOW, channelSecret: chSecret, payoutKey: PAYOUT, refundKey: rk.key,
    });
    JOURNAL.markOpened(lifecycle, index, r.channelId);
    channelSecrets.set(r.channelId, chSecret);
    refundKeys.set(r.channelId, rk);
    record(lifecycle, 'open', r);
    const id = r.channelId;
    encKeys.set(id, { fe, pe });
    payeeSecrets.set(id, ps);
    T_(id, 'open', deposit);
    await Promise.all([funderState.waitFor(id, (v) => !!v, 300_000), payeeState.waitFor(id, (v) => !!v, 300_000)]);
    await gate.register(id, hex(payeeAuthOf(ps)));
    signer.addPolicy({ agentId, contractAddress: address, channelId: id, payee: hex(PAYOUT.bytes), perCallMax: PRICE, periodBudget: 10n ** 12n, periodMs: 3_600_000 });
    return { id, payer: new PayerClient({ agentId, signerUrl, network: gate.cfg.network, channels: { [address]: { channelId: id, build: 'jubjub' } } }) };
  };
  const calls = async (payer: PayerClient, n: number, tag: string, rtts: number[]) => {
    for (let i = 0; i < n; i++) {
      const t = performance.now();
      const r = await payer.fetch(`${apiUrl}/v1/data?${tag}=${i}`);
      if (r.status !== 200) throw new Error(`call ${tag}/${i}: HTTP ${r.status}`);
      await r.text();
      rtts.push(performance.now() - t);
    }
  };
  const results: Record<string, unknown> = {};
  // After a stop only the cleanup (deferred) and the read-only audit and scans still run.
  const guard = async (name: string, f: () => Promise<void>) => {
    if (stopped && !['deferred', 'audit', 'leak-scan', 'secret-scan'].includes(name)) { log({ event: 'lifecycle-skipped', lifecycle: name, stoppedBy: stopped }); return; }
    try { await f(); } catch (e) { if (STOP) stopped ??= `${name}: ${String((e as any)?.message ?? e).slice(0, 200)}`; failures.push(`${name}: ${String((e as any)?.message ?? e).slice(0, 200)}`); log({ event: 'lifecycle-failed', lifecycle: name, error: deepError(e), stack: String((e as any)?.stack ?? '').slice(0, 800) }); }
  };
  // The refund goes to the channel's fresh refund key; the treasury proves receipt by decrypting the landed
  // transaction with that key (it would sweep it with the same keys).
  const finalizeByFunder = async (lifecycle: string, id: bigint, st = funderState) => {
    const rk = refundKeys.get(id)!;
    const o = st.opening(id)!;
    const refund = o.state.deposited - o.state.claimed;
    const out = record(lifecycle, 'finalizeExit', await funderOps.finalizeExit(id, o, rk.key, rk.encPk));
    T_(id, 'closedByExit', refund);
    await st.waitFor(id, (v) => v?.status === 'Closed', 300_000);
    const got = shieldedReceivedBy(out.tx, rk.secretKeys, color);
    check(got === refund, `${lifecycle}: the refund (${refund}) went to this channel's fresh refund key (decrypted from the landed transaction)`, { got, refund, index: rk.index });
  };
  const deferred: Array<() => Promise<void>> = [];

  // ---- (b) part 1 ----
  if (LIFECYCLES.includes('b')) await guard('b', async () => {
    const { id, payer } = await open('b', 'agent-b', DEPOSIT.b);
    await calls(payer, 300, 'b', []);
    const rv = await fetch(new URL('/revoke', signerUrl), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agentId: 'agent-b' }) });
    check(rv.status === 200, 'b: revoke accepted');
    const refused = await payer.fetch(`${apiUrl}/v1/data?b=after`).then(() => null, (e) => e);
    check(refused instanceof PaymentRefusedError && /revoked/.test(refused.message), 'b: payer refused after revoke');
    const deadline = BigInt(Math.floor(Date.now() / 1000)) + 600n + WINDOW + 120n;
    const payeeBefore = await balanceOf(payee);
    record('b', 'startExit', await funderOps.startExit(id, deadline, funderState.opening(id)!));
    T_(id, 'exitStarted', 0n);
    const ok = await funderState.waitFor(id, (v) => v?.claimed === 300n * PRICE && v?.status === 'RefundPending', 600_000).then(() => true, () => false);
    check(ok, 'b: SR-12: on ExitStarted the watcher closed at once with closeByPayee and the latest voucher (RefundPending)');
    T_(id, 'closedByPayee', 300n * PRICE);
    check((await waitBalance(payee, payeeBefore + 300n * PRICE)) >= payeeBefore + 300n * PRICE, 'b: payout visible in the payee wallet');
    // Party recovery: the funder's local state is gone; it keeps only its record key (and its master secret).
    const ring = new RecordKeyring(1).add(encKeys.get(id)!.fe.sk);
    const rebuilt = stateOf(ring);
    await rebuilt.ready();
    check(rebuilt.channel(id)?.claimed === 300n * PRICE && rebuilt.channel(id)?.status === 'RefundPending', 'b: funder rebuilt the channel from its own records after losing local state', rebuilt.channel(id));
    check(Date.now() / 1000 < Number(deadline), 'b: the refund is withdrawn before the exit deadline (the payee closed early)');
    await finalizeByFunder('b', id, rebuilt);
    rebuilt.stop();
  });

  // ---- (a) 1,000 calls, 2 settles, closeByPayee, decision 4, refund withdrawal ----
  if (LIFECYCLES.includes('a')) await guard('a', async () => {
    const { id, payer } = await open('a', 'agent-a', DEPOSIT.a);
    const rtts: number[] = [];
    const payeeBefore = await balanceOf(payee);
    const t0 = performance.now();
    await calls(payer, 500, 'a1', rtts);
    const s1 = await manager.settle(id, 'a:settle-1');
    await calls(payer, 500, 'a2', rtts);
    const s2 = await manager.settle(id, 'a:settle-2');
    const callS = (performance.now() - t0) / 1000;
    check(!!s1 && !!s2, 'a: two settles submitted');
    T_(id, 'claim', 500n * PRICE); T_(id, 'claim', 500n * PRICE);
    await payeeState.waitFor(id, (v) => v?.claimed === 1000n * PRICE, 300_000);
    check((await waitBalance(payee, payeeBefore + 1000n * PRICE)) >= payeeBefore + 1000n * PRICE, 'a: both payouts visible in the payee wallet');
    const c = await manager.close(id, 'a:close');
    check(!!c, 'a: closeByPayee submitted');
    T_(id, 'closedByPayee', 0n);
    await funderState.waitFor(id, (v) => v?.status === 'RefundPending', 300_000);
    // Decision 4: the payee tries to build finalizeExit.
    const po = payeeState.opening(id)!;
    // midnight-js wraps the circuit's own refusal in a ContractRuntimeError ("Error executing circuit": refused while
    // executing locally, before proving or submitting); the exact witness / assert is asserted in the simulator tests.
    const attempt1 = await payeeOpsA.finalizeExit(id, po, PAYOUT).then(() => 'SUBMITTED', (e) => deepError(e).slice(0, 600));
    const attempt2 = await payeeOpsA.finalizeExit(id, po, refundKeys.get(id)!.key).then(() => 'SUBMITTED', (e) => deepError(e).slice(0, 600));
    log({ event: 'decision-4', withoutRefundKey: attempt1, withRefundKey: attempt2 });
    check(attempt1 !== 'SUBMITTED' && /refundSalt|bad refund key|Error executing circuit 'finalizeExit'/.test(attempt1), 'a: decision 4: a payee cannot build finalizeExit (no refund key, no funder-only refund salt)', attempt1);
    check(attempt2 !== 'SUBMITTED' && /refundSalt|bad refund key|encryption|Error executing circuit 'finalizeExit'/.test(attempt2), 'a: decision 4: even with the refund key it cannot (the refund salt is funder-only, SR-15)', attempt2);
    check(payeeState.channel(id)?.status === 'RefundPending', 'a: decision 4: so the channel still waits for the treasury\'s withdrawal');
    await finalizeByFunder('a', id);
    results.a = { calls: 1000, callsPerS: +(1000 / callS).toFixed(1), rttP50: pct(rtts, 0.5), rttP95: pct(rtts, 0.95), txs: txs.filter((t) => t.lifecycle === 'a' || t.label.startsWith('watcher')).length, decision4: { attempt1, attempt2 } };
  });

  // ---- (c) drip funding ----
  if (LIFECYCLES.includes('c')) await guard('c', async () => {
    const { id, payer } = await open('c', 'agent-c', DRIP.increment);
    const drip = new DripFunder({
      chain: funderState, channelId: id, latestSigned: DripFunder.signerReader(signerUrl), threshold: DRIP.threshold, increment: DRIP.increment, ceiling: DRIP.ceiling,
      topUp: async (cid, amount) => record('c', 'topUp', await funderOps.topUp(cid, { nonce: canonicalNonce(), color: colorBytes, value: amount }, funderState.opening(cid)!)),
    });
    let n = 0, refusedOverCap = 0;
    while (drip.samples.filter((x) => x.action === 'top-up').length < 3 && n < 400) {
      try { await calls(payer, 1, `c${n}`, []); n++; }
      catch (e) { if (!(e instanceof PaymentRefusedError) || !/over-cap/.test(e.message)) throw e; refusedOverCap++; }
      if (n % 5 === 0 || refusedOverCap) {
        const before = funderState.channel(id), o = funderState.opening(id);
        const smp = await drip.tick();
        if (smp) log({ event: 'drip', n, refusedOverCap, viewBefore: before, openingSeq: o?.seq, openingDeposited: o?.state.deposited, ...smp });
        if (smp?.action === 'top-up') T_(id, 'toppedUp', DRIP.increment);
      }
    }
    await payeeState.waitFor(id, (v) => v?.deposited === DRIP.ceiling, 300_000);
    check(drip.samples.filter((x) => x.action === 'top-up').length === 3, `c: 3 shielded top-ups to the ${DRIP.ceiling} ceiling`);
    // Leak-scan amounts: a few more calls until the final cumulative and the refund are zero-free.
    while (!(zeroFreeLow4(BigInt(n) * PRICE) && zeroFreeLow4(DRIP.ceiling - BigInt(n) * PRICE))) { await calls(payer, 1, `c${n}`, []); n++; }
    await manager.close(id, 'c:close');
    T_(id, 'closedByPayee', BigInt(n) * PRICE);
    await funderState.waitFor(id, (v) => v?.status === 'RefundPending', 300_000);
    await finalizeByFunder('c', id);
    results.c = { calls: n, refusedOverCap, topUps: 3 };
  });

  // ---- (d) two channels settling in the same window ----
  if (LIFECYCLES.includes('d')) await guard('d', async () => {
    const c1 = await open('d', 'agent-d1', DEPOSIT.d), c2 = await open('d', 'agent-d2', DEPOSIT.d);
    for (let i = 0; i < 100; i++) { await calls(c1.payer, 1, `d1-${i}`, []); await calls(c2.payer, 1, `d2-${i}`, []); }
    const t0 = performance.now();
    const [r1, r2] = await Promise.all([manager.settle(c1.id, 'd:settle'), manager.settle(c2.id, 'd:settle')]);
    const windowMs = Math.round(performance.now() - t0);
    T_(c1.id, 'claim', 100n * PRICE); T_(c2.id, 'claim', 100n * PRICE);
    await Promise.all([c1, c2].map((c) => payeeState.waitFor(c.id, (v) => v?.claimed === 100n * PRICE, 300_000)));
    check(!!r1 && !!r2, 'd: both same-window shielded settles landed');
    results.d = { settleWindowMs: windowMs, settles: [r1, r2].map((r) => ({ queueDepthAtEnqueue: r?.queueDepthAtEnqueue, queueWaitMs: r?.queueWaitMs, contentionRetries: r?.contentionRetries, contentionDelayMs: r?.contentionDelayMs, retryReasons: r?.retryReasons, totalMs: r?.totalMs })) };
    for (const c of [c1, c2]) {
      await manager.close(c.id, 'd:close');
      T_(c.id, 'closedByPayee', 0n);
      await funderState.waitFor(c.id, (v) => v?.status === 'RefundPending', 300_000);
      await finalizeByFunder('d', c.id);
    }
  });

  // ---- (e) SR-06, shielded: ExitStarted withheld from the payee's view; the ledger timer must catch it ----
  if (LIFECYCLES.includes('e')) await guard('e', async () => {
    const c = await open('e', 'agent-e', DEPOSIT.e);
    await calls(c.payer, 5, 'e', []);
    // A second payee view whose indexer delivers nothing from the next ExitStarted on (armed below).
    let armed = false, stalled = false, held = 0;
    const inner = indexerEventSource(pdp, address);
    const isExit = (ev: { name: string }) => Buffer.from(ev.name, 'hex').toString('utf8').includes('ExitStarted');
    const st2 = shieldedChainState(address, { start: (on, err) => inner.start((ev) => { if (stalled || (armed && isExit(ev))) { stalled = true; held++; } else on(ev); }, err) }, access, payeeRing.reader());
    await st2.ready();
    await st2.waitFor(c.id, (v) => !!v, 300_000);
    manager.stop(); // the main watcher would see the event; only the stalled view's watcher runs
    const reasons: string[] = [];
    const m2 = new ChannelManager({
      chain: st2, gate, facilitator: new Facilitator(st2, new ShieldedPayeeSettlement(payeeOpsB, st2, PAYOUT, (id) => payeeSecrets.get(id)), new ProvingQueue(2, 1)),
      settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
      registry: shieldedRegistry(access, st2, PAYOUT), ledgerCheckMs: 10_000,
      onSettled: (r) => { reasons.push(r.reason); record('e', `watcher:${r.reason}`, r); },
      onError: (e, id, reason) => log({ event: 'settle-error', lifecycle: 'e', channelId: id, reason, error: deepError(e), cause: (e as any)?.causes }),
      onAlert: (a) => log({ event: 'alert', lifecycle: 'e', ...a }),
    });
    m2.start(3_000);
    try {
      armed = true;
      const deadline = BigInt(Math.floor(Date.now() / 1000)) + 600n + WINDOW + 120n;
      const t0 = Date.now();
      record('e', 'startExit', await funderOps.startExit(c.id, deadline, funderState.opening(c.id)!));
      T_(c.id, 'exitStarted', 0n);
      const ok = await funderState.waitFor(c.id, (v) => v?.claimed === 5n * PRICE && v?.status === 'RefundPending', 600_000).then(() => true, () => false);
      // The funder's view can see the claim before the watcher's settle call returns: wait for its result (bounded).
      for (let i = 0; i < 120 && reasons.length === 0; i++) await sleep(500);
      T_(c.id, 'closedByPayee', 5n * PRICE);
      results.e = { reasons, held, settledAfterS: Math.round((Date.now() - t0) / 1000), payeeViewStatus: st2.channel(c.id)?.status };
      check(ok && reasons[0] === 'exit-ledger' && st2.channel(c.id)?.status === 'Open', `e: SR-06 shielded: ExitStarted withheld (${held} events held), the ledger timer saw the exit and the payee closed at once with closeByPayee (loss 0)`, results.e);
    } finally { m2.stop(); st2.stop(); manager.start(5_000); }
    await finalizeByFunder('e', c.id); // from RefundPending: no deadline to wait for
  });

  // ---- (w) SR-02 on chain: the right coin at a wrong mt_index is refused; the exact index then works ----
  if (LIFECYCLES.includes('w')) await guard('w', async () => {
    const c = await open('w', 'agent-w', DEPOSIT.w);
    await calls(c.payer, 3, 'w', []);
    const v = gate.latestVoucher(c.id)!;
    const o = payeeState.opening(c.id)!;
    check(o.coinIndex !== undefined, 'w: the channel coin\'s exact mt_index was located from its creating transaction');
    const seqOf = async () => { const l = await access.ledger(); const ch = l.channels.lookup(c.id); return `${ch.seq}:${ch.stateCommit}`; };
    const before = await seqOf();
    const wrong = [o.coinIndex! + 1, ...(o.coinIndex! > 0 ? [o.coinIndex! - 1] : []), o.coinIndex! + 100_000];
    const attempts: Array<{ index: number; refused: boolean; error: string }> = [];
    for (const index of wrong) {
      try {
        await payeeOpsA.claim({ channelId: c.id, cumulative: v.cumulative, receiptHead: v.receiptHead, sig: v.sig }, { ...o, coinIndex: index }, PAYOUT);
        attempts.push({ index, refused: false, error: '' });
      } catch (e) { attempts.push({ index, refused: true, error: deepError(e).slice(0, 160) }); }
      log({ event: 'sr02-wrong-index', lifecycle: 'w', exact: o.coinIndex, ...attempts.at(-1) });
    }
    check(attempts.every((a) => a.refused), `w: SR-02 a claim at a wrong mt_index is refused (${attempts.map((a) => a.index).join(', ')}; exact ${o.coinIndex})`, attempts);
    check((await seqOf()) === before, 'w: SR-02 the refused attempts left the channel untouched (seq and state commitment)');
    const r = await manager.settle(c.id, 'w:settle');
    T_(c.id, 'claim', 3n * PRICE);
    await payeeState.waitFor(c.id, (x) => x?.claimed === 3n * PRICE, 300_000);
    check(!!r, 'w: the honest claim at the exact index then lands');
    results.w = { exact: o.coinIndex, attempts };
    await manager.close(c.id, 'w:close');
    T_(c.id, 'closedByPayee', 0n);
    await funderState.waitFor(c.id, (x) => x?.status === 'RefundPending', 300_000);
    await finalizeByFunder('w', c.id);
  });

  // ---- (x) decision 2: delegated shared facilitator ----
  if (LIFECYCLES.includes('x')) await guard('x', async () => {
    const { id, payer } = await open('x', 'agent-x', DEPOSIT.x);
    await calls(payer, 70, 'x1', []);
    // The payee delegates THIS channel with the default claim-only grant: record key, payout key, payout encryption key.
    const ring = new RecordKeyring(2).set(id, encKeys.get(id)!.pe.sk);
    const delegateState = stateOf(ring);
    await delegateState.ready();
    const grant = { channelId: id, recordKey: encKeys.get(id)!.pe.sk, payoutKey: PAYOUT, payoutEncKey: payee.encryptionPublicKey };
    const delegated = new ShieldedDelegatedSettlement(facOps, delegateState, [grant]);
    const shared = new Facilitator(delegateState, delegated, new ProvingQueue(1));
    const before = await balanceOf(payee);
    const facDustBefore = facWallet.feeLog.length;
    record('x', 'delegated-claim', await shared.settle(gate.latestVoucher(id)!));
    T_(id, 'claim', 70n * PRICE);
    await payeeState.waitFor(id, (v) => v?.claimed === 70n * PRICE, 300_000);
    check((await waitBalance(payee, before + 70n * PRICE)) >= before + 70n * PRICE, 'x: a payout built by the delegated shared facilitator is visible in the payee wallet');
    check(facWallet.feeLog.slice(facDustBefore).some((f) => f.outcome === 'submitted'), 'x: the shared facilitator paid the fee from its own (third-party) wallet');
    // A claim-only grant cannot build closeByPayee: the service refuses, and with everything the grant holds the call cannot be built.
    await calls(payer, 70, 'x2', []);
    const v2 = gate.latestVoucher(id)!;
    const viaService = await shared.close(v2).then(() => 'SUBMITTED', (e) => String(e?.message ?? e).slice(0, 300));
    const o2 = delegateState.opening(id)!;
    const noSecret = await facOps.closeByPayee(v2, o2, PAYOUT, undefined, grant.payoutEncKey).then(() => 'SUBMITTED', (e) => deepError(e).slice(0, 600));
    const guessed = await facOps.closeByPayee(v2, o2, PAYOUT, randomBytes(32), grant.payoutEncKey).then(() => 'SUBMITTED', (e) => String(e?.message ?? e).slice(0, 300));
    log({ event: 'claim-only-close', viaService, noSecret, guessed });
    check(/claim-only grant/.test(viaService), 'x: a claim-only grant: the facilitator service refuses closeByPayee', viaService);
    // midnight-js reports the witness failure as "Error executing circuit 'closeByPayee'" (the cause text is not always kept).
    check(noSecret !== 'SUBMITTED' && /payeeSecret|executing circuit 'closeByPayee'/.test(noSecret), 'x: a claim-only grant: closeByPayee cannot be built without the payee secret', noSecret);
    check(guessed !== 'SUBMITTED' && /not the payee/.test(guessed), 'x: a claim-only grant: a guessed payee secret fails in-circuit ("not the payee")', guessed);
    check(payeeState.channel(id)?.status === 'Open' && payeeState.channel(id)?.claimed === 70n * PRICE, 'x: so the channel is still Open with nothing more claimed');
    delegateState.stop(); // the facilitator stops
    record('x', 'payee-claim', await facilitator.settle(gate.latestVoucher(id)!));
    T_(id, 'claim', 70n * PRICE);
    await payeeState.waitFor(id, (v) => v?.claimed === 140n * PRICE, 300_000);
    check((await waitBalance(payee, before + 140n * PRICE)) >= before + 140n * PRICE, 'x: the payee settled itself after the facilitator stopped');
    // The separate close grant (that channel's payee secret) lets the shared facilitator close it.
    await calls(payer, 70, 'x3', []);
    const closer = stateOf(new RecordKeyring(2).set(id, encKeys.get(id)!.pe.sk));
    await closer.ready();
    const delegatedClose = new ShieldedDelegatedSettlement(facOps, closer, [grant]);
    delegatedClose.grantClose({ channelId: id, payeeSecret: payeeSecrets.get(id)! });
    const sharedClose = new Facilitator(closer, delegatedClose, new ProvingQueue(1));
    record('x', 'delegated-close', await sharedClose.close(gate.latestVoucher(id)!));
    closer.stop();
    T_(id, 'closedByPayee', 70n * PRICE);
    await funderState.waitFor(id, (v) => v?.status === 'RefundPending', 300_000);
    check((await waitBalance(payee, before + 210n * PRICE)) >= before + 210n * PRICE, 'x: with the close grant, the final payout of the delegated closeByPayee is visible in the payee wallet');
    await finalizeByFunder('x', id);
  });

  for (const f of deferred) await guard('deferred', f);
  manager.stop(); signerSrv.close(); api.close();

  // ---- audit viewer (auditor key only) vs ground truth ----
  await sleep(10_000);
  await guard('audit', async () => {
    const auditLog = await shieldedAuditLog(indexerEventSource(pdp, address), access, auditor.sk);
    const rep = await auditShielded({ contractAddress: address, log: auditLog, exports: { payee: gate.exportReceipts() as ExportRecord[], signer: signer.exportLog() as ExportRecord[] } });
    writeFileSync(path.join(OUT, 'audit.json'), JSON.stringify(rep, big, 2));
    writeFileSync(path.join(OUT, 'audit.csv'), auditCsv(rep));
    check(rep.discrepancies.length === 0, `audit viewer: zero discrepancies over ${rep.channels.length} channels`, rep.discrepancies);
    let match = true;
    for (const ch of rep.channels) {
      const want = truth.get(ch.channelId) ?? [];
      // The harness records closedByPayee with the final delta it expects; startExit/finalize/top-ups as amounts moved.
      const got = ch.timeline.map((t) => [t.action, t.amount] as [string, bigint]);
      const norm = (l: Array<[string, bigint]>) => l.map(([a, v]) => `${a}:${v}`).sort().join(',');
      if (norm(got) !== norm(want)) { match = false; log({ event: 'audit-mismatch', channelId: ch.channelId, got, want }); }
    }
    check(rep.channels.length === truth.size, `audit viewer reconstructs every channel (${rep.channels.length} of ${truth.size})`);
    check(match && rep.channels.length > 0, 'audit viewer timeline matches the harness ground truth for every channel');
  });

  // ---- leak scan + unshielded positive control ----
  await guard('leak-scan', async () => {
    let control = '';
    try {
      const UT = await contractProviders({ wallet: funder, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'ctl-token', stateDir: path.join(OUT, '.state-ctl-token') });
      const utd: any = await deployContractWith(UT.providers, { compiledContract: UT.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
      const um: any = await submitCallTx(UT.providers, { compiledContract: UT.compiledContract, contractAddress: utd.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [2n * DEPOSIT.a, { bytes: funder.unshieldedAddress }] } as any);
      const ucolor: Uint8Array = um.private.result;
      for (let i = 0; i < 60 && !((await funder.unshieldedBalances())[hex(ucolor)] > 0n); i++) await sleep(5_000);
      const UC = await contractProviders({ wallet: funder, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'ctl', witnesses, stateDir: path.join(OUT, '.state-ctl') });
      const ud: any = await deployContractWith(UC.providers, { compiledContract: UC.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'f', initialPrivateState: {}, args: [ucolor] } as any);
      control = ud.deployTxData.public.contractAddress;
      // The control channel stays open after its claim; its secrets are derived and journaled too, so close-out.ts ends it.
      const fo = await networkChannelOps({ wallet: funder, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: control, party: { funderSecret: KEYS.partySecret('funder', 'control') }, partyName: 'ctl-f', stateDir: path.join(OUT, '.state-ctl-f') });
      const sch = schemeFor('jubjub');
      const ctlIndex = JOURNAL.allocate('control');
      JOURNAL.intent({ scope: 'control', index: ctlIndex, lifecycle: 'control', kind: 'unshielded', build: 'jubjub', contract: control, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_SEED',
        gateDir: 'control-none', funderSecret: { role: 'funder', scope: 'control' }, payeeSecret: { role: 'payee', scope: 'control' }, payeeAddress: { role: 'payee-address', scope: 'control' } });
      const o = await fo.open({ nonce: KEYS.nonce('control', ctlIndex), voucherKey: await sch.voucherKey(), payeeAuth: payeeAuthOf(KEYS.partySecret('payee', 'control')), payeeAddress: deriveAddresses(KEYS.walletSeed('payee-address', 'control'), funder.config.networkId).unshieldedAddress, funderRefund: funder.unshieldedAddress, amount: DEPOSIT.a, disputeWindow: WINDOW });
      JOURNAL.markOpened('control', ctlIndex, o.channelId);
      txs.push({ label: 'control:open', txId: o.txId, scope: 'control' });
      const ao = await networkChannelOps({ wallet: funder, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: control, party: {}, partyName: 'ctl-a', stateDir: path.join(OUT, '.state-ctl-a') });
      const cl = await ao.claim({ channelId: o.channelId, cumulative: 500n * PRICE, receiptHead: 1n, sig: await sch.sign(control, o.channelId, 500n * PRICE, 1n) });
      txs.push({ label: 'control:claim', txId: cl.txId, scope: 'control' });
    } catch (e) { log({ event: 'control-failed', error: String((e as any)?.stack ?? e).slice(0, 800) }); }
    const dumps = await collectDumps(funder.config.indexerHttp, txs, [{ address, scope: 'channel' }, ...(control ? [{ address: control, scope: 'control' }] : [])]);
    writeFileSync(path.join(OUT, 'indexer-dump.json'), JSON.stringify(dumps, big, 2));
    const amounts: Record<string, bigint> = {};
    // Every amount moved, plus each channel's running deposited and claimed totals. No threshold:
    // needlesFor() refuses an amount with a zero byte in its low 4 bytes.
    for (const [id, l] of truth) {
      let dep = 0n, clm = 0n;
      l.forEach(([a, v], i) => {
        if (v === 0n) return;
        const tag = `${String(id).slice(0, 6)}:${a}:${i}`;
        amounts[tag] = v;
        if (a === 'open' || a === 'toppedUp') { dep += v; amounts[`${tag}:deposited`] = dep; }
        if (a === 'claim' || a === 'closedByPayee') { clm += v; amounts[`${tag}:claimed`] = clm; }
      });
    }
    amounts.controlDeposit = DEPOSIT.a; amounts.controlCumulative = 500n * PRICE;
    const needles = needlesFor(amounts, { 'payee payout key': PAYOUT.bytes, ...Object.fromEntries([...refundKeys.values()].map((rk) => [`refund key ${rk.index}`, rk.key.bytes])) });
    const hits = scan(dumps, needles);
    const ch = hits.filter((h) => h.scope === 'channel'), ctl = hits.filter((h) => h.scope === 'control');
    writeFileSync(path.join(OUT, 'leak-scan.json'), JSON.stringify({ needles, hits }, big, 2));
    log({ event: 'leak-scan', needles: needles.length, dumps: Object.keys(dumps).length, channelHits: ch, controlHits: ctl.length });
    check(ch.length === 0, `leak scan: no amount or payout key in any shielded tx, state snapshot or event (${needles.length} needles)`, ch);
    check(ctl.length > 0, 'leak scan positive control: the same scan finds the amounts in an unshielded channel', ctl.length);
  });

  // ---- SR-09: no secret of this run in any log, store at rest or container log ----
  await guard('secret-scan', async () => {
    const secrets: Record<string, Uint8Array | bigint> = { funderSecret, 'payee secret (default)': payeeSecret, 'auditor key': auditor.sk, 'voucher key': voucherSk, 'harness master': harnessMaster(NETWORK), 'refund master': KEYS.bytes('refund-master') };
    for (const [id, ps] of payeeSecrets) secrets[`payee secret ${String(id).slice(0, 6)}`] = ps;
    for (const [id, cs] of channelSecrets) secrets[`channel secret ${String(id).slice(0, 6)}`] = cs;
    for (const [id, k] of encKeys) { secrets[`funder record key ${String(id).slice(0, 6)}`] = k.fe.sk; secrets[`payee record key ${String(id).slice(0, 6)}`] = k.pe.sk; }
    const containers = ['x402-midnight-devnet-proof-server-1', ...(NETWORK === 'local' ? ['x402-midnight-devnet-node-1', 'x402-midnight-devnet-indexer-1'] : [])];
    const runLogs = path.resolve(here, '../out'); // the harness's own stdout/stderr go to bench/out/run-*.log
    const needles = secretNeedles(secrets);
    // Positive control: a canary file holding one secret in hex must be found.
    const canaryDir = path.join(OUT, '.canary');
    mkdirSync(canaryDir, { recursive: true });
    writeFileSync(path.join(canaryDir, 'canary.log'), `debug ${Buffer.from(funderSecret).toString('hex')}\n`);
    const control = scanForSecrets([canaryDir], [], needles);
    check(control.hits.some((h) => h.what === 'funderSecret'), 'SR-09 positive control: the scan finds a secret planted in a log');
    rmSync(canaryDir, { recursive: true });
    const r = scanForSecrets([OUT, ...['run-m2s-local.log', 'run-m2s-preprod.log'].map((f) => path.join(runLogs, f))], containers, needles);
    writeFileSync(path.join(OUT, 'secret-scan.json'), JSON.stringify({ secrets: Object.keys(secrets), ...r }, big, 2));
    check(r.hits.length === 0, `SR-09: none of ${Object.keys(secrets).length} secrets in ${r.files} files (logs, JSONL, private-state stores; ${(r.bytes / 1e6).toFixed(1)} MB) or ${r.containers} container logs`, r.hits.slice(0, 10));
  });

  writeFileSync(path.join(OUT, 'results.json'), JSON.stringify({ results, txs, queue: queue.samples, signMs: { p50: pct(signer.signMs, 0.5), p95: pct(signer.signMs, 0.95) }, verifyMs: { p50: pct(gate.verifyMs, 0.5), p95: pct(gate.verifyMs, 0.95) }, fees: funder.feeLog.concat(payee.feeLog), facilitatorFees: facWallet.feeLog, traps: trapLog }, big, 2));
  log({ event: 'summary', lifecycles: LIFECYCLES, failures, ok: failures.length === 0, stoppedBy: stopped, txSubmitted: txSubmitted(), txLimit: TX_LIMIT, wasmTraps: { candidateSearch: trapLog.filter((t) => t.where === 'mt-index-candidate').length, outside: trapLog.filter((t) => t.where === 'outside').length }, out: OUT });
  await Promise.all([funder.stop(), payee.stop(), facWallet.stop()]);
  process.exitCode = failures.length ? 1 : 0;
}

main()
  .then(() => setTimeout(() => process.exit(process.exitCode ?? 0), 2000).unref())
  .catch((e) => { log({ event: 'failed', error: String((e as any)?.stack ?? e).slice(0, 1500), failures }); process.exit(1); });
