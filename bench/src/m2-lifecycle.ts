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
 * m2-lifecycle.ts -- M2 (unshielded) end-to-end lifecycles on a real network
 * (SPEC test plan 4), through the real SDK and services over HTTP:
 *
 *   (a) open -> 1,000 paid calls -> 2 settles -> cooperative close
 *   (b) calls -> revoke mid-run -> treasury startExit -> the watcher settles on the
 *       ExitStarted event with closeByPayee (SR-12), which refunds the funder exactly
 *       deposited - claimed; a later finalizeExit is refused
 *   (c) drip funding across 3 top-ups (headroom from the policy signer)
 *   (d) two channels settling in the same window (contention; queue depth/wait)
 *
 *   MN_NETWORK=local    npx tsx src/m2-lifecycle.ts [a,b,c,d] [jubjub,p256]
 *   MN_NETWORK=preprod  npx tsx src/m2-lifecycle.ts ...   (MN_SEED and MN_BLOCKFROST_PROJECT_ID from sealed env files)
 *
 * Per build: one channel contract and one set of services (policy signer + HTTP,
 * payee gate + HTTP API, facilitator with its proving queue, channel manager,
 * drip funder). All chain reads by services go through ChainState (events) and
 * ChannelRegistry; ledger state is read here only to cross-check at the end
 * (audit reconciliation). (b) starts first; (a), (c), (d) run during its
 * dispute wait. One wallet pays all fees (PoC); authority comes from per-party
 * witness secrets, derived (with the payee and refund addresses' wallet seeds and each channel's nonce) from the
 * sealed master seed MN_HARNESS_MASTER and the run label; each open is journaled (channels.jsonl) before it is
 * submitted, so bench/src/close-out.ts can end every channel from a fresh process after a crash. Voucher keys are
 * generated per run, in memory only (not needed to end a channel).
 */
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import {
  setTxLimit, txSubmitted, stopOnFailure, StopAndReport, PREPROD_TX_LIMITS,
  openWallet, contractProviders, deriveAddresses, networkChannelOps, pooledChannelOps, unshieldedChainState, indexerEventSource,
  ledgerChannelRegistry, registryRevision, ChannelKeyring, ChannelJournal, harnessMaster, type ChainState, type ChannelOps, type NetworkName, type TxOutcome,
  deployContractWith,
} from '@mn-x402/chain';
import { jubjubScheme, p256Scheme, payeeAuthOf, MANAGED_DIR, type BuildName } from '../../contracts/src/channel.js';
import { LocalP256Kms } from '../../contracts/src/signers.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { PayerClient, PaymentRefusedError, NETWORK_IDS } from '@mn-x402/sdk';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ChannelManager, DripFunder,
  auditUnshielded, auditCsv, policySignerServer, listen, type ExportRecord,
  RefundRetrier,
} from '@mn-x402/services';

const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
// Preprod rule: a hard transaction limit, and the first failure stops the run (tx-limit.ts).
const TX_LIMIT = setTxLimit(NETWORK === 'local' ? Number.MAX_SAFE_INTEGER : PREPROD_TX_LIMITS.m2);
const STOP = stopOnFailure(NETWORK);
let stopped: string | undefined;
const LIFECYCLES = (process.argv[2] ?? 'a,b,c,d').split(',');
const BUILDS = (process.argv[3] ?? 'jubjub,p256').split(',') as BuildName[];
const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../..');
const CONTRACTS = path.join(ROOT, 'contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.join(ROOT, 'bench/out', `m2-${NETWORK}-${RUN}`);
mkdirSync(OUT, { recursive: true });
const LOG = path.join(OUT, 'events.jsonl');
// Before anything is submitted: the master seed (refused off the local devnet without one) and the journal header.
const KEYS = new ChannelKeyring(harnessMaster(NETWORK), RUN);
const JOURNAL = new ChannelJournal(OUT, { run: RUN, network: NETWORK, harness: 'm2' });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, big);
  appendFileSync(LOG, line + '\n');
  console.log(line.length > 600 ? line.slice(0, 600) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pct = (xs: number[], p: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return +s[Math.min(s.length - 1, Math.floor(s.length * p))].toFixed(2); };

const PRICE = 100n;
const WINDOW = 900n; // withdrawDelay: the conformant 900 s (x402 binding v0.2)
const failures: string[] = [];
const check = (cond: boolean, what: string, detail?: unknown) => {
  log({ event: cond ? 'check-ok' : 'CHECK-FAILED', what, ...(cond ? {} : { detail }) });
  if (!cond) failures.push(what);
  if (!cond && STOP) { stopped ??= what; throw new StopAndReport(what); }
};

interface Stack {
  build: BuildName;
  address: string;
  state: ChainState;
  funder: ChannelOps;
  /** No-secret party: finalizeExit is permissionless. */
  anyone: ChannelOps;
  signer: PolicySigner;
  signerUrl: string;
  apiUrl: string;
  gate: PayeeGate;
  facilitator: Facilitator;
  manager: ChannelManager;
  payeeHex: string;
  refundHex: string;
  color: string;
  txs: Array<TxOutcome & { lifecycle: string; label: string; channelId?: bigint }>;
  servers: http.Server[];
  registry: ReturnType<typeof ledgerChannelRegistry>;
}

async function main() {
  const wallet = await openWallet(NETWORK);
  log({ event: 'wallet', backend: wallet.backend, proofServers: wallet.config.proofServers, address: hex(wallet.unshieldedAddress) });
  await wallet.ready();

  // ---- test token ------------------------------------------------------------------
  const token = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'test-token', stateDir: path.join(OUT, '.state-token') });
  const td: any = await deployContractWith(token.providers, { compiledContract: token.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  const minted: any = await submitCallTx(token.providers, {
    compiledContract: token.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo',
    args: [2_000_000n * BigInt(BUILDS.length), { bytes: wallet.unshieldedAddress }],
  } as any);
  const color = hex(minted.private.result);
  for (let i = 0; i < 60 && !((await wallet.unshieldedBalances())[color] > 0n); i++) await sleep(5_000);
  log({ event: 'token', color, balance: (await wallet.unshieldedBalances())[color] });

  const pdp = indexerPublicDataProvider(wallet.config.indexerHttp, wallet.config.indexerWs);

  // ---- per-build stack -------------------------------------------------------------------
  async function stack(build: BuildName): Promise<Stack> {
    const dep = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, MANAGED_DIR[build]), name: `channel-${build}-deployer`, witnesses, stateDir: path.join(OUT, `.state-${build}-deployer`) });
    const d: any = await deployContractWith(dep.providers, { compiledContract: dep.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'deployer', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] } as any);
    const address: string = d.deployTxData.public.contractAddress;
    log({ event: 'deployed', build, address, txId: d.deployTxData.public.txId });

    // Derived, not random: a fresh process with the master re-derives them (and can spend what the addresses hold).
    const funderPS = { funderSecret: KEYS.partySecret('funder', build) };
    const payeePS = { payeeSecret: KEYS.partySecret('payee', build) };
    const payeeAddr = deriveAddresses(KEYS.walletSeed('payee-address', build), wallet.config.networkId).unshieldedAddress;
    const refundAddr = deriveAddresses(KEYS.walletSeed('refund-address', build), wallet.config.networkId).unshieldedAddress;
    const ops = (party: object, partyName: string) => networkChannelOps({ wallet, build, contractsSrc: CONTRACTS, contractAddress: address, party, partyName, stateDir: path.join(OUT, `.state-${build}-${partyName}`) });
    // One ops instance (and private store) per proving slot: see pooledChannelOps.
    const slots = ProvingQueue.defaultConcurrency(build);
    const pool = async (party: object, name: string) => pooledChannelOps(await Promise.all(Array.from({ length: slots }, (_, i) => ops(party, `${name}-${i}`))));
    const [funder, payee, anyone] = await Promise.all([ops(funderPS, 'funder'), pool(payeePS, 'payee'), pool({}, 'anyone')]);

    const state = unshieldedChainState(address, indexerEventSource(pdp, address));
    await state.ready();
    const registry = ledgerChannelRegistry(pdp, build, address);
    const scheme = build === 'jubjub' ? jubjubScheme(RT.sampleJubjubSchnorrSk()) : p256Scheme(new LocalP256Kms());
    const signer = new PolicySigner({ scheme, policies: [], chain: { [address]: state }, dataDir: path.join(OUT, build, 'signer') });
    const gate = new PayeeGate({
      build, network: NETWORK_IDS[NETWORK], contractAddress: address, asset: color,
      payTo: hex(payeeAddr), payeeAuth: hex(payeeAuthOf(payeePS.payeeSecret)), price: PRICE, withdrawDelay: WINDOW,
      dataDir: path.join(OUT, build, 'payee'),
    }, state, registry);
    const queue = new ProvingQueue(slots);
    const facilitator = new Facilitator(state, new UnshieldedSettlement(anyone, payee), queue, undefined, undefined, registryRevision(registry, build === 'p256' ? 'channel-p256' : 'channel-jubjub', address));
    // Startup: the payee gate and the facilitator check the deployed contract's revision (ContractRevisionError fails fast).
    await gate.verifyRevision();
    await facilitator.verifyRevision();
    const s: Stack = {
      build, address, state, funder, anyone, signer, gate, facilitator, payeeHex: hex(payeeAddr), refundHex: hex(refundAddr), color, txs: [], servers: [], registry,
      signerUrl: '', apiUrl: '', manager: undefined as any,
    };
    // The watcher: reacts to ExitStarted on its own (FR-08); lifecycles trigger the other settles explicitly.
    s.manager = new ChannelManager({
      chain: state, gate, facilitator, settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
      onAlert: (a) => log({ event: 'watcher-alert', build, ...a }),
      onSettled: (r) => {
        s.txs.push({ ...r, lifecycle: 'watcher', label: `${r.kind}:${r.reason}`, channelId: r.channelId });
        log({ event: 'settled', build, ...r });
      },
      onError: (e, id, reason) => log({ event: 'settle-error', build, channelId: id, reason, error: String((e as any)?.message ?? e).slice(0, 300), cause: (e as any)?.causes }),
    });
    await s.manager.verifyAndStart(5_000);
    // Option A: a payee close with a remainder leaves the channel RefundPending; the funder submits its own refund
    // (finalizeExit from the funder's wallet), with backoff and a cap, as FunderChannels does.
    const refunds = new RefundRetrier({
      who: 'funder', submit: (id) => s.funder.finalizeExit(id), status: (id) => state.channel(id)?.status, policy: { baseDelayMs: 15_000 },
      log: (e) => log({ ...e, build }), onRefunded: (id, r) => s.txs.push({ ...r, lifecycle: 'funder', label: 'refund', channelId: id }),
    });
    state.subscribe((e) => { if (e.event.type === 'RefundPending') void refunds.poke(e.event.channelId); });
    state.subscribe((e) => log({ event: 'chain-event', build, id: e.id, ...e.event }));
    const signerSrv = policySignerServer(signer);
    const api = http.createServer(gate.middleware((_req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"data":"ok"}'); }));
    s.servers.push(signerSrv, api);
    [s.signerUrl, s.apiUrl] = await Promise.all([listen(signerSrv), listen(api)]);
    return s;
  }

  const tx = async (s: Stack, lifecycle: string, label: string, f: () => Promise<TxOutcome>, channelId?: bigint) => {
    const r = await f();
    s.txs.push({ ...r, lifecycle, label, channelId });
    log({ event: 'tx', build: s.build, lifecycle, label, txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: r.totalMs, outputs: r.outputs?.filter((o) => o.color === s.color) });
    return r;
  };
  const paid = (r: TxOutcome | undefined, s: Stack, to: string) => (r?.outputs ?? []).filter((o) => o.color === s.color && o.owner === to).reduce((a, o) => a + o.value, 0n);

  const results: Record<string, unknown> = {};
  const stacks: Stack[] = [];
  const finalizers: Array<() => Promise<void>> = [];

  for (const build of BUILDS) {
    if (stopped) { log({ event: 'build-skipped', build, stoppedBy: stopped }); continue; }
    const s = await stack(build);
    stacks.push(s);
    const key = await s.signer.voucherKey();
    const open = async (lifecycle: string, agentId: string, deposit: bigint, policy: Partial<{ perCallMax: bigint; periodBudget: bigint }> = {}) => {
      const index = JOURNAL.allocate(build);
      JOURNAL.intent({ scope: build, index, lifecycle, kind: 'unshielded', build, contract: s.address, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_SEED',
        gateDir: `${build}/payee`, funderSecret: { role: 'funder', scope: build }, payeeSecret: { role: 'payee', scope: build },
        payeeAddress: { role: 'payee-address', scope: build }, refundAddress: { role: 'refund-address', scope: build } });
      const r: any = await tx(s, lifecycle, 'open', () => s.funder.open({
        nonce: KEYS.nonce(build, index), voucherKey: key, payeeAuth: Buffer.from(s.gate.cfg.payeeAuth, 'hex'),
        payeeAddress: Buffer.from(s.payeeHex, 'hex'), funderRefund: Buffer.from(s.refundHex, 'hex'), amount: deposit, disputeWindow: WINDOW,
      }));
      const channelId: bigint = r.channelId;
      JOURNAL.markOpened(build, index, channelId);
      await s.state.waitFor(channelId, (v) => !!v, 300_000);
      await s.gate.register(channelId);
      s.signer.addPolicy({ agentId, contractAddress: s.address, channelId, payee: s.payeeHex, perCallMax: policy.perCallMax ?? PRICE, periodBudget: policy.periodBudget ?? 10n ** 12n, periodMs: 3_600_000 });
      const payer = new PayerClient({ agentId, signerUrl: s.signerUrl, network: s.gate.cfg.network, channels: { [s.address]: { channelId, build } } });
      log({ event: 'channel-open', build, lifecycle, agentId, channelId, deposit });
      return { channelId, payer };
    };
    const calls = async (payer: PayerClient, n: number, tag: string, rtts: number[]) => {
      const t0 = performance.now();
      for (let i = 0; i < n; i++) {
        const t = performance.now();
        const r = await payer.fetch(`${s.apiUrl}/v1/data?${tag}=${i}`);
        if (r.status !== 200) throw new Error(`call ${tag}/${i}: HTTP ${r.status}`);
        await r.text();
        rtts.push(performance.now() - t);
      }
      return (performance.now() - t0) / 1000;
    };
    const fees0 = wallet.feeLog.length;
    // A failing lifecycle is recorded and the run continues (the others and the exit finalize still run).
    const guard = async (name: string, f: () => Promise<void>) => {
      if (stopped) { log({ event: 'lifecycle-skipped', build, lifecycle: name, stoppedBy: stopped }); return; }
      try { await f(); }
      catch (e) { if (STOP) stopped ??= `${build} ${name}: ${String((e as any)?.message ?? e).slice(0, 200)}`; failures.push(`${build} ${name}: ${String((e as any)?.message ?? e).slice(0, 200)}`); log({ event: 'lifecycle-failed', build, lifecycle: name, error: String((e as any)?.stack ?? e).slice(0, 800) }); }
    };
    const res: Record<string, any> = {};
    results[build] = res;

    // ---- (b) part 1: calls, revoke, exit; the watcher settles on ExitStarted ----------------
    let bChannel: bigint | undefined;
    if (LIFECYCLES.includes('b')) await guard('b', async () => {
      const { channelId, payer } = await open('b', 'agent-b', 100_000n);
      bChannel = channelId;
      const rtts: number[] = [];
      await calls(payer, 300, 'b', rtts);
      const rv = await fetch(new URL('/revoke', s.signerUrl), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agentId: 'agent-b' }) });
      check(rv.status === 200, `${build} b: revoke accepted`);
      const refused = await payer.fetch(`${s.apiUrl}/v1/data?b=after-revoke`).then(() => null, (e) => e);
      check(refused instanceof PaymentRefusedError && /revoked/.test(refused.message), `${build} b: payer refused after revoke`, String(refused));
      const deadline = BigInt(Math.floor(Date.now() / 1000)) + 600n + WINDOW + 120n;
      await tx(s, 'b', 'startExit', () => s.funder.startExit(channelId, deadline), channelId);
      const settled = await s.state.waitFor(channelId, (v) => v?.claimed === 300n * PRICE, 600_000).then(() => true, () => false);
      check(settled, `${build} b: watcher settled the latest voucher after ExitStarted (claimed = ${300n * PRICE})`, s.state.channel(channelId));
      res.b = { channelId, deadline, calls: 300 };
      // SR-12: on ExitStarted the watcher settles with closeByPayee, which pays the payee and leaves the remainder
      // RefundPending; the funder's own finalizeExit then refunds it in its own transaction and closes the
      // channel (contract revision v0.4.0, option A). A further finalizeExit must refuse.
      const expected = 100_000n - 300n * PRICE;
      const v = await s.state.waitFor(channelId, (c) => c?.status === 'Closed', 300_000);
      check(v?.refunded === expected, `${build} b: the watcher's close refunded the funder exactly deposited - claimed (${expected})`, v);
      const fin = await s.anyone.finalizeExit(channelId).then(() => 'SUBMITTED', (e) => String((e as any)?.message ?? e));
      check(/not exiting/.test(fin), `${build} b: finalizeExit after the payee's close is refused (channel not exiting)`, fin);
    });

    // ---- (a) open -> 1,000 calls -> 2 settles -> cooperative close ------------------------------
    if (LIFECYCLES.includes('a')) await guard('a', async () => {
      const { channelId, payer } = await open('a', 'agent-a', 200_000n);
      const rtts: number[] = [];
      const t1 = await calls(payer, 500, 'a1', rtts);
      const s1 = await s.manager.settle(channelId, 'a:settle-1');
      const t2 = await calls(payer, 500, 'a2', rtts);
      const s2 = await s.manager.settle(channelId, 'a:settle-2');
      await s.state.waitFor(channelId, (v) => v?.claimed === 1_000n * PRICE, 300_000);
      const close = await s.manager.close(channelId, 'a:close');
      const v = await s.state.waitFor(channelId, (c) => c?.status === 'Closed', 300_000);
      check(!!s1 && !!s2 && !!close, `${build} a: two settles and a close submitted`);
      check(paid(s1, s, s.payeeHex) + paid(s2, s, s.payeeHex) === 1_000n * PRICE, `${build} a: payee received 1,000 calls' worth across 2 settles`);
      // The indexer can show the channel Closed before the wallet returns the refund's id at finality: wait for it.
      for (let i = 0; i < 60 && !s.txs.some((t) => t.channelId === channelId && t.label === 'refund'); i++) await sleep(1_000);
      const refund = s.txs.find((t) => t.channelId === channelId && t.label === 'refund');
      check(paid(close, s, s.refundHex) === 0n && !!refund && refund.txId !== close?.txId && v?.refunded === 100_000n,
        `${build} a: the close paid only the payee; the funder's finalizeExit refunded deposited - claimed in its own transaction`, { refund: refund?.txId, v });
      const chTxs = s.txs.filter((t) => t.channelId === channelId || (t.lifecycle === 'a' && t.label === 'open'));
      check(chTxs.length === 5, `${build} a: 5 on-chain txs for 1,000 payments (open, 2 claims, close, refund)`, chTxs.map((t) => t.label));
      res.a = { channelId, calls: 1000, callsPerS: +(1000 / (t1 + t2)).toFixed(1), rttP50: pct(rtts, 0.5), rttP95: pct(rtts, 0.95), txs: chTxs.length,
        settles: [s1, s2].map((x) => ({ queueWaitMs: x?.queueWaitMs, depth: x?.queueDepthAtEnqueue, proveMs: x?.proveMs, totalMs: x?.totalMs, contentionRetries: x?.contentionRetries })) };
    });

    // ---- (c) drip funding across 3 top-ups ---------------------------------------------------
    if (LIFECYCLES.includes('c')) await guard('c', async () => {
      const { channelId, payer } = await open('c', 'agent-c', 2_000n);
      const drip = new DripFunder({ chain: s.state, topUp: (id, a) => s.funder.topUp(id, a), channelId, latestSigned: DripFunder.signerReader(s.signerUrl), threshold: 1_000n, increment: 2_000n, ceiling: 8_000n });
      const rtts: number[] = [];
      let n = 0, refusedOverCap = 0;
      while (n < 75) {
        try { await calls(payer, 1, `c${n}`, rtts); n++; }
        catch (e) {
          if (!(e instanceof PaymentRefusedError) || !/over-cap/.test(e.message)) throw e;
          refusedOverCap++;
          if (drip.samples.at(-1)?.action === 'at-ceiling') break;
        }
        if (n % 5 === 0 || refusedOverCap) {
          const smp = await drip.tick();
          if (smp?.action === 'top-up') { s.txs.push({ txId: smp.txId!, status: 'SucceedEntirely', totalMs: 0, lifecycle: 'c', label: 'topUp', channelId }); log({ event: 'drip', build, ...smp }); }
        }
        if (drip.samples.filter((x) => x.action === 'top-up').length >= 3 && n >= 75) break;
      }
      const v0 = s.state.channel(channelId)!;
      await s.manager.close(channelId, 'c:close');
      const v = await s.state.waitFor(channelId, (c) => c?.status === 'Closed', 300_000);
      const ups = s.state.history().filter((e) => e.event.channelId === channelId && e.event.type === 'ToppedUp').length;
      check(ups === 3 && v0.deposited === 8_000n, `${build} c: 3 top-ups to the 8,000 ceiling`, { ups, deposited: v0.deposited });
      check(v!.claimed === BigInt(n) * PRICE && v!.refunded === 8_000n - BigInt(n) * PRICE, `${build} c: final claim and refund add up`, v);
      res.c = { channelId, calls: n, refusedOverCap, topUps: ups, samples: drip.samples };
    });

    // ---- (d) two channels settling in the same window ---------------------------------------------
    if (LIFECYCLES.includes('d')) await guard('d', async () => {
      const c1 = await open('d', 'agent-d1', 50_000n);
      const c2 = await open('d', 'agent-d2', 50_000n);
      const rtts: number[] = [];
      for (let i = 0; i < 100; i++) { await calls(c1.payer, 1, `d1-${i}`, rtts); await calls(c2.payer, 1, `d2-${i}`, rtts); }
      const t0 = performance.now();
      const [r1, r2] = await Promise.all([s.manager.settle(c1.channelId, 'd:settle'), s.manager.settle(c2.channelId, 'd:settle')]);
      const windowMs = performance.now() - t0;
      await Promise.all([c1, c2].map((c) => s.state.waitFor(c.channelId, (v) => v?.claimed === 100n * PRICE, 300_000)));
      // Contention is the point of (d): both must land; DUST-contention retries are recorded, not failures.
      check(!!r1 && !!r2, `${build} d: both same-window settles landed`, { r1: !!r1, r2: !!r2 });
      log({ event: 'contention', build, retries: [r1?.contentionRetries, r2?.contentionRetries], delayMs: [r1?.contentionDelayMs, r2?.contentionDelayMs] });
      const [x1, x2] = await Promise.all([s.manager.close(c1.channelId, 'd:close'), s.manager.close(c2.channelId, 'd:close')]);
      await Promise.all([c1, c2].map((c) => s.state.waitFor(c.channelId, (v) => v?.status === 'Closed', 300_000)));
      res.d = {
        concurrency: s.facilitator.queue.concurrency, settleWindowMs: Math.round(windowMs),
        settles: [r1, r2].map((r) => ({ queueDepthAtEnqueue: r?.queueDepthAtEnqueue, queueWaitMs: r?.queueWaitMs, proveMs: r?.proveMs, totalMs: r?.totalMs, contentionRetries: r?.contentionRetries, contentionDelayMs: r?.contentionDelayMs })),
        closes: [x1, x2].map((r) => ({ queueDepthAtEnqueue: r?.queueDepthAtEnqueue, queueWaitMs: r?.queueWaitMs, totalMs: r?.totalMs, contentionRetries: r?.contentionRetries, contentionDelayMs: r?.contentionDelayMs })),
        queueMaxDepth: s.facilitator.queue.maxDepth,
      };
    });
    res.signMs = { p50: pct(s.signer.signMs, 0.5), p95: pct(s.signer.signMs, 0.95), n: s.signer.signMs.length };
    res.verifyMs = { p50: pct(s.gate.verifyMs, 0.5), p95: pct(s.gate.verifyMs, 0.95), n: s.gate.verifyMs.length };
    res.feeRecords = wallet.feeLog.slice(fees0);
    log({ event: 'build-partial', build, ...res });
  }

  for (const f of finalizers) {
    try { await f(); } catch (e) { failures.push(`finalize: ${String((e as any)?.message ?? e).slice(0, 200)}`); log({ event: 'finalize-failed', error: String((e as any)?.stack ?? e).slice(0, 800) }); }
  }
  // Leave nothing open: close any channel a failed lifecycle left Open (payee close returns the remainder).
  for (const s of stacks) {
    for (const c of s.state.channels().filter((x) => x.status === 'Open')) {
      log({ event: 'cleanup-close', build: s.build, channelId: c.channelId });
      await s.manager.close(c.channelId, 'cleanup').catch((e) => log({ event: 'cleanup-failed', build: s.build, error: String(e).slice(0, 300) }));
    }
  }

  // ---- audit (FR-21 / FR-22) and summary ------------------------------------------------------
  for (const s of stacks) {
    await sleep(15_000);
    const rep = await auditUnshielded({
      contractAddress: s.address, build: s.build, history: s.state.history(), registry: s.registry,
      exports: { signer: s.signer.exportLog() as ExportRecord[], payee: s.gate.exportReceipts() as ExportRecord[] },
    });
    writeFileSync(path.join(OUT, `audit-${s.build}.json`), JSON.stringify(rep, big, 2));
    writeFileSync(path.join(OUT, `audit-${s.build}.csv`), auditCsv(rep));
    check(rep.discrepancies.length === 0, `${s.build} audit: zero discrepancies over ${rep.channels.length} channels`, rep.discrepancies);
    const open = s.state.channels().filter((c) => c.status !== 'Closed');
    check(open.length === 0, `${s.build}: every channel closed`, open);
    (results[s.build] as any).txs = s.txs.map((t) => ({ lifecycle: t.lifecycle, label: t.label, txId: t.txId, proveMs: t.proveMs, totalMs: t.totalMs }));
    (results[s.build] as any).queueSamples = s.facilitator.queue.samples;
    s.manager.stop();
    for (const srv of s.servers) srv.close();
    s.state.stop();
  }

  writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, big, 2));
  log({ event: 'summary', builds: BUILDS, lifecycles: LIFECYCLES, failures, ok: failures.length === 0, stoppedBy: stopped, txSubmitted: txSubmitted(), txLimit: TX_LIMIT, out: OUT });
  await wallet.stop();
  process.exitCode = failures.length ? 1 : 0;
}

main()
  .then(() => setTimeout(() => process.exit(process.exitCode ?? 0), 2000).unref())
  .catch((e) => { log({ event: 'failed', error: String((e as any)?.stack ?? e).slice(0, 1200), failures }); process.exit(1); });
