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
 * Scale bench (scale/shared-channels, item 9): 10 agents x 20 vendors, one simulated month, per-agent channels
 * ("before", the v0.1.0-poc behavior) against shared channels ("after"). Same workload, same funding and
 * settlement policy in both modes; only the funder's channel mode differs.
 *
 *   per-agent  one channel per (agent, vendor) = 200 channels, opened at the start of the month and closed at
 *              its end (close-per-period, the PoC demos' lifecycle), requestHash v1
 *   shared     one channel per (funder, vendor) = 20 channels (vendor 0, the busiest, sharded K = 2), long-lived:
 *              a period-end claim is the month's cut-off, nothing closes; requestHash v2
 *
 * Policy (both): initial deposit = 14 days of the channel's expected burn (floor 200 calls); drip top-up sized to
 * the measured combined burn (lead 1 day x 2, refill 14 days); the payee settles when unsettled credit exceeds
 * 10 % of deposited (SR-06's cap) and at month end; one claim per transaction (the batching spike is separate).
 * Mid-month: a voucher-key compromise drill on vendor 0 (shared: the shard's channel; per-agent: one agent's
 * channel) and a planned rotation on vendor 1, timed in wall-clock time (the simulated clock stops meanwhile).
 *
 * Every payment goes through the real policy signer (SQLite store) and payee gate, in process. On-chain actions are
 * real on the devnet (`--chain devnet`) or the contract simulator (`--chain sim`, fast: counts and capital, fees
 * from the per-kind means measured on the devnet). Payments/s per channel and per shard: `--throughput` (HTTP,
 * simulator chain).
 *
 *   (cd bench && npx tsx src/scale-month.ts --chain sim --mode both)
 *   (cd bench && MN_NETWORK=local npx tsx src/scale-month.ts --chain devnet --mode shared)
 *   (cd bench && npx tsx src/scale-month.ts --throughput)
 */
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { randomBytes, createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import {
  SimChain, contractProviders, deriveAddresses, networkChannelOps, unshieldedChainState, indexerEventSource, ledgerChannelRegistry,
  type ChainState, type ChannelOps, type ChannelRegistry, type ChainWallet, type TxOutcome,
  registryRevision,
  deployContractWith,
} from '@mn-x402/chain';
import { payeeAuthOf, MANAGED_DIR } from '../../contracts/src/channel.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { requestHash, requestHashV2, bodyHash, decodePayload, encodePayload, PayerClient, NETWORK_IDS, type VoucherPayload } from '@mn-x402/sdk';
import {
  PolicySigner, PolicyRefusal, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ChannelManager, FunderChannels, DripFunder,
  unshieldedFunderBackend, batchedTopUp, planSlots, policySignerServer, listen, channelKey, AgentDirectory,
  type FunderSettings, type VendorRef, type AgentPolicy, type PlannedSlot, type SettleResult,
} from '@mn-x402/services';
import { benchWallet, BENCH_SEEDS } from './devnet-wallets.js';
import { txFacts } from './tx-facts.js';

const argv = process.argv.slice(2);
const arg = (n: string, d: string) => { const i = argv.indexOf(`--${n}`); return i >= 0 ? argv[i + 1] : d; };
const CHAIN = arg('chain', 'sim') as 'sim' | 'devnet';
const MODES = (arg('mode', 'both') === 'both' ? ['per-agent', 'shared'] : [arg('mode', 'shared')]) as Array<'per-agent' | 'shared'>;
const AGENTS = Number(arg('agents', '10')), VENDORS = Number(arg('vendors', '20')), DAYS = Number(arg('days', '30'));
const CALLS_PER_AGENT_DAY = Number(arg('calls', '200'));
const STEP_H = Number(arg('step-hours', '6'));
const THROUGHPUT = argv.includes('--throughput');
const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../..');
const CONTRACTS = path.join(ROOT, 'contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.join(ROOT, 'bench/out', `scale-${THROUGHPUT ? 'throughput' : CHAIN}-${RUN}`);
mkdirSync(OUT, { recursive: true });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), ...rec }, big);
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  if (!/^(pay|step)$/.test(String(rec.event))) console.log(line.length > 400 ? line.slice(0, 400) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const DAY = 86_400_000, HOUR = 3_600_000;
const WINDOW = 900n;
const T0 = Date.UTC(2026, 10, 1); // simulated month: November 2026

// ---- deterministic workload ------------------------------------------------------------------
function prng(seed: number) { let a = seed >>> 0; return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
/** Price per call at vendor v (test-token base units): 1,500 .. 9,500. */
const priceOf = (v: number) => BigInt(1_500 + ((v * 7919) % 8_000));
/** Agent a's preference over vendors: Zipf(1.1) over an agent-specific permutation; vendor 0 is everyone's top. */
function weights(a: number): number[] {
  const r = prng(1000 + a), order = Array.from({ length: VENDORS - 1 }, (_, i) => i + 1).sort(() => r() - 0.5);
  const ranked = [0, ...order];
  const w = new Array(VENDORS).fill(0);
  ranked.forEach((v, rank) => { w[v] = 1 / Math.pow(rank + 1, 1.1); });
  const s = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / s);
}
/** Day-of-week and per-agent intensity (deterministic). */
const dayFactor = (a: number, d: number) => { const dow = (d + 0) % 7; return (dow >= 5 ? 0.4 : 1.0) * (0.7 + 0.6 * prng(77 * a + d)()); };

interface Payment { t: number; agent: number; vendor: number }
function workload(): Payment[][] {
  const steps: Payment[][] = [];
  const W = Array.from({ length: AGENTS }, (_, a) => weights(a));
  const r = prng(4242);
  for (let s = 0; s < (DAYS * 24) / STEP_H; s++) {
    const start = T0 + s * STEP_H * HOUR, d = Math.floor((s * STEP_H) / 24), h = (s * STEP_H) % 24;
    const diurnal = h >= 6 && h < 18 ? 1.5 : 0.5; // daytime-heavy
    const list: Payment[] = [];
    for (let a = 0; a < AGENTS; a++) {
      const n = Math.round((CALLS_PER_AGENT_DAY * STEP_H) / 24 * diurnal * dayFactor(a, d));
      for (let i = 0; i < n; i++) {
        let x = r(), v = 0; while (v < VENDORS - 1 && x > W[a][v]) { x -= W[a][v]; v++; }
        list.push({ t: start + Math.floor(r() * STEP_H * HOUR), agent: a, vendor: v });
      }
    }
    list.sort((p, q) => p.t - q.t);
    steps.push(list);
  }
  return steps;
}
/** Expected spend per day of each (agent, vendor) pair, for deposit sizing. */
const expectedDaily = (a: number, v: number) => BigInt(Math.ceil(CALLS_PER_AGENT_DAY * 0.85 * weights(a)[v])) * priceOf(v);

// ---- chain backends ---------------------------------------------------------------------------------
interface Backend {
  contractAddress: string;
  funderState: ChainState;
  funderOps: ChannelOps;
  anyone: ChannelOps;
  payeeOps: (v: number) => Promise<ChannelOps>;
  registry: ChannelRegistry;
  vendorState: () => Promise<ChainState>;
  blockTime: () => bigint;
  queue: ProvingQueue;
  funderConcurrency: number;
  stop: () => Promise<void>;
  feeOf?: (txId: string) => Promise<{ feeDust: number; bytes: number }>;
}

async function simBackend(): Promise<Backend> {
  const c = await SimChain.deploy('jubjub');
  const funderState = unshieldedChainState(c.contractAddress, c.eventSource());
  await funderState.ready();
  return {
    contractAddress: c.contractAddress, funderState, funderOps: c.ops({ funderSecret: randomBytes(32) }), anyone: c.ops({}),
    payeeOps: async (v) => c.ops({ payeeSecret: vendorSecret(v) }), registry: c.registry(),
    vendorState: async () => { const s = unshieldedChainState(c.contractAddress, c.eventSource()); await s.ready(); return s; },
    blockTime: () => BigInt(c.now), queue: new ProvingQueue(8), funderConcurrency: 8, stop: async () => undefined,
  };
}

const vendorSecret = (v: number) => createHash('sha256').update(`scale-bench-vendor-${v}-${RUN}`).digest();

/** One call per instance at a time (each holds its own LevelDB private store). */
function pool<T extends object>(instances: T[]): T {
  const free = [...instances]; const waiting: Array<(o: T) => void> = [];
  const acquire = () => new Promise<T>((r) => { const o = free.pop(); if (o) r(o); else waiting.push(r); });
  const release = (o: T) => { const w = waiting.shift(); if (w) w(o); else free.push(o); };
  return new Proxy(instances[0], { get: (t, p) => (typeof (t as any)[p] === 'function' ? async (...a: unknown[]) => { const o = await acquire(); try { return await (o as any)[p](...a); } finally { release(o); } } : (t as any)[p]) });
}

async function devnetBackend(mode: string, wallets: { treasury: ChainWallet; operator: ChainWallet }, mintUtxos: number): Promise<Backend> {
  const { treasury, operator } = wallets;
  const dir = path.join(OUT, mode);
  const T = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: `token-${mode}`, stateDir: path.join(dir, '.state-token') });
  const td: any = await deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  let color = '';
  for (let i = 0; i < mintUtxos; i++) {
    const m: any = await submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [10n ** 13n, { bytes: treasury.unshieldedAddress }] } as any);
    color = hex(m.private.result);
  }
  for (let i = 0; i < 60 && !((await treasury.unshieldedBalances())[color] > 0n); i++) await sleep(5_000);
  const D = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: `deployer-${mode}`, witnesses, stateDir: path.join(dir, '.state-deployer') });
  const d: any = await deployContractWith(D.providers, { compiledContract: D.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] } as any);
  const address: string = d.deployTxData.public.contractAddress;
  log({ event: 'deployed', mode, address, color });
  const pdp = indexerPublicDataProvider(treasury.config.indexerHttp, treasury.config.indexerWs);
  const funderState = unshieldedChainState(address, indexerEventSource(pdp, address));
  await funderState.ready();
  const funderSecret = randomBytes(32);
  const ops = (w: ChainWallet, party: object, name: string) => networkChannelOps({ wallet: w, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party, partyName: name, stateDir: path.join(dir, `.state-${name}`) });
  const fc = mintUtxos;
  const funderOps = pool(await Promise.all(Array.from({ length: fc }, (_, i) => ops(treasury, { funderSecret }, `funder-${i}`))));
  const anyone = pool(await Promise.all(Array.from({ length: 8 }, (_, i) => ops(operator, {}, `anyone-${i}`))));
  const payees = new Map<number, Promise<ChannelOps>>();
  return {
    contractAddress: address, funderState, funderOps, anyone,
    payeeOps: (v) => { if (!payees.has(v)) payees.set(v, Promise.all([0, 1].map((i) => ops(operator, { payeeSecret: vendorSecret(v) }, `payee-${v}-${i}`))).then(pool)); return payees.get(v)!; },
    registry: ledgerChannelRegistry(pdp, 'jubjub', address),
    vendorState: async () => funderState, // one event projection serves every vendor here (read-only, same contract)
    blockTime: () => BigInt(Math.floor(Date.now() / 1000)), queue: new ProvingQueue(8), funderConcurrency: fc,
    stop: async () => undefined,
    feeOf: (txId) => txFacts(treasury.config.indexerHttp, txId, 10).then((f) => ({ feeDust: f.feeDust, bytes: f.bytes })),
  };
}

// ---- one month in one mode ------------------------------------------------------------------------
/** One contract call; several calls share a txId when they were batched into one transaction. */
interface TxRec { kind: string; txId: string; totalMs?: number; simT: number }

async function month(mode: 'per-agent' | 'shared', b: Backend) {
  const dir = path.join(OUT, mode);
  mkdirSync(dir, { recursive: true });
  let simNow = T0;
  const now = () => simNow;
  const txs: TxRec[] = [];
  const record = (kind: string, r: TxOutcome) => { txs.push({ kind, txId: r.txId, totalMs: r.totalMs, simT: simNow }); log({ event: 'tx', mode, kind, txId: r.txId, totalMs: r.totalMs, day: +((simNow - T0) / DAY).toFixed(2) }); };

  const directory = new AgentDirectory(path.join(dir, 'agents.json'));
  const agentIds = Array.from({ length: AGENTS }, (_, a) => directory.idFor(`agent-${a}`));
  const vendorAddr = Array.from({ length: VENDORS }, (_, v) => deriveAddresses(createHash('sha256').update(`v${v}`).digest('hex'), 'undeployed').unshieldedAddress);
  const payees = vendorAddr.map(hex);
  const settings: FunderSettings = mode === 'shared' ? { mode: 'shared', shards: { [payees[0]]: 2 } } : { mode: 'per-agent' };
  const policies: AgentPolicy[] = agentIds.map((agentId) => ({ agentId, perCallMax: 10_000n, periodBudget: 10n ** 15n, periodMs: 31 * DAY, vendors: payees }));
  const signer = new PolicySigner({ build: 'jubjub', policies, settings, chain: { [b.contractAddress]: b.funderState }, dataDir: path.join(dir, 'signer'), now });

  const gates: PayeeGate[] = [], facs: Facilitator[] = [], managers: ChannelManager[] = [], states: ChainState[] = [];
  let phase: 'start' | 'drill' = 'start';
  for (let v = 0; v < VENDORS; v++) {
    const st = await b.vendorState();
    states.push(st);
    const g = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS.local, contractAddress: b.contractAddress, asset: '00'.repeat(32), payTo: payees[v], payeeAuth: hex(payeeAuthOf(vendorSecret(v))), price: priceOf(v), withdrawDelay: WINDOW, dataDir: path.join(dir, `payee-${v}`), now, depositLagMs: 120_000 }, st, b.registry);
    const f = new Facilitator(st, new UnshieldedSettlement(b.anyone, await b.payeeOps(v)), b.queue);
    gates.push(g); facs.push(f);
    managers.push(new ChannelManager({ chain: st, gate: g, facilitator: f, settleThreshold: 1n << 120n, settleIntervalMs: 0, idleCloseMs: 0, creditCapFraction: 0, disputeWindow: () => WINDOW, now,
      nextPeriodEnd: (t) => (t < T0 + DAYS * DAY ? T0 + DAYS * DAY : t + 31 * DAY), cutoffLog: path.join(dir, `cutoffs-${v}.jsonl`), onSettled: (r) => record(`${r.kind} (${r.reason})`, r) }));
  }

  // channel plan and deposits: 14 days of expected burn, floor 200 calls
  const plan = planSlots(settings, b.contractAddress, agentIds, () => payees);
  const vIndex = (payee: string) => payees.indexOf(payee);
  const slotDaily = (p: PlannedSlot) => p.agents.reduce((s, a) => s + expectedDaily(agentIds.indexOf(a), vIndex(p.payee)), 0n);
  const deposit = (p: PlannedSlot) => { const d = slotDaily(p) * 14n, floor = 200n * priceOf(vIndex(p.payee)); return d > floor ? d : floor; };
  const vendorsRef: Record<string, VendorRef> = Object.fromEntries(payees.map((p, v) => [p, { payee: p, payeeAuth: payeeAuthOf(vendorSecret(v)), payeeAddress: vendorAddr[v] }]));
  const backend = unshieldedFunderBackend(b.funderOps, b.funderState, { funderRefund: deriveAddresses(randomBytes(32).toString('hex'), 'undeployed').unshieldedAddress, nonce: () => BigInt('0x' + randomBytes(16).toString('hex')), revision: registryRevision(b.registry, 'channel-jubjub', b.contractAddress) });
  // One funder wallet spends deposit tokens in one transaction at a time, so top-ups due together share one.
  const topUp = batchedTopUp(backend, { maxBatch: 8, windowMs: 300, log: (e) => log({ ...e, mode }), onTx: (r) => { for (let i = 0; i < r.calls; i++) txs.push({ kind: 'topUp', txId: r.txId, totalMs: r.totalMs, simT: simNow }); log({ event: 'tx', mode, kind: 'topUp', calls: r.calls, txId: r.txId, totalMs: r.totalMs }); } });
  const funder = new FunderChannels({
    signer, backends: { [b.contractAddress]: backend },
    vendors: vendorsRef, settings, disputeWindow: WINDOW, deposit, exitDeadline: () => b.blockTime() + 60n + WINDOW,
    onOpened: async (c) => { const v = vIndex(c.payee); await states[v].waitFor(c.channelId, (x) => x?.status === 'Open', 300_000); await gates[v].register(c.channelId, { attribution: c.attribution }); txs.push({ kind: phase === 'start' ? 'open' : 'open (rotation)', txId: c.openedTx, simT: simNow }); },
  });
  const tOpen = performance.now();
  // opens: one per transaction (batched opens were refused by the node with 104 Transcript: 3+ always, 2 sometimes)
  await funder.ensure(plan, b.funderConcurrency, 1);
  const openWallS = (performance.now() - tOpen) / 1000;
  log({ event: 'opened', mode, channels: funder.all().length, wallS: +openWallS.toFixed(1), initialDeposits: funder.all().reduce((s, c) => s + deposit(plan.find((p) => p.slot === c.slot)!), 0n) });

  // drip per channel, sized to its (combined) burn
  const drips = new Map<bigint, DripFunder>();
  const dripFor = (id: bigint, p: PlannedSlot) => {
    let d = drips.get(id);
    if (!d) {
      const floor = 50n * priceOf(vIndex(p.payee));
      d = new DripFunder({ chain: b.funderState, channelId: id, latestSigned: async (cid) => signer.latestSigned(cid).latestSignedCumulative,
        topUp: (cid, amount) => topUp(cid, amount),
        threshold: floor, increment: 4n * floor, ceiling: 10n ** 15n, burn: { leadMs: DAY, refillMs: 14 * DAY, safety: 2, windowMs: 3 * DAY }, now });
      drips.set(id, d);
    }
    return d;
  };
  const limit = async <T>(n: number, items: T[], f: (x: T) => Promise<unknown>) => { let i = 0; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await f(items[i++]); })); };
  // settlement: the payee's credit cap (unsettled > 10 % of deposited), one claim in flight per channel
  const inflight = new Map<bigint, Promise<unknown>>();
  const settleDue = () => {
    for (const [v, g] of gates.entries()) {
      for (const id of g.servedChannels()) {
        if (inflight.has(id)) continue;
        const view = states[v].channel(id);
        const latest = g.latestVoucher(id);
        if (!view || view.status !== 'Open' || !latest) continue;
        const unsettled = latest.cumulative - view.claimed;
        if (unsettled * 10n <= view.deposited) continue;
        const p = facs[v].settle(latest).then((r: SettleResult) => { record('claim (credit cap)', r); return states[v].waitFor(id, (x) => (x?.claimed ?? 0n) >= latest.cumulative, 300_000); })
          .catch((e) => log({ event: 'settle-error', mode, channelId: id, error: String(e?.message ?? e).slice(0, 200), cause: (e as any)?.causes })).finally(() => inflight.delete(id));
        inflight.set(id, p);
      }
    }
  };

  // the month
  const steps = workload();
  const refused: Record<string, number> = {};
  let paid = 0, paidAmount = 0n;
  const capital: number[] = [];
  // RefundPending: a payee close left a remainder that stays locked until finalizeExit pays it to the funder.
  const lockedNow = () => b.funderState.channels().filter((c) => c.status === 'Open' || c.status === 'Exiting' || c.status === 'RefundPending').reduce((s, c) => s + (c.deposited - c.claimed), 0n);
  const rotations: Array<Record<string, unknown>> = [];
  const tMonth = performance.now();
  for (const [s, list] of steps.entries()) {
    for (const p of list) {
      simNow = p.t;
      const agentId = agentIds[p.agent], payee = payees[p.vendor], price = priceOf(p.vendor);
      const nonce = randomBytes(16).toString('hex'), pth = `/v1/q?s=${s}&n=${nonce.slice(0, 6)}`;
      try {
        let payload: VoucherPayload;
        if (mode === 'shared') {
          const r = await signer.sign({ agentId, contractAddress: b.contractAddress, payee, charge: price.toString(), request: { method: 'GET', path: pth, bodyHash: bodyHash(''), nonce } });
          payload = { channelId: BigInt(r.channelId), cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: BigInt(r.requestHash!), requestNonce: nonce, charge: price, sig: r.sig, requestHashVersion: 2, agentId };
        } else {
          const ch = signer.routeOf(agentId, b.contractAddress, payee)!;
          const rh = requestHash({ method: 'GET', url: pth, nonce });
          const r = await signer.sign({ agentId, contractAddress: b.contractAddress, channelId: ch.channelId.toString(), payee, requestHash: rh.toString(), charge: price.toString() });
          payload = { channelId: BigInt(r.channelId), cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: rh, requestNonce: nonce, charge: price, sig: r.sig };
        }
        payload = decodePayload('jubjub', encodePayload(payload));
        await gates[p.vendor].accept(payload, { method: 'GET', path: pth });
        paid++; paidAmount += price;
      } catch (e) {
        const code = e instanceof PolicyRefusal ? e.code : String((e as any)?.message ?? e).split(':')[0];
        refused[code] = (refused[code] ?? 0) + 1;
      }
    }
    simNow = T0 + (s + 1) * STEP_H * HOUR;
    // top-ups gate the next step's payments: wait for them
    await limit(b.funderConcurrency, funder.all(), async (c) => {
      // a failed top-up is logged and tried again at the next step (the channel keeps its headroom meanwhile)
      try { await dripFor(c.channelId, plan.find((p) => p.slot === c.slot)!).tick(); } catch (e) { log({ event: 'drip-error', mode, channelId: c.channelId, error: String((e as any)?.message ?? e).slice(0, 200) }); }
    });
    settleDue();
    capital.push(Number(lockedNow()));
    // mid-month drills (wall-clock timed; the simulated clock stands still meanwhile)
    if (s === Math.floor(steps.length / 2)) {
      await Promise.all(inflight.values());
      phase = 'drill';
      const compromiseSlot = plan.find((p) => p.payee === payees[0])!.slot;
      const r1 = await funder.compromise(compromiseSlot);
      record('exit (compromise)', { txId: r1.exitTx!, status: 'SucceedEntirely', totalMs: 0 });
      const affected = plan.find((p) => p.slot === compromiseSlot)!.agents.length;
      const r2 = await funder.rotate(plan.find((p) => p.payee === payees[1])!.slot);
      record('exit (rotation)', { txId: r2.exitTx!, status: 'SucceedEntirely', totalMs: 0 });
      rotations.push({ kind: 'compromise', vendor: 0, agentsPaused: affected, pauseMs: r1.pauseMs, openMs: r1.openMs }, { kind: 'planned rotation', vendor: 1, agentsPaused: 0, pauseMs: r2.pauseMs, openMs: r2.openMs });
      log({ event: 'drills', mode, rotations });
      // the payees' watchers close the old channels at ExitStarted (closeByPayee with the final voucher)
      for (const old of [r1.oldChannelId, r2.oldChannelId]) {
        const v = gates.findIndex((g) => g.servedChannels().includes(old));
        await states[v].waitFor(old, (x) => x?.status === 'Exiting', 300_000);
        await managers[v].exitClose(old, 'exit-started'); // recorded by the manager's onSettled
        gates[v].unregister(old);
      }
    }
    if (s % 8 === 0) log({ event: 'progress', mode, day: +((simNow - T0) / DAY).toFixed(2), paid, refused, inflight: inflight.size, onChain: txs.length, wallS: Math.round((performance.now() - tMonth) / 1000) });
  }
  await Promise.all(inflight.values());
  // month end
  if (mode === 'per-agent') {
    // close-per-period: every channel closes (closeByPayee with its final voucher); next month opens 200 again
    await limit(8, managers.flatMap((m, v) => gates[v].servedChannels().map((id) => ({ m, id }))), async ({ m, id }) => { await m.close(id, 'period-end'); });
  } else {
    // long-lived: the period-end claim is the cut-off; nothing closes
    await limit(8, managers.flatMap((m, v) => gates[v].servedChannels().map((id) => ({ m, id }))), async ({ m, id }) => { await m.cutoff(id, T0 + DAYS * DAY); });
  }
  const monthWallS = (performance.now() - tMonth) / 1000;
  await sleep(CHAIN === 'devnet' ? 10_000 : 0);

  // fees: per transaction (batched calls share one), attributed to the kind of its calls
  const kinds = new Map<string, { n: number; txs: number; dust: number; bytes: number }>();
  const seenTx = new Set<string>();
  for (const t of txs) {
    const k = kinds.get(t.kind) ?? { n: 0, txs: 0, dust: 0, bytes: 0 };
    k.n++;
    if (t.txId && !seenTx.has(t.txId)) {
      seenTx.add(t.txId); k.txs++;
      if (b.feeOf) { const f = await b.feeOf(t.txId); k.dust += f.feeDust; k.bytes += f.bytes; }
    }
    kinds.set(t.kind, k);
  }
  const channelsOpened = new Set(b.funderState.channels().map((c) => c.channelId)).size;
  const avg = (xs: number[]) => xs.reduce((a, x) => a + x, 0) / Math.max(1, xs.length);
  const result = {
    mode, chain: CHAIN, agents: AGENTS, vendors: VENDORS, days: DAYS, payments: paid, paidAmount, refused,
    channels: { planned: plan.length, opened: channelsOpened, shards: mode === 'shared' ? plan.filter((p) => p.payee === payees[0]).length : undefined },
    onChain: { calls: txs.length, txs: seenTx.size, byKind: Object.fromEntries([...kinds.entries()].map(([k, x]) => [k, { n: x.n, txs: x.txs, dust: +x.dust.toFixed(4) }])), dust: +[...kinds.values()].reduce((a, x) => a + x.dust, 0).toFixed(4) },
    capital: { initial: funder.all().length, initialDeposits: plan.reduce((s, p) => s + deposit(p), 0n), avgLocked: Math.round(avg(capital)), peakLocked: Math.max(...capital), endLocked: Number(lockedNow()), monthSpend: paidAmount },
    rotations, wall: { openS: +openWallS.toFixed(1), monthS: +monthWallS.toFixed(1) },
    signer: { p50Ms: pct(signer.signMs, 0.5), p95Ms: pct(signer.signMs, 0.95) },
  };
  writeFileSync(path.join(dir, 'result.json'), JSON.stringify(result, big, 2));
  log({ event: 'month-done', ...result });
  return result;
}
const pct = (xs: number[], p: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return +s[Math.min(s.length - 1, Math.floor(s.length * p))].toFixed(2); };

// ---- payments/s per channel and per shard (HTTP, simulator chain) --------------------------------
async function throughput() {
  const out: Array<Record<string, unknown>> = [];
  for (const cfg of [{ label: 'per-agent channel, 1 agent (v1, serial)', mode: 'per-agent' as const, k: 1 }, { label: 'shared channel, 10 agents (K = 1)', mode: 'shared' as const, k: 1 }, { label: 'shared, 10 agents, K = 2 shards', mode: 'shared' as const, k: 2 }, { label: 'shared, 10 agents, K = 5 shards', mode: 'shared' as const, k: 5 }]) {
    const c = await SimChain.deploy('jubjub');
    const st = unshieldedChainState(c.contractAddress, c.eventSource()); await st.ready();
    const payeeAddress = new Uint8Array(32).fill(0xaa), payee = hex(payeeAddress), secret = randomBytes(32);
    const agents = Array.from({ length: cfg.mode === 'shared' ? 10 : 1 }, () => randomBytes(16).toString('hex'));
    const settings: FunderSettings = cfg.mode === 'shared' ? { shards: { [payee]: cfg.k } } : { mode: 'per-agent' };
    const signer = new PolicySigner({ build: 'jubjub', settings, chain: { [c.contractAddress]: st }, dataDir: path.join(OUT, `tp-${cfg.mode}-${cfg.k}`, 'signer'), policies: agents.map((agentId) => ({ agentId, perCallMax: 100n, periodBudget: 10n ** 15n, periodMs: DAY, vendors: [payee] })) });
    const gate = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS.local, contractAddress: c.contractAddress, asset: c.sim.colorHex, payTo: payee, payeeAuth: hex(payeeAuthOf(secret)), price: 10n, withdrawDelay: WINDOW, dataDir: path.join(OUT, `tp-${cfg.mode}-${cfg.k}`, 'payee'), reorderWaitMs: 5_000 }, st, c.registry());
    const funder = new FunderChannels({ signer, backends: { [c.contractAddress]: unshieldedFunderBackend(c.ops({ funderSecret: randomBytes(32) }), st, { funderRefund: new Uint8Array(32).fill(0xbb), revision: c.revision }) },
      vendors: { [payee]: { payee, payeeAuth: payeeAuthOf(secret), payeeAddress } }, settings, disputeWindow: WINDOW, deposit: () => 10n ** 12n, exitDeadline: () => BigInt(c.now) + 900n,
      onOpened: async (x) => gate.register(x.channelId, { attribution: x.attribution }) });
    await funder.ensure(planSlots(settings, c.contractAddress, agents, () => [payee]), 1);
    const servers = [http.createServer(gate.middleware((_q, r) => { r.writeHead(200); r.end('ok'); })), policySignerServer(signer)];
    const [api, signerUrl] = await Promise.all(servers.map((s) => listen(s)));
    const payers = agents.map((agentId) => new PayerClient({ agentId, signerUrl, network: NETWORK_IDS.local, channels: { [c.contractAddress]: { build: 'jubjub', ...(cfg.mode === 'per-agent' ? { channelId: signer.routeOf(agentId, c.contractAddress, payee)!.channelId } : {}) } }, requestHashVersion: cfg.mode === 'shared' ? 2 : 1, parallel: cfg.mode === 'shared' }));
    const seconds = 15, until = performance.now() + seconds * 1000;
    let n = 0, errors = 0;
    const perAgentInFlight = cfg.mode === 'shared' ? 4 : 1;
    await Promise.all(payers.flatMap((p) => Array.from({ length: perAgentInFlight }, async () => { while (performance.now() < until) { try { const r = await p.fetch(`${api}/x`); if (r.status === 200) n++; else errors++; await r.text(); } catch { errors++; } } })));
    const perChannel = new Map<bigint, number>();
    for (const r of gate.exportReceipts()) perChannel.set(r.channelId, (perChannel.get(r.channelId) ?? 0) + 1);
    const rec = { label: cfg.label, channels: perChannel.size, paymentsPerS: +(n / seconds).toFixed(1), perChannelPerS: [...perChannel.values()].map((x) => +(x / seconds).toFixed(1)), errors, signP50Ms: pct(signer.signMs, 0.5), signP95Ms: pct(signer.signMs, 0.95), reorderWaits: gate.reorderWaits, resentLinks: gate.resentLinks };
    log({ event: 'throughput', ...rec });
    out.push(rec);
    await Promise.all(servers.map((s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r(undefined)); })));
  }
  // Where the ceiling is: the signer alone (in process, 10 agents x 8 in flight) and the payee alone (pre-signed
  // vouchers for one channel, delivered by 8 concurrent senders), per channel and for K channels.
  for (const k of [1, 2, 5]) {
    const c = await SimChain.deploy('jubjub');
    const st = unshieldedChainState(c.contractAddress, c.eventSource()); await st.ready();
    const payee = 'aa'.repeat(32), secret = randomBytes(32);
    const agents = Array.from({ length: 10 }, () => randomBytes(16).toString('hex'));
    const settings: FunderSettings = { shards: { [payee]: k } };
    const dir = path.join(OUT, `tp-signer-${k}`);
    const signer = new PolicySigner({ build: 'jubjub', settings, chain: { [c.contractAddress]: st }, dataDir: dir, policies: agents.map((agentId) => ({ agentId, perCallMax: 100n, periodBudget: 10n ** 15n, periodMs: DAY, vendors: [payee] })) });
    const funder = new FunderChannels({ signer, backends: { [c.contractAddress]: unshieldedFunderBackend(c.ops({ funderSecret: randomBytes(32) }), st, { funderRefund: new Uint8Array(32).fill(0xbb), revision: c.revision }) },
      vendors: { [payee]: { payee, payeeAuth: payeeAuthOf(secret), payeeAddress: new Uint8Array(32).fill(0xaa) } }, settings, disputeWindow: WINDOW, deposit: () => 10n ** 12n, exitDeadline: () => BigInt(c.now) + 900n });
    const slots = await funder.ensure(planSlots(settings, c.contractAddress, agents, () => [payee]), 1);
    const seconds = 10, until = performance.now() + seconds * 1000;
    const signed: Array<{ channelId: bigint; r: any; nonce: string; path: string; agentId: string }> = [];
    await Promise.all(agents.flatMap((agentId) => Array.from({ length: 8 }, async (_, j) => {
      let i = 0;
      while (performance.now() < until) {
        const nonce = randomBytes(16).toString('hex'), pth = `/s/${j}/${i++}`;
        const r = await signer.sign({ agentId, contractAddress: c.contractAddress, payee, charge: '10', request: { method: 'GET', path: pth, bodyHash: bodyHash(''), nonce } });
        signed.push({ channelId: BigInt(r.channelId), r, nonce, path: pth, agentId });
      }
    })));
    const per = new Map<bigint, number>(); for (const x of signed) per.set(x.channelId, (per.get(x.channelId) ?? 0) + 1);
    // payee alone: accept the signed vouchers of the busiest channel, 8 senders, in random order (exercises reordering)
    const busiest = [...per.entries()].sort((a, b) => b[1] - a[1])[0][0];
    const gate = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS.local, contractAddress: c.contractAddress, asset: c.sim.colorHex, payTo: payee, payeeAuth: hex(payeeAuthOf(secret)), price: 10n, withdrawDelay: WINDOW, dataDir: path.join(dir, 'payee'), reorderWaitMs: 5_000 }, st, c.registry());
    await gate.register(busiest, { attribution: 'v2' });
    const work = signed.filter((x) => x.channelId === busiest).map((x) => ({ path: x.path, p: decodePayload('jubjub', encodePayload({ channelId: x.channelId, cumulative: BigInt(x.r.cumulative), receiptHead: BigInt(x.r.receiptHead), requestHash: BigInt(x.r.requestHash), requestNonce: x.nonce, charge: 10n, sig: x.r.sig, requestHashVersion: 2, agentId: x.agentId })) }));
    const n = Math.min(work.length, 3_000);
    const t0 = performance.now();
    let next = 0;
    await Promise.all(Array.from({ length: 8 }, async () => { while (next < n) { const w = work[next++]; await gate.accept(w.p, { method: 'GET', path: w.path }); } }));
    const payeeS = (performance.now() - t0) / 1000;
    const rec = { label: `signer alone, K = ${k}`, channels: per.size, slots: slots.length, signsPerS: +(signed.length / seconds).toFixed(1), perChannelPerS: [...per.values()].map((x) => +(x / seconds).toFixed(1)), signP50Ms: pct(signer.signMs, 0.5), signP95Ms: pct(signer.signMs, 0.95), payeeAcceptsPerS: +(n / payeeS).toFixed(1), payeeReorderWaits: gate.reorderWaits };
    log({ event: 'throughput', ...rec });
    out.push(rec);
  }
  writeFileSync(path.join(OUT, 'throughput.json'), JSON.stringify(out, big, 2));
  return out;
}

async function main() {
  if (THROUGHPUT) { await throughput(); return; }
  const results = [];
  let wallets: { treasury: ChainWallet; operator: ChainWallet } | undefined;
  if (CHAIN === 'devnet') {
    const treasury = await benchWallet(BENCH_SEEDS.treasury2, 8, log); // not the lifecycle's treasury
    const operator = await benchWallet(BENCH_SEEDS.operator2, 8, log);
    wallets = { treasury, operator };
  }
  for (const m of MODES) {
    const b = CHAIN === 'sim' ? await simBackend() : await devnetBackend(m, wallets!, 8);
    results.push(await month(m, b));
    await b.stop();
  }
  writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, big, 2));
  log({ event: 'done', out: OUT });
  if (wallets) await Promise.all([wallets.treasury.stop(), wallets.operator.stop()]);
}

main().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
