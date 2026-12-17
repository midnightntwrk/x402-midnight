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
 * Shared company-vendor channels on a network (scale/shared-channels, item 8): the simulator tests'
 * lifecycle on the local devnet, per custody mode (Jubjub build).
 *
 *   L1  shared channels: one channel per (funder, vendor), each with its own voucher key
 *   L2  two agents share a channel concurrently within their own limits: no gap, no reuse; a budget refusal
 *   L3  revoke one agent: only it stops; the channel stays open
 *   L4  per-vendor block at the signer: one agent stops at one vendor and keeps paying the other
 *   L5  payee-side agentId block: 403 before signing; a voucher sent anyway is an unserved link; others continue
 *   L6  two signer instances (two HTTP endpoints, one store) sign one channel concurrently: one writer per token
 *   L7  settle on chain, then the audit viewer attributes every payment to its agent; a changed agentId fails
 *   L8  period-end claim as the accounting cut-off (no close); the period report is bounded by its anchor
 *   L9  key compromise: retire + exit + open + switch; the agents' pause is measured; the payee closes the old
 *       channel with its final voucher; the other vendor's channel is untouched
 *   L10 planned key rotation: an agent paying throughout sees no refusal; the old channel closes with its final voucher
 *   L11 batching facilitator: claims on both vendors' channels in ONE transaction (shielded: a shared facilitator
 *       holding both vendors' claim grants)
 *
 *   (cd bench && MN_NETWORK=local npx tsx src/shared-lifecycle.ts [unshielded,shielded])
 *
 * Wallets: devnet: bench wallets of their own (devnet-wallets.ts). Another network: MN_SEED (treasury) and
 * MN_PAYEE_SEED (operator: claims and the payee's closes). The evidence runs are local only.
 */
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import {
  openWallet, contractProviders, deriveAddresses, networkChannelOps, networkShieldedOps, unshieldedChainState, shieldedChainState, indexerEventSource,
  indexerShieldedAccess, ledgerChannelRegistry, registryRevision, shieldedRegistry, indexerAuditSources, RecordKeyring, refundKeyFor,
  type ChainWallet, type ChainState, type ChannelOps, type ShieldedOps, type ShieldedChainState, type NetworkName, type CoinKey,
  deployContractWith,
} from '@mn-x402/chain';
import { payeeAuthOf, MANAGED_DIR } from '../../contracts/src/channel.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { shieldedWitnesses, SHIELDED_MANAGED_DIR, encKeypair, canonicalNonce, randomField } from '../../contracts/src/shielded.js';
import { PayerClient, NETWORK_IDS, bodyHash, decodePayload, encodePayload, requestHashV2 } from '@mn-x402/sdk';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ShieldedDelegatedSettlement, ChannelManager, FunderChannels, AgentDirectory, BatchingFacilitator,
  AuditViewer, unshieldedFunderBackend, shieldedFunderBackend, planSlots, policySignerServer, listen, channelKey, toJson,
  type FunderBackend, type VendorRef, type AgentPolicy, type Settlement,
} from '@mn-x402/services';
import { benchWallet, BENCH_SEEDS } from './devnet-wallets.js';
import { txFacts } from './tx-facts.js';

const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
const MODES = (process.argv[2] ?? 'unshielded,shielded').split(',') as Array<'unshielded' | 'shielded'>;
const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../..');
const CONTRACTS = path.join(ROOT, 'contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.join(ROOT, 'bench/out', `shared-lifecycle-${NETWORK}-${RUN}`);
mkdirSync(OUT, { recursive: true });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, big);
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  console.log(line.length > 500 ? line.slice(0, 500) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PRICE = 1_234_567n, WINDOW = 900n, DEPOSIT = 1_000n * PRICE;
const NET_ID = NETWORK_IDS[NETWORK];
const checks: Array<{ mode: string; what: string; ok: boolean; detail?: unknown }> = [];
let MODE = '';
const check = (ok: boolean, what: string, detail?: unknown) => { checks.push({ mode: MODE, what, ok, ...(ok ? {} : { detail }) }); log({ event: ok ? 'check-ok' : 'CHECK-FAILED', mode: MODE, what, ...(ok ? {} : { detail }) }); };
const deep = (e: any) => { const p: string[] = []; for (let x = e, i = 0; x && i < 5; x = x.cause ?? x.error, i++) p.push(String(x?.message ?? x).slice(0, 300)); return p.join(' <- '); };

/** One call per instance at a time (each holds its own LevelDB private store); any method of the ops. */
function pool<T extends object>(instances: T[]): T {
  const free = [...instances];
  const waiting: Array<(o: T) => void> = [];
  const acquire = () => new Promise<T>((r) => { const o = free.pop(); if (o) r(o); else waiting.push(r); });
  const release = (o: T) => { const w = waiting.shift(); if (w) w(o); else free.push(o); };
  return new Proxy(instances[0], {
    get: (t, p) => (typeof (t as any)[p] === 'function'
      ? async (...a: unknown[]) => { const o = await acquire(); try { return await (o as any)[p](...a); } finally { release(o); } }
      : (t as any)[p]),
  });
}

async function retryDust<T>(f: () => Promise<T>, attempts = 8): Promise<T> {
  for (let i = 0; ; i++) {
    try { return await f(); } catch (e) {
      if (i >= attempts || !/could not balance dust|disconnected from|Transaction submission/i.test(String((e as any)?.message ?? e))) throw e;
      log({ event: 'retry', attempt: i + 1, error: String((e as any)?.message ?? e).slice(0, 160) }); await sleep(10_000);
    }
  }
}

async function wallets(): Promise<{ treasury: ChainWallet; operator: ChainWallet }> {
  if (NETWORK === 'local') {
    // One at a time: both are funded from the genesis wallet, whose concurrent transfers would spend the same UTXO.
    const treasury = await benchWallet(BENCH_SEEDS.treasury, 4, log);
    const operator = await benchWallet(BENCH_SEEDS.operator, 4, log);
    return { treasury, operator };
  }
  const treasury = await openWallet(NETWORK, process.env.MN_SEED);
  const operator = await openWallet(NETWORK, process.env.MN_PAYEE_SEED);
  await Promise.all([treasury.ready(), operator.ready()]);
  return { treasury, operator };
}

async function runMode(mode: 'unshielded' | 'shielded', treasury: ChainWallet, operator: ChainWallet) {
  MODE = mode;
  const dir = path.join(OUT, mode);
  mkdirSync(dir, { recursive: true });
  const txs: Array<{ label: string; txId: string; totalMs?: number }> = [];
  const rec = (label: string, r: { txId: string; totalMs?: number }) => { txs.push({ label, txId: r.txId, totalMs: r.totalMs }); log({ event: 'tx', mode, label, txId: r.txId, totalMs: r.totalMs }); return r; };
  const pdp = indexerPublicDataProvider(treasury.config.indexerHttp, treasury.config.indexerWs);
  const servers: http.Server[] = [];
  const up = (s: http.Server) => { servers.push(s); return listen(s); };

  // ---- token, contract, funder side ----
  let address: string, colorHex: string, funderState: ChainState, backend: FunderBackend, auditorSk: bigint | undefined;
  const vendors: Array<{ ref: VendorRef; gate: PayeeGate; state: ChainState; settlement: Settlement; facilitator: Facilitator; manager: ChannelManager; url: string }> = [];
  const vendorRefs: VendorRef[] = [];
  const onOpenedHooks = new Map<string, (c: { channelId: bigint; payeeAuth: string; attribution: 'v2' | 'any' }) => Promise<void>>();
  // shielded: every claim grant a vendor gives (a shared facilitator may hold several vendors' grants)
  const grants = new Map<bigint, { recordKey: bigint; payoutKey: CoinKey; payoutEncKey: string }>();
  let batchSettlement: () => Promise<Facilitator>;
  if (mode === 'unshielded') {
    const T = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'token', stateDir: path.join(dir, '.state-token') });
    const td: any = await retryDust(() => deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any));
    let color = '';
    for (let i = 0; i < 3; i++) { // three token UTXOs: opens may run beside a top-up
      const m: any = await retryDust(() => submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [20n * DEPOSIT, { bytes: treasury.unshieldedAddress }] } as any));
      color = hex(m.private.result);
    }
    colorHex = color;
    for (let i = 0; i < 60 && !((await treasury.unshieldedBalances())[color] > 0n); i++) await sleep(5_000);
    const D = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'deployer', witnesses, stateDir: path.join(dir, '.state-deployer') });
    const d: any = await retryDust(() => deployContractWith(D.providers, { compiledContract: D.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] } as any));
    address = d.deployTxData.public.contractAddress;
    funderState = unshieldedChainState(address, indexerEventSource(pdp, address));
    await funderState.ready();
    const funderSecret = randomBytes(32);
    const fops = await Promise.all([0, 1].map((i) => networkChannelOps({ wallet: treasury, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party: { funderSecret }, partyName: `funder-${i}`, stateDir: path.join(dir, `.state-funder-${i}`) })));
    backend = unshieldedFunderBackend(pool<ChannelOps>(fops), funderState, { funderRefund: deriveAddresses(randomBytes(32).toString('hex'), treasury.config.networkId).unshieldedAddress, nonce: () => BigInt('0x' + randomBytes(16).toString('hex')), revision: registryRevision(ledgerChannelRegistry(pdp, 'jubjub', address), 'channel-jubjub', address) });
    const anyone = pool<ChannelOps>(await Promise.all([0, 1].map((i) => networkChannelOps({ wallet: operator, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party: {}, partyName: `anyone-${i}`, stateDir: path.join(dir, `.state-anyone-${i}`) }))));
    const registry = ledgerChannelRegistry(pdp, 'jubjub', address);
    for (let v = 0; v < 2; v++) {
      const payeeSecret = randomBytes(32), payeeAddress = deriveAddresses(randomBytes(32).toString('hex'), treasury.config.networkId).unshieldedAddress;
      const ref: VendorRef = { payee: hex(payeeAddress), payeeAuth: payeeAuthOf(payeeSecret), payeeAddress };
      const payeeOps = pool<ChannelOps>(await Promise.all([0, 1].map((i) => networkChannelOps({ wallet: operator, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party: { payeeSecret }, partyName: `payee-${v}-${i}`, stateDir: path.join(dir, `.state-payee-${v}-${i}`) }))));
      const state = unshieldedChainState(address, indexerEventSource(pdp, address));
      await state.ready();
      const settlement = new UnshieldedSettlement(anyone, payeeOps);
      vendorRefs.push(ref);
      vendors.push({ ref, state, settlement, gate: undefined as any, facilitator: undefined as any, manager: undefined as any, url: '' });
      onOpenedHooks.set(ref.payee, async (c) => { await vendors[v].gate.register(c.channelId, { attribution: c.attribution }); });
      void registry;
    }
    // claim is permissionless: one facilitator batches every vendor's channels
    batchSettlement = async () => new Facilitator(funderState, new UnshieldedSettlement(anyone), new ProvingQueue(1));
  } else {
    const T = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/shielded-test-token'), name: 'stoken', stateDir: path.join(dir, '.state-token') });
    const td: any = await retryDust(() => deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any));
    let colorBytes = new Uint8Array();
    for (let i = 0; i < 3; i++) {
      const m: any = await retryDust(() => submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [20n * DEPOSIT, randomBytes(32), { bytes: Buffer.from(treasury.coinPublicKey, 'hex') }] } as any));
      colorBytes = m.private.result.color;
    }
    colorHex = hex(colorBytes);
    for (let i = 0; i < 60 && !(((await treasury.shieldedBalances())[colorHex] ?? 0n) >= 60n * DEPOSIT); i++) await sleep(5_000);
    const auditor = encKeypair();
    auditorSk = auditor.sk;
    const D = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, SHIELDED_MANAGED_DIR), name: 'sdeployer', witnesses: shieldedWitnesses, stateDir: path.join(dir, '.state-deployer') });
    const d: any = await retryDust(() => deployContractWith(D.providers, { compiledContract: D.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: { channels: {} }, args: [colorBytes, auditor.pk] } as any));
    address = d.deployTxData.public.contractAddress;
    const access = indexerShieldedAccess(pdp, treasury.config.indexerHttp, address);
    const funderRing = new RecordKeyring(1);
    funderState = shieldedChainState(address, indexerEventSource(pdp, address), access, funderRing.reader());
    await funderState.ready();
    const funderSecret = randomBytes(32), refundMaster = randomBytes(32);
    let refundN = 0;
    const fops = await Promise.all([0, 1].map((i) => networkShieldedOps({ wallet: treasury, contractsSrc: CONTRACTS, contractAddress: address, party: { funderSecret }, partyName: `sfunder-${i}`, stateDir: path.join(dir, `.state-sfunder-${i}`) })));
    backend = shieldedFunderBackend(pool<ShieldedOps>(fops), funderState as ShieldedChainState, {
      funderEnc: () => { const fe = encKeypair(); funderRing.add(fe.sk); return fe.pk; },
      coin: (value) => ({ nonce: canonicalNonce(), color: colorBytes, value }), channelSecret: randomField, nonce: randomField,
      refundKey: () => { const k = refundKeyFor(refundMaster, refundN++, treasury.config.networkId); return { key: k.key, encPk: k.encPk }; },
      revision: { contract: 'channel-shielded-jubjub', address, deployment: () => access.deployment() },
    });
    const facOps = pool<ShieldedOps>(await Promise.all([0, 1].map((i) => networkShieldedOps({ wallet: operator, contractsSrc: CONTRACTS, contractAddress: address, party: {}, partyName: `sfac-${i}`, stateDir: path.join(dir, `.state-sfac-${i}`) }))));
    for (let v = 0; v < 2; v++) {
      const payout = deriveAddresses(randomBytes(32).toString('hex'), treasury.config.networkId);
      const payoutKey: CoinKey = { bytes: Buffer.from(payout.coinPublicKey, 'hex') };
      const keys: bigint[] = [], bound = new Map<bigint, bigint>();
      const byAuth = new Map<string, { payeeSecret: Uint8Array; recordSk: bigint }>();
      const state = shieldedChainState(address, indexerEventSource(pdp, address), access, { recipient: 2, recordKey: (id) => bound.get(id), candidateKeys: () => keys, bind: (id, k) => bound.set(id, k) });
      await state.ready();
      const ref: VendorRef = {
        payee: payout.coinPublicKey, payeeAuth: new Uint8Array(32), payoutKey,
        fresh: () => { const pe = encKeypair(), ps = randomBytes(32); keys.push(pe.sk); byAuth.set(hex(payeeAuthOf(ps)), { payeeSecret: ps, recordSk: pe.sk }); return { payeeAuth: payeeAuthOf(ps), payeeEnc: pe.pk }; },
      };
      const settlement = new ShieldedDelegatedSettlement(facOps, state as ShieldedChainState);
      vendorRefs.push(ref);
      vendors.push({ ref, state, settlement, gate: undefined as any, facilitator: undefined as any, manager: undefined as any, url: '' });
      onOpenedHooks.set(ref.payee, async (c) => {
        const s = byAuth.get(c.payeeAuth)!;
        await state.waitFor(c.channelId, (x) => x?.status === 'Open', 300_000);
        await vendors[v].gate.register(c.channelId, { payeeAuth: c.payeeAuth, attribution: c.attribution });
        settlement.delegate({ channelId: c.channelId, recordKey: s.recordSk, payoutKey, payoutEncKey: payout.encryptionPublicKey });
        settlement.grantClose({ channelId: c.channelId, payeeSecret: s.payeeSecret });
        grants.set(c.channelId, { recordKey: s.recordSk, payoutKey, payoutEncKey: payout.encryptionPublicKey });
      });
    }
    // a shared facilitator holding both vendors' claim grants: it reads each granted channel with that grant's record key
    batchSettlement = async () => {
      const bound = new Map<bigint, bigint>();
      const st = shieldedChainState(address, indexerEventSource(pdp, address), access, { recipient: 2, recordKey: (id) => bound.get(id) ?? grants.get(id)?.recordKey, candidateKeys: () => [...grants.values()].map((g) => g.recordKey), bind: (id, k) => bound.set(id, k) });
      await st.ready();
      const ds = new ShieldedDelegatedSettlement(facOps, st as ShieldedChainState);
      for (const [channelId, g] of grants) ds.delegate({ channelId, ...g });
      return new Facilitator(st, ds, new ProvingQueue(1));
    };
  }
  log({ event: 'deployed', mode, address, color: colorHex });

  // ---- agents, signer (two instances on one store), vendors ----
  const dirAgents = new AgentDirectory(path.join(dir, 'agents.json'));
  const [A, B, C] = ['agent-a', 'agent-b', 'agent-c'].map((n) => dirAgents.idFor(n));
  const vendorPayees = vendorRefs.map((v) => v.payee);
  const policies: AgentPolicy[] = [A, B, C].map((agentId) => ({ agentId, perCallMax: PRICE, periodBudget: agentId === A ? 10n * PRICE : 10n ** 15n, periodMs: 30 * 86_400_000, vendors: vendorPayees }));
  const signerDir = path.join(dir, 'signer');
  const signer = new PolicySigner({ build: 'jubjub', policies, chain: { [address]: funderState }, dataDir: signerDir, instanceId: 'signer-1' });
  const signer2 = new PolicySigner({ build: 'jubjub', policies, chain: { [address]: funderState }, dataDir: signerDir, instanceId: 'signer-2' });
  const [signerUrl, signerUrl2] = await Promise.all([up(policySignerServer(signer)), up(policySignerServer(signer2))]);
  for (const [i, v] of vendors.entries()) {
    v.gate = new PayeeGate({
      build: 'jubjub', network: NET_ID, contractAddress: address, asset: colorHex, payTo: v.ref.payee, payeeAuth: hex(v.ref.payeeAuth), price: PRICE, withdrawDelay: WINDOW,
      dataDir: path.join(dir, `payee-${i}`), custody: mode, reorderWaitMs: 3_000,
    }, v.state, mode === 'unshielded' ? ledgerChannelRegistry(pdp, 'jubjub', address) : shieldedRegistry(indexerShieldedAccess(pdp, treasury.config.indexerHttp, address), v.state as ShieldedChainState, v.ref.payoutKey!));
    v.facilitator = new Facilitator(v.state, v.settlement, new ProvingQueue(2));
    v.manager = new ChannelManager({
      chain: v.state, gate: v.gate, facilitator: v.facilitator, settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
      onSettled: (r) => rec(`vendor${i}:${r.kind}:${r.reason}`, r), onError: (e, id, reason) => log({ event: 'settle-error', vendor: i, channelId: id, reason, error: deep(e), cause: (e as any)?.causes }),
    });
    v.manager.start(3_000);
    v.url = await up(http.createServer(v.gate.middleware((_q, r) => { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"data":"ok"}'); })));
  }
  const funder = new FunderChannels({
    signer, backends: { [address]: backend }, vendors: Object.fromEntries(vendorRefs.map((v) => [v.payee, v])), disputeWindow: WINDOW,
    deposit: () => DEPOSIT, exitDeadline: () => BigInt(Math.floor(Date.now() / 1000)) + 120n + WINDOW,
    onOpened: async (c) => { const h = onOpenedHooks.get(c.payee)!; await h(c); rec(`open:${c.slot.slice(-6)}`, { txId: c.openedTx }); },
    log,
  });
  const payer = (agentId: string, o: { url?: string; retry?: boolean } = {}) => new PayerClient({ agentId, signerUrl: o.url ?? signerUrl, network: NET_ID, channels: { [address]: { build: 'jubjub' } }, requestHashVersion: 2, parallel: true, ...(o.retry ? { signRetry: { attempts: 1_200, delayMs: 250 } } : {}) });
  const pay = async (agentId: string, v: number, tag: string, o: { url?: string; retry?: boolean } = {}) => {
    try { const r = await payer(agentId, o).fetch(`${vendors[v].url}/v1/data?${tag}=${randomBytes(3).toString('hex')}`); return r.status; } catch (e) { return (e as any)?.code ?? (e as any)?.status ?? 'err'; }
  };
  const t0 = performance.now();

  // L1
  const plan = planSlots(undefined, address, [A, B, C], () => vendorPayees);
  await funder.ensure(plan, 2);
  // by vendor (the plan is ordered by slot name, not by vendor)
  const [c0, c1] = vendors.map((v) => funder.channel(plan.find((p) => p.payee === v.ref.payee)!.slot)!);
  const keyOf = (id: bigint) => signer.store.channel(channelKey(address, id))!.keyId;
  check(funder.all().length === 2 && keyOf(c0.channelId) !== keyOf(c1.channelId), 'L1 one shared channel per vendor, each with its own voucher key');

  // L2
  const l2 = await Promise.all(Array.from({ length: 30 }, (_, i) => pay(i % 2 ? B : A, 0, `l2-${i}`)));
  const okA = l2.filter((s, i) => i % 2 === 0 && s === 200).length, okB = l2.filter((s, i) => i % 2 === 1 && s === 200).length;
  const contiguous = (recs: ReadonlyArray<{ channelId: bigint; cumulative: bigint; charge: bigint }>) => {
    const by = new Map<bigint, bigint>(); for (const r of recs) { const n = (by.get(r.channelId) ?? 0n) + r.charge; if (r.cumulative !== n) return false; by.set(r.channelId, n); } return true;
  };
  check(okA === 10 && okB === 15 && l2.filter((s) => s === 'over-budget').length === 5, 'L2 two agents share one channel concurrently; agent A is held to its own budget (10 calls), B is not', { okA, okB, l2 });
  check(contiguous(signer.exportLog()) && contiguous(vendors[0].gate.exportReceipts()), 'L2 vouchers interleave with no gap or reuse (signer log and payee receipts)');

  // L3
  await signer.revoke(A);
  check(await pay(A, 0, 'l3') === 'revoked' && await pay(B, 0, 'l3') === 200 && funderState.channel(c0.channelId)?.status === 'Open', 'L3 revoking agent A stops only A; B keeps paying on the open shared channel');

  // L4
  await signer.block(B, vendors[1].ref.payee);
  check(await pay(B, 1, 'l4') === 'blocked' && await pay(B, 0, 'l4') === 200 && await pay(C, 1, 'l4') === 200, 'L4 a per-vendor block stops B at vendor 1 only');
  await signer.block(B, vendors[1].ref.payee, false);

  // L5
  vendors[0].gate.blockAgent(C);
  const hint = await fetch(`${vendors[0].url}/v1/data?l5`, { headers: { 'x-mn-agent-id': C } });
  const s = await signer.sign({ agentId: C, contractAddress: address, payee: vendors[0].ref.payee, charge: PRICE.toString(), request: { method: 'GET', path: '/v1/data?l5b', bodyHash: bodyHash(''), nonce: 'a5'.repeat(16) } });
  const payload = decodePayload('jubjub', encodePayload({ channelId: BigInt(s.channelId), cumulative: BigInt(s.cumulative), receiptHead: BigInt(s.receiptHead), requestHash: BigInt(s.requestHash!), requestNonce: 'a5'.repeat(16), charge: PRICE, sig: s.sig as any, requestHashVersion: 2, agentId: C }));
  const refused = await vendors[0].gate.accept(payload, { method: 'GET', path: '/v1/data?l5b' }).then(() => 'served', (e) => String(e.message).split(':')[0]);
  const lastRec = vendors[0].gate.exportReceipts().at(-1)!;
  check(hint.status === 403 && refused === 'agent-blocked' && lastRec.served === false && lastRec.agentId === C && await pay(B, 0, 'l5') === 200 && vendors[0].state.channel(c0.channelId)?.status === 'Open',
    'L5 payee-side block of agent C: 403 before signing; a voucher sent anyway is an unserved link; B continues; the channel stays open');
  vendors[0].gate.blockAgent(C, false);

  // L6
  const l6 = await Promise.all(Array.from({ length: 30 }, (_, i) => pay(i % 2 ? B : C, 0, `l6-${i}`, { url: i % 2 ? signerUrl : signerUrl2 })));
  const writers = signer.store.writers(channelKey(address, c0.channelId));
  const byFence = new Map<number, Set<string>>(); for (const x of writers) byFence.set(x.fence, (byFence.get(x.fence) ?? new Set()).add(x.instance));
  check(l6.every((x) => x === 200) && [...byFence.values()].every((x) => x.size === 1) && new Set(writers.map((x) => x.instance)).size === 2 && contiguous(signer.exportLog()) && contiguous(vendors[0].gate.exportReceipts()),
    'L6 two signer instances on one store sign one channel concurrently: one writer per fencing token, a correct counter', { statuses: [...new Set(l6)], fences: byFence.size, leaseWaits: signer.leaseWaits + signer2.leaseWaits, stale: signer.staleCommits + signer2.staleCommits });

  // L7
  const latest0 = vendors[0].gate.latestVoucher(c0.channelId)!;
  rec('settle-l7', await vendors[0].facilitator.settle(latest0));
  await vendors[0].state.waitFor(c0.channelId, (x) => x?.claimed === latest0.cumulative, 300_000);
  const toJsonl = (rs: unknown[]) => rs.map((r) => JSON.stringify(r, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x))).join('\n');
  const viewer = new AuditViewer(indexerAuditSources(treasury.config), auditorSk, NETWORK);
  await sleep(5_000);
  const audit = await viewer.audit({ contracts: [{ address }], exports: [{ name: 'signer.jsonl', text: toJsonl(signer.exportLog()) }, { name: 'payee-0.jsonl', text: toJsonl(vendors[0].gate.exportReceipts()) }] });
  writeFileSync(path.join(dir, 'audit-l7.json'), toJson(audit));
  const ch0 = audit.contracts[0].report.channels.find((c) => c.channelId === c0.channelId);
  const truth = new Map<string, bigint>(); for (const r of vendors[0].gate.exportReceipts()) truth.set(r.agentId!, (truth.get(r.agentId!) ?? 0n) + (r.served === false ? 0n : r.charge));
  check(audit.contracts[0].report.discrepancies.length === 0 && !!ch0?.agents && ch0.agents.every((a) => a.amount === (truth.get(a.agentId) ?? 0n)) && (ch0.exports['payee-0']?.attributed ?? 0) === vendors[0].gate.exportReceipts().length,
    'L7 the audit viewer verifies both exports against the on-chain anchor and attributes every payment to its agent', { discrepancies: audit.contracts[0].report.discrepancies.slice(0, 5), agents: ch0?.agents });
  const tampered = vendors[0].gate.exportReceipts().map((r, i) => (i === 3 ? { ...r, agentId: r.agentId === B ? C : B } : r));
  const bad = await viewer.audit({ contracts: [{ address }], exports: [{ name: 'payee-0.jsonl', text: toJsonl(tampered) }] });
  check(bad.contracts[0].report.discrepancies.some((d) => d.check === 'payee-0 export agent attribution'), 'L7 a changed agentId in an export fails verification');

  // L8 period-end cut-off on vendor 1 (watcher on a real clock: boundary a few seconds out)
  for (let i = 0; i < 4; i++) await pay(C, 1, `l8a-${i}`);
  const boundary = Date.now() + 2_000;
  const cutter = new ChannelManager({ chain: vendors[1].state, gate: vendors[1].gate, facilitator: vendors[1].facilitator, settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
    nextPeriodEnd: (t) => (t < boundary ? boundary : t + 30 * 86_400_000), cutoffLog: path.join(dir, 'cutoffs.jsonl'), onSettled: (r) => rec(`vendor1:period-end`, r) });
  await sleep(2_500);
  for (let i = 0; i < 3; i++) await pay(C, 1, `l8b-${i}`);
  for (let i = 0; i < 10 && cutter.cutoffRecords.length === 0; i++) await cutter.tick();
  const cut = cutter.cutoffRecords[0];
  await vendors[1].state.waitFor(c1.channelId, (x) => (x?.claimed ?? 0n) >= (cut?.cumulative ?? 1n), 300_000);
  await sleep(5_000);
  const audit8 = await viewer.audit({ contracts: [{ address }], exports: [{ name: 'payee-1.jsonl', text: toJsonl(vendors[1].gate.exportReceipts()) }, { name: 'cutoffs.jsonl', text: toJsonl(cutter.cutoffRecords) }] });
  const p8 = audit8.contracts[0].report.channels.find((c) => c.channelId === c1.channelId)?.periods?.[0];
  const before8 = vendors[1].gate.voucherBefore(c1.channelId, boundary)?.cumulative;
  check(cut?.anchored === 'claim' && cut.cumulative === before8 && cut.cumulative < vendors[1].gate.latestVoucher(c1.channelId)!.cumulative && p8?.anchored === true && p8.toCumulative === cut.cumulative && vendors[1].state.channel(c1.channelId)?.status === 'Open' && audit8.contracts[0].report.discrepancies.length === 0,
    'L8 the period-end claim settles exactly the last voucher before the boundary (channel stays open); the period report is bounded by its anchored head', { cut, before8, p8, d: audit8.contracts[0].report.discrepancies.slice(0, 3) });

  // L9 key compromise on vendor 0, while B and C keep trying (retrying while their slot has no channel)
  const legit = signer.latestSigned(c0.channelId).latestSignedCumulative;
  let stop = false;
  const okTimes: number[] = [], outcomes: Array<string | number> = [];
  const loop = async (agentId: string) => { while (!stop) { const st = await pay(agentId, 0, 'l9', { retry: true }); outcomes.push(st); if (st === 200) okTimes.push(performance.now()); await sleep(300); } };
  const loops = [loop(B), loop(C)];
  await sleep(3_000);
  const tRetire = performance.now();
  const r9 = await funder.compromise(c0.slot);
  rec('l9:exit', { txId: r9.exitTx! });
  await sleep(4_000);
  stop = true; await Promise.all(loops);
  const resumed = okTimes.find((t) => t > tRetire);
  const agentPauseMs = resumed !== undefined ? Math.round(resumed - tRetire) : null;
  const closed0 = await vendors[0].state.waitFor(c0.channelId, (x) => x?.status === 'Closed' || x?.status === 'RefundPending', 600_000);
  // the final legitimate voucher is the signer's last on the channel when it was retired (agents kept paying until then)
  check(closed0?.claimed === r9.finalSigned && r9.finalSigned >= legit, 'L9 the payee closed the compromised channel at once with its final legitimate voucher (loss 0; bound = deposited - final)', { claimed: closed0?.claimed, finalSigned: r9.finalSigned, legitBeforeDrill: legit });
  check(outcomes.every((x) => x === 200) && agentPauseMs !== null, 'L9 the other agents paused (signer retries) and resumed on the new channel with no refused payment', { agentPauseMs, runbookPauseMs: r9.pauseMs, outcomes: [...new Set(outcomes)] });
  check(funder.channel(c1.slot)?.channelId === c1.channelId && vendors[1].state.channel(c1.channelId)?.status === 'Open' && await pay(C, 1, 'l9') === 200, 'L9 the other vendor\'s channel is untouched (same channel, open, paying)');
  log({ event: 'pause', mode, kind: 'compromise', runbookPauseMs: r9.pauseMs, agentPauseMs, openMs: r9.openMs, headroom: (funderState.channel(c0.channelId)?.deposited ?? 0n) - r9.finalSigned });

  // L10 planned rotation on vendor 1, C paying throughout
  stop = false;
  const out10: Array<string | number> = [];
  const loop10 = (async () => { while (!stop) { out10.push(await pay(C, 1, 'l10')); await sleep(300); } })();
  const r10 = await funder.rotate(c1.slot);
  rec('l10:exit', { txId: r10.exitTx! });
  await sleep(4_000);
  stop = true; await loop10;
  const closed1 = await vendors[1].state.waitFor(c1.channelId, (x) => x?.status === 'Closed' || x?.status === 'RefundPending', 600_000);
  check(out10.length > 0 && out10.every((x) => x === 200) && r10.pauseMs === 0, 'L10 planned rotation: the paying agent saw no refusal (no pause)', { calls: out10.length, statuses: [...new Set(out10)] });
  check(closed1?.claimed === r10.finalSigned, 'L10 the old channel closed with its final voucher', { claimed: closed1?.claimed, final: r10.finalSigned });
  log({ event: 'pause', mode, kind: 'rotation', runbookPauseMs: r10.pauseMs, openMs: r10.openMs, calls: out10.length });

  // L11 batching: one claim per vendor channel, both in one transaction
  for (let i = 0; i < 3; i++) { await pay(B, 0, `l11-${i}`); await pay(C, 1, `l11-${i}`); }
  const cNow = [funder.channel(c0.slot)!, funder.channel(c1.slot)!];
  const vs = cNow.map((c, i) => vendors[i].gate.latestVoucher(c.channelId)!);
  const bf = await batchSettlement();
  await bf.queue.run('warm', async () => undefined);
  const batcher = new BatchingFacilitator(bf, { maxBatch: 8, windowMs: 500 });
  let l11: Array<{ txId: string; totalMs: number }> = [];
  try { l11 = await Promise.all(vs.map((v) => batcher.settle(v))); } catch (e) { log({ event: 'l11-failed', error: deep(e) }); }
  if (l11[0]) rec('l11:claim x2', l11[0]);
  const landed = l11.length === 2 ? await Promise.all(cNow.map((c, i) => vendors[i].state.waitFor(c.channelId, (x) => x?.claimed === vs[i].cumulative, 300_000).then(() => true, () => false))) : [false];
  check(l11.length === 2 && l11[0].txId === l11[1].txId && landed.every(Boolean), 'L11 the batching facilitator lands claims on both vendors\' channels in one transaction', { txIds: l11.map((r) => r.txId), batches: batcher.batches });

  for (const v of vendors) v.manager.stop();
  await Promise.all(servers.map((x) => new Promise((r) => { x.closeAllConnections?.(); x.close(() => r(undefined)); })));
  await sleep(5_000);
  const facts = [];
  for (const t of txs) facts.push({ ...t, ...(await txFacts(treasury.config.indexerHttp, t.txId, 5)) });
  return { mode, address, seconds: Math.round((performance.now() - t0) / 1000), compromise: { runbookPauseMs: r9.pauseMs, agentPauseMs, openMs: r9.openMs }, rotation: { pauseMs: r10.pauseMs, openMs: r10.openMs, calls: out10.length }, txs: facts };
}

async function main() {
  const { treasury, operator } = await wallets();
  const results = [];
  for (const m of MODES) {
    try { results.push(await runMode(m, treasury, operator)); }
    catch (e) { check(false, `${m}: lifecycle aborted`, deep(e)); log({ event: 'aborted', mode: m, error: deep(e), stack: String((e as any)?.stack ?? '').slice(0, 1200) }); }
  }
  const summary = { network: NETWORK, run: RUN, passed: checks.filter((c) => c.ok).length, failed: checks.filter((c) => !c.ok).length, checks, results };
  writeFileSync(path.join(OUT, 'summary.json'), JSON.stringify(summary, big, 2));
  log({ event: 'done', out: OUT, passed: summary.passed, failed: summary.failed });
  await Promise.all([treasury.stop(), operator.stop()]);
}

main().then(() => process.exit(checks.some((c) => !c.ok) ? 1 : 0), (e) => { console.error(e); process.exit(2); });
