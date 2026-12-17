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
 * m4-liveness.ts -- SR-06 exit liveness on the local devnet (unshielded, Jubjub). For each scenario the
 * funder starts an exit while the payee holds accepted-but-unsettled vouchers; the payee's loss is
 * what it accepted and never claimed.
 *
 *   (SR-12: the exit settlement is closeByPayee with the payee secret; claim is refused while Exiting.)
 *   A  ExitStarted delayed by half the dispute window (the payee's indexer stalls, then catches up)
 *   B  ExitStarted withheld entirely (the indexer never delivers it): the ledger timer must catch it
 *   C  DUST exhausted except the reserve: the ordinary settling wallet holds no DUST (a fresh, unfunded wallet)
 *      and its only ordinary proving slot is busy; the exit claim goes through the reserve wallet (the one
 *      DUST-generating NIGHT UTXO kept for exits) in the reserved slot
 *   D  the proof server is killed when the exit starts and restarted 45 s later: the watcher retries
 *   E  SR-08 key-compromise drill: the voucher key leaks, the attacker signs past the policy signer and the
 *      colluding payee claims the whole deposit; the funder's response (kill switch -> startExit ->
 *      finalizeExit) is timed end to end. Loss must be <= deposited - latestSignedCumulative.
 *
 *   MN_NETWORK=local npx tsx src/m4-liveness.ts [A,B,C,D]
 */
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  openWallet, contractProviders, networkChannelOps, pooledChannelOps, unshieldedChainState, indexerEventSource, ledgerChannelRegistry, deriveAddresses,
  setTrapLogger, type EventSource, type RawContractEvent, type NetworkName,
  deployContractWith,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, MANAGED_DIR } from '../../contracts/src/channel.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { requestHash, decodePayload, encodePayload, NETWORK_IDS, CONFORMANT_WITHDRAW_DELAY, type ConformanceProfile } from '@mn-x402/sdk';
import { PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ChannelManager } from '@mn-x402/services';

const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const SCENARIOS = (process.argv[2] ?? 'A,B,C,D').split(',');
// Devnet by default; MN_NETWORK=preprod runs the same scenarios there (wallet seeds from the sealed env file).
const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.resolve(here, `../out/m4-liveness-${NETWORK}-${RUN}`);
mkdirSync(OUT, { recursive: true });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v);
const log = (r: Record<string, unknown>) => { const l = JSON.stringify({ t: new Date().toISOString(), ...r }, big); appendFileSync(path.join(OUT, 'events.jsonl'), l + '\n'); console.log(l.length > 500 ? l.slice(0, 500) + '…' : l); };
const failures: string[] = [];
const check = (ok: boolean, what: string, detail?: unknown) => { log({ event: ok ? 'check-ok' : 'CHECK-FAILED', what, ...(ok ? {} : { detail }) }); if (!ok) failures.push(what); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
/**
 * Window profile. Default: the conformant withdrawDelay (900 s). MN_PROFILE=non-conformant-drill keeps the 5-minute
 * drill window, on the local devnet only: it refuses every other network, and its results are labeled non-conformant.
 */
const PROFILE = (process.env.MN_PROFILE ?? 'conformant') as ConformanceProfile;
if (PROFILE !== 'conformant' && PROFILE !== 'non-conformant-drill') throw new Error(`MN_PROFILE must be conformant or non-conformant-drill, not ${PROFILE}`);
if (PROFILE === 'non-conformant-drill' && NETWORK !== 'local') throw new Error('the non-conformant drill profile runs on the local devnet only; run the drills elsewhere with the conformant 900 s window');
const PRICE = 10_000n, WINDOW = PROFILE === 'non-conformant-drill' ? 300n : BigInt(CONFORMANT_WITHDRAW_DELAY), DEPOSIT = 1_000_000n;
const PROOF_SERVER = 'mn-x402-devnet-proof-server-1';

/**
 * An event source whose delivery stalls at the next ExitStarted once armed: it and everything after it are
 * held until `release()` (never, for B). Armed just before the scenario's own exit, so an earlier scenario's
 * ExitStarted in the contract's history is delivered normally.
 */
function stalling(inner: EventSource) {
  let sink: ((e: RawContractEvent) => void) | undefined, stalled = false, armed = false;
  const held: RawContractEvent[] = [];
  const isExit = (e: RawContractEvent) => Buffer.from(e.name, 'hex').toString('utf8').includes('ExitStarted');
  const source: EventSource = { start: (on, err) => { sink = on; return inner.start((e) => { if (stalled || (armed && isExit(e))) { stalled = true; held.push(e); } else on(e); }, err); } };
  return { source, arm: () => { armed = true; }, release: () => { stalled = false; armed = false; for (const e of held.splice(0)) sink!(e); }, held: () => held.length };
}

async function main() {
  setTrapLogger((e) => log({ event: 'wasm-trap', ...e }));
  const wallet = await openWallet(NETWORK);
  await wallet.ready();
  const pdp = indexerPublicDataProvider(wallet.config.indexerHttp, wallet.config.indexerWs);
  const T = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'tok', stateDir: path.join(OUT, '.state-tok') });
  const td: any = await deployContractWith(T.providers, { compiledContract: T.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  const minted: any = await submitCallTx(T.providers, { compiledContract: T.compiledContract, contractAddress: td.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [50n * DEPOSIT, { bytes: wallet.unshieldedAddress }] } as any);
  const color = minted.private.result as Uint8Array;
  for (let i = 0; i < 180 && !((await wallet.unshieldedBalances())[hex(color)] > 0n); i++) await sleep(5_000);
  const D = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'dep', witnesses, stateDir: path.join(OUT, '.state-dep') });
  const dd: any = await deployContractWith(D.providers, { compiledContract: D.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [color] } as any);
  const address: string = dd.deployTxData.public.contractAddress;
  log({ event: 'deployed', address });
  const funderSecret = randomBytes(32), payeeSecret = randomBytes(32);
  const ops = (party: object, name: string) => networkChannelOps({ wallet, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party, partyName: name, stateDir: path.join(OUT, `.state-${name}`) });
  const funder = await ops({ funderSecret }, 'funder');
  const anyone = pooledChannelOps([await ops({}, 'any-0'), await ops({}, 'any-1')]);
  // SR-12: an exit is settled with closeByPayee, which needs the payee secret (the payee's own settling party).
  const payeeOps = await ops({ payeeSecret }, 'payee');
  const payeeAddr = deriveAddresses(randomBytes(32).toString('hex'), wallet.config.networkId).unshieldedAddress;
  // C: an ordinary settling wallet with no NIGHT and so no DUST.
  // ready() resolves only once the wallet can pay fees: for this wallet it must time out.
  let noDustReady = 'not opened';
  const noDust = SCENARIOS.includes('C') ? await (async () => {
    const w = await openWallet(NETWORK, randomBytes(32).toString('hex'), {});
    noDustReady = await w.ready(90_000).then(() => 'ready (has DUST!)', (e) => `never ready: ${String((e as any)?.message ?? e).slice(0, 120)}`);
    return w;
  })() : undefined;
  const noDustOps = noDust && await networkChannelOps({ wallet: noDust, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party: { payeeSecret }, partyName: 'nodust', stateDir: path.join(OUT, '.state-nodust') });
  const scheme = jubjubScheme(RT.sampleJubjubSchnorrSk());
  const funderState = unshieldedChainState(address, indexerEventSource(pdp, address));
  await funderState.ready();
  const registry = ledgerChannelRegistry(pdp, 'jubjub', address);
  const results: Record<string, unknown> = {};

  for (const sc of SCENARIOS) {
    if (sc === 'E') continue; // below: a different flow
    log({ event: 'scenario', sc });
    try {
      // A fresh channel, payee view and services per scenario.
      const { channelId: id } = await funder.open({ nonce: BigInt(SCENARIOS.indexOf(sc) + 1) * 1000n + BigInt(Date.now() % 1000), voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(payeeSecret), payeeAddress: payeeAddr, funderRefund: wallet.unshieldedAddress, amount: DEPOSIT, disputeWindow: WINDOW });
      const stall = stalling(indexerEventSource(pdp, address));
      const payeeState = unshieldedChainState(address, sc === 'C' ? indexerEventSource(pdp, address) : stall.source);
      await payeeState.ready();
      await Promise.all([payeeState.waitFor(id, (v) => !!v, 300_000), funderState.waitFor(id, (v) => !!v, 300_000)]);
      const gate = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS[NETWORK], contractAddress: address, asset: hex(color), payTo: hex(payeeAddr), payeeAuth: hex(payeeAuthOf(payeeSecret)), price: PRICE, withdrawDelay: WINDOW, profile: PROFILE, dataDir: path.join(OUT, `payee-${sc}`) }, payeeState, registry);
      await gate.register(id);
      const signer = new PolicySigner({ scheme, chain: { [address]: funderState }, dataDir: path.join(OUT, `signer-${sc}`), policies: [{ agentId: 'a', contractAddress: address, channelId: id, payee: hex(payeeAddr), perCallMax: PRICE, periodBudget: 10n ** 12n, periodMs: 3_600_000 }] });
      const queue = new ProvingQueue(2, 1);
      const facilitator = sc === 'C'
        ? new Facilitator(payeeState, new UnshieldedSettlement(noDustOps!, noDustOps!), queue, { attempts: 1, delayMs: 2_000 }, new UnshieldedSettlement(anyone, payeeOps))
        : new Facilitator(payeeState, new UnshieldedSettlement(anyone, payeeOps), queue, { attempts: 3, delayMs: 5_000 });
      const settled: Array<{ reason: string; at: number }> = [];
      const m = new ChannelManager({
        chain: payeeState, gate, facilitator, settleThreshold: 1n << 120n, settleIntervalMs: 0, idleCloseMs: 0, creditCapFraction: 0, disputeWindow: () => WINDOW,
        registry, ledgerCheckMs: 10_000,
        onSettled: (r) => { settled.push({ reason: r.reason, at: Date.now() }); log({ event: 'settled', sc, reason: r.reason, txId: r.txId, waitMs: r.queueWaitMs }); },
        onError: (e, _id, reason) => log({ event: 'settle-error', sc, reason, error: String((e as any)?.message ?? e).slice(0, 200), cause: (e as any)?.causes }),
        onAlert: (a) => log({ event: 'alert', sc, ...a }),
      });
      // Accept 40 vouchers (unsettled credit 400,000 of 1,000,000).
      for (let i = 0; i < 40; i++) {
        const nonce = randomBytes(16).toString('hex'), url = `/x/${sc}/${i}`;
        const rh = requestHash({ method: 'GET', url, nonce });
        const r = await signer.sign({ agentId: 'a', contractAddress: address, channelId: id.toString(), payee: hex(payeeAddr), requestHash: rh.toString(), charge: PRICE.toString() });
        await gate.accept(decodePayload('jubjub', encodePayload({ channelId: id, cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: rh, requestNonce: nonce, charge: PRICE, sig: r.sig as any })), { method: 'GET', path: url });
      }
      const accepted = gate.latestVoucher(id)!.cumulative;
      let blocker: (() => void) | undefined;
      if (sc === 'C') {
        let ordinary = 'landed';
        try { await facilitator.settle(gate.latestVoucher(id)!); } catch (e) { ordinary = String((e as any)?.message ?? e).slice(0, 200); }
        log({ event: 'ordinary-settle', sc, ordinaryWallet: noDustReady, result: ordinary });
        check(ordinary !== 'landed', 'C: an ordinary settlement fails: the ordinary wallet has no DUST', { ordinary });
      }
      if (sc === 'C') void queue.run('busy wallet (ordinary settlement holding the only ordinary slot)', () => new Promise<void>((r) => { blocker = r; }));
      m.start(3_000);
      const deadline = BigInt(Math.floor(Date.now() / 1000)) + 600n + WINDOW + 60n;
      const t0 = Date.now();
      stall.arm();
      await funder.startExit(id, deadline);
      log({ event: 'exit-started', sc, deadline, accepted });
      if (sc === 'D') {
        // The proof server dies as the exit lands; the payee's view catches up 5 s later, so its first claim
        // attempt finds no prover. The server is back after 45 s; the watcher must retry on its own.
        execSync(`docker stop ${PROOF_SERVER}`); log({ event: 'proof-server-stopped', sc });
        setTimeout(() => stall.release(), 5_000);
        setTimeout(() => { execSync(`docker start ${PROOF_SERVER}`); log({ event: 'proof-server-restarted', sc }); }, 45_000);
      }
      if (sc === 'A') setTimeout(() => { log({ event: 'released', sc, held: stall.held() }); stall.release(); }, Number(WINDOW) * 500);
      const done = await registry.ledgerSnapshot(id).then(async () => {
        for (;;) { const l = await registry.ledgerSnapshot(id); if (l && l.claimed >= accepted) return l; if (Date.now() / 1000 > Number(deadline)) return l; await sleep(5_000); }
      });
      // The ledger can show the close before the watcher's settle call returns: wait for its result (bounded).
      for (let i = 0; i < 120 && settled.length === 0; i++) await sleep(500);
      m.stop(); blocker?.();
      if (sc === 'D') execSync(`docker start ${PROOF_SERVER}`);
      const loss = accepted - (done?.claimed ?? 0n);
      const secs = Math.round((Date.now() - t0) / 1000);
      results[sc] = { accepted, claimed: done?.claimed, ledgerStatus: done?.status, loss, settledAfterS: secs, deadlineLeftS: Number(deadline) - Math.floor(Date.now() / 1000), reasons: settled.map((x) => x.reason), eventStatusAtSettle: payeeState.channel(id)?.status };
      check(loss === 0n, `${sc}: loss 0 (claimed ${done?.claimed} of ${accepted} accepted, ${secs} s after the exit, ${results[sc] && (results[sc] as any).deadlineLeftS} s before the deadline)`, results[sc]);
      if (sc === 'B') check(settled.some((x) => x.reason === 'exit-ledger') && payeeState.channel(id)?.status === 'Open', 'B: the exit was seen only through the ledger timer (the event view still says Open)');
      if (sc === 'A') check(settled[0]?.reason === 'exit-ledger', 'A: settled from the ledger before the delayed event arrived');
      if (sc === 'C') check(queue.samples.some((x) => x.label.startsWith('close') && x.ok), 'C: the exit settlement (closeByPayee) landed through the reserve wallet, in the reserved slot, while the ordinary slot was held');
      if (sc === 'D') check(settled.length >= 1 && results[sc] !== undefined && (results[sc] as any).settledAfterS >= 45, 'D: the first attempts failed with no prover; the watcher retried and landed the claim after the restart');
      // Leave nothing open: finalize after the deadline is not waited for here (refund logic is tested elsewhere).
    } catch (e) {
      failures.push(`${sc}: ${String((e as any)?.message ?? e).slice(0, 200)}`);
      log({ event: 'scenario-failed', sc, error: String((e as any)?.stack ?? e).slice(0, 800) });
      try { execSync(`docker start ${PROOF_SERVER}`); } catch { /* running */ }
    }
  }
  if (SCENARIOS.includes('E')) {
    log({ event: 'scenario', sc: 'E' });
    try {
      const { channelId: id } = await funder.open({ nonce: 5000n + BigInt(Date.now() % 1000), voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(payeeSecret), payeeAddress: payeeAddr, funderRefund: wallet.unshieldedAddress, amount: DEPOSIT, disputeWindow: WINDOW });
      await funderState.waitFor(id, (v) => !!v, 300_000);
      const signer = new PolicySigner({ scheme, chain: { [address]: funderState }, dataDir: path.join(OUT, 'signer-E'), policies: [{ agentId: 'a', contractAddress: address, channelId: id, payee: hex(payeeAddr), perCallMax: PRICE, periodBudget: 10n ** 12n, periodMs: 3_600_000 }] });
      // Honest run: 25 signed payments, the first 15 settled.
      let latest: any;
      for (let i = 0; i < 25; i++) {
        latest = await signer.sign({ agentId: 'a', contractAddress: address, channelId: id.toString(), payee: hex(payeeAddr), requestHash: requestHash({ method: 'GET', url: `/e/${i}`, nonce: randomBytes(16).toString('hex') }).toString(), charge: PRICE.toString() });
        if (i === 14) {
          const v = decodePayload('jubjub', encodePayload({ channelId: id, cumulative: BigInt(latest.cumulative), receiptHead: BigInt(latest.receiptHead), requestHash: 1n, requestNonce: '00'.repeat(16), charge: PRICE, sig: latest.sig }));
          await anyone.claim({ channelId: id, cumulative: v.cumulative, receiptHead: v.receiptHead, sig: v.sig });
        }
      }
      const L = signer.latestSigned(id).latestSignedCumulative;
      const payeeBefore = (await registry.ledgerSnapshot(id))!.claimed;
      // Compromise: a voucher for the whole deposit, signed with the stolen key; the colluding payee claims it.
      const tC = Date.now();
      const rogueHead = BigInt(latest.receiptHead) + 1n;
      await anyone.claim({ channelId: id, cumulative: DEPOSIT, receiptHead: rogueHead, sig: await scheme.sign(address, id, DEPOSIT, rogueHead) });
      const tDetect = Date.now();
      log({ event: 'compromise', sc: 'E', L, rogueCumulative: DEPOSIT, claimedBefore: payeeBefore, rogueClaimMs: tDetect - tC });
      // Response: kill switch, startExit, wait out the window, finalizeExit.
      const t0 = Date.now();
      signer.revoke('a');
      let refused = '';
      try { await signer.sign({ agentId: 'a', contractAddress: address, channelId: id.toString(), payee: hex(payeeAddr), requestHash: '1', charge: PRICE.toString() }); } catch (e) { refused = String((e as any)?.code ?? (e as any)?.message ?? e); }
      const tRevoked = Date.now();
      const deadline = BigInt(Math.floor(Date.now() / 1000)) + 600n + WINDOW + 60n;
      await funder.startExit(id, deadline);
      const tExit = Date.now();
      log({ event: 'exit-started', sc: 'E', deadline, revokeMs: tRevoked - t0, startExitMs: tExit - tRevoked });
      while (Date.now() / 1000 < Number(deadline) + 15) await sleep(10_000);
      let fin: unknown;
      for (let i = 0; i < 12; i++) { try { fin = await anyone.finalizeExit(id); break; } catch (e) { log({ event: 'finalize-retry', sc: 'E', error: String((e as any)?.message ?? e).slice(0, 160) }); await sleep(10_000); } }
      const tFinal = Date.now();
      const l = await registry.ledgerSnapshot(id);
      const loss = (l?.claimed ?? 0n) - L;
      results.E = {
        deposited: DEPOSIT, latestSignedAtCompromise: L, claimedAtEnd: l?.claimed, status: l?.status, loss, bound: DEPOSIT - L, refused,
        timeline: { revokeMs: tRevoked - t0, startExitMs: tExit - tRevoked, waitForDeadlineS: Math.round((tFinal - tExit) / 1000), finalizeLanded: !!fin, totalS: Math.round((tFinal - t0) / 1000), disputeWindowS: Number(WINDOW) },
      };
      check(/revoked/.test(refused), 'E: the kill switch stops signing at once', { refused });
      check(loss <= DEPOSIT - L, `E: SR-08 loss ${loss} <= deposited - latestSignedCumulative ${DEPOSIT - L}`, results.E);
      check(!!fin && l?.status !== 'Open', `E: kill switch -> startExit -> finalizeExit completed in ${(results.E as any).timeline.totalS} s (dispute window ${WINDOW} s, deadline >= 10 min out)`, results.E);
    } catch (e) {
      failures.push(`E: ${String((e as any)?.message ?? e).slice(0, 200)}`);
      log({ event: 'scenario-failed', sc: 'E', error: String((e as any)?.stack ?? e).slice(0, 800) });
    }
  }
  writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, big, 2));
  log({ event: 'summary', results, failures, ok: failures.length === 0, out: OUT });
  await wallet.stop();
  process.exitCode = failures.length ? 1 : 0;
}

main().then(() => setTimeout(() => process.exit(process.exitCode ?? 0), 2000).unref()).catch((e) => { log({ event: 'failed', error: String((e as any)?.stack ?? e).slice(0, 1200) }); process.exit(1); });
