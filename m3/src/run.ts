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
 * M3 demo: an agent pays a metered API through the STOCK x402 SDK, once in each custody
 * mode, on a real network (the local devnet or Preprod).
 *
 *   treasury (funder wallet)   deploys a Jubjub unshielded and a Jubjub shielded channel
 *                              contract, opens one channel per agent out of band, runs the
 *                              policy signer, and withdraws the shielded refund
 *   payee (payee wallet)       stock @x402/express middleware; one 402 lists both modes;
 *                              delegates its shielded channel to the shared facilitator with a
 *                              claim-only grant; closes its channels itself
 *   shared facilitator         a third party with its own funded wallet; stock x402
 *     (facilitator wallet)     facilitator wire; settles both modes' claims
 *   agents                     stock @x402/fetch + x402Client, one per mode, 1,000 calls each
 *   auditor                    audit viewer: unshielded from public events, shielded with the
 *                              auditor key only
 *
 * Output: demo/out/m3-<network>-<run>/{report.json, index.html, events.jsonl}: the
 * per-1,000-payments comparison (on-chain txs, DUST) and the public-observer vs auditor panes.
 *
 *   MN_NETWORK=local    npx tsx src/run.ts [calls]
 *   MN_REQUEST_BINDING=server-id: the agents use the stock paid fetch alone (they cannot see the request) and bind
 *     each voucher to the request id the payee issues in its 402 (spec "Request binding by server id")
 *   MN_NETWORK=preprod (MN_SEED, MN_PAYEE_SEED, MN_FACILITATOR_SEED from a sealed env file; MN_BLOCKFROST_PROJECT_ID)
 */
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { submitCallTx } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { paymentMiddleware, x402ResourceServer } from '@x402/express';
import { HTTPFacilitatorClient } from '@x402/core/server';
import { wrapFetchWithPayment, x402Client } from '@x402/fetch';
import type { PaymentRequirements } from '@x402/core/types';
import {
  setTxLimit, txSubmitted, stopOnFailure, StopAndReport, PREPROD_TX_LIMITS,
  openWallet, contractProviders, networkChannelOps, networkShieldedOps, unshieldedChainState, shieldedChainState, indexerEventSource,
  indexerShieldedAccess, ledgerChannelRegistry, registryRevision, shieldedRegistry, shieldedAuditLog, RecordKeyring, LOCAL_GENESIS_SEED, setTrapLogger, trapLog,
  coinLookupMisses, shieldedReceivedBy, channelFunderSecret, ChannelKeyring, ChannelJournal, harnessMaster, type ChainWallet, type NetworkName, type CoinKey, type TxOutcome,
  deployContractWith,
} from '@mn-x402/chain';
import { jubjubScheme, payeeAuthOf, funderAuthOf, MANAGED_DIR } from '@mn-x402/contracts/channel';
import { witnesses } from '@mn-x402/contracts/witnesses';
import { encKeypair, canonicalNonce, randomField, shieldedWitnesses, SHIELDED_MANAGED_DIR } from '@mn-x402/contracts/shielded';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ShieldedPayeeSettlement, ChannelManager,
  auditUnshielded, auditShielded, policySignerServer, listen, type ExportRecord, type AuditReport,
} from '@mn-x402/services';
import {
  MidnightBatchClientScheme, MidnightBatchServerScheme, RemoteSettlement, withRequestBinding, preferCustody, enforcedAuditDeclaration, requestIdHeader, NETWORKS, type Custody,
} from '@mn-x402/x402-midnight';
import { x402Error, requestHashServerId } from '@mn-x402/sdk';
import { collectDumps, needlesFor, scan, type TxRef } from '@mn-x402/bench/leak-scan';
import { sharedFacilitator } from './facilitator-service.js';
import type { RevisionSource } from '@mn-x402/contracts/verifier-keys';
import { publicObserverView, auditorRows, type ObserverView } from './views.js';
import { renderReport } from './report.js';

const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
// Preprod rule: a hard transaction limit, and the first failed check stops the run (tx-limit.ts).
const TX_LIMIT = setTxLimit(NETWORK === 'local' ? Number.MAX_SAFE_INTEGER : PREPROD_TX_LIMITS.m3);
const STOP = stopOnFailure(NETWORK);
const NET = NETWORKS[NETWORK];
const CALLS = Number(process.argv[2] ?? 1000);
const SERVER_ID = process.env.MN_REQUEST_BINDING === 'server-id';
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.resolve(here, `../out/m3-${NETWORK}${SERVER_ID ? '-server-id' : ''}-${RUN}`);
mkdirSync(OUT, { recursive: true });
// Every secret needed to end a channel is derived from the sealed master seed MN_HARNESS_MASTER, the run label and the
// channel's nonce, and each open is journaled before it is submitted (bench/src/close-out.ts ends them after a crash).
const KEYS = new ChannelKeyring(harnessMaster(NETWORK), RUN);
const JOURNAL = new ChannelJournal(OUT, { run: RUN, network: NETWORK, harness: 'm3' });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, big);
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  console.log(line.length > 600 ? line.slice(0, 600) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pct = (xs: number[], p: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return +s[Math.min(s.length - 1, Math.floor(s.length * p))].toFixed(2); };
const failures: string[] = [];
const checks: Array<{ ok: boolean; what: string }> = [];
const check = (ok: boolean, what: string, detail?: unknown) => {
  checks.push({ ok, what });
  log({ event: ok ? 'check-ok' : 'CHECK-FAILED', what, ...(ok ? {} : { detail }) });
  if (!ok) failures.push(what);
  if (!ok && STOP) throw new StopAndReport(what);
};

// Leak-scan amounts: zero-free in their low 4 bytes (bench/src/leak-scan.ts). PRICE * {500, 1000}
// and DEPOSIT - 1000 * PRICE are too.
const PRICE = 19_088_743n, DEPOSIT = 38_177_486_011n, WINDOW = 900n;

type Party = 'treasury' | 'payee' | 'facilitator';

/**
 * Treasury transactions run back to back from one wallet; on Stagenet that wallet has one
 * DUST-generating NIGHT UTXO, whose DUST stays pending until the previous tx lands. Retry on
 * DUST contention as the facilitator does (SPEC rule 11), nothing else.
 */
async function retryDust<T>(f: () => Promise<T>, attempts = 8, delayMs = 15_000): Promise<T> {
  for (let i = 0; ; i++) {
    try { return await f(); } catch (e) {
      const msg = String((e as any)?.message ?? e);
      if (i >= attempts || !((e as any)?.kind === 'dust-contention' || /could not balance dust/i.test(msg))) throw e;
      log({ event: 'dust-contention-retry', attempt: i + 1, error: msg.slice(0, 160) });
      await sleep(delayMs);
    }
  }
}
interface TxRec { mode: Custody; label: string; party: Party; txId: string; proveMs?: number; totalMs?: number }

async function main() {
  // ---- wallets: three parties ----
  const seed = (env: string, n: number) => process.env[env] ?? (NETWORK === 'local' ? `${'0'.repeat(63)}${n}` : undefined);
  const treasury = await openWallet(NETWORK, process.env.MN_SEED ?? LOCAL_GENESIS_SEED);
  const payee = await openWallet(NETWORK, seed('MN_PAYEE_SEED', 2)!);
  const facWallet = await openWallet(NETWORK, seed('MN_FACILITATOR_SEED', 3)!);
  await Promise.all([treasury.ready(), payee.ready(), facWallet.ready()]);
  setTrapLogger((e) => log({ event: 'wasm-trap', ...e }));
  const wallets: Record<Party, ChainWallet> = { treasury, payee, facilitator: facWallet };
  log({ event: 'wallets', backends: Object.fromEntries(Object.entries(wallets).map(([k, w]) => [k, w.backend])) });
  const PAYOUT: CoinKey = { bytes: Buffer.from(payee.coinPublicKey, 'hex') };
  const TREASURY_KEY: CoinKey = { bytes: Buffer.from(treasury.coinPublicKey, 'hex') }; // mint target
  // SPEC rule 5: the shielded channel's refund key is fresh (derived from the treasury's refund master), used nowhere else.
  // The open nonces (x402 `salt`), derived and journaled before each open.
  const nonceU = KEYS.nonce('unshielded', JOURNAL.allocate('unshielded')), nonceS = KEYS.nonce('shielded', JOURNAL.allocate('shielded'));
  const csS = KEYS.channel(nonceS);
  const refundS = KEYS.refundKey(nonceS, treasury.config.networkId);
  const txs: TxRec[] = [];
  const record = (mode: Custody, label: string, party: Party, r: TxOutcome) => {
    txs.push({ mode, label, party, txId: r.txId, proveMs: r.proveMs, totalMs: r.totalMs });
    log({ event: 'tx', mode, label, party, txId: r.txId, proveMs: r.proveMs, totalMs: r.totalMs });
    return r;
  };
  const pdp = indexerPublicDataProvider(treasury.config.indexerHttp, treasury.config.indexerWs);
  const st = (name: string) => path.join(OUT, `.state-${name}`);

  // ---- treasury: test tokens and the two channel contracts ----
  const UT = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'utoken', stateDir: st('utoken') });
  const utd: any = await retryDust(() => deployContractWith(UT.providers, { compiledContract: UT.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any));
  const um: any = await retryDust(() => submitCallTx(UT.providers, { compiledContract: UT.compiledContract, contractAddress: utd.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [2n * DEPOSIT, { bytes: treasury.unshieldedAddress }] } as any));
  const colorU = hex(um.private.result);
  const ST = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, 'managed/shielded-test-token'), name: 'stoken', stateDir: st('stoken') });
  const std: any = await retryDust(() => deployContractWith(ST.providers, { compiledContract: ST.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any));
  const sm: any = await retryDust(() => submitCallTx(ST.providers, { compiledContract: ST.compiledContract, contractAddress: std.deployTxData.public.contractAddress, circuitId: 'mintTo', args: [2n * DEPOSIT, randomBytes(32), { bytes: TREASURY_KEY.bytes }] } as any));
  const colorSBytes: Uint8Array = sm.private.result.color;
  const colorS = hex(colorSBytes);
  const balance = async (w: ChainWallet, mode: Custody) => ((mode === 'unshielded' ? await w.unshieldedBalances() : await w.shieldedBalances())[mode === 'unshielded' ? colorU : colorS] ?? 0n);
  const waitBalance = async (w: ChainWallet, mode: Custody, atLeast: bigint, ms = 300_000) => {
    const until = Date.now() + ms;
    for (;;) { const b = await balance(w, mode); if (b >= atLeast || Date.now() > until) return b; await sleep(5_000); }
  };
  check((await waitBalance(treasury, 'unshielded', 2n * DEPOSIT)) >= 2n * DEPOSIT && (await waitBalance(treasury, 'shielded', 2n * DEPOSIT)) >= 2n * DEPOSIT, 'treasury holds both test tokens');

  const auditor = encKeypair(); // the auditor's own keypair: only the public key goes into the deployment
  const UD = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'udeploy', witnesses, stateDir: st('udeploy') });
  const ud: any = await retryDust(() => deployContractWith(UD.providers, { compiledContract: UD.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(colorU, 'hex')] } as any));
  const SD = await contractProviders({ wallet: treasury, managedDir: path.join(CONTRACTS, SHIELDED_MANAGED_DIR), name: 'sdeploy', witnesses: shieldedWitnesses, stateDir: st('sdeploy') });
  const sd: any = await retryDust(() => deployContractWith(SD.providers, { compiledContract: SD.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: { channels: {} }, args: [colorSBytes, auditor.pk] } as any));
  const addr: Record<Custody, string> = { unshielded: ud.deployTxData.public.contractAddress, shielded: sd.deployTxData.public.contractAddress };
  log({ event: 'deployed', ...addr, colorU, colorS });

  // ---- chain state (each party its own; services read only through packages/chain) ----
  const evs = (a: string) => indexerEventSource(pdp, a);
  const access = indexerShieldedAccess(pdp, treasury.config.indexerHttp, addr.shielded);
  // Revision check sources (verifier keys and maintenance authority, read through the indexer; one query per check).
  const revisionU = registryRevision(ledgerChannelRegistry(pdp, 'jubjub', addr.unshielded), 'channel-jubjub', addr.unshielded);
  const revisionS: RevisionSource = { contract: 'channel-shielded-jubjub', address: addr.shielded, deployment: () => access.deployment() };
  const treasuryU = unshieldedChainState(addr.unshielded, evs(addr.unshielded));
  const payeeU = unshieldedChainState(addr.unshielded, evs(addr.unshielded));
  const facU = unshieldedChainState(addr.unshielded, evs(addr.unshielded));
  const funderRing = new RecordKeyring(1), payeeRing = new RecordKeyring(2);
  const funderS = shieldedChainState(addr.shielded, evs(addr.shielded), access, funderRing.reader());
  const payeeS = shieldedChainState(addr.shielded, evs(addr.shielded), access, payeeRing.reader());
  await Promise.all([treasuryU, payeeU, facU, funderS, payeeS].map((s) => s.ready()));

  // ---- party ops ----
  const funderSecret = { u: KEYS.partySecret('funder', 'unshielded'), s: KEYS.partySecret('funder', 'shielded') };
  const payeeSecret = { u: KEYS.partySecret('payee', 'unshielded'), s: KEYS.partySecret('payee', 'shielded') };
  const uops = (w: ChainWallet, party: object, name: string) => networkChannelOps({ wallet: w, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: addr.unshielded, party, partyName: name, stateDir: st(name) });
  const sops = (w: ChainWallet, party: object, name: string) => networkShieldedOps({ wallet: w, contractsSrc: CONTRACTS, contractAddress: addr.shielded, party, partyName: name, stateDir: st(name) });
  const [treasuryOpsU, payeeOpsU, facOpsU, treasuryOpsS, payeeOpsS, facOpsS] = await Promise.all([
    uops(treasury, { funderSecret: funderSecret.u }, 'treasury-u'), uops(payee, { payeeSecret: payeeSecret.u }, 'payee-u'), uops(facWallet, {}, 'fac-u'),
    sops(treasury, { funderSecret: funderSecret.s }, 'treasury-s'), sops(payee, {}, 'payee-s'), sops(facWallet, {}, 'fac-s'),
  ]);

  // ---- treasury opens one channel per agent, out of band ----
  const scheme = jubjubScheme(RT.sampleJubjubSchnorrSk());
  // The shielded channel secret: the treasury registers the channel facts with its signer.
  const chSecretS = csS.channelSecret;
  JOURNAL.intent({ scope: 'unshielded', index: 0, lifecycle: 'm3', kind: 'unshielded', build: 'jubjub', contract: addr.unshielded, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_PAYEE_SEED',
    gateDir: 'payee-u', funderSecret: { role: 'funder', scope: 'unshielded' }, payeeSecret: { role: 'payee', scope: 'unshielded' } });
  const openU = record('unshielded', 'open', 'treasury', await retryDust(async () => treasuryOpsU.open({
    nonce: nonceU, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(payeeSecret.u), payeeAddress: payee.unshieldedAddress,
    funderRefund: treasury.unshieldedAddress, amount: DEPOSIT, disputeWindow: WINDOW,
  })) as TxOutcome) as TxOutcome & { channelId: bigint };
  JOURNAL.markOpened('unshielded', 0, openU.channelId);
  // pe: the payee's record key, its public key handed to the treasury.
  const fe = encKeypair(csS.funderRecordSk), pe = encKeypair(csS.payeeRecordSk);
  funderRing.add(fe.sk); payeeRing.add(pe.sk);
  JOURNAL.intent({ scope: 'shielded', index: 0, lifecycle: 'm3', kind: 'shielded', build: 'jubjub', contract: addr.shielded, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_PAYEE_SEED',
    gateDir: 'payee-s', funderSecret: { role: 'funder', scope: 'shielded' }, payeeSecret: { role: 'payee', scope: 'shielded' } });
  const openS = record('shielded', 'open', 'treasury', await retryDust(async () => treasuryOpsS.open({
    nonce: nonceS, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(payeeSecret.s), funderEnc: fe.pk, payeeEnc: pe.pk,
    coin: { nonce: canonicalNonce(), color: colorSBytes, value: DEPOSIT }, disputeWindow: WINDOW, channelSecret: chSecretS, payoutKey: PAYOUT, refundKey: refundS.key,
  })) as TxOutcome) as TxOutcome & { channelId: bigint };
  JOURNAL.markOpened('shielded', 0, openS.channelId);
  const id: Record<Custody, bigint> = { unshielded: openU.channelId, shielded: openS.channelId };
  await Promise.all([treasuryU.waitFor(id.unshielded, (v) => !!v, 300_000), payeeU.waitFor(id.unshielded, (v) => !!v, 300_000), facU.waitFor(id.unshielded, (v) => !!v, 300_000),
    funderS.waitFor(id.shielded, (v) => !!v, 300_000), payeeS.waitFor(id.shielded, (v) => !!v, 300_000)]);

  // ---- treasury: policy signer ----
  const signer = new PolicySigner({ scheme, policies: [], chain: { [addr.unshielded]: treasuryU, [addr.shielded]: funderS }, dataDir: path.join(OUT, 'signer') });
  signer.addPolicy({ agentId: 'agent-u', contractAddress: addr.unshielded, channelId: id.unshielded, payee: hex(payee.unshieldedAddress), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000, channelFacts: { payer: hex(funderAuthOf(funderSecret.u)), salt: nonceU } });
  signer.addPolicy({ agentId: 'agent-s', contractAddress: addr.shielded, channelId: id.shielded, payee: hex(PAYOUT.bytes), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000, channelFacts: { payer: hex(funderAuthOf(channelFunderSecret(funderSecret.s, chSecretS))), salt: nonceS } });
  const signerSrv = policySignerServer(signer);
  const signerUrl = await listen(signerSrv);

  // ---- shared facilitator (third party, own wallet) ----
  const sf = sharedFacilitator({
    network: NET, signer: hex(facWallet.unshieldedAddress), concurrency: 1, onEvent: log,
    unshielded: { contractAddress: addr.unshielded, state: facU, ops: facOpsU, revision: revisionU },
    shielded: { contractAddress: addr.shielded, pdp, access, ops: facOpsS, revision: revisionS },
  });
  await sf.verifyRevisions(); // startup: fail fast with ContractRevisionError on a contract of another revision
  const facUrl = await listen(sf.server);

  // ---- payee: gates + stock x402 resource server, one 402 with both custody modes ----
  const gate: Record<Custody, PayeeGate> = {
    unshielded: new PayeeGate({ build: 'jubjub', network: NET, contractAddress: addr.unshielded, asset: colorU, payTo: hex(payee.unshieldedAddress), payeeAuth: hex(payeeAuthOf(payeeSecret.u)), price: PRICE, withdrawDelay: WINDOW, dataDir: path.join(OUT, 'payee-u'), custody: 'unshielded' }, payeeU, ledgerChannelRegistry(pdp, 'jubjub', addr.unshielded)),
    shielded: new PayeeGate({ build: 'jubjub', network: NET, contractAddress: addr.shielded, asset: colorS, payTo: hex(PAYOUT.bytes), payeeAuth: hex(payeeAuthOf(payeeSecret.s)), price: PRICE, withdrawDelay: WINDOW, dataDir: path.join(OUT, 'payee-s'), custody: 'shielded' }, payeeS, shieldedRegistry(access, payeeS, PAYOUT)),
  };
  const serverScheme = new MidnightBatchServerScheme([gate.unshielded, gate.shielded]);
  await serverScheme.verifyRevisions(); // startup: the payee server's revision check, both custody modes
  await gate.unshielded.register(id.unshielded);
  await gate.shielded.register(id.shielded);
  const rs = new x402ResourceServer(new HTTPFacilitatorClient({ url: facUrl })).register(NET, serverScheme);
  const app = express();
  app.use(requestIdHeader()); // the 402's request id as PAYMENT-REQUEST-ID too
  // x402 v0.2: the shielded option declares the enforced-audit extension with the deployment's sealed auditor key.
  app.use(paymentMiddleware({ 'GET /v1/data': {
    accepts: [serverScheme.option(gate.unshielded), serverScheme.option(gate.shielded)], description: 'metered data API',
    extensions: enforcedAuditDeclaration([{ requirements: gate.shielded.requirements(), auditorKey: auditor.pk }]),
  } }, rs));
  app.get('/v1/data', (_q, r) => { r.json({ data: 'ok', t: Date.now() }); });
  const apiSrv = http.createServer(app);
  const apiUrl = await listen(apiSrv);
  const first = await fetch(`${apiUrl}/v1/data`);
  const pr = JSON.parse(Buffer.from(first.headers.get('payment-required') ?? '', 'base64').toString('utf8'));
  const options = pr.accepts as PaymentRequirements[];
  check(first.status === 402 && options.length === 2 && options.map((a) => (a.extra as any).custody).join() === 'unshielded,shielded',
    'the stock middleware answers 402 with one batch-settlement option per custody mode', pr);
  check(options.every((a) => (a.extra as any).withdrawDelay === Number(WINDOW) && Number(WINDOW) === 900 && /^mn_(addr|shield-cpk)_/.test(a.payTo) && (a.extra as any).voucherScheme === 'jubjub-schnorr'),
    'x402 v0.2 terms: withdrawDelay 900 s, payTo in Bech32m, voucherScheme jubjub-schnorr', options);
  check(pr.extensions?.['enforced-audit']?.info?.auditors?.length === 1, 'the shielded option declares enforced-audit with the deployment\'s auditor key', pr.extensions);
  const reqFor = (m: Custody) => options.find((a) => (a.extra as any).custody === m)!;
  const rid = (options[0].extra as any).requestId;
  check(/^[0-9a-f]{32}$/.test(rid) && options.every((a) => (a.extra as any).requestId === rid) && first.headers.get('payment-request-id') === rid,
    'the 402 carries a fresh request id in both options and in PAYMENT-REQUEST-ID (server-id binding)', { rid });

  // The payee delegates its shielded channel to the shared facilitator: claim-only grant (FR-23 default).
  const dr = await fetch(`${facUrl}/delegations`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ contractAddress: addr.shielded, channelId: id.shielded.toString(), recordKey: pe.sk.toString(), payoutKey: hex(PAYOUT.bytes), payoutEncKey: payee.encryptionPublicKey }) });
  const drBody: any = await dr.json().catch(() => ({}));
  check(dr.ok, 'payee delegated its shielded channel to the shared facilitator (claim-only grant)');
  check(/claim-only grant.*own exit watcher.*close grant/.test(String(drBody.warning)), 'SR-12: the claim-only delegation warns that the payee needs its own exit watcher or the close grant', drBody);

  // Channel managers: claims through the shared facilitator (stock HTTPFacilitatorClient), closes by the payee itself.
  const hfc = new HTTPFacilitatorClient({ url: facUrl, timeoutMs: 900_000 } as any);
  const port: Record<Custody, RemoteSettlement> = {
    unshielded: new RemoteSettlement(hfc, reqFor('unshielded'), new Facilitator(payeeU, new UnshieldedSettlement(payeeOpsU, payeeOpsU), new ProvingQueue(1), undefined, undefined, revisionU)),
    shielded: new RemoteSettlement(hfc, reqFor('shielded'), new Facilitator(payeeS, new ShieldedPayeeSettlement(payeeOpsS, payeeS, PAYOUT, () => payeeSecret.s), new ProvingQueue(1), undefined, undefined, revisionS)),
  };
  const managers = (['unshielded', 'shielded'] as const).map((m) => new ChannelManager({
    chain: m === 'unshielded' ? payeeU : payeeS, gate: gate[m], facilitator: port[m], settleThreshold: 1n << 120n, settleIntervalMs: 0, creditCapFraction: 0, idleCloseMs: 0, disputeWindow: () => WINDOW,
    onError: (e, cid, reason) => log({ event: 'settle-error', mode: m, channelId: cid, reason, error: String((e as any)?.message ?? e).slice(0, 400), cause: (e as any)?.causes }),
  }));
  const manager = { unshielded: managers[0], shielded: managers[1] };
  for (const mg of managers) await mg.verifyRevision(); // startup: each channel manager's contract

  // ---- agents: stock x402 client, custody chosen by config ----
  const agent = (m: Custody) => {
    const channels = { [addr[m]]: { channelId: id[m], build: 'jubjub' as const } };
    const client = new x402Client()
      .register(NET, new MidnightBatchClientScheme({
        agentId: m === 'unshielded' ? 'agent-u' : 'agent-s', signerUrl, channels,
        // The shielded agent requires enforced audit and checks the declared key against the deployment's sealed key.
        ...(m === 'shielded' ? { requireEnforcedAudit: true, sealedAuditorKey: async (a: string) => (a === addr.shielded ? (await access.ledger()).auditorKey : undefined) } : {}),
      }))
      .registerPolicy(preferCustody(m, channels));
    client.setSpendControls({ allowedAssets: [{ network: NET, asset: m === 'unshielded' ? colorU : colorS, maxAmountPerPayment: PRICE.toString() }] });
    // Server-id mode: the stock paid fetch alone; the scheme cannot see the request and binds the 402's request id.
    return SERVER_ID ? wrapFetchWithPayment(fetch, client) : withRequestBinding(wrapFetchWithPayment(fetch, client));
  };

  const results: Record<string, any> = {};
  for (const m of ['unshielded', 'shielded'] as const) {
    const pay = agent(m), cid = id[m], payeeState = m === 'unshielded' ? payeeU : payeeS;
    const rtts: number[] = [];
    const payeeBefore = await balance(payee, m), treasuryBefore = await balance(treasury, m);
    const calls = async (n: number, tag: string) => {
      for (let i = 0; i < n; i++) {
        const t = performance.now();
        const r = await pay(`${apiUrl}/v1/data?${tag}=${i}`);
        if (r.status !== 200) throw new Error(`${m} call ${tag}/${i}: HTTP ${r.status} ${r.headers.get('payment-required')?.slice(0, 200) ?? ''}`);
        await r.text();
        rtts.push(performance.now() - t);
      }
    };
    const t0 = performance.now();
    await calls(CALLS / 2, 'p1');
    const s1 = await manager[m].settle(cid, 'settle-1');
    if (s1) record(m, 'claim (shared facilitator)', 'facilitator', s1);
    await calls(CALLS / 2, 'p2');
    const callS = (performance.now() - t0) / 1000;
    const s2 = await manager[m].settle(cid, 'settle-2');
    if (s2) record(m, 'claim (shared facilitator)', 'facilitator', s2);
    const total = BigInt(CALLS) * PRICE;
    await payeeState.waitFor(cid, (v) => v?.claimed === total, 300_000);
    check(!!s1 && !!s2, `${m}: ${CALLS} paid calls through the stock x402 client, settled in 2 claims by the shared facilitator`);
    if (SERVER_ID) {
      const recs = gate[m].exportReceipts().filter((r) => r.channelId === cid);
      check(recs.length === CALLS && recs.every((r) => r.serverId && r.requestHash === requestHashServerId(r.serverId)) && new Set(recs.map((r) => r.serverId!.requestId)).size === CALLS,
        `${m}: every receipt binds its own server-issued request id (${CALLS} ids, each paid once), and its requestHash recomputes from it`);
    }
    check((await waitBalance(payee, m, payeeBefore + total)) >= payeeBefore + total, `${m}: the payee wallet received ${total} (claims built and paid for by the shared facilitator's wallet)`);
    const c = await manager[m].close(cid, 'close');
    if (c) record(m, 'closeByPayee (payee)', 'payee', c);
    const refund = DEPOSIT - total;
    let refundOut: TxOutcome | undefined;
    if (m === 'unshielded') {
      // Option A: the close paid only the payee; the funder (treasury) submits its own refund, finalizeExit from
      // RefundPending, in its own transaction. The payee side does not pay for it.
      await payeeU.waitFor(cid, (v) => v?.status === 'RefundPending', 300_000);
      record(m, 'finalizeExit (treasury refund)', 'treasury', await retryDust(() => treasuryOpsU.finalizeExit(cid)));
      await payeeU.waitFor(cid, (v) => v?.status === 'Closed', 300_000);
    } else {
      await funderS.waitFor(cid, (v) => v?.status === 'RefundPending', 300_000);
      const out = await retryDust(() => treasuryOpsS.finalizeExit(cid, funderS.opening(cid)!, refundS.key, refundS.encPk));
      record(m, 'finalizeExit (treasury refund)', 'treasury', out);
      refundOut = out;
      await funderS.waitFor(cid, (v) => v?.status === 'Closed', 300_000);
    }
    if (m === 'unshielded') check((await waitBalance(treasury, m, treasuryBefore + refund)) >= treasuryBefore + refund, `${m}: the treasury got the remainder back (${refund})`);
    else {
      const got = shieldedReceivedBy(refundOut?.tx, refundS.secretKeys, colorS);
      check(got === refund, `${m}: the treasury got the remainder back (${refund}) at the channel's fresh refund key (decrypted from the landed transaction)`, { got });
    }
    // Calls per second over the time spent in paid calls (the on-chain settle in between excluded).
    results[m] = { calls: CALLS, callsPerS: +(CALLS / (rtts.reduce((x, y) => x + y, 0) / 1000)).toFixed(1), wallS: +callS.toFixed(1), rttP50: pct(rtts, 0.5), rttP95: pct(rtts, 0.95) };
    log({ event: 'mode-done', mode: m, ...results[m] });
  }
  for (const mg of managers) mg.stop();

  // ---- a channel opened with its own payee secret, paid through the stock client ----
  // The payee may give a channel its own payee secret, so its channels cannot be linked by one payeeAuth. The 402's
  // receiverAuthorizer is then not this channel's: the client takes it from the signer's channel facts. Kept out of the
  // per-mode transaction counts above.
  const pIndex = JOURNAL.allocate('own-secret'), nonceP = KEYS.nonce('own-secret', pIndex);
  const ownSecret = KEYS.channel(nonceP).payeeSecret, ownAuth = payeeAuthOf(ownSecret);
  JOURNAL.intent({ scope: 'own-secret', index: pIndex, lifecycle: 'm3', kind: 'unshielded', build: 'jubjub', contract: addr.unshielded, funderSeedEnv: 'MN_SEED', payeeSeedEnv: 'MN_PAYEE_SEED',
    gateDir: 'payee-u', funderSecret: { role: 'funder', scope: 'unshielded' }, payeeSecret: 'channel' });
  const openP = await retryDust(async () => treasuryOpsU.open({
    nonce: nonceP, voucherKey: await scheme.voucherKey(), payeeAuth: ownAuth, payeeAddress: payee.unshieldedAddress,
    funderRefund: treasury.unshieldedAddress, amount: 10n * PRICE, disputeWindow: WINDOW,
  }));
  const pid = openP.channelId;
  JOURNAL.markOpened('own-secret', pIndex, pid);
  log({ event: 'tx', mode: 'unshielded', label: 'open (own payee secret)', party: 'treasury', txId: openP.txId, proveMs: openP.proveMs, totalMs: openP.totalMs });
  await payeeU.waitFor(pid, (v) => !!v, 300_000);
  await gate.unshielded.register(pid, { payeeAuth: hex(ownAuth) });
  const ownFacts = { payer: hex(funderAuthOf(funderSecret.u)), salt: nonceP };
  signer.addPolicy({ agentId: 'agent-p', contractAddress: addr.unshielded, channelId: pid, payee: hex(payee.unshieldedAddress), perCallMax: PRICE, periodBudget: 10n ** 15n, periodMs: 3_600_000, channelFacts: ownFacts });
  const ownChannels = { [addr.unshielded]: { channelId: pid, build: 'jubjub' as const } };
  const ownClient = new x402Client().register(NET, new MidnightBatchClientScheme({ agentId: 'agent-p', signerUrl, channels: ownChannels })).registerPolicy(preferCustody('unshielded', ownChannels));
  ownClient.setSpendControls({ allowedAssets: [{ network: NET, asset: colorU, maxAmountPerPayment: PRICE.toString() }] });
  const payOwn = withRequestBinding(wrapFetchWithPayment(fetch, ownClient));
  // Negative control: without the channel's own payeeAuth the client copies the 402's and the payee refuses the config.
  const neg = await payOwn(`${apiUrl}/v1/data?own=without-fact`);
  const negErr = JSON.parse(Buffer.from(neg.headers.get('payment-required') ?? 'e30=', 'base64').toString('utf8')).error;
  check(neg.status === 402 && negErr === x402Error('receiver_authorizer_mismatch'), 'own payee secret, negative control: without the signer\'s receiverAuthorizer the stock client is refused (receiver_authorizer_mismatch)', { status: neg.status, error: negErr });
  // With it, the stock client pays. The voucher refused above was signed, so it is resent first (paid, not served).
  signer.setChannelFacts(addr.unshielded, pid, { ...ownFacts, receiverAuthorizer: hex(ownAuth) });
  const resentBefore = gate.unshielded.resentLinks;
  const ownStatus: number[] = [];
  for (let i = 0; i < 3; i++) { const r = await payOwn(`${apiUrl}/v1/data?own=${i}`); ownStatus.push(r.status); await r.text(); }
  const ownLast = gate.unshielded.latestVoucher(pid);
  check(ownStatus.every((x) => x === 200) && ownLast?.cumulative === 4n * PRICE && gate.unshielded.resentLinks - resentBefore === 1,
    'own payee secret: 3 paid calls through the stock client on a channel with its own payee secret; the refused voucher resent (paid, not served)', { ownStatus, cumulative: ownLast?.cumulative, resent: gate.unshielded.resentLinks - resentBefore });
  // The payee closes it with that channel's own secret: 4 charges collected, the rest refunded.
  const ownOps = await uops(payee, { payeeSecret: ownSecret }, 'payee-own');
  const closeP = await retryDust(() => ownOps.closeByPayee(ownLast!));
  log({ event: 'tx', mode: 'unshielded', label: 'closeByPayee (own payee secret)', party: 'payee', txId: closeP.txId, proveMs: closeP.proveMs, totalMs: closeP.totalMs });
  // The close pays the payee only; the funder (treasury) submits its own refund, finalizeExit, in its own transaction (option A).
  await payeeU.waitFor(pid, (v) => v?.status === 'RefundPending', 300_000);
  const finP = await retryDust(() => treasuryOpsU.finalizeExit(pid));
  log({ event: 'tx', mode: 'unshielded', label: 'finalizeExit (own payee secret channel, treasury refund)', party: 'treasury', txId: finP.txId, proveMs: finP.proveMs, totalMs: finP.totalMs });
  const closedP = await payeeU.waitFor(pid, (v) => v?.status === 'Closed', 300_000);
  check(closedP?.claimed === 4n * PRICE, 'own payee secret: the payee closed the channel with its own secret and collected all 4 charges', { claimed: closedP?.claimed });

  // ---- baseline: the same payment as one direct wallet-to-wallet transfer per mode ----
  const direct: Record<Custody, string> = {
    unshielded: await retryDust(() => treasury.transfer('unshielded', colorU, PRICE, { unshieldedAddress: payee.unshieldedAddress })),
    shielded: await retryDust(() => treasury.transfer('shielded', colorS, PRICE, { coinPublicKey: payee.coinPublicKey, encryptionPublicKey: payee.encryptionPublicKey })),
  };
  log({ event: 'direct-transfers', ...direct });

  // ---- what each party paid: fees from the indexer (authoritative), per tx ----
  await sleep(20_000);
  const refs: TxRef[] = txs.map((t, i) => ({ label: `${t.mode}:${i}:${t.label}`, txId: t.txId, scope: t.mode === 'shielded' ? 'channel' : 'control' }));
  const directRefs: TxRef[] = (['unshielded', 'shielded'] as const).map((m) => ({ label: `direct:${m}`, txId: direct[m], scope: 'direct' }));
  const dumps = await collectDumps(treasury.config.indexerHttp, refs, [{ address: addr.shielded, scope: 'channel' }, { address: addr.unshielded, scope: 'control' }]);
  const directDumps = await collectDumps(treasury.config.indexerHttp, directRefs, []);
  writeFileSync(path.join(OUT, 'indexer-dump.json'), JSON.stringify(dumps, big, 2));
  const feeOf = (i: number) => Number(BigInt(dumps[refs[i].label]?.fee ?? 0)) / 1e15;
  const comparison: Record<string, any> = {};
  for (const m of ['unshielded', 'shielded'] as const) {
    const mine = txs.map((t, i) => ({ ...t, feeDust: feeOf(i) })).filter((t) => t.mode === m);
    const byParty: Record<string, number> = {};
    for (const t of mine) byParty[t.party] = +((byParty[t.party] ?? 0) + t.feeDust).toFixed(6);
    comparison[m] = {
      payments: CALLS, onChainTxs: mine.length, dust: +mine.reduce((a, t) => a + t.feeDust, 0).toFixed(6), dustByParty: byParty,
      txs: mine.map((t) => ({ label: t.label, party: t.party, feeDust: +t.feeDust.toFixed(6), proveMs: t.proveMs, totalMs: t.totalMs })),
      directTransfer: (() => {
        const fee = Number(BigInt(directDumps[`direct:${m}`]?.fee ?? 0)) / 1e15;
        return { txId: direct[m], feeDust: +fee.toFixed(6), dustFor1000: +(fee * CALLS).toFixed(3), found: !directDumps[`direct:${m}`]?.missing };
      })(),
      ...results[m],
    };
  }
  for (const m of ['unshielded', 'shielded'] as const) check(comparison[m].directTransfer.found && comparison[m].directTransfer.feeDust > 0, `baseline, ${m}: one direct transfer measured (${comparison[m].directTransfer.feeDust} DUST; x${CALLS} = ${comparison[m].directTransfer.dustFor1000})`);
  // Contract revision v0.4.0 (option A): the close pays only the payee; the funder's finalizeExit is a fifth transaction, as in shielded mode.
  check(comparison.unshielded.onChainTxs === 5, `unshielded: ${comparison.unshielded.onChainTxs} on-chain txs for ${CALLS} payments (open, 2 claims, closeByPayee, the funder's finalizeExit)`);
  check(comparison.shielded.onChainTxs === 5, `shielded: ${comparison.shielded.onChainTxs} on-chain txs for ${CALLS} payments (open, 2 claims, closeByPayee, treasury withdrawal)`);
  check(txs.filter((t) => t.party === 'facilitator').length === 4 && facWallet.feeLog.filter((f) => f.outcome === 'submitted').length >= 4,
    'every claim was paid for from the shared facilitator\'s own wallet (4 claims across both modes)');

  // ---- public observer vs auditor ----
  const observer: Record<Custody, ObserverView> = {
    unshielded: await publicObserverView(treasury.config.indexerHttp, addr.unshielded, 'unshielded'),
    shielded: await publicObserverView(treasury.config.indexerHttp, addr.shielded, 'shielded'),
  };
  const amounts = { deposit: DEPOSIT, half: (BigInt(CALLS) / 2n) * PRICE, total: BigInt(CALLS) * PRICE, refund: DEPOSIT - BigInt(CALLS) * PRICE };
  const needles = needlesFor(amounts, { 'payee payout key': PAYOUT.bytes, 'treasury refund key': refundS.key.bytes, 'payee unshielded address': payee.unshieldedAddress, 'treasury unshielded address': treasury.unshieldedAddress });
  const hits = scan(dumps, needles);
  const sHits = hits.filter((h) => h.scope === 'channel'), uHits = hits.filter((h) => h.scope === 'control');
  writeFileSync(path.join(OUT, 'leak-scan.json'), JSON.stringify({ needles, hits }, big, 2));
  check(sHits.length === 0, `public observer, shielded: no amount, payout key or refund key in any tx, state or event (${needles.length} needles)`, sHits);
  check(uHits.length > 0, `public observer, unshielded: the same scan finds the amounts and the payee (${uHits.length} hits; positive control)`);

  const t0 = performance.now();
  const uState = unshieldedChainState(addr.unshielded, evs(addr.unshielded));
  await uState.ready();
  const signerExport = signer.exportLog() as ExportRecord[];
  const audit: Record<Custody, AuditReport> = {
    unshielded: await auditUnshielded({ contractAddress: addr.unshielded, build: 'jubjub', history: uState.history(), registry: ledgerChannelRegistry(pdp, 'jubjub', addr.unshielded), exports: { signer: signerExport, payee: gate.unshielded.exportReceipts() as ExportRecord[] } }),
    shielded: await auditShielded({ contractAddress: addr.shielded, log: await shieldedAuditLog(evs(addr.shielded), access, auditor.sk), exports: { signer: signerExport, payee: gate.shielded.exportReceipts() as ExportRecord[] } }),
  };
  const auditS = +((performance.now() - t0) / 1000).toFixed(2);
  uState.stop();
  for (const m of ['unshielded', 'shielded'] as const) {
    const rep = audit[m];
    // Unshielded also holds the channel opened with its own payee secret.
    const want0 = m === 'unshielded' ? 2 : 1, main = rep.channels.find((c) => c.channelId === id[m]);
    check(rep.channels.length === want0 && !!main && rep.discrepancies.length === 0, `auditor, ${m}: ${want0 === 1 ? 'channel' : `${want0} channels`} reconstructed, zero discrepancies`, rep.discrepancies);
    const want = m === 'unshielded'
      ? [['ChannelOpened', DEPOSIT], ['Claimed', amounts.half], ['Claimed', amounts.half], ['RefundPending', amounts.refund], ['ChannelClosed(exit)', amounts.refund]] // public events (RefundPending is ChannelClosed, close kind 3)
      : [['open', DEPOSIT], ['claim', amounts.half], ['claim', amounts.half], ['closedByPayee', 0n], ['closedByExit', amounts.refund]];
    const got = main?.timeline.map((t) => [t.action, t.amount]) ?? [];
    check(JSON.stringify(got, big) === JSON.stringify(want, big), `auditor, ${m}: the timeline matches what happened`, { got, want });
    const ex = main?.exports ?? {};
    check(ex.payee?.verifiedUpToAnchor === CALLS && ex.signer?.verifiedUpToAnchor === CALLS, `auditor, ${m}: all ${CALLS} payments in the signer and payee exports verify against the on-chain receiptHead anchors`, ex);
  }
  const ownEx: any = audit.unshielded.channels.find((c) => c.channelId === pid)?.exports?.payee ?? {};
  check(ownEx.records === 4 && ownEx.verifiedUpToAnchor === 4 && ownEx.paidNotServed === 1, 'auditor, own payee secret: the channel\'s 4 payee records (1 paid, not served) verify against its on-chain anchor', ownEx);
  check(trapLog.filter((t) => t.where === 'outside').length === 0, 'no WASM trap outside the mt_index candidate search');

  // ---- report ----
  const report = {
    network: NETWORK, run: RUN, x402: { scheme: 'batch-settlement', network: NET, sdk: '@x402/core, @x402/express, @x402/fetch 2.28.0 (stock)', options },
    contracts: addr, channels: id, price: PRICE, deposit: DEPOSIT,
    comparison, observer, auditor: { unshielded: auditorRows(audit.unshielded), shielded: auditorRows(audit.shielded), reports: audit, reconstructionS: auditS },
    leakScan: { needles: needles.length, shieldedHits: sHits.length, unshieldedHits: uHits.length },
    signMs: { p50: pct(signer.signMs, 0.5), p95: pct(signer.signMs, 0.95) },
    verifyMs: { unshielded: { p95: pct(gate.unshielded.verifyMs, 0.95) }, shielded: { p95: pct(gate.shielded.verifyMs, 0.95) } },
    wasmTraps: { candidateSearch: trapLog.filter((t) => t.where === 'mt-index-candidate').length, outside: trapLog.filter((t) => t.where === 'outside').length, lookupMisses: coinLookupMisses.length },
    checks, failures,
  };
  writeFileSync(path.join(OUT, 'report.json'), JSON.stringify(report, big, 2));
  writeFileSync(path.join(OUT, 'index.html'), renderReport(JSON.parse(JSON.stringify(report, big))));

  log({ event: 'summary', failures, ok: failures.length === 0, txSubmitted: txSubmitted(), txLimit: TX_LIMIT, comparison: Object.fromEntries(Object.entries(comparison).map(([k, v]) => [k, { onChainTxs: v.onChainTxs, dust: v.dust, dustByParty: v.dustByParty, rttP95: v.rttP95 }])), out: OUT });
  sf.stop();
  for (const s of [signerSrv, apiSrv, sf.server]) s.close();
  for (const s of [treasuryU, payeeU, facU, funderS, payeeS]) s.stop();
  await Promise.all(Object.values(wallets).map((w) => w.stop()));
  process.exitCode = failures.length ? 1 : 0;
}

main()
  .then(() => setTimeout(() => process.exit(process.exitCode ?? 0), 2000).unref())
  .catch((e) => { log({ event: 'failed', error: String((e as any)?.stack ?? e).slice(0, 1500), failures }); process.exit(1); });
