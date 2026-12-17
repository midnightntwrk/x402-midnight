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
 * devnet-items.ts -- the 2026-12-16 local devnet items for contract revision v0.4.0 (option A), unshielded:
 *
 *   sr04c <build> <contractsSrc>   SR-04c on-chain: topUp to deposited - claimed = 2^64 and startExit in ONE
 *                                  transaction while the payee holds an unclaimed voucher; then the payee's close and the
 *                                  funder's finalizeExit. With a pre-option-A contractsSrc it shows the payee stranded.
 *   widths <build>                 deposited - claimed = 2^64 - 1 and 2^64 at the close, and one payout above 2^64.
 *   bundle                         closeByPayee + finalizeExit in one transaction; then the same with finalizeExit built
 *                                  against a stale state, so only it fails on chain.
 *   race                           two finalizeExit transactions for one RefundPending channel, from two wallets.
 *   revision <preA src> <0.36.1 shielded managed dir>
 *                                  (a) the payee gate, facilitator and funder refuse a pre-option-A (0.36.1-key) unshielded
 *                                  deployment and a shielded deployment with 0.36.1 keys; (b) a live channel's closeByPayee
 *                                  key replaced through the maintenance authority, and what lands before the next check.
 *   cma-empty                      a hand-built deployment with an empty maintenance committee at threshold 1.
 *
 * Local devnet only (refuses any other network). Writes events to bench/out/items-<item>-<run>/events.jsonl and prints
 * them; private stores stay under bench/out (git-ignored). No seed or secret is logged.
 */
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as RT from '@midnight-ntwrk/compact-runtime';
import {
  submitCallTx, withContractScopedTransaction, submitInsertVerifierKeyTx, submitRemoveVerifierKeyTx, submitReplaceAuthorityTx,
} from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import {
  contractProviders, openWallet, setTxLimit, stopOnFailure, txSubmitted, StopAndReport, deriveAddresses, networkChannelOps, ledgerChannelRegistry, registryRevision, readDeployment, onSubmitted,
  unshieldedOutputsOf, asLedgerTx, unshieldedChainState, indexerEventSource, shieldedChainState, indexerShieldedAccess, shieldedRegistry,
  type ChainWallet, type ChannelOps, type TxOutcome,
  deployContractWith,
} from '@mn-x402/chain';
import { jubjubScheme, p256Scheme, payeeAuthOf, MANAGED_DIR, type BuildName, type VoucherScheme } from '../../contracts/src/channel.js';
import { LocalP256Kms } from '../../contracts/src/signers.js';
import { witnesses } from '../../contracts/src/witnesses.js';
import { ContractRevisionError } from '../../contracts/src/verifier-keys.js';
import { PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, unshieldedFunderBackend } from '@mn-x402/services';
import { NETWORK_IDS } from '@mn-x402/sdk';
import { benchWallet, BENCH_SEEDS, dustOf } from './devnet-wallets.js';
import { itemPolicy, redact } from './items-policy.js';

const [ITEM, ...ARGS] = process.argv.slice(2);
// Where each item may run, and under which rules (items-policy.ts). Preprod: sealed env only, a transaction cap per
// item, stop on the first unexpected failure, and the project_id filter on every byte written to stdout and stderr.
const POLICY = itemPolicy(ITEM ?? '', ARGS, process.env);
if (!POLICY.allowed) { console.error(POLICY.reason); process.exit(2); }
const NETWORK = POLICY.network;
const PREPROD = NETWORK === 'preprod';
if (PREPROD) {
  for (const stream of [process.stdout, process.stderr]) {
    const write = stream.write.bind(stream) as (chunk: any, ...rest: any[]) => boolean;
    (stream as any).write = (chunk: any, ...rest: any[]) => write(typeof chunk === 'string' ? redact(chunk) : Buffer.isBuffer(chunk) ? redact(chunk.toString('utf8')) : chunk, ...rest);
  }
}
setTxLimit(POLICY.txCap);
const STOP = stopOnFailure(NETWORK);
const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../..');
const CONTRACTS = path.join(ROOT, 'contracts/src');
const RUN = new Date().toISOString().replace(/[:.]/g, '-');
const OUT = path.join(ROOT, 'bench/out', `items-${ITEM}-${NETWORK}-${RUN}`);
mkdirSync(OUT, { recursive: true });
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => {
  const line = redact(JSON.stringify({ t: new Date().toISOString(), network: NETWORK, item: ITEM, ...rec }, big));
  appendFileSync(path.join(OUT, 'events.jsonl'), line + '\n');
  console.log(line.length > 900 ? line.slice(0, 900) + '…' : line);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const errMsg = (e: unknown) => String((e as any)?.message ?? e).replace(/\s+/g, ' ').slice(0, 700);
/** The sanitized causes (TxFailedError) and the `cause` chain's messages, where the wallet puts the node's error code. */
const errCauses = (e: unknown) => {
  const out: string[] = ((e as any)?.causes ?? []).map((c: any) => `${c.class}: ${String(c.message).slice(0, 300)}`);
  for (let c = (e as any)?.cause, i = 0; c && i < 8; c = c.cause, i++) out.push(`${c?.name ?? 'Error'}: ${String(c?.message ?? c).slice(0, 300)}`);
  return out;
};
const P64 = 1n << 64n;
const U64MAX = P64 - 1n;
const WINDOW = PREPROD ? 900n : 60n; // seconds: the conformant 900 on Preprod; small on the local devnet (drills)
const HEAD = 4242n;

let wallet: ChainWallet;
let pdp: any;
let color = '';
let summary: Record<string, unknown> = {};

/** Captures the id of the transaction a call submits (reported just before it goes to the node), even if it then fails. */
async function tracked<T>(label: string, f: () => Promise<T>, o: { expectFailure?: boolean } = {}): Promise<{ ok: true; value: T; txIds: string[] } | { ok: false; error: string; causes: string[]; txIds: string[] }> {
  const txIds: string[] = [];
  try {
    const value = await onSubmitted((id) => txIds.push(id), f);
    return { ok: true, value, txIds };
  } catch (e) {
    log({ event: 'call-failed', label, expected: !!o.expectFailure, error: errMsg(e), causes: errCauses(e), txIds });
    // Preprod: the first unexpected failure stops the run (as the other harnesses do).
    if (STOP && !o.expectFailure) throw new StopAndReport(`${label}: ${errMsg(e)}`);
    return { ok: false, error: errMsg(e), causes: errCauses(e), txIds };
  }
}

async function setupToken(mints: number) {
  // Local: its own devnet-only bench wallet (funded from genesis), so the items never compete with the lifecycle runs
  // for DUST. Preprod: the treasury wallet from the sealed env (MN_SEED).
  if (PREPROD) { wallet = await openWallet('preprod'); await wallet.ready(900_000); }
  else wallet = await benchWallet(BENCH_SEEDS.treasury, 4, (e) => log({ event: 'bench-wallet', ...e }));
  pdp = indexerPublicDataProvider(wallet.config.indexerHttp, wallet.config.indexerWs);
  if (mints === 0) { color = randomBytes(32).toString('hex'); log({ event: 'token', note: 'no token: a random color (the item moves no tokens)' }); return; }
  const token = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, 'managed/test-token'), name: 'items-token', stateDir: path.join(OUT, '.state-token') });
  const td: any = await deployContractWith(token.providers, { compiledContract: token.compiledContract, signingKey: sampleSigningKey(), initialPrivateState: undefined } as any);
  const tokenAddress = td.deployTxData.public.contractAddress;
  const txs: string[] = [];
  for (let i = 0; i < mints; i++) {
    const m: any = await submitCallTx(token.providers, { compiledContract: token.compiledContract, contractAddress: tokenAddress, circuitId: 'mintTo', args: [U64MAX, { bytes: wallet.unshieldedAddress }] } as any);
    color = hex(m.private.result);
    txs.push(String(m.public.txId));
  }
  const want = U64MAX * BigInt(mints);
  for (let i = 0; i < 90 && ((await wallet.unshieldedBalances())[color] ?? 0n) < want; i++) await sleep(3_000);
  const bal = (await wallet.unshieldedBalances())[color] ?? 0n;
  log({ event: 'token', tokenAddress, deployTx: td.deployTxData.public.txId, color, mints, perMint: U64MAX, mintTxs: txs, balance: bal, above2pow64: bal >= P64 });
  summary.token = { tokenAddress, mints, balance: bal.toString(), mintTxs: txs };
}

interface Stack {
  build: BuildName; src: string; address: string; deployTx: string; deployer: any;
  scheme: VoucherScheme; voucherKey: unknown; funder: ChannelOps; payee: ChannelOps; anyone: ChannelOps;
  payeeSecret: Uint8Array; funderSecret: Uint8Array; payeeAddr: Uint8Array; refundAddr: Uint8Array;
  registry: ReturnType<typeof ledgerChannelRegistry>;
}

async function deployStack(build: BuildName, src = CONTRACTS, tag: string = build, authority?: 'one-key' | 'frozen'): Promise<Stack> {
  const deployer = await contractProviders({ wallet, managedDir: path.join(src, MANAGED_DIR[build]), name: `items-${tag}-deployer`, witnesses, stateDir: path.join(OUT, `.state-${tag}-deployer`) });
  const d: any = await deployContractWith(deployer.providers, { compiledContract: deployer.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] } as any, authority);
  const address = d.deployTxData.public.contractAddress;
  const funderSecret = randomBytes(32), payeeSecret = randomBytes(32);
  const ops = (party: object, name: string) => networkChannelOps({ wallet, build, contractsSrc: src, contractAddress: address, party, partyName: `${tag}-${name}`, stateDir: path.join(OUT, `.state-${tag}-${name}`) });
  const [funder, payee, anyone] = await Promise.all([ops({ funderSecret }, 'funder'), ops({ payeeSecret }, 'payee'), ops({}, 'anyone')]);
  const scheme = build === 'jubjub' ? jubjubScheme(RT.sampleJubjubSchnorrSk()) : p256Scheme(new LocalP256Kms());
  const s: Stack = {
    build, src, address, deployTx: String(d.deployTxData.public.txId), deployer, scheme, voucherKey: await scheme.voucherKey(),
    funder, payee, anyone, payeeSecret, funderSecret,
    payeeAddr: deriveAddresses(randomBytes(32).toString('hex'), wallet.config.networkId).unshieldedAddress,
    refundAddr: deriveAddresses(randomBytes(32).toString('hex'), wallet.config.networkId).unshieldedAddress,
    registry: ledgerChannelRegistry(pdp, build, address),
  };
  const dep = await readDeployment(pdp, address);
  log({ event: 'deployed', build, tag, src: path.relative(ROOT, src) || src, address, txId: s.deployTx, authority: dep?.authority });
  return s;
}

async function openChannel(s: Stack, amount: bigint) {
  const r = await s.funder.open({ nonce: BigInt('0x' + randomBytes(16).toString('hex')), voucherKey: s.voucherKey, payeeAuth: payeeAuthOf(s.payeeSecret), payeeAddress: s.payeeAddr, funderRefund: s.refundAddr, amount, disputeWindow: WINDOW });
  log({ event: 'open', build: s.build, address: s.address, channelId: r.channelId, amount, txId: r.txId });
  await ledger(s, r.channelId, (c) => c.status === 'Open');
  await sleep(12_000); // let the indexer's contract state settle past the open before building on it
  return r.channelId;
}

const voucher = async (s: Stack, id: bigint, cumulative: bigint) => ({ channelId: id, cumulative, receiptHead: HEAD, sig: await s.scheme.sign(s.address, id, cumulative, HEAD) });

/** The ledger's view of a channel, waited for until `ok` holds (the indexer trails the node by a block or two). */
async function ledger(s: Stack, id: bigint, ok: (c: any) => boolean = () => true, timeoutMs = 60_000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const c = await s.registry.ledgerSnapshot(id);
    if ((c && ok(c)) || Date.now() > end) return c;
    await sleep(2_000);
  }
}
const view = (c: any) => c && { status: c.status, deposited: c.deposited, claimed: c.claimed, exitDeadline: c.exitDeadline };

/** Paid to an address in a transaction's unshielded outputs, for this token. */
const paidIn = (outputs: TxOutcome['outputs'] | undefined, to: Uint8Array) => (outputs ?? []).filter((o) => o.owner.toLowerCase() === hex(to) && o.color === color).reduce((a, o) => a + o.value, 0n);

/** A payee-party scope: several calls of possibly different circuits in one transaction. */
async function scope(s: Stack, party: object, name: string) {
  const cp = await contractProviders({ wallet, managedDir: path.join(s.src, MANAGED_DIR[s.build]), name: `items-${s.build}-scope-${name}`, witnesses, stateDir: path.join(OUT, `.state-${s.build}-scope-${name}`) });
  await cp.providers.privateStateProvider.forContract(s.address).set(name, party);
  const call = (ctx: any) => (circuitId: string, args: unknown[]) => submitCallTx(cp.providers, { compiledContract: cp.compiledContract, contractAddress: s.address, circuitId, args, privateStateId: name } as any, ctx);
  return {
    cp,
    run: async (body: (call: (c: string, a: unknown[]) => Promise<any>, ctx: any) => Promise<void>, scopeName: string) => {
      const r: any = await withContractScopedTransaction(cp.providers, async (ctx: any) => { await body(call(ctx), ctx); }, { scopeName });
      return { txId: String(r.public.txId), status: String(r.public.status), outputs: unshieldedOutputsOf(asLedgerTx(r.public.tx)) };
    },
  };
}
const vArgs = (v: { channelId: bigint; cumulative: bigint; receiptHead: bigint; sig: unknown }) => [v.channelId, v.cumulative, v.receiptHead, v.sig];

/** Block time (seconds) from the node's latest block, for deadlines. */
async function chainNow(): Promise<bigint> {
  const r = await fetch(wallet.config.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: '{ block { height timestamp } }' }) });
  const j: any = await r.json();
  return BigInt(Math.floor(Number(j.data.block.timestamp) / 1000));
}

/** The indexer's record of a transaction (by id): whether it was included, its result and fees. */
async function indexedTx(txId: string) {
  const q = `{ transactions(offset: { identifier: "${txId}" }) { hash block { height } ... on RegularTransaction { transactionResult { status } fees { paidFees estimatedFees } } } }`;
  const r = await fetch(wallet.config.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: q }) });
  const j: any = await r.json();
  return j.errors ? { error: JSON.stringify(j.errors).slice(0, 300) } : j.data.transactions;
}

// ---------------------------------------------------------------------------------------------------------------------

interface AttackAttempt { attempt: number; startedAt: string; builtOnHeight: number | null; builtOnBlock: string | null; finishedAt: string; ok: boolean; txIds: string[]; nodeResponse: string[]; code: number | null }

/** The indexer's height for a block hash (the state a scope was built on). */
async function heightOf(blockHash: string | undefined): Promise<number | null> {
  if (!blockHash) return null;
  const r = await fetch(wallet.config.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: `{ block(offset: { hash: "${blockHash}" }) { height } }` }) });
  const j: any = await r.json().catch(() => ({}));
  return j?.data?.block?.height ?? null;
}

/** One attack attempt in a fresh scope (fresh state), with the transaction it sent captured for a diagnostic. */
async function attackOnce(s: Stack, id: bigint, deadline: bigint, attempt: number, attempts: AttackAttempt[], o: { abortAtSubmit?: boolean } = {}) {
  const sc = await scope(s, { funderSecret: s.funderSecret }, `funder-attack-${attempt}`);
  let tx: any, blockHash: string | undefined;
  const mp = sc.cp.providers.midnightProvider;
  sc.cp.providers.midnightProvider = new Proxy(mp, { get(t, k, r) {
    if (k !== 'submitTx') return Reflect.get(t, k, r);
    return async (finalized: any) => { tx = finalized; if (o.abortAtSubmit) throw new Error('abort: captured without submitting (diagnostic self-test)'); return t.submitTx(finalized); };
  } });
  const startedAt = new Date().toISOString();
  const r = await tracked(`attack attempt ${attempt}`, () => sc.run(async (call, ctx) => {
    await call('topUp', [id, P64 - 1_000n]);
    blockHash = ctx.cachedStates?.blockHash;
    await call('startExit', [id, deadline]);
  }, `sr04c-attack-${attempt}`), { expectFailure: true });
  const nodeResponse = r.ok ? ['SucceedEntirely'] : [r.error, ...r.causes];
  const code = r.ok ? null : nodeErrorCodeOf(nodeResponse.join(' '));
  const a: AttackAttempt = { attempt, startedAt, builtOnBlock: blockHash ?? null, builtOnHeight: await heightOf(blockHash), finishedAt: new Date().toISOString(), ok: r.ok, txIds: r.txIds, nodeResponse, code };
  attempts.push(a);
  log({ event: 'attack-attempt', ...a });
  return r.ok ? { ok: true as const, value: r.value, tx } : { ok: false as const, error: r.error, code104: code === 104, tx };
}
const nodeErrorCodeOf = (s: string) => { const m = /Custom error: (\d+)/.exec(s); return m ? Number(m[1]) : null; };

/**
 * Replays a refused attack transaction's calls locally (ledger-v9 QueryContext) against the channel's current contract
 * state from the network: for each call (in order, as the transaction applies them), the first `popeq` whose expected
 * read differs from what the state gives (operation index, expected, actual), the effects check, and whether
 * runTranscript passes. Also each call alone against the fetched state. Diagnostic only: submits nothing.
 */
async function diagnoseAttack(s: Stack, id: bigint, txHandle: any) {
  const L: any = await import('@midnightntwrk/ledger-v9');
  if (!txHandle) return { error: 'no transaction captured' };
  const tx: any = asLedgerTx(txHandle);
  const read = await pdp.queryContractState(s.address);
  const cs: any = L.ContractState.deserialize(read.contractState.serialize());
  const nowS = await chainNow();
  const enc = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x instanceof Uint8Array ? Buffer.from(x).toString('hex') : x));
  const calls: any[] = [];
  for (const [, intent] of (tx.intents ?? new Map()) as Map<number, any>) for (const a of intent.actions) if (a.guaranteedTranscript !== undefined || a.fallibleTranscript !== undefined) calls.push(a);
  const name = (ep: any) => (typeof ep === 'string' ? ep : Buffer.from(ep).toString('utf8'));
  const fresh = () => { const q = new L.QueryContext(cs.data, s.address); q.block = { ...q.block, secondsSinceEpoch: nowS, secondsSinceEpochErr: 30, lastBlockTime: nowS, balance: cs.balance }; return q; };
  const cost = L.CostModel.initialCostModel();
  const check = (ctx: any, c: any) => {
    const tr = c.guaranteedTranscript;
    const program: any[] = tr.program;
    const reads: Array<{ opIndex: number; expected: string }> = [];
    program.forEach((op, i) => { if (op && typeof op === 'object' && 'popeq' in op) reads.push({ opIndex: i, expected: enc(op.popeq.result) }); });
    const queryOps = program.map((op) => (op && typeof op === 'object' && 'popeq' in op ? { popeq: { cached: op.popeq.cached, result: null } } : op));
    let firstMismatch: unknown = null, queryError: string | null = null, effectsMatch: boolean | null = null;
    try {
      const res = ctx.query(queryOps, cost);
      const actual = (res.events as any[]).filter((e) => e.tag === 'read').map((e) => enc(e.content));
      const k = reads.findIndex((r, j) => actual[j] !== r.expected);
      if (k >= 0) {
        // The read's value is a list of fields (hex; '' for an empty field): list each field that differs.
        const ev = (JSON.parse(reads[k].expected)?.value ?? []) as string[], av = (actual[k] ? JSON.parse(actual[k])?.value ?? [] : []) as string[];
        const fieldDiffs = Array.from({ length: Math.max(ev.length, av.length) }, (_, f) => f).filter((f) => ev[f] !== av[f]).map((f) => ({ field: f, expected: ev[f] ?? '(absent)', actual: av[f] ?? '(absent)' }));
        firstMismatch = { readIndex: k, opIndex: reads[k].opIndex, fields: ev.length, fieldDiffs, opsBefore: program.slice(Math.max(0, reads[k].opIndex - 6), reads[k].opIndex).map((x) => enc(x).slice(0, 160)) };
      }
      effectsMatch = enc(res.context.effects) === enc(tr.effects);
    } catch (e) { queryError = errMsg(e); }
    let runTranscript: string, next = ctx;
    try { next = ctx.runTranscript(tr, cost); runTranscript = 'passes'; } catch (e) { runTranscript = `fails: ${errMsg(e)}`; }
    return { call: name(c.entryPoint), reads: reads.length, firstMismatch, queryError, effectsMatch, runTranscript, next };
  };
  const inOrder: unknown[] = [];
  let ctx = fresh();
  for (const c of calls) { const r = check(ctx, c); const { next, ...rest } = r; inOrder.push(rest); ctx = next; }
  const alone = calls.map((c) => { const { next: _n, ...rest } = check(fresh(), c); return rest; });
  const chan = await s.registry.ledgerSnapshot(id);
  return { stateAt: { status: chan?.status, deposited: String(chan?.deposited), claimed: String(chan?.claimed) }, blockTimeUsed: String(nowS), calls: calls.map((c) => name(c.entryPoint)), inOrder, alone };
}

/** Local self-test of the diagnostic: an attack captured without submitting, then made stale by a payee claim. */
async function sr04cDiagSelftest() {
  const s = await deployStack('jubjub');
  const id = await openChannel(s, 1_000n);
  const deadline = (await chainNow()) + WINDOW + 600n;
  const attempts: AttackAttempt[] = [];
  const captured = await attackOnce(s, id, deadline, 1, attempts, { abortAtSubmit: true });
  // Make the captured transaction stale: a payee claim changes the channel record both calls read (the captured attack
  // still holds the wallet's reserved token coins, so the change spends DUST only).
  await s.payee.claim(await voucher(s, id, 100n));
  await ledger(s, id, (c) => c.claimed === 100n);
  await sleep(12_000);
  const diag = await diagnoseAttack(s, id, captured.tx);
  log({ event: 'diag-selftest', diag });
  summary = JSON.parse(JSON.stringify({ diag }, big));
}

async function sr04c(build: BuildName, src: string) {
  const preA = src !== CONTRACTS;
  const s = await deployStack(build, src, `${build}${preA ? '-preA' : ''}`);
  const id = await openChannel(s, 1_000n);
  const v300 = await voucher(s, id, 300n); // signed and accepted, never claimed: the payee's to settle at the exit
  // The attack: topUp to deposited - claimed = 2^64 and startExit, one transaction. On Preprod the deadline margin is
  // 600 s (the block-time check in startExit must not be the cause of a refusal). A refusal with node code 104
  // (transcript mismatch) is rebuilt from fresh state and resubmitted once; a second 104 is diagnosed and stops the run.
  const now = await chainNow();
  const deadline = now + WINDOW + (PREPROD ? 600n : 90n);
  const attackAttempts: AttackAttempt[] = [];
  let attack = await attackOnce(s, id, deadline, 1, attackAttempts);
  if (!attack.ok && attack.code104) {
    attack = await attackOnce(s, id, deadline, 2, attackAttempts);
    if (!attack.ok && attack.code104) {
      const diag = await diagnoseAttack(s, id, attack.tx);
      log({ event: 'attack-diagnostic', build, attempts: attackAttempts, diag });
      summary = { build, address: s.address, channelId: id.toString(), attempts: attackAttempts, diagnostic: diag };
      throw new StopAndReport('the attack was refused twice with 104; the diagnostic is in the log; nothing more submitted');
    }
  }
  if (!attack.ok) throw new StopAndReport(`attack: ${attack.error}`);
  const afterAttack = view(await ledger(s, id, (c) => c.status === 'Exiting'));
  log({ event: 'attack', build, preA, ok: attack.ok, attempts: attackAttempts, oneTransaction: attack.ok ? attack.value.txId : undefined, state: afterAttack, depositedMinusClaimed: afterAttack ? afterAttack.deposited - afterAttack.claimed : undefined });
  const close = await tracked('close', () => s.payee.closeByPayee(v300));
  const afterClose = view(await ledger(s, id, (c) => c.status !== 'Exiting', close.ok ? 60_000 : 5_000));
  log({ event: 'payee-close', build, preA, ok: close.ok, txIds: close.txIds, ...(close.ok ? { txId: close.value.txId, paidToPayee: paidIn(close.value.outputs, s.payeeAddr), paidToFunder: paidIn(close.value.outputs, s.refundAddr) } : { error: close.error, causes: close.causes }), state: afterClose });
  let fin;
  if (!close.ok) {
    // Stranded: the payee cannot settle; after the deadline the funder's finalizeExit takes everything.
    for (;;) { if ((await chainNow()) > deadline) break; await sleep(5_000); }
    fin = await tracked('finalize', () => s.funder.finalizeExit(id));
  } else fin = await tracked('finalize', () => s.funder.finalizeExit(id)); // the funder's own refund (RefundPending: no deadline)
  const final = view(await ledger(s, id, (c) => c.status === 'Closed'));
  log({ event: 'funder-finalize', build, preA, ok: fin.ok, txIds: fin.txIds, ...(fin.ok ? { txId: fin.value.txId, paidToFunder: paidIn(fin.value.outputs, s.refundAddr), paidToPayee: paidIn(fin.value.outputs, s.payeeAddr) } : { error: fin.error }), state: final });
  summary = {
    build, preA, address: s.address, deployTx: s.deployTx, channelId: id.toString(),
    attack: { txId: attack.value.txId, depositedMinusClaimed: afterAttack ? (afterAttack.deposited - afterAttack.claimed).toString() : null },
    attackAttempts: JSON.parse(JSON.stringify(attackAttempts, big)),
    close: close.ok ? { txId: close.value.txId, paidToPayee: paidIn(close.value.outputs, s.payeeAddr).toString(), paidToFunder: paidIn(close.value.outputs, s.refundAddr).toString(), status: afterClose?.status } : { error: close.error, causes: close.causes },
    finalize: fin.ok ? { txId: fin.value.txId, paidToFunder: paidIn(fin.value.outputs, s.refundAddr).toString() } : { error: fin.error },
    final: final && { status: final.status, deposited: final.deposited.toString(), claimed: final.claimed.toString() },
  };
}

async function widths(build: BuildName) {
  const s = await deployStack(build);
  const cases: Array<{ name: string; deposit: bigint; cumulative: bigint }> = [
    { name: 'deposited-claimed=2^64-1', deposit: U64MAX, cumulative: 300n },
    { name: 'deposited-claimed=2^64', deposit: P64, cumulative: 300n },
    { name: 'single payout 2^64+1', deposit: P64 + 1_000n, cumulative: P64 + 1n },
  ];
  const results: Record<string, unknown>[] = [];
  for (const c of cases) {
    const id = await openChannel(s, c.deposit);
    const v = await voucher(s, id, c.cumulative);
    const cl = await tracked(c.name, () => s.payee.closeByPayee(v));
    const mid = view(await ledger(s, id, (x) => x.status !== 'Open'));
    const fin = cl.ok ? await tracked(`${c.name} finalize`, () => s.funder.finalizeExit(id)) : undefined;
    const end = view(await ledger(s, id, (x) => x.status === 'Closed'));
    const r = {
      case: c.name, channelId: id, deposit: c.deposit, cumulative: c.cumulative,
      close: cl.ok ? { txId: cl.value.txId, paidToPayee: paidIn(cl.value.outputs, s.payeeAddr), outputsToPayee: (cl.value.outputs ?? []).filter((o) => o.owner.toLowerCase() === hex(s.payeeAddr)).length, status: mid?.status } : { error: cl.error, causes: cl.causes },
      finalize: fin ? (fin.ok ? { txId: fin.value.txId, paidToFunder: paidIn(fin.value.outputs, s.refundAddr) } : { error: fin.error }) : undefined,
      final: end,
    };
    log({ event: 'width', build, ...r });
    results.push(r);
  }
  summary = { build, address: s.address, results: JSON.parse(JSON.stringify(results, big)) };
}

async function bundle() {
  const s = await deployStack('jubjub');
  const payeeParty = { payeeSecret: s.payeeSecret };
  // B1: closeByPayee then finalizeExit on the same channel, one transaction.
  const id1 = await openChannel(s, 1_000n);
  const v1 = await voucher(s, id1, 300n);
  const sc = await scope(s, payeeParty, 'payee-bundle');
  const b1 = await tracked('bundle', () => sc.run(async (call) => { await call('closeByPayee', vArgs(v1)); await call('finalizeExit', [id1]); }, 'close+finalize'));
  const end1 = view(await ledger(s, id1, (c) => c.status === 'Closed'));
  log({ event: 'bundle-ok', ok: b1.ok, txIds: b1.txIds, ...(b1.ok ? { txId: b1.value.txId, paidToPayee: paidIn(b1.value.outputs, s.payeeAddr), paidToFunder: paidIn(b1.value.outputs, s.refundAddr) } : { error: b1.error }), state: end1 });

  // B2: the same, with finalizeExit built against a post-close state that is not the one the close produces (a close of
  // 200 instead of 300): the close's transcript matches the chain, finalizeExit's does not, so only finalizeExit fails.
  const id2 = await openChannel(s, 1_000n);
  const v200 = await voucher(s, id2, 200n), v300 = await voucher(s, id2, 300n);
  const sc2 = await scope(s, payeeParty, 'payee-stale');
  let stale: any;
  const ABORT = new Error('abort: capture only');
  await sc2.run(async (call, ctx) => { await call('closeByPayee', vArgs(v200)); stale = ctx.cachedStates.states.contractState.data; throw ABORT; }, 'capture').catch((e) => { if (e !== ABORT && !String(e?.message).includes('abort: capture only')) throw e; });
  if (!stale) throw new Error('could not capture the stale state');
  const before2 = view(await ledger(s, id2));
  const b2 = await tracked('bundle-stale', () => sc2.run(async (call, ctx) => {
    await call('closeByPayee', vArgs(v300));
    ctx.cachedStates.states.contractState.data = stale; // finalizeExit now runs against "claimed = 200"
    await call('finalizeExit', [id2]);
  }, 'close+stale-finalize'));
  await sleep(15_000);
  const after2 = view(await ledger(s, id2));
  const indexed = b2.txIds.length ? await indexedTx(b2.txIds[b2.txIds.length - 1]) : undefined;
  log({ event: 'bundle-stale', ok: b2.ok, txIds: b2.txIds, ...(b2.ok ? { txId: b2.value.txId, status: b2.value.status } : { error: b2.error, causes: b2.causes }), before: before2, after: after2, indexed, closeLanded: after2?.status !== 'Open' });
  // Then the payee's own close alone, to show the channel was untouched and still closable.
  const alone = await tracked('close-alone', () => s.payee.closeByPayee(v300));
  const after3 = view(await ledger(s, id2, (c) => c.status !== 'Open'));
  log({ event: 'close-alone', ok: alone.ok, ...(alone.ok ? { txId: alone.value.txId, paidToPayee: paidIn(alone.value.outputs, s.payeeAddr) } : { error: alone.error }), state: after3 });
  summary = {
    address: s.address,
    bundle: b1.ok ? { txId: b1.value.txId, paidToPayee: paidIn(b1.value.outputs, s.payeeAddr).toString(), paidToFunder: paidIn(b1.value.outputs, s.refundAddr).toString(), status: end1?.status } : { error: b1.error },
    staleBundle: { ok: b2.ok, txIds: b2.txIds, error: b2.ok ? undefined : b2.error, causes: b2.ok ? undefined : b2.causes, statusBefore: before2?.status, statusAfter: after2?.status, claimedAfter: after2?.claimed?.toString(), indexed },
    closeAlone: alone.ok ? { txId: alone.value.txId, status: after3?.status } : { error: alone.error },
  };
}

async function race() {
  const s = await deployStack('jubjub');
  const id = await openChannel(s, 1_000n);
  const close = await s.payee.closeByPayee(await voucher(s, id, 300n));
  await ledger(s, id, (c) => c.status === 'RefundPending');
  log({ event: 'refund-pending', channelId: id, closeTx: close.txId });
  // A second wallet with its own DUST, so the two transactions do not compete for one DUST coin.
  const other = await benchWallet(BENCH_SEEDS.operator, 2, (e) => log({ event: 'bench-wallet', ...e }));
  const otherOps = await networkChannelOps({ wallet: other, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: s.address, party: {}, partyName: 'race-b', stateDir: path.join(OUT, '.state-race-b') });
  const dust0 = { a: await wallet.dustStatus(), b: await other.dustStatus() };
  const [ra, rb] = await Promise.all([
    tracked('finalize-a', () => s.anyone.finalizeExit(id)),
    tracked('finalize-b', () => otherOps.finalizeExit(id)),
  ]);
  await sleep(20_000);
  const dust1 = { a: await wallet.dustStatus(), b: await other.dustStatus() };
  const idx = { a: ra.txIds.length ? await indexedTx(ra.txIds.at(-1)!) : null, b: rb.txIds.length ? await indexedTx(rb.txIds.at(-1)!) : null };
  const end = view(await ledger(s, id, (c) => c.status === 'Closed'));
  const d = (x: any) => ({ dustCoins: x.dustCoins, dustBalanceSpeck: x.dustBalanceSpeck, coins: x.dustCoinDetail?.map((c: any) => c.speck) });
  log({ event: 'race', a: { ok: ra.ok, txIds: ra.txIds, error: ra.ok ? undefined : ra.error, indexed: idx.a }, b: { ok: rb.ok, txIds: rb.txIds, error: rb.ok ? undefined : rb.error, indexed: idx.b }, dustBefore: { a: d(dust0.a), b: d(dust0.b) }, dustAfter: { a: d(dust1.a), b: d(dust1.b) }, state: end });
  summary = { address: s.address, channelId: id.toString(), a: { ok: ra.ok, txIds: ra.txIds, error: ra.ok ? undefined : ra.error, indexed: idx.a }, b: { ok: rb.ok, txIds: rb.txIds, error: rb.ok ? undefined : rb.error, indexed: idx.b }, dustBefore: { a: d(dust0.a), b: d(dust0.b) }, dustAfter: { a: d(dust1.a), b: d(dust1.b) }, final: end?.status };
}

async function revision(preASrc: string, shielded0361Managed: string) {
  const out: Record<string, unknown> = {};
  const tryCheck = async (label: string, f: () => Promise<unknown>) => {
    try { await f(); log({ event: 'check', label, refused: false }); return { refused: false }; } catch (e) {
      const r = { refused: true, revisionError: e instanceof ContractRevisionError || (e as any)?.name === 'ContractRevisionError', error: errMsg(e) };
      log({ event: 'check', label, ...r }); return r;
    }
  };
  // (a) unshielded: a pre-option-A deployment (its keys are the 0.36.1 build's; docs/verifier-keys-v0.4.0.md).
  const old = await deployStack('jubjub', preASrc, 'jubjub-preA', 'one-key');
  const oldId = await openChannel(old, 1_000n);
  const st = unshieldedChainState(old.address, indexerEventSource(pdp, old.address)); await st.ready();
  const gate = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS.local, contractAddress: old.address, asset: color, payTo: hex(old.payeeAddr), payeeAuth: hex(payeeAuthOf(old.payeeSecret)), price: 10n, withdrawDelay: WINDOW, profile: 'non-conformant-drill', maxTimeoutSeconds: 30, dataDir: path.join(OUT, 'gate-old') }, st, old.registry);
  const fac = new Facilitator(st, new UnshieldedSettlement(old.anyone, old.payee), new ProvingQueue(1), undefined, undefined, registryRevision(old.registry, 'channel-jubjub', old.address));
  const fund = unshieldedFunderBackend(old.funder, st, { funderRefund: old.refundAddr, revision: registryRevision(old.registry, 'channel-jubjub', old.address) });
  const before = view(await ledger(old, oldId));
  out.a_unshielded = {
    address: old.address,
    gateStartup: await tryCheck('gate.verifyRevision (pre-option-A)', () => gate.verifyRevision()),
    gateRegister: await tryCheck('gate.register (pre-option-A)', () => gate.register(oldId)),
    facilitator: await tryCheck('facilitator.verifyRevision (pre-option-A)', () => fac.verifyRevision()),
    funderTopUp: await tryCheck('funder topUp (pre-option-A)', () => fund.topUp(oldId, 10n)),
    funderOpen: await tryCheck('funder open (pre-option-A)', () => fund.open({ vendor: { payee: hex(old.payeeAddr), payeeAuth: payeeAuthOf(old.payeeSecret), payeeAddress: old.payeeAddr }, voucherKey: old.voucherKey, amount: 10n, disputeWindow: WINDOW })),
    depositedUnchanged: (view(await ledger(old, oldId))?.deposited === before?.deposited),
  };
  st.stop?.();

  // (a) shielded: the current shielded contract with its 0.36.1 verifier keys (Midnight.js 6 deploys only 0.37.0
  // artifacts, so the 0.37.0 contract module is deployed with the 0.36.1 build's keys).
  // Midnight.js 6 verifies every ZK artifact against the hashes compiled into the contract module, so a 0.37.0 contract
  // cannot be deployed with 0.36.1 keys. Instead: the normal shielded deployment, then its maintenance authority
  // replaces open's key with the 0.36.1 build's (remove, then insert).
  const { shieldedWitnesses, encKeypair } = await import('../../contracts/src/shielded.js') as any;
  const sdp = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, 'managed/channel-shielded-jubjub'), name: 'items-shielded', witnesses: shieldedWitnesses, stateDir: path.join(OUT, '.state-shielded') });
  const auditor = encKeypair();
  const sd: any = await deployContractWith(sdp.providers, { compiledContract: sdp.compiledContract, signingKey: sampleSigningKey(), privateStateId: 'd', initialPrivateState: { channels: {} }, args: [randomBytes(32), auditor.pk] } as any, 'one-key');
  const saddr = sd.deployTxData.public.contractAddress;
  log({ event: 'deployed', build: 'channel-shielded-jubjub', address: saddr, txId: sd.deployTxData.public.txId });
  const access = indexerShieldedAccess(pdp, wallet.config.indexerHttp, saddr);
  const sst = shieldedChainState(saddr, indexerEventSource(pdp, saddr), access, { recipient: 2, recordKey: () => undefined } as any);
  const sgate = new PayeeGate({ build: 'jubjub', custody: 'shielded', network: NETWORK_IDS.local, contractAddress: saddr, asset: '00'.repeat(32), payTo: '11'.repeat(32), payeeAuth: '22'.repeat(32), price: 10n, withdrawDelay: WINDOW, profile: 'non-conformant-drill', maxTimeoutSeconds: 30, dataDir: path.join(OUT, 'gate-shielded') }, sst, shieldedRegistry(access, sst as any, { bytes: new Uint8Array(32) }));
  const srev = { contract: 'channel-shielded-jubjub' as const, address: saddr, deployment: () => access.deployment() };
  const sBefore = await tryCheck('shielded gate before replacement (0.37.0 keys)', () => sgate.verifyRevision());
  const old0361 = new Uint8Array(readFileSync(path.join(shielded0361Managed, 'keys/open.verifier')));
  const srm = await tracked('shielded remove open vk', () => submitRemoveVerifierKeyTx(sdp.providers, sdp.compiledContract, saddr, 'open' as any));
  const sins = await tracked('shielded insert 0.36.1 open vk', () => submitInsertVerifierKeyTx(sdp.providers, sdp.compiledContract, saddr, 'open' as any, old0361 as any));
  log({ event: 'maintenance', contract: 'shielded', remove: srm.ok ? 'landed' : srm.error, insert: sins.ok ? 'landed' : sins.error });
  await sleep(10_000);
  const { shieldedFunderBackend } = await import('@mn-x402/services');
  const sfund = shieldedFunderBackend({} as any, sst as any, { funderEnc: auditor.pk, coin: (value: bigint) => ({ nonce: randomBytes(32), color: randomBytes(32), value }), refundKey: () => ({ key: { bytes: randomBytes(32) } }), channelSecret: () => 1n, revision: srev });
  out.a_shielded = {
    address: saddr, before: sBefore, remove: srm.ok ? 'landed' : srm.error, insert: sins.ok ? 'landed' : sins.error,
    gateStartup: await tryCheck('shielded gate.verifyRevision (0.36.1 open key)', () => sgate.verifyRevision()),
    facilitatorSource: await tryCheck('shielded facilitator revision source (0.36.1 open key)', () => new Facilitator(sst as any, { custody: 'shielded', settle: async () => { throw new Error('unused'); }, close: async () => { throw new Error('unused'); } }, new ProvingQueue(1), undefined, undefined, srev).verifyRevision()),
    funderOpen: await tryCheck('shielded funder open (0.36.1 open key)', () => sfund.open({ vendor: { payee: '11'.repeat(32), payeeAuth: new Uint8Array(32), payoutKey: { bytes: new Uint8Array(32) }, payeeEnc: auditor.pk }, voucherKey: undefined, amount: 10n, disputeWindow: WINDOW })),
  };

  // (b) a live option-A channel; the maintenance authority replaces closeByPayee's key with the pre-option-A one.
  const live = await deployStack('jubjub', CONTRACTS, 'jubjub-live', 'one-key'); // the maintenance authority is exercised below
  const lid = await openChannel(live, 1_000n);
  const lst = unshieldedChainState(live.address, indexerEventSource(pdp, live.address)); await lst.ready();
  const lgate = new PayeeGate({ build: 'jubjub', network: NETWORK_IDS.local, contractAddress: live.address, asset: color, payTo: hex(live.payeeAddr), payeeAuth: hex(payeeAuthOf(live.payeeSecret)), price: 10n, withdrawDelay: WINDOW, profile: 'non-conformant-drill', maxTimeoutSeconds: 30, dataDir: path.join(OUT, 'gate-live') }, lst, live.registry);
  const okBefore = await tryCheck('live gate before replacement', () => lgate.verifyRevision());
  await lgate.register(lid);
  const oldVk = new Uint8Array(readFileSync(path.join(preASrc, MANAGED_DIR.jubjub, 'keys/closeByPayee.verifier')));
  const rm = await tracked('remove closeByPayee vk', () => submitRemoveVerifierKeyTx(live.deployer.providers, live.deployer.compiledContract, live.address, 'closeByPayee' as any));
  const ins = await tracked('insert pre-option-A closeByPayee vk', () => submitInsertVerifierKeyTx(live.deployer.providers, live.deployer.compiledContract, live.address, 'closeByPayee' as any, oldVk as any));
  log({ event: 'maintenance', remove: rm.ok ? { txId: (rm.value as any).public?.txId ?? (rm.value as any).txId } : { error: rm.error }, insert: ins.ok ? { txId: (ins.value as any).public?.txId ?? (ins.value as any).txId } : { error: ins.error } });
  await sleep(10_000);
  // Between the replacement and the next check: the services' option-A close, and a close proved with the replaced
  // (pre-option-A) circuit, which pays the payout and the refund in one call.
  const optionAClose = await tracked('option-A close after replacement', async () => live.payee.closeByPayee(await voucher(live, lid, 300n)));
  const preAPayee = await networkChannelOps({ wallet, build: 'jubjub', contractsSrc: preASrc, contractAddress: live.address, party: { payeeSecret: live.payeeSecret }, partyName: 'live-preA-payee', stateDir: path.join(OUT, '.state-live-preA-payee') });
  const preAClose = await tracked('pre-option-A close after replacement', async () => preAPayee.closeByPayee(await voucher(live, lid, 300n)));
  const afterClose = view(await ledger(live, lid, (c) => c.status !== 'Open', 30_000));
  const nextCheck = await tryCheck('live gate next check', () => lgate.verifyRevision());
  const nextRegister = await tryCheck('live gate next registration', async () => lgate.register(await openChannel(live, 50n)));
  out.b = {
    address: live.address, channelId: lid.toString(), before: okBefore,
    remove: rm.ok ? 'landed' : rm.error, insert: ins.ok ? 'landed' : ins.error,
    optionACloseBetween: optionAClose.ok ? { landed: true, txId: optionAClose.value.txId } : { landed: false, error: optionAClose.error, causes: optionAClose.causes, txIds: optionAClose.txIds },
    preACloseBetween: preAClose.ok ? { landed: true, txId: preAClose.value.txId, paidToPayee: paidIn(preAClose.value.outputs, live.payeeAddr).toString(), paidToFunder: paidIn(preAClose.value.outputs, live.refundAddr).toString() } : { landed: false, error: preAClose.error, causes: preAClose.causes },
    stateAfter: afterClose && { status: afterClose.status, claimed: afterClose.claimed.toString() },
    nextCheck, nextRegister,
  };
  lst.stop?.();
  summary = JSON.parse(JSON.stringify(out, big));
}

async function cmaEmpty() {
  // A frozen deployment (empty committee, threshold 1) through the shared builder (packages/chain/src/deploy.ts).
  const cp = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, MANAGED_DIR.jubjub), name: 'items-cma-empty', witnesses, stateDir: path.join(OUT, '.state-cma-empty') });
  const r = await tracked('cma-empty deploy', () => deployContractWith(cp.providers, { compiledContract: cp.compiledContract, privateStateId: 'd', initialPrivateState: {}, args: [Buffer.from(color, 'hex')] }, 'frozen'));
  const address = r.ok ? r.value.deployTxData.public.contractAddress : '';
  log({ event: 'cma-submit', ok: r.ok, ...(r.ok ? { txId: r.value.deployTxData.public.txId, address, authority: r.value.onChain.authority } : { error: r.error, causes: r.causes }) });
  summary = { address, submit: r.ok ? { txId: r.value.deployTxData.public.txId } : { error: r.error } };
  if (!r.ok) return;
  for (let i = 0; i < 30 && !(await readDeployment(pdp, address)); i++) await sleep(3_000);
  const dep = await readDeployment(pdp, address);
  log({ event: 'cma-deployed', address, authority: dep?.authority, keys: dep ? Object.keys(dep.verifierKeys) : null });
  if (!dep) { summary = { ...summary, deployed: false }; return; }
  const s: Stack = { ...(await (async () => {
    const funderSecret = randomBytes(32), payeeSecret = randomBytes(32);
    const ops = (party: object, name: string) => networkChannelOps({ wallet, build: 'jubjub', contractsSrc: CONTRACTS, contractAddress: address, party, partyName: `cma-${name}`, stateDir: path.join(OUT, `.state-cma-${name}`) });
    const scheme = jubjubScheme(RT.sampleJubjubSchnorrSk());
    return { build: 'jubjub' as BuildName, src: CONTRACTS, address, deployTx: (r as any).value.deployTxData.public.txId, deployer: cp, scheme, voucherKey: await scheme.voucherKey(), funder: await ops({ funderSecret }, 'funder'), payee: await ops({ payeeSecret }, 'payee'), anyone: await ops({}, 'anyone'), payeeSecret, funderSecret,
      payeeAddr: deriveAddresses(randomBytes(32).toString('hex'), wallet.config.networkId).unshieldedAddress, refundAddr: deriveAddresses(randomBytes(32).toString('hex'), wallet.config.networkId).unshieldedAddress, registry: ledgerChannelRegistry(pdp, 'jubjub', address) };
  })()) };
  const id = await openChannel(s, 1_000n);
  const claim = await s.payee.claim(await voucher(s, id, 100n));
  const close = await s.payee.closeByPayee(await voucher(s, id, 300n));
  await ledger(s, id, (c) => c.status === 'RefundPending');
  const fin = await s.funder.finalizeExit(id);
  const end = view(await ledger(s, id, (c) => c.status === 'Closed'));
  log({ event: 'cma-lifecycle', claim: claim.txId, close: close.txId, finalize: fin.txId, state: end });
  // A maintenance update: the deployer holds a key, but it is not in the (empty) committee.
  await cp.providers.privateStateProvider.setSigningKey(address, sampleSigningKey());
  const upd = await tracked('maintenance on empty committee', () => submitRemoveVerifierKeyTx(cp.providers, cp.compiledContract, address, 'claim' as any));
  const auth = await tracked('replace authority on empty committee', () => submitReplaceAuthorityTx(cp.providers, cp.compiledContract, address)(sampleSigningKey()));
  const after = await readDeployment(pdp, address);
  log({ event: 'cma-maintenance', removeVk: upd.ok ? 'LANDED' : upd.error, replaceAuthority: auth.ok ? 'LANDED' : auth.error, claimKeyStillDeployed: !!after?.verifierKeys.claim, authority: after?.authority });
  summary = { ...summary, deployed: true, authority: dep.authority, lifecycle: { claim: claim.txId, close: close.txId, finalize: fin.txId, final: end?.status }, maintenance: { removeVk: upd.ok ? 'LANDED' : upd.error, replaceAuthority: auth.ok ? 'LANDED' : auth.error, claimKeyStillDeployed: !!after?.verifierKeys.claim } };
}

/**
 * The revision check's refusals without touching any circuit (allowed on Preprod): a pre-option-A deployment (its keys
 * are the 0.36.1 build's) and a current one-key deployment, each checked by the payee gate (startup and registration),
 * the facilitator and the funder (open and topUp) under MN_REQUIRE_FROZEN=1. Both deploy one-key on purpose; the
 * refusals submit nothing.
 */
async function refusals(preASrc: string) {
  const requireFrozen = process.env.MN_REQUIRE_FROZEN;
  const tryCheck = async (label: string, f: () => Promise<unknown>) => {
    try { await f(); log({ event: 'check', label, refused: false }); return { refused: false }; } catch (e) {
      const r = { refused: true, revisionError: e instanceof ContractRevisionError || (e as any)?.name === 'ContractRevisionError', error: errMsg(e) };
      log({ event: 'check', label, ...r }); return r;
    }
  };
  const checks = async (s: Stack, tag: string) => {
    const st = unshieldedChainState(s.address, indexerEventSource(pdp, s.address)); await st.ready();
    const gate = new PayeeGate({ build: s.build, network: NETWORK_IDS[NETWORK], contractAddress: s.address, asset: color, payTo: hex(s.payeeAddr), payeeAuth: hex(payeeAuthOf(s.payeeSecret)), price: 10n, withdrawDelay: WINDOW, ...(PREPROD ? {} : { profile: 'non-conformant-drill' as const, maxTimeoutSeconds: 30 }), dataDir: path.join(OUT, `gate-${tag}`) }, st, s.registry);
    const revision = registryRevision(s.registry, s.build === 'p256' ? 'channel-p256' : 'channel-jubjub', s.address);
    const fac = new Facilitator(st, new UnshieldedSettlement(s.anyone, s.payee), new ProvingQueue(1), undefined, undefined, revision);
    const fund = unshieldedFunderBackend(s.funder, st, { funderRefund: s.refundAddr, revision });
    const before = txSubmitted();
    const r = {
      address: s.address, deployTx: s.deployTx, authority: (await readDeployment(pdp, s.address))?.authority,
      gateStartup: await tryCheck(`${tag}: payee gate startup`, () => gate.verifyRevision()),
      gateRegister: await tryCheck(`${tag}: payee gate registration`, () => gate.register(1n)),
      facilitator: await tryCheck(`${tag}: facilitator`, () => fac.verifyRevision()),
      funderOpen: await tryCheck(`${tag}: funder open`, () => fund.open({ vendor: { payee: hex(s.payeeAddr), payeeAuth: payeeAuthOf(s.payeeSecret), payeeAddress: s.payeeAddr }, voucherKey: s.voucherKey, amount: 10n, disputeWindow: WINDOW })),
      funderTopUp: await tryCheck(`${tag}: funder topUp`, () => fund.topUp(1n, 10n)),
      submittedDuringChecks: txSubmitted() - before,
    };
    st.stop?.();
    return r;
  };
  const old = await deployStack('jubjub', preASrc, 'jubjub-preA', 'one-key');
  const oneKey = await deployStack('jubjub', CONTRACTS, 'jubjub-one-key', 'one-key');
  summary = { requireFrozen: requireFrozen ?? null, preOptionA: await checks(old, 'pre-option-A'), oneKey: await checks(oneKey, 'one-key') };
  summary = JSON.parse(JSON.stringify(summary, big));
}

/** One maintenance attempt on a frozen channel contract (allowed on Preprod): the node must refuse it. */
async function frozenMaintenance() {
  const s = await deployStack('jubjub', CONTRACTS, 'jubjub-frozen', 'frozen');
  const dep = await readDeployment(pdp, s.address);
  // The deployer holds a key, but it is in no committee: the frozen authority has none.
  await s.deployer.providers.privateStateProvider.setSigningKey(s.address, sampleSigningKey());
  const upd = await tracked('maintenance on a frozen contract', () => submitRemoveVerifierKeyTx(s.deployer.providers, s.deployer.compiledContract, s.address, 'claim' as any), { expectFailure: true });
  await sleep(15_000);
  const after = await readDeployment(pdp, s.address);
  const r = {
    address: s.address, deployTx: s.deployTx, authority: dep?.authority,
    maintenance: upd.ok ? { landed: true } : { landed: false, error: upd.error, causes: upd.causes, txIds: upd.txIds },
    claimKeyStillDeployed: !!after?.verifierKeys.claim, authorityAfter: after?.authority,
  };
  log({ event: 'frozen-maintenance', ...r });
  if (upd.ok) throw new StopAndReport('a maintenance update landed on a frozen contract');
  summary = JSON.parse(JSON.stringify(r, big));
}

/**
 * Closes a channel an earlier item run left open (allowed on Preprod): its funder and payee secrets are read back from
 * that run's private-state stores (encrypted with the sealed private-state password), then the payee closes at the
 * claimed total (no voucher settles, so the signature is not checked) and the funder submits its own finalizeExit.
 */
async function closeChannel(runDir: string, build: BuildName, address: string, id: bigint, tag: string = build) {
  const party = async (name: string) => {
    const cp = await contractProviders({ wallet, managedDir: path.join(CONTRACTS, MANAGED_DIR[build]), name: `channel-${build}-${tag}-${name}`, witnesses, stateDir: path.join(runDir, `.state-${tag}-${name}`) });
    const ps = await cp.providers.privateStateProvider.forContract(address).get(`${tag}-${name}`);
    if (!ps) throw new Error(`no ${name} private state for ${address} in ${runDir}`);
    return networkChannelOps({ wallet, build, contractsSrc: CONTRACTS, contractAddress: address, party: ps, partyName: `${tag}-${name}`, stateDir: path.join(runDir, `.state-${tag}-${name}`) });
  };
  const [funder, payee] = [await party('funder'), await party('payee')];
  const registry = ledgerChannelRegistry(pdp, build, address);
  const before = await registry.ledgerSnapshot(id);
  if (!before) throw new Error(`channel ${id} not found at ${address}`);
  const scheme = build === 'jubjub' ? jubjubScheme(RT.sampleJubjubSchnorrSk()) : p256Scheme(new LocalP256Kms());
  const sig = await scheme.sign(address, id, before.claimed, before.receiptHead); // shape only: nothing settles at the claimed total
  const close = await tracked('close at the claimed total', () => payee.closeByPayee({ channelId: id, cumulative: before.claimed, receiptHead: before.receiptHead, sig }));
  const s0 = { registry } as unknown as Stack;
  const mid = await ledger(s0, id, (c) => c.status !== before.status);
  const fin = mid?.status === 'RefundPending' ? await tracked('funder finalizeExit', () => funder.finalizeExit(id)) : undefined;
  const end = await ledger(s0, id, (c) => c.status === 'Closed');
  const r = { address, channelId: id.toString(), before: view(before), close: close.ok ? { txId: close.value.txId } : { error: close.error }, finalize: fin ? (fin.ok ? { txId: fin.value.txId, paid: String((fin.value.outputs ?? []).reduce((a, o) => a + o.value, 0n)) } : { error: fin.error }) : undefined, after: view(end) };
  log({ event: 'close-channel', ...r });
  summary = JSON.parse(JSON.stringify(r, big));
}

async function main() {
  const t0 = Date.now();
  if (ITEM === 'sr04c') { await setupToken(2); await sr04c((ARGS[0] ?? 'jubjub') as BuildName, ARGS[1] ? path.resolve(ARGS[1]) : CONTRACTS); }
  else if (ITEM === 'widths') { await setupToken(4); await widths((ARGS[0] ?? 'jubjub') as BuildName); }
  else if (ITEM === 'bundle') { await setupToken(1); await bundle(); }
  else if (ITEM === 'race') { await setupToken(1); await race(); }
  else if (ITEM === 'revision') { await setupToken(1); await revision(path.resolve(ARGS[0]), path.resolve(ARGS[1])); }
  else if (ITEM === 'cma-empty') { await setupToken(1); await cmaEmpty(); }
  else if (ITEM === 'refusals') { await setupToken(0); await refusals(path.resolve(ARGS[0])); }
  else if (ITEM === 'frozen-maintenance') { await setupToken(0); await frozenMaintenance(); }
  else if (ITEM === 'sr04c-diag-selftest') { await setupToken(2); await sr04cDiagSelftest(); }
  else if (ITEM === 'close-channel') { await setupToken(0); await closeChannel(path.resolve(ARGS[0]), ARGS[1] as BuildName, ARGS[2], BigInt(ARGS[3])); }
  else throw new Error(`unknown item ${ITEM}`);
  log({ event: 'summary', seconds: Math.round((Date.now() - t0) / 1000), txSubmitted: txSubmitted(), txCap: POLICY.allowed ? POLICY.txCap : 0, summary });
  void dustOf;
  process.exit(0);
}

main().catch((e) => { log({ event: 'fatal', error: errMsg(e), causes: errCauses(e), stack: String(e?.stack ?? '').slice(0, 1500) }); process.exit(1); });
