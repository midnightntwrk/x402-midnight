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
 * ChannelOps: the six channel circuits as one interface, so services submit
 * transactions without knowing whether they run against a network (midnight-js)
 * or the in-process simulator (tests). Each instance acts as ONE party: its
 * private state holds that party's secret only (funder, payee, or none).
 */
import path from 'node:path';
import { submitCallTx, withContractScopedTransaction } from '@midnightntwrk/midnight-js-contracts';
import { MANAGED_DIR, type BuildName } from '@mn-x402/contracts/channel';
import { ChannelSimulator } from '@mn-x402/contracts/simulator';
import { expectedVerifierKeys, manifestContractOf, type DeployedContract, type RevisionSource } from '@mn-x402/contracts/verifier-keys';
import { witnesses, type ChannelPrivateState } from '@mn-x402/contracts/witnesses';
import { PushEventSource, channelFromLedger, type EventSource, type ChannelRegistry } from './chain-state.js';
import { contractProviders } from './providers.js';
import { asLedgerTx } from './wallet.js';
import { nodeErrorCode } from './fees.js';
import type { ChainWallet } from './wallet.js';
import { trapOutside } from './traps.js';
import { checkChannelTotal } from './deposit-limit.js';

export interface OpenArgs {
  readonly nonce: bigint;
  readonly voucherKey: unknown;
  readonly payeeAuth: Uint8Array;
  readonly payeeAddress: Uint8Array;
  readonly funderRefund: Uint8Array;
  readonly amount: bigint;
  readonly disputeWindow: bigint;
}

export interface VoucherArgs {
  readonly channelId: bigint;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
  readonly sig: unknown;
}

export interface TxOutcome {
  readonly txId: string;
  readonly status: string;
  /** Milliseconds spent proving this call's contract circuit (network backend only). */
  readonly proveMs?: number;
  readonly totalMs: number;
  /** Unshielded outputs of the finalized transaction (owner hex, color hex, value). */
  readonly outputs?: ReadonlyArray<{ owner: string; color: string; value: bigint }>;
  /** The finalized ledger transaction (network shielded backend): lets a key holder check what it received. */
  readonly tx?: unknown;
}

/** Unshielded outputs of a finalized ledger transaction. */
export function unshieldedOutputsOf(tx: any): Array<{ owner: string; color: string; value: bigint }> {
  const outs: Array<{ owner: string; color: string; value: bigint }> = [];
  for (const [, intent] of tx?.intents ?? []) {
    for (const offer of [intent?.guaranteedUnshieldedOffer, intent?.fallibleUnshieldedOffer]) {
      for (const o of offer?.outputs ?? []) outs.push({ owner: String(o.owner), color: String(o.type), value: BigInt(o.value) });
    }
  }
  return outs;
}

export interface ChannelOps {
  readonly contractAddress: string;
  open(a: OpenArgs): Promise<TxOutcome & { channelId: bigint }>;
  topUp(channelId: bigint, amount: bigint): Promise<TxOutcome>;
  claim(v: VoucherArgs): Promise<TxOutcome>;
  closeByPayee(v: VoucherArgs): Promise<TxOutcome>;
  startExit(channelId: bigint, exitDeadline: bigint): Promise<TxOutcome>;
  finalizeExit(channelId: bigint): Promise<TxOutcome>;
  /**
   * Claims on several channels in ONE transaction (one intent, one contract call per voucher; ledger 9 through
   * midnight-js's scoped transaction). All or nothing: the transaction lands or fails as a whole.
   */
  claimMany?(vs: readonly VoucherArgs[]): Promise<TxOutcome & { calls: number }>;
  /** Several opens in one transaction (one funder party); the channel ids in order. */
  openMany?(as: readonly OpenArgs[]): Promise<TxOutcome & { calls: number; channelIds: bigint[] }>;
  /** Several top-ups (different channels) in one transaction. */
  topUpMany?(items: ReadonlyArray<{ channelId: bigint; amount: bigint }>): Promise<TxOutcome & { calls: number }>;
}

/** One link of a provider failure's cause chain: its class, its message and its code, as midnight-js sanitized them. */
export interface ProviderCause {
  readonly class: string;
  readonly message: string;
  readonly code?: string | number;
}

/**
 * The provider's own failure behind a midnight-js ProviderFailedError (a wallet balanceTx, proveTx or submitTx
 * rejection). midnight-js keeps it only on `cause`, rebuilt as "<class>: <message>" with anything shaped like
 * transaction or witness material redacted, plus the original `code`. Only a ProviderFailedError's chain is read:
 * any other error's cause is not sanitized and is not copied.
 */
export function providerCauses(e: unknown): ProviderCause[] {
  if ((e as any)?.name !== 'ProviderFailedError') return [];
  const out: ProviderCause[] = [];
  for (let c = (e as any).cause, i = 0; c && i < 5; c = c.cause, i++) {
    const m = String(c?.message ?? '');
    const k = m.indexOf(': ');
    const code = c?.code;
    out.push({ class: k > 0 ? m.slice(0, k) : 'unknown', message: (k > 0 ? m.slice(k + 2) : m).slice(0, 500), ...(code !== undefined ? { code } : {}) });
  }
  return out;
}

export class TxFailedError extends Error {
  /**
   * 'dust-contention': the wallet could not balance DUST because its DUST is
   * pending in another in-flight transaction (one tx in flight per DUST-generating
   * NIGHT UTXO). Retryable once that transaction lands.
   */
  readonly kind: 'dust-contention' | 'other';
  /** The provider's own failure (sanitized by midnight-js): logged with the error, and what `kind` is read from. */
  readonly causes: readonly ProviderCause[];
  constructor(message: string, readonly nodeError: number | null, causes: readonly ProviderCause[] = []) {
    super(causes.length ? `${message} <- ${causes.map((c) => `${c.class}: ${c.message}`).join(' <- ')}`.slice(0, 1200) : message);
    this.name = 'TxFailedError';
    this.causes = causes;
    this.kind = isDustContention(message, causes) ? 'dust-contention' : 'other';
  }
}

/**
 * The wallet could not pay the fee because its DUST is pending in another in-flight transaction. Confirmed form
 * (local devnet, 2026-11-30; a payee with one DUST coin settling two channels at once): midnight-js's outer message
 * is only "balanceTx rejected the transaction (circuit 'claim')"; the wallet's failure is on the sanitized cause, class
 * `Wallet.InsufficientFunds` (an Effect tagged error, here behind a FiberFailure), message "Insufficient Funds: could
 * not balance dust", no code. Matched on that class with a DUST message; the message alone is the fallback.
 */
export const DUST_CONTENTION_CLASS = 'Wallet.InsufficientFunds';
const DUST_CONTENTION_MESSAGE = /could not balance dust/i;
export function isDustContention(message: string, causes: readonly ProviderCause[] = []): boolean {
  const cls = (c: ProviderCause) => c.class.replace(/^\(FiberFailure\)\s*/, '');
  return causes.some((c) => cls(c) === DUST_CONTENTION_CLASS && /\bdust\b/i.test(c.message))
    || causes.some((c) => DUST_CONTENTION_MESSAGE.test(c.message))
    || DUST_CONTENTION_MESSAGE.test(message);
}

/** The node error code ("Custom error: N") anywhere on an error's `cause` chain. */
export function causeChainCode(e: unknown): number | null {
  for (let c = (e as any)?.cause, i = 0; c && i < 12; c = c.cause, i++) {
    const n = nodeErrorCode(String(c?.message ?? c));
    if (n !== null) return n;
  }
  return null;
}

/** A TxFailedError from a failed midnight-js submission: the outer message, the node error code, the sanitized cause. */
export function txFailed(prefix: string, e: unknown): TxFailedError {
  const causes = providerCauses(e);
  // The node's code is on the `cause` chain (the wallet's rethrown error and the RPC error under it), which neither the
  // message nor JSON.stringify of an Error reaches (devnet, 2026-12-16: "RpcError: 1010: Invalid Transaction: Custom error: 134").
  const code = nodeErrorCode(e) ?? nodeErrorCode(causes.map((c) => c.message).join(' ')) ?? causeChainCode(e);
  return new TxFailedError(`${prefix}: ${String((e as any)?.message ?? e).slice(0, 300)}`, code, causes);
}

type Call = (circuit: string, args: unknown[]) => Promise<{ result: any; txId: string; status: string; proveMs?: number; outputs?: TxOutcome['outputs'] }>;

type CallMany = (circuit: string, argsList: unknown[][]) => Promise<{ txId: string; status: string; proveMs?: number; outputs?: TxOutcome['outputs']; results?: unknown[] }>;

function opsFrom(contractAddress: string, call: Call, callMany?: CallMany): ChannelOps {
  const run = async (circuit: string, args: unknown[]) => {
    const t = performance.now();
    // No retry exists on this path: a WASM trap here is a bug and fails loudly.
    const r = await call(circuit, args).catch((e) => { throw trapOutside(e, circuit, typeof args[0] === 'bigint' && circuit !== 'open' ? args[0] : undefined); });
    if (r.status !== 'SucceedEntirely') throw new TxFailedError(`${circuit}: ${r.status}`, null);
    return { r, out: { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs } };
  };
  const v = (x: VoucherArgs) => [x.channelId, x.cumulative, x.receiptHead, x.sig];
  return {
    contractAddress,
    async open(a) {
      checkChannelTotal(0n, a.amount); // spec v0.5: a channel's total is at most 2^127 - 1 (top-ups: the treasury, which reads the deposit)
      const { r, out } = await run('open', [a.nonce, a.voucherKey, a.payeeAuth, { bytes: a.payeeAddress }, { bytes: a.funderRefund }, a.amount, a.disputeWindow]);
      return { ...out, channelId: r.result as bigint };
    },
    topUp: async (id, amount) => (await run('topUp', [id, amount])).out,
    claim: async (x) => (await run('claim', v(x))).out,
    closeByPayee: async (x) => (await run('closeByPayee', v(x))).out,
    startExit: async (id, deadline) => (await run('startExit', [id, deadline])).out,
    finalizeExit: async (id) => (await run('finalizeExit', [id])).out,
    ...(callMany ? {
      async claimMany(vs: readonly VoucherArgs[]) {
        if (!vs.length) throw new Error('claimMany: no vouchers');
        if (new Set(vs.map((x) => x.channelId)).size !== vs.length) throw new Error('claimMany: one voucher per channel');
        const t = performance.now();
        const r = await callMany('claim', vs.map(v)).catch((e) => { throw trapOutside(e, 'claim', undefined); });
        if (r.status !== 'SucceedEntirely') throw new TxFailedError(`claim x${vs.length}: ${r.status}`, null);
        return { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs, calls: vs.length };
      },
      async openMany(as: readonly OpenArgs[]) {
        if (!as.length) throw new Error('openMany: nothing to open');
        for (const a of as) checkChannelTotal(0n, a.amount);
        const t = performance.now();
        const r = await callMany('open', as.map((a) => [a.nonce, a.voucherKey, a.payeeAuth, { bytes: a.payeeAddress }, { bytes: a.funderRefund }, a.amount, a.disputeWindow])).catch((e) => { throw trapOutside(e, 'open', undefined); });
        if (r.status !== 'SucceedEntirely') throw new TxFailedError(`open x${as.length}: ${r.status}`, null);
        const channelIds = (r.results ?? []).map((x) => x as bigint);
        if (channelIds.length !== as.length) throw new Error(`openMany: ${channelIds.length} channel ids for ${as.length} opens`);
        return { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs, calls: as.length, channelIds };
      },
      async topUpMany(items: ReadonlyArray<{ channelId: bigint; amount: bigint }>) {
        if (!items.length) throw new Error('topUpMany: nothing to top up');
        if (new Set(items.map((x) => x.channelId)).size !== items.length) throw new Error('topUpMany: one top-up per channel');
        const t = performance.now();
        const r = await callMany('topUp', items.map((x) => [x.channelId, x.amount])).catch((e) => { throw trapOutside(e, 'topUp', undefined); });
        if (r.status !== 'SucceedEntirely') throw new TxFailedError(`topUp x${items.length}: ${r.status}`, null);
        return { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs, calls: items.length };
      },
    } : {}),
  };
}

// ---- network backend ----------------------------------------------------------

/**
 * ChannelOps on a deployed contract through midnight-js. The wallet pays fees
 * (fee estimate + 138 retry live in the wallet backend); `party` is the private
 * state the circuits run with.
 */
export async function networkChannelOps(opts: {
  wallet: ChainWallet;
  build: BuildName;
  contractsSrc: string;
  contractAddress: string;
  party: ChannelPrivateState;
  stateDir: string;
  /** Distinct per party so private stores never mix secrets. */
  partyName: string;
}): Promise<ChannelOps> {
  const cp = await contractProviders({
    wallet: opts.wallet, managedDir: path.join(opts.contractsSrc, MANAGED_DIR[opts.build]),
    name: `channel-${opts.build}-${opts.partyName}`, witnesses, stateDir: opts.stateDir,
  });
  // midnight-js 5: private state is reached per contract.
  const states = cp.providers.privateStateProvider.forContract(opts.contractAddress);
  await states.set(opts.partyName, opts.party);
  return opsFrom(opts.contractAddress, async (circuitId, args) => {
    const before = cp.proveMs.length;
    try {
      const r: any = await submitCallTx(cp.providers, {
        compiledContract: cp.compiledContract, contractAddress: opts.contractAddress, circuitId, args, privateStateId: opts.partyName,
      } as any);
      return { result: r.private.result, txId: String(r.public.txId), status: String(r.public.status), proveMs: Math.round(cp.proveMs[before] ?? NaN), outputs: unshieldedOutputsOf(asLedgerTx(r.public.tx)) };
    } catch (e) {
      throw txFailed(circuitId, e);
    }
  }, async (circuitId, argsList) => {
    const before = cp.proveMs.length;
    try {
      // One scope: every call runs against the scope's running contract state and lands in one transaction.
      const results: unknown[] = [];
      const r: any = await withContractScopedTransaction(cp.providers, async (ctx: any) => {
        for (const args of argsList) {
          const c: any = await submitCallTx(cp.providers, { compiledContract: cp.compiledContract, contractAddress: opts.contractAddress, circuitId, args, privateStateId: opts.partyName } as any, ctx);
          results.push(c?.private?.result);
        }
      }, { scopeName: `${circuitId}-x${argsList.length}` });
      return { txId: String(r.public.txId), status: String(r.public.status), proveMs: Math.round(cp.proveMs.slice(before).reduce((a, b) => a + b, 0)), outputs: unshieldedOutputsOf(asLedgerTx(r.public.tx)), results };
    } catch (e) {
      throw txFailed(`${circuitId} x${argsList.length}`, e);
    }
  });
}

// ---- simulator backend --------------------------------------------------------

/**
 * One simulated deployment shared by every party in a test: the contract runs in
 * the compact-runtime simulator, its Misc events go to a PushEventSource, and a
 * settable clock supplies block time (Unix seconds).
 */
export class SimChain {
  readonly events = new PushEventSource();
  readonly payouts: Array<{ txId: string; to: string; amount: bigint }> = [];
  now = 1_800_000_000;
  /** Fault injection for tests: runs before every call and may throw (e.g. a simulated WASM trap). */
  fault?: (circuit: string) => void;
  /**
   * What this simulated deployment reports to the revision check. The simulator runs this build's compiled circuits
   * and proves nothing, so by default it reports this build's expected keys and the authority Midnight.js 6 deploys
   * with (one key, threshold 1); a test sets other values to stand for another deployment.
   */
  deployed?: Partial<DeployedContract>;
  private tx = 0;
  /** One call at a time, like transactions ordered into blocks: the simulator holds one state. */
  private lane: Promise<unknown> = Promise.resolve();
  private serial<T>(f: () => Promise<T>): Promise<T> { const r = this.lane.then(f); this.lane = r.catch(() => undefined); return r; }

  private constructor(readonly sim: ChannelSimulator) {}

  static async deploy(build: BuildName, color: Uint8Array = new Uint8Array(32).fill(0xc0)) {
    return new SimChain(await ChannelSimulator.deploy(build, color));
  }

  get contractAddress() { return this.sim.address; }
  eventSource(): EventSource { return this.events; }

  registry(): ChannelRegistry {
    const snap = async (id: bigint) => (this.sim.has(id) ? channelFromLedger(id, this.sim.channel(id)) : undefined);
    return { terms: snap, ledgerSnapshot: snap, deployment: () => this.deployment() };
  }

  /** This deployment as a revision source (revision check). */
  get revision(): RevisionSource { return { contract: manifestContractOf(this.sim.build), address: this.contractAddress, deployment: () => this.deployment() }; }

  /** The revision check's reading of this deployment (see `deployed`). */
  async deployment(): Promise<DeployedContract> {
    return { verifierKeys: expectedVerifierKeys(manifestContractOf(this.sim.build)), authority: { committee: 1, threshold: 1, counter: 0n }, ...this.deployed };
  }

  ops(party: ChannelPrivateState): ChannelOps {
    return opsFrom(this.sim.address, (circuit, args) => this.serial(async () => {
      this.fault?.(circuit);
      const out = await this.sim.call(circuit, party, args, this.now);
      const txId = `sim-${++this.tx}`;
      for (const p of out.payouts) this.payouts.push({ txId, ...p });
      for (const e of out.raw) this.events.push(e.name, e.payload, txId);
      const outputs = out.payouts.map((p) => ({ owner: p.to, color: this.sim.colorHex, value: p.amount }));
      return { result: out.result, txId, status: 'SucceedEntirely', outputs };
    }), (circuit, argsList) => this.serial(async () => {
      // One simulated transaction: the calls apply in order; a failing call aborts the rest (the simulator's state
      // is not rolled back, so tests use batches that succeed as a whole).
      const txId = `sim-${++this.tx}`;
      const outputs: Array<{ owner: string; color: string; value: bigint }> = [];
      const results: unknown[] = [];
      for (const args of argsList) {
        this.fault?.(circuit);
        const out = await this.sim.call(circuit, party, args, this.now);
        results.push(out.result);
        for (const p of out.payouts) { this.payouts.push({ txId, ...p }); outputs.push({ owner: p.to, color: this.sim.colorHex, value: p.amount }); }
        for (const e of out.raw) this.events.push(e.name, e.payload, txId);
      }
      return { txId, status: 'SucceedEntirely', outputs, results };
    }));
  }
}

/**
 * A pool of ChannelOps for the same party, one call per instance at a time.
 * midnight-js's level private-state provider holds an exclusive LevelDB lock, so
 * two concurrent calls through ONE instance fail ("Database failed to open"; M2
 * lifecycle (d)). Each pooled instance has its own store; size the pool to the
 * facilitator's proving concurrency.
 */
export function pooledChannelOps(instances: ChannelOps[]): ChannelOps {
  if (!instances.length) throw new Error('pooledChannelOps: empty pool');
  const free = [...instances];
  const waiting: Array<(o: ChannelOps) => void> = [];
  const acquire = () => new Promise<ChannelOps>((r) => { const o = free.pop(); if (o) r(o); else waiting.push(r); });
  const release = (o: ChannelOps) => { const w = waiting.shift(); if (w) w(o); else free.push(o); };
  const via = <A extends unknown[], R>(f: (o: ChannelOps, ...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
    const o = await acquire();
    try { return await f(o, ...a); } finally { release(o); }
  };
  return {
    contractAddress: instances[0].contractAddress,
    open: via((o, a: OpenArgs) => o.open(a)),
    topUp: via((o, id: bigint, amt: bigint) => o.topUp(id, amt)),
    claim: via((o, v: VoucherArgs) => o.claim(v)),
    closeByPayee: via((o, v: VoucherArgs) => o.closeByPayee(v)),
    startExit: via((o, id: bigint, d: bigint) => o.startExit(id, d)),
    finalizeExit: via((o, id: bigint) => o.finalizeExit(id)),
    ...(instances[0].claimMany ? { claimMany: via((o, vs: readonly VoucherArgs[]) => o.claimMany!(vs)) } : {}),
    ...(instances[0].openMany ? { openMany: via((o, as: readonly OpenArgs[]) => o.openMany!(as)) } : {}),
    ...(instances[0].topUpMany ? { topUpMany: via((o, items: ReadonlyArray<{ channelId: bigint; amount: bigint }>) => o.topUpMany!(items)) } : {}),
  };
}
