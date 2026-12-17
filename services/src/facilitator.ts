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
 * Facilitator (FR-10): x402 verify and settle for the Midnight network.
 *
 * Settlement sits behind the `Settlement` interface, one implementation per custody
 * mode and host: `UnshieldedSettlement` (`claim` is permissionless, so the shared
 * facilitator needs no payee secret; `close` needs the payee's party ops),
 * `ShieldedPayeeSettlement` (payee-hosted, the shielded default) and
 * `ShieldedDelegatedSettlement` (a shared facilitator on its own wallet, claim-only
 * unless the payee adds a close grant; SPEC "Facilitator, shielded mode").
 *
 * Every settlement goes through a ProvingQueue with configurable concurrency
 * (default 1 for P-256, whose prover key is 235 MB and proof ~17 s). The queue
 * records depth at enqueue, wait time and run time per job. The proof server is
 * configured per host (config.proofServers.contract, localhost by default).
 * Fees: estimated from live ledger parameters with the 138 retry, inside the
 * wallet backend (packages/chain/src/fees.ts).
 */
import type { ChainState, ChannelOps, TxOutcome, ShieldedOps, ShieldedChainState, CoinKey } from '@mn-x402/chain';
import type { BuildName } from '@mn-x402/contracts/channel';
import type { Voucher } from '@mn-x402/sdk';
import { revisionGuard, type RevisionGuard, type RevisionResult, type RevisionSource } from '@mn-x402/contracts/verifier-keys';

export interface SettleResult extends TxOutcome {
  readonly kind: 'claim' | 'close';
  readonly channelId: bigint;
  readonly cumulative: bigint;
  readonly queueWaitMs: number;
  readonly queueDepthAtEnqueue: number;
  /** Attempts that failed on DUST contention or a dropped RPC connection before this one landed, and the time they cost. */
  readonly contentionRetries: number;
  /** Why each retry happened: which named condition matched, and the error's class and sanitized message. */
  readonly retryReasons?: readonly string[];
  readonly contentionDelayMs: number;
}

export interface ContentionRetry {
  /** Extra attempts after a DUST-contention failure (wallet DUST pending in another tx). */
  readonly attempts: number;
  readonly delayMs: number;
}

// midnight-js keeps the wallet's own failure only on the sanitized cause; TxFailedError sets `kind` from it and
// carries it as `causes`. Kept in step with @mn-x402/chain isDustContention (this module imports chain types only).
// Confirmed form: class Wallet.InsufficientFunds (possibly behind "(FiberFailure) "), message "...could not balance dust".
const DUST_CONTENTION = /could not balance dust/i;
const isDustContention = (e: unknown) => (e as any)?.kind === 'dust-contention'
  || ((e as any)?.causes ?? []).some((c: any) => (String(c?.class ?? '').replace(/^\(FiberFailure\)\s*/, '') === 'Wallet.InsufficientFunds' && /\bdust\b/i.test(String(c?.message ?? '')))
    || DUST_CONTENTION.test(String(c?.message ?? '')))
  || DUST_CONTENTION.test(String((e as any)?.message ?? e));
/** One retry, for the log: the condition and the provider's failure (class and sanitized message), never the transaction. */
const retryReason = (matched: string, e: unknown): string => {
  const c = ((e as any)?.causes ?? []) as Array<{ class: string; message: string; code?: unknown }>;
  const detail = c.length ? c.map((x) => `${x.class}${x.code !== undefined ? `[${String(x.code)}]` : ''}: ${x.message}`).join(' <- ') : String((e as any)?.message ?? e);
  return `${matched}: ${detail}`.slice(0, 600);
};
/**
 * The node RPC connection dropped while the transaction was being submitted (Stagenet closes
 * its websockets with 1000 Normal Closure from time to time). Safe to retry: the retry builds
 * and proves a fresh transaction, and if the first one landed the contract refuses the duplicate.
 */
const isSubmitTransport = (e: unknown) => /disconnected from wss?:\/\/|Transaction submission (error|failed)|ECONNRESET|socket hang up/i.test(String((e as any)?.message ?? e));
/**
 * The node refused the call because it was built on stale state: its transcript expected contract state the chain no
 * longer holds ("guaranteed execution would fail: mismatch between expected …", node error 104, InvalidError::Transcript).
 * Seen on the devnet when the indexer was a block behind (docs/evidence/devnet-2026-12-16, item 3). Refused before
 * inclusion, so it cost nothing; retried by rebuilding from fresh state. A call that is no longer valid then fails
 * while being built and is not retried again.
 */
const STALE_STATE = /Custom error: 104\b|mismatch between expected/i;
const isStaleState = (e: unknown) => (e as any)?.nodeError === 104
  || STALE_STATE.test(String((e as any)?.message ?? e))
  || (() => { for (let c = (e as any)?.cause, i = 0; c && i < 12; c = c.cause, i++) if (STALE_STATE.test(String(c?.message ?? c))) return true; return false; })()
  || ((e as any)?.causes ?? []).some((c: any) => String(c?.code) === '104' || STALE_STATE.test(String(c?.message ?? '')));

/**
 * The facilitator could not pay the fee: the wallet still could not balance DUST after the contention retries (the
 * in-flight transactions that held its DUST had time to land), so its DUST is short, not busy. The x402 facilitator
 * answers `invalid_batch_settlement_midnight_facilitator_insufficient_balance` (spec v0.5, *Facilitator Interface*):
 * the voucher stays valid and the server retries later or elsewhere. `cause` is the wallet's last failure.
 */
export class FacilitatorInsufficientBalance extends Error {
  constructor(readonly attempts: number, readonly cause: unknown) {
    super(`the facilitator cannot pay the fee: DUST still short after ${attempts} contention ${attempts === 1 ? 'retry' : 'retries'}: ${String((cause as any)?.message ?? cause).slice(0, 300)}`);
    this.name = 'FacilitatorInsufficientBalance';
  }
}
export const isFacilitatorInsufficientBalance = (e: unknown): e is FacilitatorInsufficientBalance =>
  e instanceof FacilitatorInsufficientBalance || (e as any)?.name === 'FacilitatorInsufficientBalance';

/** How a voucher reaches the chain. One implementation per custody mode. */
export interface Settlement {
  readonly custody: 'unshielded' | 'shielded';
  /** Settle the voucher (claim). */
  settle(v: Voucher): Promise<TxOutcome>;
  /**
   * Final settle and close (closeByPayee). Also the exit settlement (SR-12). It pays only the payee: any remainder is
   * left RefundPending, in both custody modes (unshielded since contract revision v0.4.0; docs/audit/unshielded-close-split.md).
   * The refund is the funder's to submit (finalizeExit; refunds.ts).
   */
  close(v: Voucher): Promise<TxOutcome>;
  /**
   * Pays a RefundPending remainder to the channel's committed refund address, in its own transaction (unshielded
   * finalizeExit, which anyone may submit). Absent in shielded mode, where only the refund key's holder can withdraw.
   */
  finalize?(channelId: bigint): Promise<TxOutcome>;
  /** Whether this settlement can closeByPayee the channel (it holds the payee secret). Default true. */
  canClose?(channelId: bigint): boolean;
  /** Claims on several channels of this contract in one transaction (when the backend can batch calls). */
  settleMany?(vs: readonly Voucher[]): Promise<TxOutcome & { calls: number }>;
}

/**
 * SR-12: claim is refused while a channel is Exiting, so only a party that can closeByPayee (the payee, or a
 * delegate with the close grant) can settle during an exit. A claim-only delegation therefore leaves the
 * payee responsible for exits.
 */
export const claimOnlyExitWarning = (channelId: bigint) =>
  `channel ${channelId}: claim-only grant. This facilitator cannot settle during an exit (claim is refused while Exiting, SR-12); the payee must run its own exit watcher (closeByPayee on ExitStarted) or add the close grant.`;

export class UnshieldedSettlement implements Settlement {
  readonly custody = 'unshielded' as const;
  /** @param anyone ops with no secret (claim); @param payee ops with the payee secret (closeByPayee). */
  constructor(private readonly anyone: ChannelOps, private readonly payee?: ChannelOps) {}
  settle(v: Voucher) { return this.anyone.claim(v); }
  get settleMany() { return this.anyone.claimMany ? (vs: readonly Voucher[]) => this.anyone.claimMany!(vs) : undefined; }
  close(v: Voucher) {
    if (!this.payee) throw new Error('close needs the payee party (closeByPayee is payee-only)');
    return this.payee.closeByPayee(v);
  }
  /** finalizeExit from RefundPending: permissionless, pays only the committed refund address, no deadline. */
  finalize(channelId: bigint) { return this.anyone.finalizeExit(channelId); }
  canClose() { return this.payee !== undefined; }
}

/**
 * Shielded, payee-hosted (the default): the payee's own wallet builds the claim, so its
 * wallet sees the payout. The opening comes from the payee's records (shielded ChainState).
 */
export class ShieldedPayeeSettlement implements Settlement {
  readonly custody = 'shielded' as const;
  /** `payeeSecretFor`: the payee's per-channel secret (a fresh payee secret per channel lets it delegate one channel's close). */
  constructor(private readonly ops: ShieldedOps, private readonly chain: ShieldedChainState, private readonly payoutKey: CoinKey,
              private readonly payeeSecretFor: (channelId: bigint) => Uint8Array | undefined = () => undefined) {}
  private opening(id: bigint) {
    const o = this.chain.opening(id);
    if (!o) throw new Error(`no opening for channel ${id}`);
    return o;
  }
  settle(v: Voucher) { return this.ops.claim(v, this.opening(v.channelId), this.payoutKey); }
  get settleMany() { return this.ops.claimMany ? (vs: readonly Voucher[]) => this.ops.claimMany!(vs.map((v) => ({ v, o: this.opening(v.channelId), payoutKey: this.payoutKey }))) : undefined; }
  close(v: Voucher) { return this.ops.closeByPayee(v, this.opening(v.channelId), this.payoutKey, this.payeeSecretFor(v.channelId)); }
}

/**
 * The default delegation (FR-23): what a payee hands a shared facilitator so it can
 * `claim` ONE channel. The channel's record key decrypts the payee records (the state
 * opening); the payout coin public key and its encryption public key let the
 * facilitator's transaction carry a ciphertext the payee's wallet can decrypt. Never a
 * spending key: a claim pays only the committed payout key. Grants no close.
 */
export interface ClaimGrant {
  readonly channelId: bigint;
  readonly recordKey: bigint;
  readonly payoutKey: CoinKey;
  readonly payoutEncKey: string;
}

/**
 * Optional, separate grant: that channel's payee secret, so the facilitator can also
 * `closeByPayee`. Payee secrets are fresh per channel, so it grants nothing elsewhere.
 * Only valid on top of a claim grant for the same channel.
 */
export interface CloseGrant {
  readonly channelId: bigint;
  readonly payeeSecret: Uint8Array;
}

/** Shielded, shared facilitator (opt-in per channel): settles delegated channels with its own wallet. */
export class ShieldedDelegatedSettlement implements Settlement {
  readonly custody = 'shielded' as const;
  private readonly claims = new Map<bigint, ClaimGrant>();
  private readonly closes = new Map<bigint, CloseGrant>();
  constructor(private readonly ops: ShieldedOps, private readonly chain: ShieldedChainState, grants: readonly ClaimGrant[] = []) {
    for (const g of grants) this.delegate(g);
  }
  /** Claim-only grant (the default). Returns the SR-12 warning unless a close grant already covers the channel. */
  delegate(g: ClaimGrant): { warning?: string } {
    this.claims.set(g.channelId, g);
    return this.closes.has(g.channelId) ? {} : { warning: claimOnlyExitWarning(g.channelId) };
  }
  /** Adds the close permission for a channel already delegated for claims. */
  grantClose(g: CloseGrant) {
    if (!this.claims.has(g.channelId)) throw new Error(`channel ${g.channelId}: a close grant needs a claim grant first`);
    this.closes.set(g.channelId, g);
  }
  revokeClose(channelId: bigint) { this.closes.delete(channelId); }
  canClose(channelId: bigint) { return this.closes.has(channelId); }
  private grant(id: bigint) {
    const g = this.claims.get(id);
    const o = this.chain.opening(id);
    if (!g || !o) throw new Error(`channel ${id} is not delegated to this facilitator`);
    return { g, o };
  }
  settle(v: Voucher) {
    const { g, o } = this.grant(v.channelId);
    return this.ops.claim(v, o, g.payoutKey, g.payoutEncKey);
  }
  get settleMany() {
    return this.ops.claimMany ? (vs: readonly Voucher[]) => this.ops.claimMany!(vs.map((v) => { const { g, o } = this.grant(v.channelId); return { v, o, payoutKey: g.payoutKey, payoutEncKey: g.payoutEncKey }; })) : undefined;
  }
  close(v: Voucher): Promise<TxOutcome> {
    const { g, o } = this.grant(v.channelId);
    const c = this.closes.get(v.channelId);
    if (!c) throw new Error(`channel ${v.channelId}: claim-only grant; closeByPayee needs the separate close grant (that channel's payee secret)`);
    return this.ops.closeByPayee(v, o, g.payoutKey, c.payeeSecret, g.payoutEncKey);
  }
}

/** What the channel manager settles through: the in-process Facilitator or a remote one (x402 facilitator wire). */
export interface SettlementPort {
  /** Who settles (a remote facilitator's URL), for logs. */
  readonly name?: string;
  settle(v: Voucher, opts?: { lane?: Lane }): Promise<SettleResult>;
  close(v: Voucher, opts?: { lane?: Lane }): Promise<SettleResult>;
  /** Whether close (closeByPayee, the exit settlement) is available for this channel. Default true. */
  canClose?(channelId: bigint): boolean;
  /** Pays a RefundPending remainder (unshielded finalizeExit, permissionless), in its own transaction. Opt-in payee use only. */
  finalize?(channelId: bigint): Promise<TxOutcome>;
  /** Whether finalize is available (unshielded settlements; shielded refunds are the refund key holder's). */
  canFinalize?(): boolean;
}

export interface QueueSample { readonly label: string; readonly depthAtEnqueue: number; readonly waitMs: number; readonly runMs: number; readonly ok: boolean }

/** 'exit': a settlement the payee must land before an exit deadline (SR-06; closeByPayee since SR-12); it may use the reserved slot. */
export type Lane = 'normal' | 'exit';

export class ProvingQueue {
  private active = 0;
  private activeNormal = 0;
  private readonly waiting: Array<{ lane: Lane; go: () => void }> = [];
  readonly samples: QueueSample[] = [];
  maxDepth = 0;

  /**
   * @param concurrency proving slots, one DUST-generating NIGHT UTXO each (SPEC rule 11)
   * @param reserveForExit slots only exit claims may use (SR-06: one UTXO kept for exits), so a
   *   wallet busy with ordinary settlements can still land an exit claim at once
   */
  constructor(readonly concurrency: number, readonly reserveForExit = 0) {
    if (concurrency < 1) throw new Error('concurrency must be >= 1');
    if (reserveForExit < 0 || reserveForExit >= concurrency) throw new Error('reserveForExit must leave at least one slot for ordinary settlements');
  }

  static defaultConcurrency(build: BuildName) {
    const env = process.env.MN_PROVING_CONCURRENCY;
    return env ? Number(env) : build === 'p256' ? 1 : 2;
  }

  /** Jobs queued or running. */
  get depth() { return this.active + this.waiting.length; }
  get running() { return this.active; }

  private canStart(lane: Lane) {
    return this.active < this.concurrency && (lane === 'exit' || this.activeNormal < this.concurrency - this.reserveForExit);
  }
  private take(lane: Lane) { this.active++; if (lane === 'normal') this.activeNormal++; }
  /** Exit claims first, then ordinary ones, each in arrival order. */
  private dispatch() {
    for (const lane of ['exit', 'normal'] as const) {
      for (let i = 0; i < this.waiting.length && this.canStart(lane); ) {
        if (this.waiting[i].lane !== lane) { i++; continue; }
        const [w] = this.waiting.splice(i, 1);
        this.take(lane);
        w.go();
      }
    }
  }

  async run<T>(label: string, fn: () => Promise<T>, lane: Lane = 'normal'): Promise<{ value: T; waitMs: number; depthAtEnqueue: number }> {
    const depthAtEnqueue = this.depth;
    this.maxDepth = Math.max(this.maxDepth, depthAtEnqueue + 1);
    const t0 = performance.now();
    if (this.canStart(lane) && !this.waiting.some((w) => w.lane === lane || lane === 'normal')) this.take(lane);
    else await new Promise<void>((go) => this.waiting.push({ lane, go }));
    const waitMs = performance.now() - t0;
    const t1 = performance.now();
    let ok = false;
    try {
      const value = await fn();
      ok = true;
      return { value, waitMs, depthAtEnqueue };
    } finally {
      this.samples.push({ label, depthAtEnqueue, waitMs: Math.round(waitMs), runMs: Math.round(performance.now() - t1), ok });
      this.active--;
      if (lane === 'normal') this.activeNormal--;
      this.dispatch();
    }
  }
}

export class Facilitator {
  /**
   * @param exitSettlement SR-06 DUST reserve: the same settlement on a separate wallet holding one
   *   DUST-generating NIGHT UTXO that only exit claims spend, so ordinary settlements can never exhaust
   *   the DUST an exit claim needs. Exit-lane claims go through it when set.
   */
  constructor(
    private readonly chain: ChainState,
    private readonly settlement: Settlement,
    readonly queue: ProvingQueue,
    readonly retry: ContentionRetry = { attempts: Number(process.env.MN_DUST_RETRY_ATTEMPTS ?? 8), delayMs: Number(process.env.MN_DUST_RETRY_DELAY_MS ?? 15_000) },
    private readonly exitSettlement?: Settlement,
    /** Where the revision check reads the deployed contract this facilitator settles on (verifyRevision). */
    readonly revision?: RevisionSource,
  ) {}

  private guardOf?: RevisionGuard;
  /** The revision check of `revision`: once for a frozen deployment, afresh otherwise (contracts/verifier-keys.ts). */
  private get guard(): RevisionGuard | undefined { return this.revision ? (this.guardOf ??= revisionGuard(this.revision)) : undefined; }

  /**
   * Revision check for service startup: the contract this facilitator settles on runs this build's circuits and its
   * maintenance authority is not open to anyone. Throws ContractRevisionError; a facilitator built without a revision
   * source cannot be checked and fails too. Each claim and close repeats it before submission, unless the deployment
   * is frozen (spec v0.5, *Maintenance authority*): a one-key authority can replace the circuits at any time.
   */
  async verifyRevision(): Promise<RevisionResult> {
    if (!this.guard) throw new Error('facilitator has no revision source: pass one to check the contract it settles on');
    return this.guard.check();
  }

  /**
   * Runs one settlement in a queue slot, retrying while still holding the slot on DUST contention, a dropped RPC
   * connection, or a refusal of a call built on stale state (rebuilt from fresh state), within the same attempt cap and delay.
   */
  private async inSlot(label: string, kind: 'claim' | 'close', v: Voucher, f: () => Promise<TxOutcome>, lane: Lane = 'normal'): Promise<SettleResult> {
    const { value, waitMs, depthAtEnqueue } = await this.queue.run(label, async () => {
      // A deployment with a usable authority can have new circuits by now: checked again before this submission.
      await this.guard?.check();
      const t0 = performance.now();
      const reasons: string[] = [];
      for (let attempt = 0; ; attempt++) {
        try {
          const out = await f();
          return { out, retries: attempt, delayMs: attempt ? Math.round(performance.now() - t0) : 0, reasons };
        } catch (e) {
          const contention = isDustContention(e), stale = !contention && isStaleState(e);
          // DUST still short once the retries gave the transactions holding it time to land: the balance is short.
          if (contention && attempt >= this.retry.attempts) throw new FacilitatorInsufficientBalance(attempt, e);
          if (!(contention || stale || isSubmitTransport(e)) || attempt >= this.retry.attempts) throw e;
          reasons.push(retryReason(contention ? 'dust-contention' : stale ? 'stale-state' : 'submit-transport', e));
          await new Promise((r) => setTimeout(r, this.retry.delayMs));
        }
      }
    }, lane);
    return {
      ...value.out, kind, channelId: v.channelId, cumulative: v.cumulative, queueWaitMs: Math.round(waitMs), queueDepthAtEnqueue: depthAtEnqueue,
      contentionRetries: value.retries, contentionDelayMs: value.delayMs, ...(value.reasons.length ? { retryReasons: value.reasons } : {}),
    };
  }

  /** x402 verify, chain half: the channel is Open and the voucher raises claimed within the deposit. */
  /** The facilitator's view of a channel (its chain state), for the x402 verify response. */
  chainView(channelId: bigint) { return this.chain.channel(channelId); }

  verifySettleable(v: Voucher): { ok: true } | { ok: false; reason: string } {
    const view = this.chain.channel(v.channelId);
    if (!view) return { ok: false, reason: 'unknown channel' };
    if (view.status === 'Closed' || view.status === 'RefundPending') return { ok: false, reason: `channel ${view.status === 'Closed' ? 'closed' : 'closed by payee (refund pending)'}` };
    if (view.status === 'Exiting') return { ok: false, reason: 'channel exiting: claim is refused; settle with closeByPayee (SR-12)' };
    if (v.cumulative <= view.claimed) return { ok: false, reason: `nothing to settle: cumulative ${v.cumulative} <= claimed ${view.claimed}` };
    if (v.cumulative > view.deposited) return { ok: false, reason: `cumulative ${v.cumulative} > deposited ${view.deposited}` };
    return { ok: true };
  }

  /** x402 settle: claim the voucher through the queue. Claims stay valid while Exiting. */
  async settle(v: Voucher, opts: { lane?: Lane } = {}): Promise<SettleResult> {
    const ok = this.verifySettleable(v);
    if (!ok.ok) throw new Error(`settle refused: ${ok.reason}`);
    const via = opts.lane === 'exit' && this.exitSettlement ? this.exitSettlement : this.settlement;
    return this.inSlot(`claim ${v.channelId}`, 'claim', v, () => via.settle(v), opts.lane);
  }

  /**
   * Cooperative close with the latest voucher (or, when nothing is unsettled, the claimed amount without a signature).
   * Also the exit settlement (SR-12): lane 'exit' uses the reserved slot and, when given, the reserve wallet.
   */
  async close(v: Voucher, opts: { lane?: Lane } = {}): Promise<SettleResult> {
    const view = this.chain.channel(v.channelId);
    if (!view || view.status === 'Closed' || view.status === 'RefundPending') throw new Error('close refused: channel unknown or closed');
    const via = opts.lane === 'exit' && this.exitSettlement ? this.exitSettlement : this.settlement;
    // Unshielded: the close pays only the payee and leaves any remainder RefundPending. This settlement covers the
    // close alone: the funder submits its own refund (finalizeExit; FunderChannels), and the payee side only when it
    // opts in (ChannelManager payeeRefunds), never from the SR-06 reserve wallet or the exit lane.
    return this.inSlot(`close ${v.channelId}`, 'close', v, () => via.close(v), opts.lane);
  }

  /**
   * Pays a channel's RefundPending remainder (unshielded finalizeExit, permissionless) in its own transaction. Only
   * for a payee side that opted in to submitting refunds (ChannelManager payeeRefunds): it runs on the ordinary
   * settlement wallet and the 'normal' lane, never the SR-06 exit reserve or the 'exit' lane, so a funder with many
   * channels cannot spend the reserve an exit close needs.
   */
  async finalize(channelId: bigint): Promise<TxOutcome> {
    const view = this.chain.channel(channelId);
    if (view?.status !== 'RefundPending') throw new Error(`finalize refused: channel ${channelId} is ${view?.status ?? 'unknown'}, not RefundPending`);
    const via = this.settlement;
    if (!via.finalize) throw new Error('finalize refused: this settlement cannot pay the refund (shielded: the refund key holder withdraws)');
    return this.queue.run(`finalize ${channelId}`, () => via.finalize!(channelId), 'normal').then((x) => x.value);
  }

  canFinalize() { return typeof this.settlement.finalize === 'function'; }

  canClose(channelId: bigint) {
    const s = this.exitSettlement ?? this.settlement;
    return (s.canClose?.(channelId) ?? true);
  }

  /** Whether this facilitator's settlement can put several claims in one transaction. */
  get canBatch() { return typeof this.settlement.settleMany === 'function'; }

  /**
   * x402 settle for several channels at once: one transaction carrying one claim per voucher (one voucher per
   * channel). Vouchers that are not settleable are returned as refusals and left out; the rest land together.
   */
  async settleBatch(vs: readonly Voucher[]): Promise<{ settled: SettleResult[]; refused: Array<{ voucher: Voucher; reason: string }> }> {
    const refused: Array<{ voucher: Voucher; reason: string }> = [];
    const ok: Voucher[] = [];
    for (const v of vs) { const c = this.verifySettleable(v); if (c.ok) ok.push(v); else refused.push({ voucher: v, reason: c.reason }); }
    if (!ok.length) return { settled: [], refused };
    if (!this.settlement.settleMany) throw new Error('this settlement cannot batch claims');
    const first = ok[0];
    const r = await this.inSlot(`claim x${ok.length}`, 'claim', first, () => this.settlement.settleMany!(ok));
    return { settled: ok.map((v) => ({ ...r, channelId: v.channelId, cumulative: v.cumulative })), refused };
  }
}

/**
 * A facilitator front that batches claims across channels (scale/shared-channels spike): ordinary `settle` calls
 * that arrive within `windowMs` of each other (up to `maxBatch`, one per channel) go into one transaction. Exit-lane
 * settlements and closes are never delayed: they pass straight through. Per-voucher callers still get their own
 * SettleResult (sharing the transaction id).
 */
export class BatchingFacilitator implements SettlementPort {
  private pending: Array<{ v: Voucher; resolve: (r: SettleResult) => void; reject: (e: unknown) => void }> = [];
  private timer?: NodeJS.Timeout;
  /** Transactions sent and the calls each carried. */
  readonly batches: Array<{ calls: number; txId?: string; ok: boolean; ms: number }> = [];

  constructor(private readonly f: Facilitator, private readonly o: { maxBatch: number; windowMs: number }) {
    if (o.maxBatch < 1) throw new Error('maxBatch must be >= 1');
  }

  settle(v: Voucher, opts: { lane?: Lane } = {}): Promise<SettleResult> {
    if (opts.lane === 'exit' || !this.f.canBatch || this.o.maxBatch === 1) return this.f.settle(v, opts);
    return new Promise((resolve, reject) => {
      // one voucher per channel per batch: a newer voucher for the same channel replaces the older one
      const same = this.pending.findIndex((p) => p.v.channelId === v.channelId);
      if (same >= 0) { const [old] = this.pending.splice(same, 1); old.reject(new Error(`superseded by cumulative ${v.cumulative}`)); }
      this.pending.push({ v, resolve, reject });
      if (this.pending.length >= this.o.maxBatch) this.flush();
      else this.timer ??= setTimeout(() => this.flush(), this.o.windowMs);
    });
  }

  close(v: Voucher, opts: { lane?: Lane } = {}) { return this.f.close(v, opts); }
  canClose(channelId: bigint) { return this.f.canClose(channelId); }

  /** Sends what is pending now (also called by the window timer). */
  flush() {
    if (this.timer) { clearTimeout(this.timer); this.timer = undefined; }
    const batch = this.pending.splice(0, this.o.maxBatch);
    if (!batch.length) return;
    if (this.pending.length) this.timer = setTimeout(() => this.flush(), this.o.windowMs);
    const t0 = performance.now();
    this.f.settleBatch(batch.map((p) => p.v)).then(({ settled, refused }) => {
      this.batches.push({ calls: settled.length, txId: settled[0]?.txId, ok: true, ms: Math.round(performance.now() - t0) });
      for (const p of batch) {
        const r = settled.find((x) => x.channelId === p.v.channelId);
        if (r) p.resolve(r); else p.reject(new Error(`settle refused: ${refused.find((x) => x.voucher.channelId === p.v.channelId)?.reason ?? 'unknown'}`));
      }
    }, (e) => {
      this.batches.push({ calls: batch.length, ok: false, ms: Math.round(performance.now() - t0) });
      for (const p of batch) p.reject(e);
    });
  }
}
