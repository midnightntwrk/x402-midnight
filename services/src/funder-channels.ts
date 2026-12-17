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
 * The treasury's channel manager for shared channels (and per-agent channels, the other funder mode).
 *
 * Opens one channel per planned slot (channel-plan.ts) with a fresh voucher key from the policy signer (one
 * key per channel, never shared, so a key compromise affects one vendor relationship), binds the key and
 * routes the slot's agents to it. Channels are long-lived: the accounting cut-off is a period-end claim
 * (ChannelManager.periodEnd, payee side), not a close. A channel closes only on relationship end, idle timeout,
 * exit or key rotation.
 *
 * Procedures (the binding spec, *Shared channels*):
 *   rotate(slot)        planned key rotation: open the new channel first while the agents keep paying on the old
 *                       one, then switch the slot (no pause beyond nothing: the switch is one store write), retire
 *                       the old channel and close it with its final voucher (startExit; the payee's watcher answers
 *                       with closeByPayee at once).
 *   compromise(slot)    voucher key compromise: retire the old channel and destroy its key at once (signing on it
 *                       stops: the slot's agents pause), start its exit (bounds the attacker's window), open a new
 *                       channel with a new key in parallel, then switch the slot (agents resume). The pause is the
 *                       new open's finality plus the payee's registration. Loss is bounded by the old channel's
 *                       headroom (deposited - legitimately signed); every other vendor's channel has its own key.
 *   endRelationship     retire and exit (the payee closes with the final voucher; the funder finalizes otherwise).
 *
 * Refunds (unshielded, contract revision v0.4.0): a payee close that leaves a remainder puts the channel in
 * RefundPending, and the funder is responsible for its own refund. Once `startRefunds` runs, every unshielded channel
 * this funder opened (or adopted) that the chain state shows RefundPending gets finalizeExit from the funder's wallet,
 * found by a timer over chain state as well as by the RefundPending event, with exponential backoff and an attempt
 * cap (refunds.ts). Shielded refunds need the channel's refund key and stay with finalizeExit called by hand.
 *
 * Chain writes go through a FunderBackend per custody mode (unshielded ChannelOps / shielded ShieldedOps).
 */
import { checkChannelTotal, type ChainState, type ChannelOps, type TxOutcome, type ShieldedOps, type ShieldedChainState, type CoinKey } from '@mn-x402/chain';
import { Mutex } from './store.js';
import type { PolicySigner } from './policy-signer.js';
import { attributionFor, modeOf, type FunderSettings, type PlannedSlot } from './channel-plan.js';
import { RefundRetrier, type RefundPolicy } from './refunds.js';
import { checkRevision, revisionGuard, type RevisionSource } from '@mn-x402/contracts/verifier-keys';

/** A vendor (payee) as the funder opens channels to it. */
export interface VendorRef {
  /** The payTo the agents see (hex): payeeAddress (unshielded) or payout coin public key (shielded). */
  readonly payee: string;
  readonly payeeAuth: Uint8Array;
  /** Unshielded: the payee's address bytes. */
  readonly payeeAddress?: Uint8Array;
  /** Shielded: the payout key and the payee's record encryption key. */
  readonly payoutKey?: CoinKey;
  readonly payeeEnc?: unknown;
  /** Per-channel values drawn at each open (shielded: a fresh payee secret and record key per channel, FR-23). */
  readonly fresh?: () => Partial<Pick<VendorRef, 'payeeAuth' | 'payeeEnc'>>;
}

export interface OpenedChannel {
  readonly channelId: bigint; readonly txId: string; readonly totalMs: number;
  /** The channel's x402 facts (funder auth hash and open nonce), when the backend knows its funder auth. */
  readonly facts?: { readonly payer: string; readonly salt: bigint };
}

/** The funder's chain writes for one contract (custody mode). */
export interface FunderBackend {
  readonly custody: 'unshielded' | 'shielded';
  readonly contractAddress: string;
  readonly state: ChainState;
  /**
   * Revision check before every deposit (open, topUp and their batched forms): the contract runs this build's
   * circuits (verifier keys) and its maintenance authority is not open to anyone; a mismatch is refused with
   * ContractRevisionError before any tokens move. Read afresh each time, since a usable authority can replace keys;
   * a frozen deployment, which cannot, is read once (spec v0.5, *Maintenance authority*).
   *
   * Every open and top-up is also refused with ChannelTotalExceeded, before any tokens move, when it would bring the
   * channel's total past 2^127 - 1 (spec v0.5, Encoding; the contract accepts more).
   */
  readonly revision: RevisionSource;
  open(a: { vendor: VendorRef; voucherKey: unknown; amount: bigint; disputeWindow: bigint }): Promise<OpenedChannel>;
  topUp(channelId: bigint, amount: bigint): Promise<TxOutcome>;
  startExit(channelId: bigint, deadline: bigint): Promise<TxOutcome>;
  finalizeExit(channelId: bigint): Promise<TxOutcome>;
  /** Several opens in one transaction (when the backend can batch calls). */
  openMany?(as: ReadonlyArray<{ vendor: VendorRef; voucherKey: unknown; amount: bigint; disputeWindow: bigint }>): Promise<{ channelIds: bigint[]; txId: string; totalMs: number; facts?: Array<{ payer: string; salt: bigint }> }>;
  /** Several top-ups in one transaction. */
  topUpMany?(items: ReadonlyArray<{ channelId: bigint; amount: bigint }>): Promise<TxOutcome & { calls: number }>;
}

/**
 * One funder wallet cannot have two transactions spending deposit tokens in flight: the wallet selects the same
 * token coin for both and the node refuses one (measured on the devnet with a one-off probe). So the
 * token-spending calls (open, topUp and their batched forms) are serialized per backend, and batching recovers the
 * throughput. Unshielded exits and finalizations spend no tokens and stay concurrent; shielded ones are serialized too.
 */
const tokenLock = () => { const m = new Mutex(); return <T>(f: () => Promise<T>) => m.run(f); };
/** Token spends run the revision check first (once for a frozen deployment), then hold the wallet's token lock. */
const depositLock = (revision: RevisionSource, lock = tokenLock()) => {
  const guard = revisionGuard(revision);
  return <T>(f: () => Promise<T>) => lock(async () => { await guard.check(); return f(); });
};

/**
 * Each channel's total as this backend knows it (spec v0.5: at most 2^127 - 1), for the check before a deposit: the
 * larger of the chain state's `deposited` and what this backend deposited itself, since its own top-ups land before
 * the state's events report them. Deposits are serialized per backend (the token lock), so the count is exact.
 */
const channelTotals = (state: ChainState) => {
  const own = new Map<bigint, bigint>();
  const total = (id: bigint) => { const s = state.channel(id)?.deposited ?? 0n, o = own.get(id) ?? 0n; return s > o ? s : o; };
  return {
    /** Refuses a deposit past the limit; returns the total before it, for `landed`. */
    check: (id: bigint, amount: bigint) => { const before = total(id); checkChannelTotal(before, amount); return before; },
    /** A deposit landed: the channel's total is now `before + amount`. */
    landed: (id: bigint, before: bigint, amount: bigint) => { own.set(id, before + amount); },
  };
};

let nonceSeq = BigInt(Date.now()) << 20n;
const freshNonce = () => ++nonceSeq;

/**
 * `funderAuth`: the funder's auth hash (hex) for a channel, `funderAuthOf(funderSecret)`; given, every opened channel
 * reports its x402 facts (the auth hash and the open nonce), which FunderChannels registers with the policy signer.
 */
export function unshieldedFunderBackend(ops: ChannelOps, state: ChainState, o: { funderRefund: Uint8Array; nonce?: () => bigint; funderAuth?: () => string; revision: RevisionSource }): FunderBackend {
  const spend = depositLock(o.revision);
  const totals = channelTotals(state);
  const facts = (nonce: bigint) => (o.funderAuth ? { payer: o.funderAuth(), salt: nonce } : undefined);
  const args = (a: { vendor: VendorRef; voucherKey: unknown; amount: bigint; disputeWindow: bigint }) => {
    if (!a.vendor.payeeAddress) throw new Error('unshielded open needs the payee address');
    return { nonce: (o.nonce ?? freshNonce)(), voucherKey: a.voucherKey, payeeAuth: a.vendor.payeeAuth, payeeAddress: a.vendor.payeeAddress, funderRefund: o.funderRefund, amount: a.amount, disputeWindow: a.disputeWindow };
  };
  return {
    custody: 'unshielded', contractAddress: ops.contractAddress, state, revision: o.revision,
    open: (a) => spend(async () => {
      checkChannelTotal(0n, a.amount);
      const x = args(a); const r = await ops.open(x); totals.landed(r.channelId, 0n, a.amount);
      return { channelId: r.channelId, txId: r.txId, totalMs: r.totalMs, facts: facts(x.nonce) };
    }),
    topUp: (id, amount) => spend(async () => { const before = totals.check(id, amount); const r = await ops.topUp(id, amount); totals.landed(id, before, amount); return r; }),
    ...(ops.openMany ? { openMany: (as: ReadonlyArray<{ vendor: VendorRef; voucherKey: unknown; amount: bigint; disputeWindow: bigint }>) => spend(async () => {
      for (const a of as) checkChannelTotal(0n, a.amount);
      const xs = as.map(args);
      const r = await ops.openMany!(xs);
      r.channelIds.forEach((id, i) => totals.landed(id, 0n, as[i].amount));
      return { channelIds: r.channelIds, txId: r.txId, totalMs: r.totalMs, ...(o.funderAuth ? { facts: xs.map((x) => facts(x.nonce)!) } : {}) };
    }) } : {}),
    ...(ops.topUpMany ? { topUpMany: (items: ReadonlyArray<{ channelId: bigint; amount: bigint }>) => spend(async () => {
      const before = items.map((x) => totals.check(x.channelId, x.amount));
      const r = await ops.topUpMany!(items);
      items.forEach((x, i) => totals.landed(x.channelId, before[i], x.amount));
      return r;
    }) } : {}),
    startExit: (id, deadline) => ops.startExit(id, deadline),
    finalizeExit: (id) => ops.finalizeExit(id),
  };
}

/**
 * Shielded backend. `coin(value)` builds a fresh deposit coin; `refundKey()` returns a fresh refund key per
 * channel (SPEC rule 5); `channelSecret()` a fresh channel secret; `funderEnc` the funder's record key.
 */
export function shieldedFunderBackend(ops: ShieldedOps, state: ShieldedChainState, o: {
  /** The funder's record key, or a function drawing a fresh one per channel. */
  funderEnc: unknown | (() => unknown); coin: (value: bigint) => { nonce: Uint8Array; color: Uint8Array; value: bigint };
  refundKey: (channelIdHint?: bigint) => { key: CoinKey; encPk?: string }; channelSecret: () => bigint; nonce?: () => bigint;
  /** The channel's funder auth hash (hex) from its channel secret: funderAuthOf(channelFunderSecret(master, secret)). */
  funderAuth?: (channelSecret: bigint) => string;
  revision: RevisionSource;
}): FunderBackend {
  const refundKeys = new Map<bigint, { key: CoinKey; encPk?: string }>();
  const opening = (id: bigint) => { const x = state.opening(id); if (!x) throw new Error(`no opening for channel ${id}`); return x; };
  const spend = tokenLock(), deposit = depositLock(o.revision, spend); // one lock: every shielded treasury transaction is serialized
  const totals = channelTotals(state);
  return {
    custody: 'shielded', contractAddress: ops.contractAddress, state, revision: o.revision,
    open: (a) => deposit(async () => {
      if (!a.vendor.payoutKey || a.vendor.payeeEnc === undefined) throw new Error('shielded open needs the payout key and the payee record key');
      checkChannelTotal(0n, a.amount);
      const refund = o.refundKey();
      const nonce = (o.nonce ?? freshNonce)(), channelSecret = o.channelSecret();
      const r = await ops.open({
        nonce, voucherKey: a.voucherKey, payeeAuth: a.vendor.payeeAuth, funderEnc: typeof o.funderEnc === 'function' ? (o.funderEnc as () => unknown)() : o.funderEnc, payeeEnc: a.vendor.payeeEnc,
        coin: o.coin(a.amount), disputeWindow: a.disputeWindow, channelSecret, payoutKey: a.vendor.payoutKey, refundKey: refund.key,
      });
      refundKeys.set(r.channelId, refund);
      totals.landed(r.channelId, 0n, a.amount);
      await state.waitFor(r.channelId, (v) => v !== undefined, 300_000);
      return { channelId: r.channelId, txId: r.txId, totalMs: r.totalMs, ...(o.funderAuth ? { facts: { payer: o.funderAuth(channelSecret), salt: nonce } } : {}) };
    }),
    topUp: (id, amount) => deposit(async () => { const before = totals.check(id, amount); const r = await ops.topUp(id, o.coin(amount), opening(id)); totals.landed(id, before, amount); return r; }),
    // Shielded: every treasury transaction is serialized. An exit concurrent with an open from the same wallet was
    // refused on the devnet (the wallet's shielded balancing of the two collided), so a compromise runs exit, then open.
    startExit: (id, deadline) => spend(() => ops.startExit(id, deadline, opening(id))),
    finalizeExit: (id) => spend(() => { const k = refundKeys.get(id); if (!k) throw new Error(`no refund key for channel ${id}`); return ops.finalizeExit(id, opening(id), k.key, k.encPk); }),
  };
}

export interface SlotChannel {
  readonly slot: string;
  readonly contractAddress: string;
  readonly payee: string;
  readonly channelId: bigint;
  readonly openedTx: string;
  readonly agents: readonly string[];
}

export interface RotationReport {
  readonly slot: string;
  readonly kind: 'rotation' | 'compromise';
  readonly oldChannelId: bigint;
  readonly newChannelId: bigint;
  /** Wall-clock milliseconds from the start of the runbook. */
  readonly retiredAtMs: number;
  readonly openedAtMs: number;
  readonly switchedAtMs: number;
  /** Signing on the slot was impossible for this long (retired -> switched; 0 for a planned rotation). */
  readonly pauseMs: number;
  readonly openMs: number;
  readonly exitTx?: string;
  /** The old channel's final signed cumulative (what its close should settle). */
  readonly finalSigned: bigint;
}

export interface FunderChannelsOptions {
  readonly signer: PolicySigner;
  readonly backends: Readonly<Record<string, FunderBackend>>;
  readonly vendors: Readonly<Record<string, VendorRef>>;
  readonly settings?: FunderSettings;
  readonly disputeWindow: bigint;
  /** Initial deposit for a slot (e.g. its agents' combined burn over the refill horizon). */
  readonly deposit: (slot: PlannedSlot) => bigint;
  /** Called once a channel is open, before agents are routed to it: the payee registers it (out of band in the PoC). */
  readonly onOpened?: (c: SlotChannel & { attribution: 'v2' | 'any'; payeeAuth: string }) => Promise<void>;
  /** Exit deadline for a channel being closed (block time, Unix seconds). */
  readonly exitDeadline: () => bigint;
  readonly log?: (e: Record<string, unknown>) => void;
  /** Retries of a rejected submission (default 3 attempts, 15 s apart). */
  readonly retry?: { readonly attempts: number; readonly delayMs: number };
  /** Backoff and attempt cap for the funder's own refunds (finalizeExit after a payee close; refunds.ts defaults). */
  readonly refundPolicy?: Partial<RefundPolicy>;
  readonly now?: () => number;
  /** A refund landed (finalizeExit from the funder's wallet). */
  readonly onRefunded?: (contractAddress: string, channelId: bigint, r: TxOutcome) => void;
}

/**
 * Batches top-ups that arrive within `windowMs` (up to `maxBatch`, one per channel) into one transaction when the
 * backend can; otherwise each top-up is its own transaction. For DripFunder's `topUp`.
 */
/** Retries a call whose submission was rejected or lost (transport, DUST contention): default 3 attempts, 15 s apart. */
export async function retrySubmission<T>(f: () => Promise<T>, r: { attempts: number; delayMs: number } = { attempts: 3, delayMs: 15_000 }, onRetry?: (attempt: number, e: unknown) => void): Promise<T> {
  for (let i = 0; ; i++) {
    try { return await f(); } catch (e) {
      if (i >= r.attempts || !/Transaction submission|could not balance dust|disconnected from/i.test(String((e as any)?.message ?? e))) throw e;
      onRetry?.(i + 1, e);
      await new Promise((res) => setTimeout(res, r.delayMs));
    }
  }
}

export function batchedTopUp(backend: FunderBackend, o: { maxBatch: number; windowMs: number; onTx?: (r: TxOutcome & { calls: number }) => void; retry?: { attempts: number; delayMs: number }; log?: (e: Record<string, unknown>) => void }) {
  // A rejected submission never landed: rebuild and resubmit (bounded), as FunderChannels does for opens.
  const retry = <T>(f: () => Promise<T>) => retrySubmission(f, o.retry, (attempt, e) => o.log?.({ event: 'top-up-retry', attempt, error: String((e as any)?.message ?? e).slice(0, 200) }));
  if (!backend.topUpMany || o.maxBatch <= 1) {
    return async (channelId: bigint, amount: bigint): Promise<TxOutcome> => { const r = await retry(() => backend.topUp(channelId, amount)); o.onTx?.({ ...r, calls: 1 }); return r; };
  }
  const many = (items: ReadonlyArray<{ channelId: bigint; amount: bigint }>) => retry(() => backend.topUpMany!(items));
  const pending: Array<{ channelId: bigint; amount: bigint; resolve: (r: TxOutcome) => void; reject: (e: unknown) => void }> = [];
  let timer: NodeJS.Timeout | undefined;
  const flush = () => {
    if (timer) { clearTimeout(timer); timer = undefined; }
    const group = pending.splice(0, o.maxBatch);
    if (pending.length) timer = setTimeout(flush, o.windowMs);
    if (!group.length) return;
    many(group.map(({ channelId, amount }) => ({ channelId, amount }))).then(
      (r) => { o.onTx?.(r); for (const g of group) g.resolve(r); },
      (e) => { for (const g of group) g.reject(e); });
  };
  return (channelId: bigint, amount: bigint): Promise<TxOutcome> => new Promise((resolve, reject) => {
    if (pending.some((p) => p.channelId === channelId)) { reject(new Error(`a top-up of channel ${channelId} is already pending`)); return; }
    pending.push({ channelId, amount, resolve, reject });
    if (pending.length >= o.maxBatch) flush(); else timer ??= setTimeout(flush, o.windowMs);
  });
}

export class FunderChannels {
  private readonly slots = new Map<string, SlotChannel>();
  private readonly plans = new Map<string, PlannedSlot>();
  readonly rotations: RotationReport[] = [];
  /** Every unshielded channel this funder opened or adopted, until the chain shows it Closed (refunds). */
  private readonly owned = new Map<string, { contract: string; channelId: bigint }>();
  private readonly retriers = new Map<string, RefundRetrier>();
  private refundTimer?: NodeJS.Timeout;
  private readonly unsubs: Array<() => void> = [];

  constructor(private readonly o: FunderChannelsOptions) {}

  private own(contract: string, channelId: bigint) {
    if (this.backend(contract).custody === 'unshielded') this.owned.set(`${contract.toLowerCase()}:${channelId}`, { contract, channelId });
  }
  private retrier(contract: string): RefundRetrier {
    const k = contract.toLowerCase();
    let r = this.retriers.get(k);
    if (!r) {
      const b = this.backend(contract);
      r = new RefundRetrier({
        who: 'funder', submit: (id) => b.finalizeExit(id), status: (id) => b.state.channel(id)?.status,
        policy: this.o.refundPolicy, now: this.o.now, log: this.o.log,
        onRefunded: (id, x) => this.o.onRefunded?.(b.contractAddress, id, x),
      });
      this.retriers.set(k, r);
    }
    return r;
  }
  /** Service startup: the revision check of every contract this funder deposits into (each backend's source). */
  async verifyRevisions(): Promise<void> { for (const b of new Set(Object.values(this.o.backends))) await checkRevision(b.revision); }

  /** The funder's refund retrier for a contract (attempt state; tests and operators). */
  refunds(contract: string) { return this.retrier(contract); }

  /**
   * One pass over the funder's unshielded channels: each the chain state shows RefundPending gets finalizeExit (not
   * awaited; one attempt in flight per channel, backoff and cap in RefundRetrier); Closed channels are dropped.
   */
  refundTick() {
    for (const [k, { contract, channelId }] of this.owned) {
      let status: string | undefined;
      try { status = this.backend(contract).state.channel(channelId)?.status; } catch (e) { this.o.log?.({ event: 'refund-state-error', channelId: String(channelId), error: String((e as Error)?.message ?? e).slice(0, 200) }); continue; }
      if (status === 'Closed') { this.owned.delete(k); continue; }
      if (status === 'RefundPending') void this.retrier(contract).poke(channelId);
    }
  }

  /** Starts the funder's refunds: a RefundPending event acts at once, and a timer over chain state catches the rest. */
  startRefunds(tickMs = 30_000) {
    for (const b of new Set(Object.values(this.o.backends))) {
      if (b.custody !== 'unshielded') continue;
      this.unsubs.push(b.state.subscribe((e) => {
        if (e.event.type === 'RefundPending' && this.owned.has(`${b.contractAddress.toLowerCase()}:${e.event.channelId}`)) void this.retrier(b.contractAddress).poke(e.event.channelId);
      }));
    }
    this.refundTick();
    if (tickMs > 0) this.refundTimer = setInterval(() => this.refundTick(), tickMs);
  }
  stopRefunds() { for (const u of this.unsubs.splice(0)) u(); if (this.refundTimer) clearInterval(this.refundTimer); this.refundTimer = undefined; }

  get mode() { return modeOf(this.o.settings); }
  channel(slot: string) { return this.slots.get(slot); }
  all(): SlotChannel[] { return [...this.slots.values()]; }

  private backend(contract: string) {
    const b = this.o.backends[contract.toLowerCase()] ?? this.o.backends[contract];
    if (!b) throw new Error(`no funder backend for contract ${contract}`);
    return b;
  }
  private vendor(payee: string) {
    const v = this.o.vendors[payee.toLowerCase()] ?? this.o.vendors[payee];
    if (!v) throw new Error(`unknown vendor ${payee}`);
    return v;
  }

  /** Opens one channel with a fresh key for `slot`; routes the slot to it unless `activate` is false. */
  private async openFor(p: PlannedSlot, activate = true): Promise<SlotChannel & { openMs: number }> {
    const b = this.backend(p.contract);
    const { keyId, voucherKey } = await this.o.signer.createChannelKey();
    const t0 = performance.now();
    const base = this.vendor(p.payee), vendor = base.fresh ? { ...base, ...base.fresh() } : base;
    const opened = await this.retrying(`open ${p.slot}`, () => b.open({ vendor, voucherKey, amount: this.o.deposit(p), disputeWindow: this.o.disputeWindow }));
    await b.state.waitFor(opened.channelId, (v) => v?.status === 'Open', 300_000);
    const attribution = attributionFor(modeOf(this.o.settings));
    const c: SlotChannel = { slot: p.slot, contractAddress: b.contractAddress, payee: p.payee, channelId: opened.channelId, openedTx: opened.txId, agents: p.agents };
    this.own(b.contractAddress, opened.channelId);
    this.o.signer.bindChannel({ keyId, contractAddress: b.contractAddress, channelId: opened.channelId, payee: p.payee, slot: p.slot, activate: false, attribution, ...(opened.facts ? { facts: opened.facts } : {}) });
    await this.o.onOpened?.({ ...c, attribution, payeeAuth: Buffer.from(vendor.payeeAuth).toString('hex') });
    if (activate) this.o.signer.switchSlot(p.slot, b.contractAddress, opened.channelId);
    this.o.log?.({ event: 'channel-opened', slot: p.slot, channelId: String(opened.channelId), txId: opened.txId, agents: p.agents.length });
    return { ...c, openMs: Math.round(performance.now() - t0) };
  }

  /**
   * A rejected submission never landed, so it is rebuilt and resubmitted (bounded). Seen on the devnet: a shielded open
   * right after another treasury transaction was refused with a generic submission error.
   */
  private retrying<T>(what: string, f: () => Promise<T>): Promise<T> {
    return retrySubmission(f, this.o.retry, (attempt, e) => this.o.log?.({ event: 'funder-retry', what, attempt, error: String((e as any)?.message ?? e).slice(0, 200) }));
  }

  /**
   * Opens every planned slot that has no channel yet. With `batch` > 1 and a backend that batches calls, up to
   * `batch` opens go into one transaction; otherwise one open per transaction (token spends are serialized per wallet).
   */
  async ensure(plan: readonly PlannedSlot[], concurrency = 4, batch = 1): Promise<SlotChannel[]> {
    const todo = plan.filter((p) => !this.slots.has(p.slot));
    for (const p of plan) this.plans.set(p.slot, p);
    const b0 = todo.length ? this.backend(todo[0].contract) : undefined;
    if (batch > 1 && b0?.openMany && todo.every((p) => p.contract === todo[0].contract)) {
      for (let i = 0; i < todo.length; i += batch) {
        const group = todo.slice(i, i + batch);
        const keys = await Promise.all(group.map(() => this.o.signer.createChannelKey()));
        const vendors = group.map((p) => { const v = this.vendor(p.payee); return v.fresh ? { ...v, ...v.fresh() } : v; });
        const r = await b0.openMany(group.map((p, j) => ({ vendor: vendors[j], voucherKey: keys[j].voucherKey, amount: this.o.deposit(p), disputeWindow: this.o.disputeWindow })));
        const attribution = attributionFor(modeOf(this.o.settings));
        await Promise.all(group.map(async (p, j) => {
          const channelId = r.channelIds[j];
          await b0.state.waitFor(channelId, (v) => v?.status === 'Open', 300_000);
          const c: SlotChannel = { slot: p.slot, contractAddress: b0.contractAddress, payee: p.payee, channelId, openedTx: r.txId, agents: p.agents };
          this.own(b0.contractAddress, channelId);
          this.o.signer.bindChannel({ keyId: keys[j].keyId, contractAddress: b0.contractAddress, channelId, payee: p.payee, slot: p.slot, activate: false, attribution, ...(r.facts ? { facts: r.facts[j] } : {}) });
          await this.o.onOpened?.({ ...c, attribution, payeeAuth: Buffer.from(vendors[j].payeeAuth).toString('hex') });
          this.o.signer.switchSlot(p.slot, b0.contractAddress, channelId);
          this.slots.set(p.slot, c);
        }));
        this.o.log?.({ event: 'channels-opened', calls: group.length, txId: r.txId, totalMs: r.totalMs });
      }
      return plan.map((p) => this.slots.get(p.slot)!);
    }
    let i = 0;
    const worker = async () => {
      for (;;) {
        const p = todo[i++];
        if (!p) return;
        const c = await this.openFor(p);
        this.slots.set(p.slot, c);
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, todo.length) }, worker));
    return plan.map((p) => this.slots.get(p.slot)!);
  }

  /** Records a channel opened elsewhere (recovery): binds nothing, just tracks it. */
  adopt(c: SlotChannel, plan: PlannedSlot) { this.slots.set(c.slot, c); this.plans.set(c.slot, plan); this.own(c.contractAddress, c.channelId); }

  /** Planned key rotation: the new channel is open before the agents move, so they never pause. */
  async rotate(slot: string): Promise<RotationReport> {
    const old = this.need(slot);
    const t0 = performance.now(), at = () => Math.round(performance.now() - t0);
    const next = await this.openFor(this.plans.get(slot)!, false);
    const openedAtMs = at();
    this.o.signer.switchSlot(slot, next.contractAddress, next.channelId);
    const switchedAtMs = at();
    const fin = await this.o.signer.retireChannel(old.contractAddress, old.channelId, { destroyKey: true, drain: true });
    const retiredAtMs = at();
    const exit = await this.retrying(`exit ${old.channelId}`, () => this.backend(old.contractAddress).startExit(old.channelId, this.o.exitDeadline()));
    this.slots.set(slot, next);
    const r: RotationReport = { slot, kind: 'rotation', oldChannelId: old.channelId, newChannelId: next.channelId, retiredAtMs, openedAtMs, switchedAtMs, pauseMs: 0, openMs: next.openMs, exitTx: exit.txId, finalSigned: fin.latestSignedCumulative };
    this.rotations.push(r);
    this.o.log?.({ event: 'rotated', ...r, oldChannelId: String(r.oldChannelId), newChannelId: String(r.newChannelId), finalSigned: String(r.finalSigned) });
    return r;
  }

  /** Voucher key compromise: stop at once, exit the old channel, open a new one in parallel, then resume. */
  async compromise(slot: string): Promise<RotationReport> {
    const old = this.need(slot);
    const t0 = performance.now(), at = () => Math.round(performance.now() - t0);
    const fin = await this.o.signer.retireChannel(old.contractAddress, old.channelId, { destroyKey: true });
    const retiredAtMs = at();
    const [exit, next] = await Promise.all([
      this.retrying(`exit ${old.channelId}`, () => this.backend(old.contractAddress).startExit(old.channelId, this.o.exitDeadline())),
      this.openFor(this.plans.get(slot)!, false),
    ]);
    const openedAtMs = at();
    this.o.signer.switchSlot(slot, next.contractAddress, next.channelId);
    const switchedAtMs = at();
    this.slots.set(slot, next);
    const r: RotationReport = { slot, kind: 'compromise', oldChannelId: old.channelId, newChannelId: next.channelId, retiredAtMs, openedAtMs, switchedAtMs, pauseMs: switchedAtMs - retiredAtMs, openMs: next.openMs, exitTx: exit.txId, finalSigned: fin.latestSignedCumulative };
    this.rotations.push(r);
    this.o.log?.({ event: 'compromise-rotated', ...r, oldChannelId: String(r.oldChannelId), newChannelId: String(r.newChannelId), finalSigned: String(r.finalSigned) });
    return r;
  }

  /** Relationship end: no more signing on the slot's channel, then its exit (the payee closes with the final voucher). */
  async endRelationship(slot: string): Promise<{ exitTx: string; finalSigned: bigint }> {
    const old = this.need(slot);
    const fin = await this.o.signer.retireChannel(old.contractAddress, old.channelId, { destroyKey: true });
    const exit = await this.retrying(`exit ${old.channelId}`, () => this.backend(old.contractAddress).startExit(old.channelId, this.o.exitDeadline()));
    this.slots.delete(slot);
    return { exitTx: exit.txId, finalSigned: fin.latestSignedCumulative };
  }

  private need(slot: string) {
    const c = this.slots.get(slot);
    if (!c) throw new Error(`slot ${slot} has no channel`);
    return c;
  }
}
