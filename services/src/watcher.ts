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
 * Channel manager and watcher (FR-08, SPEC "Channel manager and watcher"), a
 * payee job. Subscribes to chain state (events) and:
 *   - on ExitStarted for a served channel (event, or the ledger timer): closes at once with closeByPayee
 *     and the latest voucher (claim is refused while Exiting, SR-12); a manager without close
 *     permission (a claim-only delegate) alerts the payee instead;
 *   - on each tick: settles when unclaimed value (latest accepted - claimed)
 *     reaches the threshold or the settle interval has passed, and closes with
 *     closeByPayee when the channel has been idle for idleCloseMs;
 *   - alerts when an exiting channel has less than 25% of its dispute window left.
 *   - leaves an unshielded RefundPending channel to the funder, who submits its own refund (finalizeExit);
 *     with the opt-in `payeeRefunds` it starts one too, outside the tick, with bounded backoff.
 * Every settlement goes through a facilitator port: the in-process Facilitator (and its
 * proving queue), or a remote shared facilitator over the x402 facilitator wire (M3).
 */
import type { ChainState, ChannelRegistry, ObservedEvent } from '@mn-x402/chain';
import { fieldToWire, x402Error } from '@mn-x402/sdk';
import type { SettlementPort, SettleResult } from './facilitator.js';
import type { PayeeGate } from './payee.js';
import { AppendLog } from './store.js';
import { RefundRetrier, type RefundPolicy } from './refunds.js';

/**
 * A period-end cut-off (long-lived channels): the on-chain anchor that ends a period for one channel. `cumulative`
 * and `receiptHead` are the last voucher accepted before the boundary; `anchored` says how the chain anchors it:
 *   'claim'     a period-end claim of exactly that voucher (txId)
 *   'existing'  an earlier claim already settled exactly that voucher
 *   'genesis'   nothing was accepted before the boundary (cumulative 0, the channel's start)
 *   'unanchored' a claim past the boundary landed first, or the channel was exiting: the auditor flags it
 */
export interface PeriodCutoff {
  readonly kind: 'period-cutoff';
  readonly boundary: string;
  readonly boundaryMs: number;
  readonly contractAddress: string;
  readonly channelId: bigint;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
  readonly anchored: 'claim' | 'existing' | 'genesis' | 'unanchored';
  readonly txId?: string;
}

export interface ManagerOptions {
  readonly chain: ChainState;
  readonly gate: PayeeGate;
  readonly facilitator: SettlementPort;
  /** Settle when latest accepted - claimed >= this. */
  readonly settleThreshold: bigint;
  /** Settle any unclaimed value at least this often (ms); 0 disables. */
  readonly settleIntervalMs: number;
  /** Close cooperatively after this long with no new receipt (ms); 0 disables. */
  readonly idleCloseMs: number;
  /** Dispute window per channel (from its terms), for the 25% alert. */
  readonly disputeWindow: (channelId: bigint) => bigint | undefined;
  readonly now?: () => number;
  /**
   * SR-06: contract state, read on a timer as well as events (an indexer may delay or withhold an
   * ExitStarted event). When given, each served channel's status is confirmed from the ledger every
   * `ledgerCheckMs` (default 30 s) and an exit seen there is settled at once.
   */
  readonly registry?: ChannelRegistry;
  readonly ledgerCheckMs?: number;
  /** SR-06: settle whenever unsettled credit (accepted cumulative - claimed) exceeds this share of deposited (default 0.1). 0 disables. */
  readonly creditCapFraction?: number;
  /**
   * `kind` 'deadline': less than 25% of the dispute window remains. 'exit-needs-payee': an exit started and this
   * manager cannot settle it (claim is refused while Exiting and it has no close permission: a claim-only
   * delegate), so the payee must closeByPayee itself (SR-12).
   */
  readonly onAlert?: (a: { channelId: bigint; remainingS: bigint; windowS: bigint; source?: 'event' | 'ledger'; kind?: 'deadline' | 'exit-needs-payee' }) => void;
  /**
   * Long-lived channels: the next accounting period boundary after `afterMs` (on `now`'s clock). At each boundary
   * every served channel gets a period-end claim of exactly the last voucher accepted before it (the cut-off),
   * and ordinary settlement of that channel waits until the cut-off is anchored. Channels are not closed per period.
   */
  readonly nextPeriodEnd?: (afterMs: number) => number;
  /** Append-only JSONL of the cut-offs (the audit viewer's period input). */
  readonly cutoffLog?: string;
  readonly onCutoff?: (c: PeriodCutoff) => void;
  readonly onSettled?: (r: SettleResult & { reason: string }) => void;
  readonly onError?: (e: unknown, channelId: bigint, reason: string) => void;
  /**
   * Opt-in (off by default): the payee side also submits finalizeExit for an unshielded RefundPending channel. The
   * refund is the funder's responsibility (FunderChannels submits it from the funder's wallet); a payee that turns this
   * on pays the DUST. It runs through the facilitator's ordinary settlement wallet and 'normal' lane (never the SR-06
   * reserve or the 'exit' lane), outside the tick (never awaited before exit handling), with bounded backoff.
   */
  readonly payeeRefunds?: boolean | Partial<RefundPolicy>;
  /** Structured log for the opt-in refunds (failures with their reason; giving up at level 'alert'). */
  readonly log?: (e: Record<string, unknown>) => void;
  /** An unshielded RefundPending remainder was paid by this manager (opt-in payeeRefunds; finalizeExit landed). */
  readonly onRefunded?: (channelId: bigint) => void;
}

export class ChannelManager {
  /** Every event the watcher received, by type (test: the watcher receives each event type). */
  readonly seen: ObservedEvent[] = [];
  private readonly inFlight = new Set<bigint>();
  private readonly lastSettleAt = new Map<bigint, number>();
  /** Cumulative this manager has already settled per channel: the event view's `claimed` can lag a finalized claim. */
  private readonly settledUpTo = new Map<bigint, bigint>();
  /** Channels this manager closed (closeByPayee landed), and exits it could not settle and alerted about. */
  private readonly closed = new Set<bigint>();
  private readonly exitAlerted = new Set<bigint>();
  private readonly lastActivity = new Map<bigint, { cumulative: bigint; at: number }>();
  private readonly alerted = new Set<bigint>();
  private readonly ledgerCheckedAt = new Map<bigint, number>();
  /** Channels the ledger shows Exiting before the event did (status, deadline). */
  private readonly ledgerExit = new Map<bigint, bigint>();
  private unsub?: () => void;
  private timer?: NodeJS.Timeout;
  private readonly now: () => number;
  /** The next period boundary, and the boundaries each channel still has to cut off (in order). */
  private periodEnd?: number;
  private readonly pendingCuts = new Map<bigint, number[]>();
  private readonly cutoffs?: AppendLog<PeriodCutoff>;
  /** Every cut-off this manager recorded. */
  readonly cutoffRecords: PeriodCutoff[] = [];

  /** Opt-in payee refunds (ManagerOptions.payeeRefunds); undefined when off. */
  readonly refunds?: RefundRetrier;

  constructor(private readonly o: ManagerOptions) {
    this.now = o.now ?? Date.now;
    const f = o.facilitator;
    if (o.payeeRefunds && f.finalize && (f.canFinalize?.() ?? false)) {
      this.refunds = new RefundRetrier({
        who: 'payee', submit: (id) => f.finalize!(id), status: (id) => o.chain.channel(id)?.status,
        policy: typeof o.payeeRefunds === 'object' ? o.payeeRefunds : undefined, log: o.log, now: this.now,
        onRefunded: (id) => o.onRefunded?.(id),
      });
    }
    this.periodEnd = o.nextPeriodEnd?.(this.now());
    if (o.cutoffLog) this.cutoffs = new AppendLog(o.cutoffLog);
  }

  start(tickMs = 1_000) {
    this.unsub = this.o.chain.subscribe((e) => {
      this.seen.push(e);
      if (e.event.type === 'ExitStarted' && this.o.gate.servedChannels().includes(e.event.channelId)) {
        void this.exitClose(e.event.channelId, 'exit-started');
      }
    });
    if (tickMs > 0) this.timer = setInterval(() => void this.tick(), tickMs);
  }

  /** Service startup: the revision check of the contract this manager settles on (its gate's), then `start`. */
  async verifyAndStart(tickMs = 1_000) { await this.verifyRevision(); this.start(tickMs); }
  /** The revision check of this manager's contract (PayeeGate.verifyRevision); throws ContractRevisionError. */
  verifyRevision() { return this.o.gate.verifyRevision(); }

  stop() { this.unsub?.(); if (this.timer) clearInterval(this.timer); }

  /** One pass over served channels. Exposed for tests (deterministic clock). */
  async tick() {
    if (this.o.nextPeriodEnd && this.periodEnd !== undefined) {
      while (this.now() >= this.periodEnd) {
        for (const id of this.o.gate.servedChannels()) this.pendingCuts.set(id, [...(this.pendingCuts.get(id) ?? []), this.periodEnd]);
        this.periodEnd = this.o.nextPeriodEnd(this.periodEnd);
      }
    }
    for (const id of this.o.gate.servedChannels()) {
      let view;
      try { view = this.o.chain.channel(id); } catch (e) { this.o.onError?.(e, id, 'chain-state'); continue; } // one channel failing closed never stops the others

      // RefundPending: the funder submits its own refund. With the opt-in, the payee side starts one too, never awaited.
      if (view?.status === 'RefundPending') { this.pendingCuts.delete(id); void this.refunds?.poke(id); continue; }
      if (!view || view.status === 'Closed') { this.pendingCuts.delete(id); continue; }
      const cuts = this.pendingCuts.get(id);
      if (cuts?.length) {
        // Period-end cut-off first; ordinary settlement waits so nothing past the boundary is claimed before it.
        if (await this.cutoff(id, cuts[0])) cuts.shift();
        if (cuts.length) continue;
      }
      await this.checkLedger(id, view.status);
      const latest = this.o.gate.latestVoucher(id);
      const now = this.now();
      const act = this.lastActivity.get(id);
      if (latest && (!act || act.cumulative !== latest.cumulative)) this.lastActivity.set(id, { cumulative: latest.cumulative, at: now });
      if (!this.lastActivity.has(id)) this.lastActivity.set(id, { cumulative: 0n, at: now });
      const unclaimed = (latest?.cumulative ?? 0n) - view.claimed;

      const exitDeadline = view.status === 'Exiting' ? view.exitDeadline : this.ledgerExit.get(id);
      if (exitDeadline !== undefined) {
        const window = this.o.disputeWindow(id);
        const remaining = exitDeadline - BigInt(Math.floor(now / 1000));
        if (window !== undefined && remaining * 4n < window && !this.alerted.has(id)) {
          this.alerted.add(id);
          this.o.onAlert?.({ channelId: id, remainingS: remaining, windowS: window, kind: 'deadline' });
        }
        await this.exitClose(id, view.status === 'Exiting' ? 'exiting' : 'exit-ledger');
        continue;
      }
      if (unclaimed > 0n && unclaimed >= this.o.settleThreshold) { await this.settle(id, 'threshold'); continue; }
      const cap = this.o.creditCapFraction ?? 0.1;
      if (unclaimed > 0n && cap > 0 && unclaimed * 1_000_000n > view.deposited * BigInt(Math.round(cap * 1_000_000))) { await this.settle(id, 'credit-cap'); continue; }
      const since = now - (this.lastSettleAt.get(id) ?? this.lastActivity.get(id)!.at);
      if (unclaimed > 0n && this.o.settleIntervalMs > 0 && since >= this.o.settleIntervalMs) { await this.settle(id, 'interval'); continue; }
      if (this.o.idleCloseMs > 0 && now - this.lastActivity.get(id)!.at >= this.o.idleCloseMs) await this.close(id, 'idle');
    }
  }

  /**
   * The period-end claim for one channel and boundary: settles exactly the last voucher accepted before the
   * boundary (unless an earlier claim already did) and records the cut-off. False to retry on the next tick.
   */
  async cutoff(id: bigint, boundaryMs: number): Promise<boolean> {
    const view = this.o.chain.channel(id);
    if (!view || this.inFlight.has(id)) return false;
    const v = this.o.gate.voucherBefore(id, boundaryMs);
    const claimed = view.claimed > (this.settledUpTo.get(id) ?? 0n) ? view.claimed : (this.settledUpTo.get(id) ?? 0n);
    const base = { kind: 'period-cutoff' as const, boundary: new Date(boundaryMs).toISOString(), boundaryMs, contractAddress: this.o.gate.cfg.contractAddress, channelId: id };
    let rec: PeriodCutoff;
    if (!v) rec = { ...base, cumulative: 0n, receiptHead: 0n, anchored: claimed === 0n ? 'genesis' : 'unanchored' };
    else if (claimed === v.cumulative) rec = { ...base, cumulative: v.cumulative, receiptHead: v.receiptHead, anchored: 'existing' };
    else if (claimed > v.cumulative || view.status !== 'Open') rec = { ...base, cumulative: v.cumulative, receiptHead: v.receiptHead, anchored: 'unanchored' };
    else {
      this.inFlight.add(id);
      try {
        const r = await this.o.facilitator.settle(v, { lane: 'normal' });
        this.lastSettleAt.set(id, this.now());
        this.settledUpTo.set(id, v.cumulative);
        this.o.onSettled?.({ ...r, reason: 'period-end' });
        rec = { ...base, cumulative: v.cumulative, receiptHead: v.receiptHead, anchored: 'claim', txId: r.txId };
      } catch (e) { this.o.onError?.(e, id, 'period-end'); return false; }
      finally { this.inFlight.delete(id); }
    }
    this.cutoffRecords.push(rec);
    this.cutoffs?.append(rec);
    this.o.onCutoff?.(rec);
    return true;
  }

  /** SR-06: confirm the channel's status from contract state (rate-limited); an exit seen only there is acted on. */
  private async checkLedger(id: bigint, eventStatus: string) {
    if (!this.o.registry) return;
    const now = this.now();
    if (now - (this.ledgerCheckedAt.get(id) ?? -Infinity) < (this.o.ledgerCheckMs ?? 30_000)) return;
    this.ledgerCheckedAt.set(id, now);
    try {
      const l = await this.o.registry.ledgerSnapshot(id);
      if (l?.status === 'Exiting' && eventStatus !== 'Exiting') {
        if (!this.ledgerExit.has(id)) this.o.onAlert?.({ channelId: id, remainingS: l.exitDeadline - BigInt(Math.floor(now / 1000)), windowS: l.disputeWindow, source: 'ledger' });
        this.ledgerExit.set(id, l.exitDeadline);
      }
    } catch (e) { this.o.onError?.(e, id, 'ledger-check'); }
  }

  /**
   * SR-12 / FR-08: an exit (event or ledger timer) is settled at once with closeByPayee and the latest voucher,
   * since claim is refused while Exiting. A manager that cannot close (a claim-only delegate) alerts the payee.
   * The close pays the payee only; in unshielded mode the remainder waits RefundPending for the funder's own
   * finalizeExit (the payee submits it only with the opt-in `payeeRefunds`). Before contract revision v0.4.0
   * (option A) the refund was paid in the close itself, which a funder could block (SR-04c,
   * docs/audit/unshielded-close-split.md).
   */
  async exitClose(id: bigint, reason: string): Promise<SettleResult | undefined> {
    if (this.closed.has(id)) return undefined;
    if (!(this.o.facilitator.canClose?.(id) ?? true)) {
      if (!this.exitAlerted.has(id)) {
        this.exitAlerted.add(id);
        const view = this.o.chain.channel(id), window = this.o.disputeWindow(id) ?? 0n;
        const deadline = view?.status === 'Exiting' ? view.exitDeadline : this.ledgerExit.get(id);
        this.o.onAlert?.({ channelId: id, remainingS: (deadline ?? 0n) - BigInt(Math.floor(this.now() / 1000)), windowS: window, kind: 'exit-needs-payee' });
      }
      return undefined;
    }
    return this.close(id, reason, 'exit');
  }

  /** A facilitator's `withdrawal_pending` refusal (spec v0.5, *Pending withdrawals*). */
  private static isExitRefusal(e: unknown) { return (e as { reason?: unknown })?.reason === x402Error('withdrawal_pending'); }

  /**
   * After a facilitator's `withdrawal_pending`: the facilitator's word alone never closes a channel. The status is read
   * from chain state first, the contract's ledger when this manager has a registry (it does not trail the events),
   * else its event view. Exiting: recorded as an exit seen and closed at once. Anything else: a warning naming the
   * facilitator, and no action.
   */
  async confirmExitRefusal(id: bigint): Promise<SettleResult | undefined> {
    let status: string | undefined, deadline: bigint | undefined;
    try {
      const l = this.o.registry ? await this.o.registry.ledgerSnapshot(id) : undefined;
      const v = l ? undefined : this.o.chain.channel(id);
      status = l?.status ?? v?.status;
      deadline = l?.status === 'Exiting' ? l.exitDeadline : v?.status === 'Exiting' ? v.exitDeadline : undefined;
    } catch (e) { this.o.onError?.(e, id, 'withdrawal-pending-check'); return undefined; }
    if (status !== 'Exiting') {
      this.o.log?.({ level: 'warning', event: 'withdrawal-pending-unconfirmed', facilitator: this.o.facilitator.name ?? 'unnamed facilitator', channelId: fieldToWire(id), chainStatus: status ?? 'unknown',
        note: 'the facilitator answered withdrawal_pending but chain state does not show the channel exiting: no action taken' });
      return undefined;
    }
    if (deadline !== undefined && !this.ledgerExit.has(id)) this.ledgerExit.set(id, deadline);
    return this.exitClose(id, 'withdrawal-pending');
  }

  /** Settles the latest accepted voucher if it raises claimed (claim: Open channels only, SR-12). One settlement per channel at a time. */
  async settle(id: bigint, reason: string): Promise<SettleResult | undefined> {
    const v = this.o.gate.latestVoucher(id);
    const view = this.o.chain.channel(id);
    if (!v || !view || v.cumulative <= view.claimed || v.cumulative <= (this.settledUpTo.get(id) ?? 0n) || view.status !== 'Open' || this.ledgerExit.has(id) || this.inFlight.has(id)) return undefined;
    this.inFlight.add(id);
    let exiting = false;
    try {
      const r = await this.o.facilitator.settle(v, { lane: 'normal' });
      this.lastSettleAt.set(id, this.now());
      this.settledUpTo.set(id, v.cumulative);
      this.o.onSettled?.({ ...r, reason });
      return r;
    } catch (e) { exiting = ChannelManager.isExitRefusal(e); this.o.onError?.(e, id, reason); return undefined; }
    finally {
      this.inFlight.delete(id);
      // The facilitator says the funder started an exit: close at once if chain state confirms it (confirmExitRefusal).
      if (exiting) void this.confirmExitRefusal(id);
    }
  }

  /** Cooperative close: the latest voucher if it is unsettled, otherwise claimed with no signature. Also the exit settlement. */
  async close(id: bigint, reason: string, lane: 'normal' | 'exit' = 'normal'): Promise<SettleResult | undefined> {
    const view = this.o.chain.channel(id);
    if (!view || (view.status !== 'Open' && view.status !== 'Exiting') || this.closed.has(id) || this.inFlight.has(id)) return undefined;
    const latest = this.o.gate.latestVoucher(id);
    const v = latest && latest.cumulative > view.claimed
      ? latest
      : { channelId: id, cumulative: view.claimed, receiptHead: view.receiptHead, sig: latest?.sig ?? null };
    if (v.sig === null) return undefined; // nothing was ever accepted: no voucher shape to send; leave it to the funder's exit
    this.inFlight.add(id);
    try {
      const r = await this.o.facilitator.close(v, { lane });
      this.closed.add(id);
      this.o.onSettled?.({ ...r, reason });
      return r;
    } catch (e) { this.o.onError?.(e, id, reason); return undefined; }
    finally { this.inFlight.delete(id); }
  }
}
