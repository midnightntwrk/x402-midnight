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
 * Chain-state interface (SPEC build rule 13). Services read a channel's
 * deposited / claimed / status ONLY through ChainState; no service parses events
 * or ledger fields itself. This file is the one place that decodes channel
 * events (Misc v1, contracts/src/channel.ts).
 *
 * Unshielded implementation: a projection of the contract's Misc events (rule 7:
 * subscribe, never poll ledger state). Every field a service needs is in the
 * events: ChannelOpened/ToppedUp carry deposited, Claimed carries cumulative and
 * receiptHead, ExitStarted the deadline, ChannelClosed the refund and final
 * claimed amount. A shielded implementation (decrypting the party's own
 * records) can implement the same interface later.
 *
 * Fail closed: an event this decoder rejects (unknown version, name or close
 * kind) or an event that contradicts the projection stops the projection, and
 * every later read throws ChainStateError, so no service signs, accepts or
 * settles against state it could not verify.
 */
import { decodeIndexerEvent, contractModule, type BuildName, type ChannelEvent } from '@mn-x402/contracts/channel';
import { readContractState } from './providers.js';
import { verifierKeyHash, type DeployedContract, type ManifestContract, type RevisionSource } from '@mn-x402/contracts/verifier-keys';

export type ChannelStatus = 'Open' | 'Exiting' | 'Closed' | 'RefundPending';

export interface ChannelView {
  readonly channelId: bigint;
  readonly deposited: bigint;
  readonly claimed: bigint;
  readonly receiptHead: bigint;
  readonly status: ChannelStatus;
  readonly exitDeadline?: bigint;
  readonly refunded?: bigint;
}

/** A decoded event with its indexer cursor and the projection after applying it. */
export interface ObservedEvent {
  readonly id: number;
  readonly transactionId?: number | string;
  readonly event: ChannelEvent;
  readonly view: ChannelView;
}

/** A Misc event as the indexer serves it (hex name, hex payload). */
export interface RawContractEvent {
  readonly id: number;
  readonly transactionId?: number | string;
  readonly name: string;
  readonly payload: string;
}

export interface EventSource {
  /**
   * Streams the contract's Misc events from the start of history, then live.
   * Resolves with the id of the newest event that existed when the stream
   * started (null if none), so ChainState knows when it has caught up.
   */
  start(onEvent: (e: RawContractEvent) => void, onError: (e: unknown) => void): Promise<{ lastExistingId: number | null; stop(): void }>;
}

export interface ChainState {
  readonly contractAddress: string;
  /** Resolves once every event that existed at start has been applied. */
  ready(): Promise<void>;
  channel(id: bigint): ChannelView | undefined;
  channels(): ChannelView[];
  /** Every applied event, in order (the audit viewer's input). */
  history(): readonly ObservedEvent[];
  /** Called for every event applied from now on. Returns an unsubscribe function. */
  subscribe(listener: (e: ObservedEvent) => void): () => void;
  /** Resolves when `pred` holds for the channel (checked now and after each event). */
  waitFor(channelId: bigint, pred: (v: ChannelView | undefined) => boolean, timeoutMs?: number): Promise<ChannelView | undefined>;
  stop(): void;
}

export class ChainStateError extends Error {}

/** Pure projection step; throws ChainStateError on an event that contradicts the state. */
export function applyEvent(prev: ChannelView | undefined, e: ChannelEvent): ChannelView {
  const need = (cond: boolean, what: string) => { if (!cond) throw new ChainStateError(`${e.type} ${e.channelId}: ${what}`); };
  if (e.type === 'ChannelOpened') {
    need(prev === undefined, 'channel already exists');
    return { channelId: e.channelId, deposited: e.deposited, claimed: 0n, receiptHead: 0n, status: 'Open' };
  }
  need(prev !== undefined, 'unknown channel');
  const ch = prev!;
  need(ch.status !== 'Closed', 'channel already closed');
  switch (e.type) {
    case 'ToppedUp':
      need(ch.status === 'Open' && e.deposited > ch.deposited, 'top-up must raise deposited on an open channel');
      return { ...ch, deposited: e.deposited };
    case 'Claimed':
      need(ch.status === 'Open', 'claim on a channel that is not open');
      need(e.cumulative > ch.claimed && e.cumulative <= ch.deposited, 'claimed must rise and stay <= deposited');
      return { ...ch, claimed: e.cumulative, receiptHead: e.receiptHead };
    case 'ExitStarted':
      need(ch.status === 'Open', 'exit from a channel that is not open');
      return { ...ch, status: 'Exiting', exitDeadline: e.exitDeadline };
    case 'RefundPending':
      // closeByPayee with a remainder (contract revision v0.4.0, option A): the payout is paid, the refund waits for finalizeExit.
      need(ch.status === 'Open' || ch.status === 'Exiting', 'close from a channel that is not open or exiting');
      need(e.pending > 0n && e.claimed >= ch.claimed && e.claimed + e.pending === ch.deposited, 'close must leave claimed + pending = deposited');
      return { ...ch, status: 'RefundPending', claimed: e.claimed, receiptHead: e.receiptHead };
    case 'ChannelClosed': {
      need(e.claimed >= ch.claimed && e.claimed + e.refunded === ch.deposited, 'close must settle claimed + refunded = deposited');
      if (e.by === 'payee') need(ch.status === 'Open' || ch.status === 'Exiting', 'close from a channel that is not open or exiting');
      if (e.by === 'exit') need((ch.status === 'Exiting' || ch.status === 'RefundPending') && e.claimed === ch.claimed, 'exit close must follow an exit or a close and not change claimed');
      const receiptHead = e.by === 'payee' ? e.receiptHead : ch.receiptHead;
      return { ...ch, status: 'Closed', claimed: e.claimed, refunded: e.refunded, receiptHead };
    }
  }
}

class EventProjection implements ChainState {
  private readonly views = new Map<bigint, ChannelView>();
  private readonly log: ObservedEvent[] = [];
  private readonly listeners = new Set<(e: ObservedEvent) => void>();
  private readonly waiters = new Set<() => void>();
  private lastId = -1;
  private failure?: ChainStateError;
  private readonly readyP: Promise<void>;
  private stopSource?: () => void;

  constructor(readonly contractAddress: string, source: EventSource) {
    let caughtUp!: () => void;
    let failed!: (e: unknown) => void;
    this.readyP = new Promise((res, rej) => { caughtUp = res; failed = rej; });
    this.readyP.catch(() => undefined);
    let target: number | null | undefined;
    const check = () => { if (target !== undefined && (target === null || this.lastId >= target)) caughtUp(); };
    source.start(
      (raw) => { this.ingest(raw); if (this.failure) failed(this.failure); check(); },
      (err) => { this.fail(new ChainStateError(`event stream: ${String((err as any)?.message ?? err)}`)); failed(this.failure); },
    ).then((h) => { this.stopSource = h.stop; target = h.lastExistingId; check(); }, (err) => { this.fail(new ChainStateError(String(err))); failed(this.failure); });
  }

  private fail(e: ChainStateError) {
    this.failure ??= e;
    for (const w of this.waiters) w();
  }

  private ingest(raw: RawContractEvent) {
    if (this.failure || raw.id <= this.lastId) return; // at-least-once delivery: dedup by id
    try {
      const event = decodeIndexerEvent(raw);
      this.lastId = raw.id;
      if (!event) return; // not a channel event
      const view = applyEvent(this.views.get(event.channelId), event);
      this.views.set(event.channelId, view);
      const obs: ObservedEvent = { id: raw.id, transactionId: raw.transactionId, event, view };
      this.log.push(obs);
      for (const l of this.listeners) { try { l(obs); } catch { /* a listener's failure is its own */ } }
      for (const w of this.waiters) w();
    } catch (e) {
      this.fail(e instanceof ChainStateError ? e : new ChainStateError(String((e as any)?.message ?? e)));
    }
  }

  private guard() { if (this.failure) throw this.failure; }
  ready() { return this.readyP; }
  channel(id: bigint) { this.guard(); return this.views.get(id); }
  channels() { this.guard(); return [...this.views.values()]; }
  history() { this.guard(); return this.log; }
  subscribe(l: (e: ObservedEvent) => void) { this.listeners.add(l); return () => { this.listeners.delete(l); }; }

  waitFor(id: bigint, pred: (v: ChannelView | undefined) => boolean, timeoutMs = 600_000) {
    return new Promise<ChannelView | undefined>((resolve, reject) => {
      const tick = () => {
        if (this.failure) { done(); reject(this.failure); return; }
        const v = this.views.get(id);
        if (pred(v)) { done(); resolve(v); }
      };
      const timer = setTimeout(() => { done(); reject(new ChainStateError(`waitFor channel ${id}: timed out after ${timeoutMs} ms`)); }, timeoutMs);
      const done = () => { clearTimeout(timer); this.waiters.delete(tick); };
      this.waiters.add(tick);
      tick();
    });
  }

  stop() { this.stopSource?.(); this.listeners.clear(); }
}

/** The unshielded chain-state implementation: an event projection. */
export const unshieldedChainState = (contractAddress: string, source: EventSource): ChainState =>
  new EventProjection(contractAddress, source);

// ---- event sources ----------------------------------------------------------

/**
 * Indexer-backed source. History is READ (queryContractEvents, paginated) and delivered
 * first; then the live stream is subscribed from the next event id. It does not rely on
 * the stream replaying history: several subscriptions to the same contract through one
 * midnight-js provider were observed to deliver only live events to later subscribers
 * (M2s: an audit log and a rebuilt party state saw no history). Delivery is deduplicated
 * by id downstream.
 */
/** How often the indexer source checks for events the live stream didn't deliver (MN_EVENT_POLL_MS overrides). */
const POLL_MS = Number(process.env.MN_EVENT_POLL_MS ?? 10_000);

export function indexerEventSource(publicDataProvider: any, contractAddress: string): EventSource {
  return {
    async start(onEvent, onError) {
      const history: any[] = [];
      for (let offset = 0; ; offset += 100) {
        const page: any[] = await publicDataProvider.queryContractEvents({ contractAddress, types: ['Misc'] }, { limit: 100, offset });
        history.push(...page);
        if (page.length < 100) break;
      }
      history.sort((a, b) => Number(a.id) - Number(b.id));
      let lastExistingId: number | null = null;
      for (const e of history) {
        lastExistingId = Number(e.id);
        onEvent({ id: Number(e.id), transactionId: e.transactionId, name: e.name, payload: e.payload });
      }
      const sub = publicDataProvider.contractEventsObservable({ contractAddress, types: ['Misc'] }, lastExistingId === null ? {} : { startAt: { fromId: lastExistingId + 1 } }).subscribe({
        next: (e: any) => onEvent({ id: Number(e.id), transactionId: e.transactionId, name: e.name, payload: e.payload }),
        error: onError,
      });
      // The live stream can go quiet without an error: Stagenet's indexer websocket did overnight (2026-10-20), and a
      // channel open that had landed was never seen. A poll over HTTP delivers whatever the stream missed; delivery is
      // deduplicated by id downstream, so the two sources never double-apply an event.
      let delivered = history.length, polling = false;
      const poll = setInterval(async () => {
        if (polling) return;
        polling = true;
        try {
          for (;;) {
            const page: any[] = await publicDataProvider.queryContractEvents({ contractAddress, types: ['Misc'] }, { limit: 100, offset: delivered });
            page.sort((a, b) => Number(a.id) - Number(b.id));
            for (const e of page) onEvent({ id: Number(e.id), transactionId: e.transactionId, name: e.name, payload: e.payload });
            delivered += page.length;
            if (page.length < 100) break;
          }
        } catch { /* the next poll retries; the stream may still deliver */ } finally { polling = false; }
      }, POLL_MS);
      poll.unref?.();
      return { lastExistingId, stop: () => { clearInterval(poll); sub.unsubscribe(); } };
    },
  };
}

/** In-process source for the simulator backend and tests: events are pushed in. */
export class PushEventSource implements EventSource {
  private readonly backlog: RawContractEvent[] = [];
  private readonly sinks = new Set<(e: RawContractEvent) => void>();
  private nextId = 1;

  push(name: string, payload: string, transactionId?: number | string) {
    const e = { id: this.nextId++, transactionId, name, payload };
    this.backlog.push(e);
    for (const s of this.sinks) s(e);
  }

  async start(onEvent: (e: RawContractEvent) => void) {
    const lastExistingId = this.backlog.length ? this.backlog[this.backlog.length - 1].id : null;
    for (const e of this.backlog) onEvent(e);
    this.sinks.add(onEvent);
    return { lastExistingId, stop: () => { this.sinks.delete(onEvent); } };
  }
}

// ---- immutable channel terms ----------------------------------------------------

/** Fields fixed at `open`. Read once per channel (e.g. when a payee registers it), never polled. */
export interface ChannelTerms {
  readonly channelId: bigint;
  readonly voucherKey: unknown;
  /** The funder's auth hash, hex (the x402 `channelConfig.payer`). */
  readonly funderAuth: string;
  readonly payeeAddress: string;
  readonly payeeAuth: string;
  readonly funderRefund: string;
  readonly disputeWindow: bigint;
}

/** A full ledger snapshot of one channel, for the audit viewer's reconciliation only. */
export interface LedgerChannel extends ChannelTerms {
  readonly deposited: bigint;
  readonly claimed: bigint;
  readonly receiptHead: bigint;
  readonly status: ChannelStatus;
  readonly exitDeadline: bigint;
}

export interface ChannelRegistry {
  terms(channelId: bigint): Promise<ChannelTerms | undefined>;
  ledgerSnapshot(channelId: bigint): Promise<LedgerChannel | undefined>;
  /**
   * The deployed contract's verifier keys (circuit -> sha256 hex) and maintenance authority, for the revision check
   * (contracts/verifier-keys.ts). undefined when the contract is not found. One query per call: never cached.
   */
  deployment(): Promise<DeployedContract | undefined>;
}

const STATUS: ChannelStatus[] = ['Open', 'Exiting', 'Closed', 'RefundPending']; // the contract's ChannelStatus encoding
const hexOf = (b: Uint8Array) => Buffer.from(b).toString('hex');

/** Decodes one entry of the contract's exported `channels` map (compiled ledger() accessor). */
export function channelFromLedger(id: bigint, ch: any): LedgerChannel {
  return {
    channelId: id, voucherKey: ch.voucherKey, funderAuth: hexOf(ch.funderAuth), payeeAddress: hexOf(ch.payeeAddress.bytes), payeeAuth: hexOf(ch.payeeAuth),
    funderRefund: hexOf(ch.funderRefund.bytes), disputeWindow: ch.disputeWindow, deposited: ch.deposited, claimed: ch.claimed,
    receiptHead: ch.receiptHead, status: STATUS[Number(ch.status)], exitDeadline: ch.exitDeadline,
  };
}

/** A deployed contract's verifier keys and maintenance authority, from its ContractState (revision check). */
export function deploymentOf(cs: any): DeployedContract {
  const name = (op: string | Uint8Array) => (typeof op === 'string' ? op : Buffer.from(op).toString('utf8'));
  const a = cs.maintenanceAuthority;
  return {
    verifierKeys: Object.fromEntries((cs.operations() as Array<string | Uint8Array>).map((op) => [name(op), verifierKeyHash(cs.operation(op).verifierKey as Uint8Array)])),
    authority: { committee: a.committee.length, threshold: Number(a.threshold), counter: BigInt(a.counter) },
  };
}

/** Reads a deployed contract (unshielded or shielded) through the indexer for the revision check. */
export async function readDeployment(publicDataProvider: any, contractAddress: string): Promise<DeployedContract | undefined> {
  const cs: any = await readContractState(publicDataProvider, contractAddress);
  return cs ? deploymentOf(cs) : undefined;
}

/** A revision source over a registry (its `deployment`), for a component that serves `contract` at `address`. */
export const registryRevision = (registry: ChannelRegistry, contract: ManifestContract, address: string, o: { requireFrozen?: boolean } = {}): RevisionSource => ({ contract, address, deployment: () => registry.deployment(), ...o });

/** Registry over a contract's public ledger (one query per call). */
export function ledgerChannelRegistry(publicDataProvider: any, build: BuildName, contractAddress: string): ChannelRegistry {
  const snapshot = async (id: bigint) => {
    const cs: any = await readContractState(publicDataProvider, contractAddress);
    if (!cs) return undefined;
    const channels = contractModule(build).ledger(cs.data).channels;
    return channels.member(id) ? channelFromLedger(id, channels.lookup(id)) : undefined;
  };
  return { terms: snapshot, ledgerSnapshot: snapshot, deployment: () => readDeployment(publicDataProvider, contractAddress) };
}
