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
 * Shielded custody in the chain package (SPEC rule 13): the shielded ChainState
 * implementation, the shielded channel operations (network + simulator backends) and
 * the shielded ChannelRegistry.
 *
 * ChainState, shielded: events carry only (action, channelId, seq). For each event that
 * writes party records, this party decrypts ITS OWN record for (channelId, seq) from the
 * contract's `records` map with its per-channel record key, and checks the opening
 * against the ledger's state commitment. Status comes from the event action; the exit
 * deadline (a public field) from the channel's ledger entry. Reading the record is a
 * lookup triggered by the event, not ledger polling. Fail closed: an undecodable event
 * or an opening that contradicts the ledger stops the projection; every later read throws.
 */
import path from 'node:path';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import * as RT from '@midnight-ntwrk/compact-runtime';
import * as ledger from '@midnightntwrk/ledger-v9';
import { submitCallTx, withContractScopedTransaction } from '@midnightntwrk/midnight-js-contracts';
import {
  shieldedModule as SJ, shieldedWitnesses, decodeShieldedEvent, writesPartyRecords, decryptRecord, decodePartyRecord, decodeAuditRecord,
  recordKeyOf, recordBase, stateCommitment, keyCommitment, secretCommitment, SHIELDED_STATUS, SHIELDED_MANAGED_DIR,
  type ChannelState, type CoinKey, type ShieldedPrivateState, type ShieldedEvent, type AuditRecord,
} from '@mn-x402/contracts/shielded';
export type { CoinKey, ChannelState, AuditRecord, ShieldedEvent } from '@mn-x402/contracts/shielded';
import { ShieldedChannelSimulator } from '@mn-x402/contracts/shielded-simulator';
import {
  ChainStateError, PushEventSource, readDeployment, type ChainState, type ChannelView, type ChannelRegistry, type ChannelTerms,
  type EventSource, type ObservedEvent, type RawContractEvent, type LedgerChannel,
} from './chain-state.js';
import { expectedVerifierKeys, type DeployedContract, type RevisionSource } from '@mn-x402/contracts/verifier-keys';
import { TxFailedError, txFailed, unshieldedOutputsOf, type TxOutcome } from './channel-ops.js';
import { checkChannelTotal } from './deposit-limit.js';
import { contractProviders } from './providers.js';
import { readContractState } from './providers.js';
import { asLedgerTx } from './wallet.js';
import { deriveAddresses, type ChainWallet } from './wallet.js';
import { isWasmTrap, reportTrap, trapOutside, maxCandidates } from './traps.js';

/**
 * A zswap commitment-tree index window [start, end) of one transaction, with the
 * contract-owned outputs the ledger inserted for this contract (commitment -> mt_index),
 * from the transaction's `zswapLedgerEvents` (docs/notes/no-api-to-locate-contract-held-coin-mt-index.md).
 */
export interface IndexWindow { start: number; end: number; contractOutputs?: ReadonlyArray<{ commitment: string; mtIndex: number }> }

/** The commitment of a coin held by `contract` (what the ledger's zswapOutput event carries). */
export const contractCoinCommitment = (coin: { nonce: Uint8Array; color: Uint8Array; value: bigint }, contract: string): string =>
  String(ledger.ZswapOutput.newContractOwned({ type: Buffer.from(coin.color).toString('hex'), nonce: Buffer.from(coin.nonce).toString('hex'), value: coin.value } as any, 0, contract).commitment).toLowerCase();

/** Lookups that found no matching output (the spend then falls back to the capped candidate search). */
export const coinLookupMisses: Array<{ t: string; channelId: string; eventId: number; outputs: number }> = [];

/** Ledger and indexer reads the shielded state needs. */
export interface ShieldedLedgerAccess {
  /** The contract's current public ledger (compiled shielded contract's ledger()). */
  ledger(): Promise<any>;
  /** The zswap window of the transaction that emitted contract event `eventId`. */
  txWindow(eventId: number): Promise<IndexWindow>;
  /** The deployed contract's verifier keys and maintenance authority (revision check), read like the unshielded ones. */
  deployment(): Promise<DeployedContract | undefined>;
}

/** What a party (or a delegate) needs to build the next call on a channel. */
export interface ShieldedOpening {
  readonly secret: bigint;
  readonly state: ChannelState;
  readonly seq: bigint;
  /** Window of the tx that created the current channel coin (mt_index candidates, fallback only). */
  readonly coinWindow: IndexWindow;
  /** The channel coin's exact mt_index, located by its commitment in that tx's ledger events. */
  readonly coinIndex?: number;
}

export interface ShieldedChainState extends ChainState {
  opening(channelId: bigint): ShieldedOpening | undefined;
  /** Channels whose records contradict the ledger: each fails closed on its own (reads throw). */
  quarantinedChannels(): bigint[];
}

/**
 * The record-reading identity: recipient 1 = funder record, 2 = payee record.
 * `recordKey(id)` returns the key bound to a channel; for a channel with no bound key,
 * `candidateKeys()` (if given) are tried and the one whose record opens the channel's
 * secretCommit is bound via `bind`. Channels no key opens are not ours: ignored.
 */
export interface RecordReader {
  readonly recipient: 1 | 2;
  readonly recordKey: (channelId: bigint) => bigint | undefined;
  readonly candidateKeys?: () => readonly bigint[];
  readonly bind?: (channelId: bigint, key: bigint) => void;
}

/** Per-channel record keys: add a fresh key before `open`; the projection binds it to its channel. */
export class RecordKeyring {
  private readonly bound = new Map<bigint, bigint>();
  private readonly pending = new Set<bigint>();
  constructor(readonly recipient: 1 | 2) {}
  add(key: bigint) { this.pending.add(key); return this; }
  set(channelId: bigint, key: bigint) { this.bound.set(channelId, key); this.pending.delete(key); return this; }
  reader(): RecordReader {
    return {
      recipient: this.recipient,
      recordKey: (id) => this.bound.get(id),
      candidateKeys: () => [...this.pending],
      bind: (id, key) => this.set(id, key),
    };
  }
}

/** A channel's own records contradict the ledger; only that channel fails closed. */
export class ChannelRecordError extends ChainStateError {
  constructor(readonly channelId: bigint, message: string) { super(message); }
}

class ShieldedProjection implements ShieldedChainState {
  private readonly views = new Map<bigint, ChannelView>();
  private readonly openings = new Map<bigint, ShieldedOpening>();
  private readonly log: ObservedEvent[] = [];
  private readonly listeners = new Set<(e: ObservedEvent) => void>();
  private readonly waiters = new Set<() => void>();
  private failure?: ChainStateError;
  /** Channels whose own records contradict the ledger: each fails closed alone (review H-1 defense in depth). */
  private readonly quarantined = new Map<bigint, ChainStateError>();
  private lastId = -1;
  private queue: Promise<void> = Promise.resolve();
  private readonly readyP: Promise<void>;
  private stopSource?: () => void;

  constructor(readonly contractAddress: string, source: EventSource, private readonly access: ShieldedLedgerAccess, private readonly me: RecordReader) {
    let caughtUp!: () => void, failed!: (e: unknown) => void;
    this.readyP = new Promise((res, rej) => { caughtUp = res; failed = rej; });
    this.readyP.catch(() => undefined);
    let target: number | null | undefined;
    const check = () => { if (target !== undefined && (target === null || this.lastId >= target)) caughtUp(); };
    source.start(
      (raw) => { this.queue = this.queue.then(() => this.ingest(raw)).then(() => { if (this.failure) failed(this.failure); check(); }); },
      (err) => { this.fail(new ChainStateError(`event stream: ${String((err as any)?.message ?? err)}`)); failed(this.failure); },
    ).then((h) => { this.stopSource = h.stop; target = h.lastExistingId; this.queue = this.queue.then(check); },
      (err) => { this.fail(new ChainStateError(String(err))); failed(this.failure); });
  }

  private fail(e: ChainStateError) { this.failure ??= e; for (const w of this.waiters) w(); }

  private async ingest(raw: RawContractEvent) {
    if (this.failure || raw.id <= this.lastId) return;
    try {
      const ev = decodeShieldedEvent(raw.name, raw.payload);
      this.lastId = raw.id;
      if (!ev) return;
      const view = await this.apply(ev, raw.id);
      if (!view) return; // a channel this party is not in
      const obs: ObservedEvent = { id: raw.id, transactionId: raw.transactionId, event: { ...ev } as any, view };
      this.log.push(obs);
      for (const l of this.listeners) { try { l(obs); } catch { /* listener's own failure */ } }
      for (const w of this.waiters) w();
    } catch (e) {
      if (e instanceof ChannelRecordError) {
        // One channel's records are inconsistent (a counterparty can cause this): that channel
        // fails closed, every other channel of the contract keeps projecting.
        this.quarantined.set(e.channelId, e);
        console.error(JSON.stringify({ event: 'channel-quarantined', contract: this.contractAddress, channelId: e.channelId.toString(), eventId: raw.id, error: e.message }));
        for (const w of this.waiters) w();
        return;
      }
      this.fail(e instanceof ChainStateError ? e : new ChainStateError(String((e as any)?.message ?? e)));
    }
  }

  private readonly foreign = new Set<bigint>();

  private async apply(ev: ShieldedEvent, eventId: number): Promise<ChannelView | undefined> {
    const id = ev.channelId;
    if (this.foreign.has(id) || this.quarantined.has(id)) return undefined;
    const prev = this.views.get(id);
    const need = (c: boolean, what: string) => { if (!c) throw new ChannelRecordError(id, `${ev.type} ${id} seq ${ev.seq}: ${what}`); };
    if (ev.type === 'ChannelOpened') need(prev === undefined, 'channel already exists');
    else need(prev !== undefined && prev.status !== 'Closed', 'unknown or closed channel');
    const l = await this.access.ledger();
    const ch = l.channels.member(id) ? l.channels.lookup(id) : undefined;
    need(ch !== undefined, 'channel missing from ledger');
    let view: ChannelView = prev ?? { channelId: id, deposited: 0n, claimed: 0n, receiptHead: 0n, status: 'Open' };
    if (writesPartyRecords(ev.type)) {
      const cipher = [...l.records.lookup(recordKeyOf(id, ev.seq, this.me.recipient))] as bigint[];
      const R = l.ephemerals.lookup(recordBase(id, ev.seq));
      const tryKey = (k: bigint) => { try { const p = decodePartyRecord(decryptRecord(cipher, R, k)); return secretCommitment(p.channelSecret) === ch.secretCommit ? p : undefined; } catch { return undefined; } };
      let key = this.me.recordKey(id);
      if (key === undefined && ev.type === 'ChannelOpened') {
        key = (this.me.candidateKeys?.() ?? []).find((k) => tryKey(k) !== undefined);
        if (key !== undefined) this.me.bind?.(id, key);
      }
      if (key === undefined) { this.foreign.add(id); return undefined; } // not our channel
      const p = tryKey(key);
      need(p !== undefined, 'record does not open the ledger state commitment');
      const state: ChannelState = { deposited: p!.deposited, claimed: p!.claimed, receiptHead: p!.receiptHead, coinNonce: p!.coinNonce };
      // The opening must reproduce the ledger commitment when the ledger is still at this seq.
      // When the ledger is still at this seq the full state opening is checked too.
      if (ch.seq === ev.seq) need(ch.stateCommit === stateCommitment(state, p!.channelSecret, ev.seq), 'record does not open the ledger state commitment');
      // The coin window moves only when this tx created a new channel coin (the nonce changed):
      // a closeByPayee that settled nothing, for example, leaves the coin where it was.
      const before = this.openings.get(id);
      const sameCoin = before !== undefined && Buffer.from(before.state.coinNonce).equals(Buffer.from(state.coinNonce));
      let coinWindow = before?.coinWindow, coinIndex = before?.coinIndex;
      if (!sameCoin) {
        coinWindow = await this.access.txWindow(eventId);
        coinIndex = undefined;
        const value = state.deposited - state.claimed;
        if (value > 0n && coinWindow.contractOutputs) {
          const c = contractCoinCommitment({ nonce: state.coinNonce, color: l.tokenColor, value }, this.contractAddress);
          coinIndex = coinWindow.contractOutputs.find((o) => o.commitment === c)?.mtIndex;
          if (coinIndex === undefined) {
            const miss = { t: new Date().toISOString(), channelId: id.toString(), eventId, outputs: coinWindow.contractOutputs.length };
            coinLookupMisses.push(miss);
            console.error(JSON.stringify({ event: 'mt-index-lookup-miss', ...miss }));
          }
        }
      }
      this.openings.set(id, { secret: p!.channelSecret, state, seq: ev.seq, coinWindow: coinWindow!, ...(coinIndex !== undefined ? { coinIndex } : {}) });
      view = { ...view, deposited: p!.deposited, claimed: p!.claimed, receiptHead: p!.receiptHead };
    } else {
      const o = this.openings.get(id);
      if (o) this.openings.set(id, { ...o, seq: ev.seq });
    }
    switch (ev.type) {
      case 'ExitStarted': view = { ...view, status: 'Exiting', exitDeadline: ch.exitDeadline }; break;
      case 'RefundPending': view = { ...view, status: 'RefundPending' }; break;
      case 'ChannelClosed': view = { ...view, status: 'Closed', refunded: view.deposited - view.claimed }; break;
      default: break;
    }
    this.views.set(id, view);
    return view;
  }

  private guard(id?: bigint) {
    if (this.failure) throw this.failure;
    const q = id === undefined ? undefined : this.quarantined.get(id);
    if (q) throw q;
  }
  ready() { return this.readyP; }
  channel(id: bigint) { this.guard(id); return this.views.get(id); }
  /** Healthy channels only; `quarantinedChannels()` lists the rest. */
  channels() { this.guard(); return [...this.views.values()].filter((v) => !this.quarantined.has(v.channelId)); }
  quarantinedChannels() { return [...this.quarantined.keys()]; }
  history() { this.guard(); return this.log; }
  opening(id: bigint) { this.guard(id); return this.openings.get(id); }
  subscribe(l: (e: ObservedEvent) => void) { this.listeners.add(l); return () => { this.listeners.delete(l); }; }
  waitFor(id: bigint, pred: (v: ChannelView | undefined) => boolean, timeoutMs = 600_000) {
    return new Promise<ChannelView | undefined>((resolve, reject) => {
      const tick = () => {
        const err = this.failure ?? this.quarantined.get(id);
        if (err) { done(); reject(err); return; }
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

export const shieldedChainState = (contractAddress: string, source: EventSource, access: ShieldedLedgerAccess, me: RecordReader): ShieldedChainState =>
  new ShieldedProjection(contractAddress, source, access, me);

// ---- indexer-backed access --------------------------------------------------------------

export function indexerShieldedAccess(publicDataProvider: any, indexerHttp: string, contractAddress: string): ShieldedLedgerAccess {
  const windows = new Map<number, IndexWindow>();
  return {
    ledger: async () => SJ.ledger((await readContractState(publicDataProvider, contractAddress))!.data),
    deployment: () => readDeployment(publicDataProvider, contractAddress),
    async txWindow(eventId) {
      const hit = windows.get(eventId);
      if (hit) return hit;
      for (let offset = 0; ; offset += 100) {
        const r = await fetch(indexerHttp, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ query: `{ contractEvents(filter: { contractAddress: "${contractAddress}" }, limit: 100, offset: ${offset}) {
            id transaction { zswapLedgerEvents { raw } ... on RegularTransaction { zswapStartIndex zswapEndIndex } } } }` }),
        });
        const j: any = await r.json();
        const page: any[] = j?.data?.contractEvents ?? [];
        for (const e of page) {
          if (e.transaction?.zswapStartIndex === undefined) continue;
          const contractOutputs: Array<{ commitment: string; mtIndex: number }> = [];
          for (const z of e.transaction.zswapLedgerEvents ?? []) {
            const c: any = ledger.Event.deserialize(Buffer.from(z.raw, 'hex')).content;
            if (c.tag === 'zswapOutput' && c.contract !== undefined && String(c.contract).toLowerCase() === contractAddress.toLowerCase()) {
              contractOutputs.push({ commitment: String(c.commitment).toLowerCase(), mtIndex: Number(c.mtIndex) });
            }
          }
          windows.set(Number(e.id), { start: e.transaction.zswapStartIndex, end: e.transaction.zswapEndIndex, contractOutputs });
        }
        if (windows.has(eventId)) return windows.get(eventId)!;
        if (page.length < 100) throw new ChainStateError(`event ${eventId}: no transaction window from the indexer`);
      }
    },
  };
}

/** Immutable channel terms for a shielded channel, as one party sees them. */
export function shieldedRegistry(access: ShieldedLedgerAccess, state: ShieldedChainState, payoutKey: CoinKey): ChannelRegistry {
  const terms = async (id: bigint): Promise<LedgerChannel | undefined> => {
    const l = await access.ledger();
    if (!l.channels.member(id)) return undefined;
    const ch = l.channels.lookup(id);
    const o = state.opening(id);
    // The payout key is committed; it is this payee's only if the opening proves it.
    const ours = o !== undefined && ch.payoutCommit === keyCommitment(payoutKey, o.secret, 1);
    return {
      channelId: id, voucherKey: ch.voucherKey, funderAuth: Buffer.from(ch.funderAuth).toString('hex'), payeeAddress: ours ? Buffer.from(payoutKey.bytes).toString('hex') : '',
      payeeAuth: Buffer.from(ch.payeeAuth).toString('hex'), funderRefund: '', disputeWindow: ch.disputeWindow,
      deposited: o?.state.deposited ?? 0n, claimed: o?.state.claimed ?? 0n, receiptHead: o?.state.receiptHead ?? 0n,
      status: SHIELDED_STATUS[Number(ch.status)] as any, exitDeadline: ch.exitDeadline,
    };
  };
  return { terms: terms as (id: bigint) => Promise<ChannelTerms | undefined>, ledgerSnapshot: terms, deployment: () => access.deployment() };
}

// ---- shielded channel operations ------------------------------------------------------

export interface ShieldedVoucher { channelId: bigint; cumulative: bigint; receiptHead: bigint; sig: unknown }
export interface ShieldedOpenArgs {
  nonce: bigint; voucherKey: unknown; payeeAuth: Uint8Array; funderEnc: unknown; payeeEnc: unknown;
  coin: { nonce: Uint8Array; color: Uint8Array; value: bigint }; disputeWindow: bigint;
  channelSecret: bigint; payoutKey: CoinKey; refundKey: CoinKey;
}

/**
 * The shielded circuits for ONE party. Coin-spending calls retry candidate mt_index
 * values over the opening's coin window (a wrong index cannot be proven, MIP-0012 6.5).
 * `payoutEncKey` lets a non-recipient builder (a delegated facilitator) attach the
 * payout ciphertext so the payee's wallet sees the coin.
 */
export interface ShieldedOps {
  readonly contractAddress: string;
  open(a: ShieldedOpenArgs): Promise<TxOutcome & { channelId: bigint }>;
  topUp(id: bigint, coin: ShieldedOpenArgs['coin'], o: ShieldedOpening): Promise<TxOutcome>;
  claim(v: ShieldedVoucher, o: ShieldedOpening, payoutKey: CoinKey, payoutEncKey?: string): Promise<TxOutcome>;
  /** `payeeSecret`: this channel's payee secret when it differs from the ops party's (per-channel secrets, delegation). */
  closeByPayee(v: ShieldedVoucher, o: ShieldedOpening, payoutKey: CoinKey, payeeSecret?: Uint8Array, payoutEncKey?: string): Promise<TxOutcome>;
  startExit(id: bigint, deadline: bigint, o: ShieldedOpening): Promise<TxOutcome>;
  finalizeExit(id: bigint, o: ShieldedOpening, refundKey: CoinKey, refundEncKey?: string): Promise<TxOutcome>;
  /**
   * Claims on several channels in ONE transaction (scale/shared-channels spike). Each channel's coin index must be
   * known exactly (no candidate search inside a batch); each claim spends its own channel's coin.
   */
  claimMany?(items: ReadonlyArray<{ v: ShieldedVoucher; o: ShieldedOpening; payoutKey: CoinKey; payoutEncKey?: string }>): Promise<TxOutcome & { calls: number }>;
}

/**
 * `funderSecret` is the treasury's MASTER secret: each channel's funder secret is derived from it and the
 * channel's public secret commitment, so funderAuth differs per channel and a public observer cannot group a
 * treasury's channels (review M-2, FR-19). The payee knows the channel secret but not the master, so it cannot
 * derive the funder secret; the funder re-derives it after recovery from the opening its records rebuild.
 */
export interface ShieldedParty {
  funderSecret?: Uint8Array; payeeSecret?: Uint8Array;
  /**
   * The treasury's record of refund keys it has committed (SPEC rule 5, review L-2 second layer). Share one
   * across all of a treasury's ops (every contract); each ops instance otherwise keeps its own.
   */
  refundKeys?: UsedRefundKeys;
}

/**
 * SPEC rule 5: the treasury uses a fresh refund key for every channel and nowhere else. A second layer behind
 * SR-15 (the funder-only refund salt). `open` refuses a refund key this registry has seen, the channel's payout
 * key, and the opening wallet's own coin key. Optionally durable (a JSON file of key hashes, mode 600), so a
 * restarted treasury keeps the rule.
 */
export class UsedRefundKeys {
  private readonly seen = new Set<string>();
  constructor(private readonly file?: string) {
    if (file && existsSync(file)) for (const h of JSON.parse(readFileSync(file, 'utf8')) as string[]) this.seen.add(h);
  }
  private static h(k: CoinKey) { return createHash('sha256').update('x402mb/refund-key/v1').update(k.bytes).digest('hex'); }
  has(k: CoinKey) { return this.seen.has(UsedRefundKeys.h(k)); }
  add(k: CoinKey) {
    this.seen.add(UsedRefundKeys.h(k));
    if (this.file) writeFileSync(this.file, JSON.stringify([...this.seen]), { mode: 0o600 });
  }
}
export class RefundKeyReuseError extends Error {}

export interface RefundKey {
  readonly index: number;
  readonly key: CoinKey;
  /** The key's coin encryption public key: finalizeExit attaches it so the refund is decryptable (FR-23). */
  readonly encPk: string;
  /** Its secret keys: the treasury reads (and later spends) the refund with them. */
  readonly secretKeys: ledger.ZswapSecretKeys;
  /** The wallet seed behind the key (in memory only): a wallet opened from it can spend the refund. */
  readonly seed: string;
}

/**
 * The treasury's refund key for its `index`-th channel: a shielded key pair derived from the treasury's refund
 * master, so it is fresh per channel and recoverable from the master alone.
 */
export function refundKeyFor(master: Uint8Array, index: number, networkId: string): RefundKey {
  const i = Buffer.alloc(4); i.writeUInt32BE(index);
  const seed = createHash('sha256').update('x402mb/refund-wallet/v1').update(master).update(i).digest('hex');
  const a = deriveAddresses(seed, networkId);
  return { index, key: { bytes: Buffer.from(a.coinPublicKey, 'hex') }, encPk: a.encryptionPublicKey, secretKeys: a.zswap, seed };
}

/** Value of `colorHex` a finalized transaction paid to the holder of `keys` (decrypted from its shielded offers). */
export function shieldedReceivedBy(tx: any, keys: ledger.ZswapSecretKeys, colorHex: string): bigint {
  let st = new ledger.ZswapLocalState(), total = 0n;
  const offers = [tx?.guaranteedOffer, ...(tx?.fallibleOffer ? [...tx.fallibleOffer.values()] : [])].filter(Boolean);
  for (const offer of offers) {
    const r = st.applyWithChanges(keys, offer); // outputs these keys decrypt arrive as receivedCoins
    st = r.state;
    for (const ch of r.changes) for (const c of ch.receivedCoins) if (String(c.type) === colorHex) total += c.value;
  }
  return total;
}

export function channelFunderSecret(master: Uint8Array, channelSecret: bigint): Uint8Array {
  const commit = Buffer.from(secretCommitment(channelSecret).toString(16).padStart(64, '0'), 'hex');
  return createHash('sha256').update('x402mb/funder-secret/v1').update(master).update(commit).digest();
}

/** The funder-only refund salt (SR-15), derived the same way, so recovery re-derives it too. */
export function channelRefundSalt(master: Uint8Array, channelSecret: bigint): bigint {
  const commit = Buffer.from(secretCommitment(channelSecret).toString(16).padStart(64, '0'), 'hex');
  return RT.degradeToTransient(createHash('sha256').update('x402mb/refund-salt/v1').update(master).update(commit).digest());
}
type RawCall = (circuit: string, args: unknown[], ps: ShieldedPrivateState, coinPkToEnc?: Map<string, string>) =>
  Promise<{ result: any; txId: string; status: string; proveMs?: number; outputs?: TxOutcome['outputs']; tx?: unknown }>;
type RawCallMany = (circuit: string, argsList: unknown[][], ps: ShieldedPrivateState, coinPkToEnc?: Map<string, string>) =>
  Promise<{ txId: string; status: string; proveMs?: number; outputs?: TxOutcome['outputs']; tx?: unknown }>;

function shieldedOpsFrom(contractAddress: string, party: ShieldedParty, call: RawCall, walletCoinKey?: string, callMany?: RawCallMany): ShieldedOps {
  const refundKeys = party.refundKeys ?? new UsedRefundKeys();
  const partyFor = (channelSecret: bigint): ShieldedParty =>
    (party.funderSecret ? { ...party, funderSecret: channelFunderSecret(party.funderSecret, channelSecret) } : party);
  const refundSaltFor = (channelSecret: bigint) => (party.funderSecret ? { refundSalt: channelRefundSalt(party.funderSecret, channelSecret) } : {});
  const ps = (id: bigint, o: ShieldedOpening, idx: number, keys: { payoutKey?: CoinKey; refundKey?: CoinKey; payeeSecret?: Uint8Array } = {}): ShieldedPrivateState => {
    const { payeeSecret, ...k } = keys;
    return { ...partyFor(o.secret), ...(payeeSecret ? { payeeSecret } : {}), channels: { [id.toString()]: { secret: o.secret, state: o.state, coinIndex: BigInt(idx), ...refundSaltFor(o.secret), ...k } } };
  };
  // `inCandidateSearch`: the only caller allowed to see a raw WASM trap (it retries the next
  // candidate). Everywhere else a trap is logged and thrown as a WasmTrapError.
  const run = async (circuit: string, args: unknown[], st: ShieldedPrivateState, enc?: Map<string, string>, id?: bigint, inCandidateSearch = false) => {
    const t = performance.now();
    const r = await call(circuit, args, st, enc).catch((e) => { throw inCandidateSearch ? e : trapOutside(e, circuit, id); });
    if (r.status !== 'SucceedEntirely') throw new TxFailedError(`${circuit}: ${r.status}`, null);
    return { r, out: { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs, tx: r.tx } as TxOutcome };
  };
  // Candidate mt_index search over the coin's creating-tx window, capped. A wrong candidate
  // fails either at the proof server (an unprovable Merkle path) or, when it points at a
  // different existing coin, as a WASM trap while midnight-js builds the input
  // (docs/notes/midnight-js-wrong-mt-index-trap.md). Both move to the next candidate,
  // and every trap is logged with its context; any other error is final.
  const spend = async (circuit: string, args: unknown[], id: bigint, o: ShieldedOpening, keys: { payoutKey?: CoinKey; refundKey?: CoinKey; payeeSecret?: Uint8Array }, enc?: Map<string, string>) => {
    // The exact index (from the ledger's zswapOutput events): one attempt, outside the candidate
    // search, so any trap here fails loudly.
    if (o.coinIndex !== undefined) return (await run(circuit, args, ps(id, o, o.coinIndex, keys), enc, id)).out;
    const start = o.coinWindow.start, end = Math.max(o.coinWindow.end, start + 1), cap = maxCandidates();
    if (end - start > cap) throw new Error(`${circuit}: mt_index candidate window [${start}, ${end}) is wider than the cap ${cap} (MN_MT_INDEX_MAX_CANDIDATES)`);
    let last: unknown, traps = 0;
    for (let i = start; i < end; i++) {
      try { return (await run(circuit, args, ps(id, o, i, keys), enc, id, true)).out; }
      catch (e) {
        last = e;
        if (isWasmTrap(e)) {
          traps++;
          reportTrap({ where: 'mt-index-candidate', circuit, channelId: id.toString(), candidate: i, window: [start, end], attempt: i - start + 1, error: e });
        } else if (!/prove|Proof Server|400|merkle|path/i.test(String((e as any)?.message ?? e))) throw e;
      }
    }
    throw new TxFailedError(`${circuit}: no mt_index candidate in [${start}, ${end}) worked (${end - start} tried, ${traps} WASM traps); last: ${String((last as any)?.message ?? last).slice(0, 200)}`, null);
  };
  const v = (x: ShieldedVoucher) => [x.channelId, x.cumulative, x.receiptHead, x.sig];
  return {
    contractAddress,
    async open(a) {
      const hexOf = (k: CoinKey) => Buffer.from(k.bytes).toString('hex');
      checkChannelTotal(0n, a.coin.value); // spec v0.5: a channel's total is at most 2^127 - 1
      if (hexOf(a.refundKey) === hexOf(a.payoutKey)) throw new RefundKeyReuseError('the refund key is the payout key');
      if (walletCoinKey && hexOf(a.refundKey) === walletCoinKey.toLowerCase()) throw new RefundKeyReuseError("the refund key is the opening wallet's own coin key, which is used elsewhere: use a fresh refund key per channel (refundKeyFor)");
      if (refundKeys.has(a.refundKey)) throw new RefundKeyReuseError('this refund key was already used for another channel: use a fresh refund key per channel (refundKeyFor)');
      const st: ShieldedPrivateState = { ...partyFor(a.channelSecret), channels: { pending: {
        secret: a.channelSecret, state: { deposited: a.coin.value, claimed: 0n, receiptHead: 0n, coinNonce: a.coin.nonce },
        payoutKey: a.payoutKey, refundKey: a.refundKey, coinIndex: 0n, ...refundSaltFor(a.channelSecret),
      } } };
      refundKeys.add(a.refundKey); // recorded even if the call fails: a key once offered to the chain is not reused
      const { r, out } = await run('open', [a.nonce, a.voucherKey, a.payeeAuth, a.funderEnc, a.payeeEnc, a.coin, a.disputeWindow], st);
      return { ...out, channelId: r.result as bigint };
    },
    topUp: async (id, coin, o) => { checkChannelTotal(o.state.deposited, coin.value); return spend('topUp', [id, coin], id, o, {}); },
    claim: (x, o, payoutKey, payoutEncKey) =>
      spend('claim', v(x), x.channelId, o, { payoutKey }, payoutEncKey ? new Map([[Buffer.from(payoutKey.bytes).toString('hex'), payoutEncKey]]) : undefined),
    closeByPayee: (x, o, payoutKey, payeeSecret, payoutEncKey) => {
      const enc = payoutEncKey ? new Map([[Buffer.from(payoutKey.bytes).toString('hex'), payoutEncKey]]) : undefined;
      return x.cumulative > o.state.claimed
        ? spend('closeByPayee', v(x), x.channelId, o, { payoutKey, payeeSecret }, enc)
        : run('closeByPayee', v(x), ps(x.channelId, o, 0, { payoutKey, payeeSecret }), enc, x.channelId).then((r) => r.out);
    },
    startExit: async (id, deadline, o) => (await run('startExit', [id, deadline], ps(id, o, 0), undefined, id)).out,
    finalizeExit: (id, o, refundKey, refundEncKey) => o.state.deposited > o.state.claimed
      ? spend('finalizeExit', [id], id, o, { refundKey }, refundEncKey ? new Map([[Buffer.from(refundKey.bytes).toString('hex'), refundEncKey]]) : undefined)
      : run('finalizeExit', [id], ps(id, o, 0, { refundKey }), undefined, id).then((r) => r.out),
    ...(callMany ? {
      async claimMany(items: ReadonlyArray<{ v: ShieldedVoucher; o: ShieldedOpening; payoutKey: CoinKey; payoutEncKey?: string }>) {
        if (!items.length) throw new Error('claimMany: no vouchers');
        if (new Set(items.map((x) => x.v.channelId)).size !== items.length) throw new Error('claimMany: one voucher per channel');
        // The exact index, or the only candidate of a one-wide window; a batch never searches candidates.
        const indexOf = (o: ShieldedOpening) => o.coinIndex ?? (Math.max(o.coinWindow.end, o.coinWindow.start + 1) - o.coinWindow.start === 1 ? o.coinWindow.start : undefined);
        const missing = items.find((x) => indexOf(x.o) === undefined);
        if (missing) throw new Error(`claimMany: channel ${missing.v.channelId}: coin index unknown (batches need the exact index)`);
        // One private state holding every channel of the batch; one encryption-key map for every payout key.
        const merged: ShieldedPrivateState = {
          ...ps(items[0].v.channelId, items[0].o, indexOf(items[0].o)!, { payoutKey: items[0].payoutKey }),
          channels: Object.assign({}, ...items.map((x) => ps(x.v.channelId, x.o, indexOf(x.o)!, { payoutKey: x.payoutKey }).channels)),
        };
        const enc = new Map<string, string>();
        for (const x of items) if (x.payoutEncKey) enc.set(Buffer.from(x.payoutKey.bytes).toString('hex'), x.payoutEncKey);
        const t = performance.now();
        const r = await callMany('claim', items.map((x) => v(x.v)), merged, enc.size ? enc : undefined).catch((e) => { throw trapOutside(e, 'claim', undefined); });
        if (r.status !== 'SucceedEntirely') throw new TxFailedError(`claim x${items.length}: ${r.status}`, null);
        return { txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: Math.round(performance.now() - t), outputs: r.outputs, tx: r.tx, calls: items.length };
      },
    } : {}),
  };
}

/** Shielded ops through midnight-js on a deployed contract, for one party and one wallet. */
export async function networkShieldedOps(opts: {
  wallet: ChainWallet; contractsSrc: string; contractAddress: string; party: ShieldedParty; partyName: string; stateDir: string;
}): Promise<ShieldedOps> {
  const cp = await contractProviders({
    wallet: opts.wallet, managedDir: path.join(opts.contractsSrc, SHIELDED_MANAGED_DIR),
    name: `shielded-${opts.partyName}`, witnesses: shieldedWitnesses, stateDir: opts.stateDir,
  });
  // midnight-js 5: private state is reached per contract.
  const states = cp.providers.privateStateProvider.forContract(opts.contractAddress);
  return shieldedOpsFrom(opts.contractAddress, opts.party, async (circuitId, args, ps, enc) => {
    await states.set(opts.partyName, ps);
    const before = cp.proveMs.length;
    try {
      const r: any = await submitCallTx(cp.providers, {
        compiledContract: cp.compiledContract, contractAddress: opts.contractAddress, circuitId, args, privateStateId: opts.partyName,
        ...(enc ? { additionalCoinEncPublicKeyMappings: enc } : {}),
      } as any);
      return { result: r.private.result, txId: String(r.public.txId), status: String(r.public.status), proveMs: Math.round(cp.proveMs[before] ?? NaN), outputs: unshieldedOutputsOf(asLedgerTx(r.public.tx)), tx: asLedgerTx(r.public.tx) };
    } catch (e) {
      throw txFailed(circuitId, e);
    }
  }, opts.wallet.coinPublicKey, async (circuitId, argsList, ps, enc) => {
    await states.set(opts.partyName, ps);
    const before = cp.proveMs.length;
    try {
      const r: any = await withContractScopedTransaction(cp.providers, async (ctx: any) => {
        // The payout encryption keys go on every call (the scope's own mapping alone did not reach the calls).
        for (const args of argsList) await submitCallTx(cp.providers, { compiledContract: cp.compiledContract, contractAddress: opts.contractAddress, circuitId, args, privateStateId: opts.partyName, ...(enc ? { additionalCoinEncPublicKeyMappings: enc } : {}) } as any, ctx);
      }, { scopeName: `${circuitId}-x${argsList.length}`, ...(enc ? { additionalCoinEncPublicKeyMappings: enc } : {}) });
      return { txId: String(r.public.txId), status: String(r.public.status), proveMs: Math.round(cp.proveMs.slice(before).reduce((a: number, b: number) => a + b, 0)), outputs: unshieldedOutputsOf(asLedgerTx(r.public.tx)), tx: asLedgerTx(r.public.tx) };
    } catch (e) {
      throw txFailed(`${circuitId} x${argsList.length}`, e);
    }
  });
}

// ---- simulator backend ----------------------------------------------------------------

/**
 * One simulated shielded deployment shared by every party in a test. Shielded outputs
 * (payouts, refunds) are recorded with their recipient so tests can check where value
 * went; "the recipient's wallet sees it" is the on-chain half (bench).
 */
export class SimShieldedChain {
  readonly events = new PushEventSource();
  readonly payouts: Array<{ txId: string; to: string; value: bigint; contract: boolean }> = [];
  now = 1_800_000_000;
  /** Width of every coin's candidate mt_index window (the sim ignores the index; tests widen it). */
  txWindowSize = 1;
  /** Fault injection for tests: runs before every call and may throw (e.g. a simulated WASM trap). */
  fault?: (circuit: string, ps: ShieldedPrivateState) => void;
  private tx = 0;
  /** One call at a time, like transactions ordered into blocks: the simulator holds one state. */
  private lane: Promise<unknown> = Promise.resolve();
  private serial<T>(f: () => Promise<T>): Promise<T> { const r = this.lane.then(f); this.lane = r.catch(() => undefined); return r; }
  private constructor(readonly sim: ShieldedChannelSimulator) {}

  static async deploy(color: Uint8Array, auditorPk: unknown) { return new SimShieldedChain(await ShieldedChannelSimulator.deploy(color, auditorPk)); }
  get contractAddress() { return this.sim.address; }
  eventSource(): EventSource { return this.events; }
  /** What this simulated deployment reports to the revision check (as SimChain.deployed). */
  deployed?: Partial<DeployedContract>;
  async deployment(): Promise<DeployedContract> {
    return { verifierKeys: expectedVerifierKeys('channel-shielded-jubjub'), authority: { committee: 1, threshold: 1, counter: 0n }, ...this.deployed };
  }
  get revision(): RevisionSource { return { contract: 'channel-shielded-jubjub', address: this.contractAddress, deployment: () => this.deployment() }; }
  access(): ShieldedLedgerAccess { return { ledger: async () => this.sim.ledger(), txWindow: async () => ({ start: 0, end: this.txWindowSize }), deployment: () => this.deployment() }; }

  ops(party: ShieldedParty): ShieldedOps {
    return shieldedOpsFrom(this.sim.address, party, (circuit, args, ps) => this.serial(async () => {
      this.fault?.(circuit, ps);
      const out = await this.sim.call(circuit, ps, args, this.now);
      const txId = `sim-${++this.tx}`;
      for (const o of out.outputs) this.payouts.push({ txId, ...o });
      for (const e of out.raw) this.events.push(e.name, e.payload, txId);
      return { result: out.result, txId, status: 'SucceedEntirely', outputs: out.outputs.filter((o) => !o.contract).map((o) => ({ owner: o.to, color: '', value: o.value })) };
    }), undefined, (circuit, argsList, ps) => this.serial(async () => {
      const txId = `sim-${++this.tx}`;
      const outputs: Array<{ owner: string; color: string; value: bigint }> = [];
      for (const args of argsList) {
        this.fault?.(circuit, ps);
        const out = await this.sim.call(circuit, ps, args, this.now);
        for (const o of out.outputs) { this.payouts.push({ txId, ...o }); if (!o.contract) outputs.push({ owner: o.to, color: '', value: o.value }); }
        for (const e of out.raw) this.events.push(e.name, e.payload, txId);
      }
      return { txId, status: 'SucceedEntirely', outputs };
    }));
  }
}

// ---- auditor view ----------------------------------------------------------------------

export interface AuditedEvent {
  readonly eventId: number;
  readonly transactionId?: number | string;
  readonly event: ShieldedEvent;
  /** The auditor's decrypted record for (channelId, seq). */
  readonly record: AuditRecord;
  /** The channel's public ledger entry at audit time (status, seq). */
  readonly ledgerStatus: string;
  readonly ledgerSeq: bigint;
}

/**
 * Every channel event of a shielded contract with the auditor's record for it,
 * decrypted with the auditor secret key alone (FR-20, FR-21). Read-only.
 */
export async function shieldedAuditLog(source: EventSource, access: ShieldedLedgerAccess, auditorSk: bigint): Promise<AuditedEvent[]> {
  const raws: RawContractEvent[] = [];
  const h = await source.start((e) => raws.push(e), (e) => { throw e; });
  // Replay what existed at start, then stop.
  const until = Date.now() + 120_000;
  while (h.lastExistingId !== null && (raws.at(-1)?.id ?? -1) < h.lastExistingId && Date.now() < until) await new Promise((r) => setTimeout(r, 200));
  h.stop();
  const l = await access.ledger();
  const out: AuditedEvent[] = [];
  const seen = new Set<number>();
  for (const raw of raws) {
    if (seen.has(raw.id)) continue;
    seen.add(raw.id);
    const ev = decodeShieldedEvent(raw.name, raw.payload);
    if (!ev) continue;
    const cipher = [...l.records.lookup(recordKeyOf(ev.channelId, ev.seq, 0))] as bigint[];
    const record = decodeAuditRecord(decryptRecord(cipher, l.ephemerals.lookup(recordBase(ev.channelId, ev.seq)), auditorSk));
    const ch = l.channels.lookup(ev.channelId);
    out.push({ eventId: raw.id, transactionId: raw.transactionId, event: ev, record, ledgerStatus: SHIELDED_STATUS[Number(ch.status)], ledgerSeq: ch.seq });
  }
  return out;
}
