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
 * Facilitator side of x402-midnight: a `SchemeNetworkFacilitator` for the stock
 * `x402Facilitator` (`@x402/core/facilitator`), plus its HTTP endpoints (the stock
 * `HTTPFacilitatorClient` wire format: GET /supported, POST /verify, POST /settle).
 *
 * x402 verify (spec "Facilitator interface"):
 *   - `voucher` (a request-path payload): everything the server checks that needs no request context or server state:
 *     the channelConfig against the deployment's ledger terms and the requirements, status Open,
 *     totalClaimed < maxClaimableAmount <= balance, and the signature under the channel's voucher key;
 *   - `claim` / `close`: that the circuit would accept the voucher (status, amounts and, with the ledger terms, the
 *     signature). A valid response carries `extra = { channelId, balance, totalClaimed, withdrawRequestedAt }`.
 * x402 settle: submits `claim` (payload `{ type: "claim", claims: [{ voucher }] }`; several claims, each on its own
 * channel, go in one transaction when the settlement supports it) or `closeByPayee` (`{ type: "close", voucher }`)
 * through the services Facilitator, which owns the proving queue, the DUST wallet and the contention retry (FR-10).
 * Each contract address maps to one services Facilitator, whose Settlement is the custody mode's
 * (unshielded: permissionless claim; shielded: a delegated shared facilitator with the
 * payee's per-channel claim grant, and a close grant only if the payee gave one).
 */
import http from 'node:http';
import { createHash } from 'node:crypto';
import { InMemoryPendingSettlementStore, PENDING_SETTLEMENT_TTL_MS, type PendingSettlementStore, type x402Facilitator } from '@x402/core/facilitator';
import type { Network, PaymentPayload, PaymentRequirements, SchemeNetworkFacilitator, SettleResponse, VerifyResponse } from '@x402/core/types';
import {
  voucherToWire, voucherFromWire, voucherPayloadFromWire, voucherVerifier, keyToWireHex, payToHex, channelIdOf, fieldFromWire, fieldToWire,
  amountToWire, x402Error, WireError, checkWithdrawDelay, MAX_AMOUNT, voucherSchemeOf, type Voucher, type ConformanceProfile,
} from '@mn-x402/sdk';
import type { BuildName } from '@mn-x402/contracts/channel';
import { checkRevision, type ManifestContract, type RevisionSource } from '@mn-x402/contracts/verifier-keys';
import { onSubmitted, type ChannelRegistry, type ChannelStatus } from '@mn-x402/chain';
import { isFacilitatorInsufficientBalance, type Facilitator, type SettlementPort, type SettleResult } from '@mn-x402/services';
import type { HTTPFacilitatorClient } from '@x402/core/server';
import { SCHEME, midnightExtra } from './payload.js';

export type SettleTarget = Facilitator | ((channelId: bigint) => Facilitator | undefined);

/** Settlement payloads (channel manager -> facilitator), not request-path payloads. `lane: 'exit'` is ours (SR-06). */
export type SettlePayload =
  | { type: 'claim'; claims: Array<{ voucher: ReturnType<typeof voucherToWire> }>; lane?: 'exit' }
  | { type: 'close'; voucher: ReturnType<typeof voucherToWire>; lane?: 'exit' };
/** `lane: 'exit'`: an exit settlement (closeByPayee since SR-12) racing a deadline; the facilitator may use its reserved slot (SR-06). */
export const settlePayload = (build: BuildName, type: 'claim' | 'close', v: Voucher | readonly Voucher[], lane?: 'normal' | 'exit'): SettlePayload => {
  const vs = (Array.isArray(v) ? v : [v]) as readonly Voucher[];
  const ex = lane === 'exit' ? { lane: 'exit' as const } : {};
  if (type === 'close') { if (vs.length !== 1) throw new Error('close settles exactly one voucher'); return { type, voucher: voucherToWire(build, vs[0]), ...ex }; }
  return { type, claims: vs.map((x) => ({ voucher: voucherToWire(build, x) })), ...ex };
};

/** The core's non-terminal settle answer (no binding prefix). */
export const SETTLEMENT_PENDING = 'settlement_pending';

/** One `extra.channelStates[]` entry: a channel's confirmed onchain state (spec "POST /settle", Response). */
export interface ChannelStateEntry {
  readonly channelId: string;
  readonly status: 'open' | 'exiting' | 'refund_pending' | 'closed';
  readonly balance: string;
  readonly totalClaimed: string;
  readonly withdrawRequestedAt: number;
}
const STATUS_WIRE: Record<ChannelStatus, ChannelStateEntry['status']> = { Open: 'open', Exiting: 'exiting', RefundPending: 'refund_pending', Closed: 'closed' };

type Outcome = { ok: true; results?: SettleResult[] } | { ok: false; error: unknown };
/** A settlement this facilitator is running: its transaction id once sent, and how it ended. */
interface Flight { txId?: string; readonly before: readonly bigint[]; readonly submitted: Promise<void>; done: Promise<Outcome> }

const chanKey = (contract: string, channelId: bigint) => `${contract}:${channelId}`;
/** The pending-settlement key of a settle payload: the deployment, the type and every voucher, signature included. */
const settleKey = (contract: string, type: string, vs: readonly Voucher[]) =>
  'midnight-batch-settlement:' + createHash('sha256').update(JSON.stringify([contract, type, vs.map((v) => [String(v.channelId), String(v.cumulative), String(v.receiptHead), JSON.stringify(v.sig, (_k, x) => (typeof x === 'bigint' ? x.toString() : x instanceof Uint8Array ? Buffer.from(x).toString('hex') : x))])])).digest('hex');

export interface FacilitatorSchemeOptions {
  /** claims[] limit per /settle, advertised in /supported `extra` when above 1 (default 1, spec "Batch capacity"). */
  readonly maxClaimChannels?: number;
  /** How long after submission a settle waits for finality before answering settlement_pending (default 120 s). */
  readonly settleBudgetMs?: number;
  /** Where pending settlements are recorded (default: the core's in-memory store; a shared one for several replicas). */
  readonly pendingStore?: PendingSettlementStore;
  /** Revision sources per contract address, for targets that are per-channel functions (a Facilitator brings its own). */
  readonly revisions?: Readonly<Record<string, RevisionSource>>;
  /**
   * The withdrawDelay rule applied to `extra.withdrawDelay` (default 'conformant': 900–2,592,000 s and at least
   * maxTimeoutSeconds; 'non-conformant-drill' allows a shorter window, on the local devnet only).
   */
  readonly profile?: ConformanceProfile;
}

const invalid = (reason: string, message: string, payer?: string, extra?: Record<string, unknown>): VerifyResponse =>
  ({ isValid: false, invalidReason: x402Error(reason), invalidMessage: message, ...(payer ? { payer } : {}), ...(extra ? { extra } : {}) }) as VerifyResponse;

/** The custody mode and voucher scheme a manifest entry deploys (spec v0.5, Error Codes: custody and voucherScheme). */
const deployedTerms = (c: ManifestContract) => ({
  custody: c === 'channel-shielded-jubjub' ? 'shielded' as const : 'unshielded' as const,
  voucherScheme: voucherSchemeOf(c === 'channel-p256' ? 'p256' : 'jubjub'),
});

export class MidnightBatchFacilitatorScheme implements SchemeNetworkFacilitator {
  readonly scheme = SCHEME;
  readonly caipFamily = 'midnight:*';
  private readonly targets = new Map<string, SettleTarget>();
  private readonly registries = new Map<string, ChannelRegistry>();
  readonly maxClaimChannels: number;
  readonly settleBudgetMs: number;
  private readonly pendingStore: PendingSettlementStore;
  /** Settlements in flight or answered settlement_pending, by payload key. */
  private readonly flights = new Map<string, Flight>();
  /** Channels with a redemption in flight here. */
  private readonly busy = new Set<string>();

  /**
   * @param targets per contract address: one Facilitator, or a per-channel resolver (a shared
   *   shielded facilitator follows each delegated channel with that channel's record key).
   * @param signers the facilitator wallet's public addresses (reported in /supported).
   * @param registries per contract address: the ledger terms, for the signature and config checks of /verify.
   */
  constructor(targets: Record<string, SettleTarget>, private readonly signers: readonly string[] = [], registries: Record<string, ChannelRegistry> = {}, opts: FacilitatorSchemeOptions = {}) {
    this.maxClaimChannels = opts.maxClaimChannels ?? 1;
    if (!Number.isSafeInteger(this.maxClaimChannels) || this.maxClaimChannels < 1) throw new Error('maxClaimChannels must be an integer >= 1');
    this.settleBudgetMs = opts.settleBudgetMs ?? Number(process.env.MN_SETTLE_BUDGET_MS ?? 120_000);
    this.pendingStore = opts.pendingStore ?? new InMemoryPendingSettlementStore();
    for (const [addr, f] of Object.entries(targets)) this.targets.set(addr, f);
    for (const [addr, r] of Object.entries(registries)) this.registries.set(addr, r);
    this.revisions = opts.revisions ?? {};
    this.profile = opts.profile ?? 'conformant';
  }
  private readonly revisions: Readonly<Record<string, RevisionSource>>;
  private readonly profile: ConformanceProfile;

  /** The manifest entry of the deployment at `contract`, from its revision source; undefined when it has none. */
  private deployment(contract: string): ManifestContract | undefined {
    const t = this.targets.get(contract);
    return this.revisions[contract]?.contract ?? (t && typeof t !== 'function' ? t.revision?.contract : undefined);
  }

  /**
   * The request-level checks of /verify and /settle (spec v0.5, Error Codes), before any channel is read:
   * `accepted.scheme` and `accepted.network` against the requirement (the core picks this scheme from the
   * requirement alone), then, once `extra` parsed, `extra.withdrawDelay`'s range and the deployment's custody mode and
   * voucher scheme. A [code, message] pair, or undefined when the request passes.
   */
  private requestProblem(payload: PaymentPayload, req: PaymentRequirements, extra?: ReturnType<typeof midnightExtra>): [string, string] | undefined {
    if (!extra) {
      const acc = (payload as { accepted?: { scheme?: unknown; network?: unknown } }).accepted;
      if (acc?.scheme !== SCHEME) return ['scheme', `accepted.scheme ${JSON.stringify(acc?.scheme)} is not ${SCHEME}`];
      if (acc?.network !== req.network) return ['network_mismatch', `accepted.network ${JSON.stringify(acc?.network)} is not the requirement's ${req.network}`];
      return undefined;
    }
    try { checkWithdrawDelay({ withdrawDelay: extra.withdrawDelay, maxTimeoutSeconds: req.maxTimeoutSeconds, network: req.network, profile: this.profile }); }
    catch (e) { return ['withdraw_delay_out_of_range', String((e as Error).message)]; }
    const dep = this.deployment(extra.contractAddress);
    if (dep) {
      const t = deployedTerms(dep);
      if (extra.custody !== t.custody) return ['custody_mismatch', `extra.custody ${extra.custody}: the deployment is ${t.custody}`];
      if (extra.voucherScheme !== t.voucherScheme) return ['voucher_scheme_mismatch', `extra.voucherScheme ${extra.voucherScheme}: the deployment uses ${t.voucherScheme}`];
    }
    return undefined;
  }

  /**
   * Service startup: the revision check of every contract this facilitator settles (verifier keys and maintenance
   * authority). Throws ContractRevisionError on a mismatch, and an error for a contract with no revision source.
   */
  async verifyRevisions(): Promise<void> {
    for (const [addr, t] of this.targets) {
      const src = this.revisions[addr] ?? (typeof t === 'function' ? undefined : t.revision);
      if (!src) throw new Error(`no revision source for contract ${addr}: give the Facilitator one, or pass opts.revisions`);
      await checkRevision(src);
    }
  }

  add(contractAddress: string, f: SettleTarget, registry?: ChannelRegistry) { this.targets.set(contractAddress, f); if (registry) this.registries.set(contractAddress, registry); }

  /** /supported `extra`: only `maxClaimChannels`, and only above the default of 1 (no `voucherManager`: it means ["server"]). */
  getExtra(_network: Network) { return this.maxClaimChannels > 1 ? { maxClaimChannels: this.maxClaimChannels } : undefined; }
  getSigners(_network: string) { return [...this.signers]; }

  private target(contract: string, channelId: bigint) {
    const t = this.targets.get(contract);
    if (!t) throw new WireError(`this facilitator does not settle contract ${contract}`);
    const f = typeof t === 'function' ? t(channelId) : t;
    if (!f) throw new WireError(`channel ${channelId} is not delegated to this facilitator`);
    return f;
  }

  /** The verify response's channel snapshot. */
  private snapshot(f: Facilitator, channelId: bigint, withdrawDelay: number) {
    const view = f.chainView(channelId);
    const requestedAt = view?.status === 'Exiting' && view.exitDeadline !== undefined ? Number(view.exitDeadline) - withdrawDelay : 0;
    return { channelId: fieldToWire(channelId), balance: amountToWire(view?.deposited ?? 0n), totalClaimed: amountToWire(view?.claimed ?? 0n), withdrawRequestedAt: requestedAt };
  }

  /** The `extra.channelState` of a `withdrawal_pending` refusal (spec v0.5, *Pending withdrawals*): the snapshot, status "exiting". */
  private exitingSnapshot(f: Facilitator, channelId: bigint, withdrawDelay: number) {
    return { ...this.snapshot(f, channelId, withdrawDelay), status: 'exiting' as const };
  }

  /** The voucher's signature under the channel's ledger voucher key (when this facilitator has the deployment's registry). */
  private async signatureOk(contract: string, build: BuildName, v: Voucher): Promise<boolean | undefined> {
    const reg = this.registries.get(contract);
    if (!reg) return undefined;
    const t = await reg.terms(v.channelId);
    return !!t && voucherVerifier(build, contract, t.voucherKey)(v);
  }

  async verify(payload: PaymentPayload, req: PaymentRequirements): Promise<VerifyResponse> {
    let extra: ReturnType<typeof midnightExtra>;
    const pre = this.requestProblem(payload, req);
    if (pre) return invalid(...pre);
    try { extra = midnightExtra(req); } catch (e) { return invalid('extra', String((e as Error).message)); }
    const bad = this.requestProblem(payload, req, extra);
    if (bad) return invalid(...bad);
    const p = payload.payload as Record<string, any>;
    try {
      if (p.type === 'voucher') return await this.verifyVoucher(p, req, extra);
      if (p.type !== 'claim' && p.type !== 'close') return invalid('payload_type', `verify takes voucher, claim or close payloads, not ${String(p.type)}`);
      const vs = p.type === 'close' ? [voucherFromWire(extra.build, p.voucher)] : (Array.isArray(p.claims) ? p.claims : []).map((c: any) => voucherFromWire(extra.build, c?.voucher));
      if (!vs.length) return invalid('payload', 'claim payload has no claims');
      for (const v of vs) {
        const f = this.target(extra.contractAddress, v.channelId);
        const view = f.chainView(v.channelId);
        if (!view) return invalid('channel_not_found', String(v.channelId));
        if (p.type === 'claim' && view.status === 'Exiting') return invalid('withdrawal_pending', `channel ${fieldToWire(v.channelId)} is exiting: claim is refused; settle with close before the deadline`, undefined, { channelState: this.exitingSnapshot(f, v.channelId, extra.withdrawDelay) });
        if (view.status !== 'Open' && view.status !== 'Exiting') return invalid('channel_closed', `channel ${STATUS_WIRE[view.status]}`);
        if (p.type === 'claim' && v.cumulative <= view.claimed) return invalid('cumulative_below_claimed', `cumulative ${v.cumulative} <= claimed ${view.claimed}`);
        if (p.type === 'close' && v.cumulative < view.claimed) return invalid('cumulative_below_claimed', `cumulative ${v.cumulative} < claimed ${view.claimed}`);
        if (v.cumulative > view.deposited) return invalid('cumulative_exceeds_balance', `cumulative ${v.cumulative} > deposited ${view.deposited}`);
        if (v.cumulative > view.claimed && (await this.signatureOk(extra.contractAddress, extra.build, v)) === false) return invalid('voucher_signature', 'voucher signature does not verify');
      }
      const f = this.target(extra.contractAddress, vs[0].channelId);
      return { isValid: true, payer: `channel:${fieldToWire(vs[0].channelId)}`, extra: this.snapshot(f, vs[0].channelId, extra.withdrawDelay) } as VerifyResponse;
    } catch (e) {
      return invalid(e instanceof WireError ? 'payload' : 'payload', String((e as Error)?.message ?? e));
    }
  }

  /** A request-path voucher: config, status, amounts and signature (no request binding, no exact cumulative). */
  private async verifyVoucher(p: Record<string, any>, req: PaymentRequirements, extra: ReturnType<typeof midnightExtra>): Promise<VerifyResponse> {
    const { payload: v, channelConfig: c } = voucherPayloadFromWire(extra.build, p);
    const reg = this.registries.get(extra.contractAddress);
    if (!reg) return invalid('verification_state_unavailable', `this facilitator has no ledger view of ${extra.contractAddress}`);
    const t = await reg.terms(v.channelId);
    if (!t) return invalid('channel_not_found', String(v.channelId));
    const payTo = payToHex(extra.custody, req.network, req.payTo);
    if (payToHex(extra.custody, req.network, c.receiver) !== payTo) return invalid('receiver_mismatch', 'channelConfig.receiver is not payTo');
    if (extra.custody === 'unshielded' && t.payeeAddress.toLowerCase() !== payTo) return invalid('receiver_mismatch', 'the channel pays another address');
    if (c.token !== req.asset.toLowerCase()) return invalid('token_mismatch', 'channelConfig.token is not asset');
    if (c.withdrawDelay !== extra.withdrawDelay || BigInt(c.withdrawDelay) !== t.disputeWindow) return invalid('withdraw_delay_mismatch', `${c.withdrawDelay} / ${extra.withdrawDelay} / ${t.disputeWindow}`);
    if (c.receiverAuthorizer !== t.payeeAuth.toLowerCase()) return invalid('receiver_authorizer_mismatch', 'not the channel\'s payeeAuth');
    if (c.payer !== t.funderAuth.toLowerCase() || c.payerAuthorizer !== keyToWireHex(extra.build, t.voucherKey)) return invalid('channel_config', 'channelConfig does not match the channel');
    if (channelIdOf(c.payer, c.receiverAuthorizer, fieldFromWire(c.salt, 'channelConfig.salt')) !== v.channelId) return invalid('channel_id_mismatch', 'channelConfig does not derive voucher.channelId');
    const f = this.target(extra.contractAddress, v.channelId);
    const view = f.chainView(v.channelId);
    if (view?.status === 'Exiting') return invalid('withdrawal_pending', `channel ${fieldToWire(v.channelId)} is exiting: the server stops accepting vouchers and closes before the deadline`, c.payer, { channelState: this.exitingSnapshot(f, v.channelId, extra.withdrawDelay) });
    if (!view || view.status !== 'Open') return invalid('channel_closed', `channel ${view ? STATUS_WIRE[view.status] : 'unknown'}`, c.payer);
    if (view.deposited > MAX_AMOUNT) return invalid('channel_config', `channel ${fieldToWire(v.channelId)} holds ${view.deposited}, past 2^127 - 1: not served`, c.payer);
    if (v.cumulative <= view.claimed) return invalid('cumulative_below_claimed', `cumulative ${v.cumulative} <= claimed ${view.claimed}`, c.payer);
    if (v.cumulative > view.deposited) return invalid('cumulative_exceeds_balance', `cumulative ${v.cumulative} > deposited ${view.deposited}`, c.payer);
    if (!voucherVerifier(extra.build, extra.contractAddress, t.voucherKey)(v)) return invalid('voucher_signature', 'voucher signature does not verify', c.payer);
    return { isValid: true, payer: c.payer, extra: this.snapshot(f, v.channelId, extra.withdrawDelay) } as VerifyResponse;
  }

  /** The channel's confirmed onchain state, as one `extra.channelStates[]` entry (spec "POST /settle", Response). */
  private channelStateEntry(f: Facilitator | undefined, channelId: bigint, withdrawDelay: number): ChannelStateEntry {
    const view = f?.chainView(channelId);
    const requestedAt = view?.status === 'Exiting' && view.exitDeadline !== undefined ? Number(view.exitDeadline) - withdrawDelay : 0;
    return {
      channelId: fieldToWire(channelId), status: view ? STATUS_WIRE[view.status] : 'closed',
      balance: amountToWire(view?.deposited ?? 0n), totalClaimed: amountToWire(view?.claimed ?? 0n), withdrawRequestedAt: requestedAt,
    };
  }

  private refuse(req: PaymentRequirements, reason: string, message: string, states?: ChannelStateEntry[], payer?: string, transaction = '', more?: Record<string, unknown>): SettleResponse {
    return {
      success: false, transaction, network: req.network, ...(payer ? { payer } : {}),
      errorReason: reason === SETTLEMENT_PENDING ? reason : x402Error(reason), errorMessage: message.slice(0, 400),
      ...(states || more ? { extra: { ...more, ...(states ? { channelStates: states } : {}) } } : {}),
    } as SettleResponse;
  }

  /**
   * The code for a settlement that failed (spec v0.5, Error Codes): the facilitator's DUST is short
   * (`facilitator_insufficient_balance`: the voucher stays valid), otherwise the claim or the close transaction failed.
   */
  private failure(type: 'claim' | 'close', error: unknown): string {
    if (isFacilitatorInsufficientBalance(error)) return 'facilitator_insufficient_balance';
    return type === 'claim' ? 'claim_transaction' : 'close_transaction';
  }

  /**
   * Waits for a settlement up to the finality budget, counted from its submission (proving and queueing do not count:
   * nothing is on the chain to be pending before it is sent). 'pending' when the budget runs out first.
   */
  private async within(flight: Flight): Promise<Outcome | 'pending'> {
    let timer: NodeJS.Timeout | undefined;
    const budget = flight.submitted.then(() => new Promise<'pending'>((r) => { timer = setTimeout(() => r('pending'), this.settleBudgetMs); }));
    try { return await Promise.race([flight.done, budget]); } finally { if (timer) clearTimeout(timer); }
  }

  private success(req: PaymentRequirements, f: Facilitator, vs: readonly Voucher[], before: readonly bigint[] | undefined, results: readonly SettleResult[], withdrawDelay: number, txId?: string): SettleResponse {
    const r = results[0];
    const paid = before ? vs.reduce((t, v, i) => t + (v.cumulative > before[i] ? v.cumulative - before[i] : 0n), 0n) : undefined;
    return {
      success: true, transaction: txId ?? r?.txId ?? '', network: req.network, payer: `channel:${fieldToWire(vs[0].channelId)}`,
      ...(paid !== undefined ? { amount: paid.toString() } : {}),
      extra: {
        channelState: this.snapshot(f, vs[0].channelId, withdrawDelay),
        channelStates: vs.map((v) => this.channelStateEntry(f, v.channelId, withdrawDelay)),
        // Absent when the settlement was finished from the chain (no local result to report).
        ...(r ? { kind: r.kind, cumulative: r.cumulative.toString(), proveMs: r.proveMs, totalMs: r.totalMs, queueWaitMs: r.queueWaitMs, contentionRetries: r.contentionRetries } : {}),
        ...(vs.length > 1 && results.length ? { claims: results.map((x) => ({ channelId: fieldToWire(x.channelId), cumulative: x.cumulative.toString(), transaction: x.txId })) } : {}),
      },
    } as SettleResponse;
  }

  /**
   * x402 settle (spec "POST /settle"). A settle succeeds only when this facilitator submitted and confirmed the
   * transaction itself, or finished a `settlement_pending` it recorded earlier:
   *   - a payload already pending here (the core's one retry) waits on the same transaction, never a second one;
   *   - a channel with a redemption in flight here: `channel_busy`;
   *   - a confirmed redemption presented again: `cumulative_below_claimed` (claim) or `channel_closed` (close);
   *   - finality not established within the budget after submission: `settlement_pending` with the transaction id.
   * Every refusal and success carries `extra.channelStates[]`.
   */
  async settle(payload: PaymentPayload, req: PaymentRequirements): Promise<SettleResponse> {
    let extra: ReturnType<typeof midnightExtra>;
    const pre = this.requestProblem(payload, req);
    if (pre) return this.refuse(req, ...pre);
    try { extra = midnightExtra(req); } catch (e) { return this.refuse(req, 'extra', String((e as Error).message)); }
    const bad = this.requestProblem(payload, req, extra);
    if (bad) return this.refuse(req, ...bad);
    const p = payload.payload as Record<string, any>;
    if (p.type === 'voucher') return this.refuse(req, 'payload_type', 'this binding is self-managed only: vouchers are stored by the resource server, not settled by the facilitator');
    let vs: Voucher[];
    try {
      if (p.type !== 'claim' && p.type !== 'close') throw new WireError(`settle payload type must be claim or close, got ${String(p.type)}`);
      vs = p.type === 'close' ? [voucherFromWire(extra.build, p.voucher)] : (Array.isArray(p.claims) ? p.claims : []).map((c: any) => voucherFromWire(extra.build, c?.voucher));
    } catch (e) { return this.refuse(req, e instanceof WireError ? 'payload' : 'payload_type', String((e as Error)?.message ?? e)); }
    if (!vs.length) return this.refuse(req, 'payload', 'claim payload has no claims');
    if (vs.length > this.maxClaimChannels) return this.refuse(req, 'payload', `claims[] holds ${vs.length} entries; this facilitator's maxClaimChannels is ${this.maxClaimChannels}`);
    if (new Set(vs.map((v) => v.channelId)).size !== vs.length) return this.refuse(req, 'payload', 'a claim batch takes each channel once');
    let f: Facilitator;
    try {
      f = this.target(extra.contractAddress, vs[0].channelId);
      for (const v of vs.slice(1)) if (this.target(extra.contractAddress, v.channelId) !== f) throw new WireError('a claim batch must settle through one facilitator');
    } catch (e) { return this.refuse(req, 'payload', String((e as Error)?.message ?? e)); }
    const channel = `channel:${fieldToWire(vs[0].channelId)}`;
    const states = () => vs.map((v) => this.channelStateEntry(f, v.channelId, extra.withdrawDelay));
    const key = settleKey(extra.contractAddress, p.type, vs);

    // The core's retry of a settlement this facilitator answered settlement_pending: the same transaction, not a new one.
    const pendingTx = await this.pendingStore.get(key);
    if (pendingTx) {
      const flight = this.flights.get(key);
      const out = flight ? await this.within(flight) : await this.reconcile(f, p.type, vs);
      if (out === 'pending') return this.refuse(req, SETTLEMENT_PENDING, `transaction ${flight?.txId ?? pendingTx} not final yet`, states(), channel, flight?.txId ?? pendingTx);
      await this.pendingStore.delete(key); this.flights.delete(key);
      // A failure of the transaction this facilitator followed has its type's code; a pending transaction found neither
      // landed nor failed (reconciled from the chain, after a restart) is the generic transaction_failed.
      if (!out.ok) return this.refuse(req, flight ? this.failure(p.type, out.error) : 'transaction_failed', String((out.error as Error)?.message ?? out.error), states(), channel, flight?.txId ?? pendingTx);
      return this.success(req, f, vs, flight?.before, out.results ?? [], extra.withdrawDelay, out.results ? undefined : pendingTx);
    }

    // Concurrent duplicates: one redemption in flight per channel at this facilitator.
    const busy = vs.find((v) => this.busy.has(chanKey(extra.contractAddress, v.channelId)));
    if (busy) return this.refuse(req, 'channel_busy', `channel ${fieldToWire(busy.channelId)} has a redemption in flight at this facilitator`, states(), channel);

    // Refused before submission, with the confirmed state: a redemption that already landed is not replayed.
    for (const v of vs) {
      const view = f.chainView(v.channelId);
      if (!view) return this.refuse(req, 'channel_not_found', String(v.channelId), states(), channel);
      if (view.status === 'Closed' || view.status === 'RefundPending') return this.refuse(req, 'channel_closed', `channel ${fieldToWire(v.channelId)} is ${STATUS_WIRE[view.status]}`, states(), channel);
      if (p.type === 'claim') {
        if (view.status !== 'Open') return this.refuse(req, 'withdrawal_pending', `channel ${fieldToWire(v.channelId)} is exiting: claim is refused; settle with close before the deadline`, states(), channel, '', { channelState: this.exitingSnapshot(f, v.channelId, extra.withdrawDelay) });
        if (v.cumulative <= view.claimed) return this.refuse(req, 'cumulative_below_claimed', `cumulative ${v.cumulative} <= totalClaimed ${view.claimed}`, states(), channel);
      } else if (v.cumulative < view.claimed) return this.refuse(req, 'cumulative_below_claimed', `cumulative ${v.cumulative} < totalClaimed ${view.claimed}`, states(), channel);
      if (v.cumulative > view.deposited) return this.refuse(req, 'cumulative_exceeds_balance', `cumulative ${v.cumulative} > balance ${view.deposited}`, states(), channel);
    }

    const lane = p.lane === 'exit' ? 'exit' as const : 'normal' as const;
    const before = vs.map((v) => f.chainView(v.channelId)?.claimed ?? 0n);
    const chans = vs.map((v) => chanKey(extra.contractAddress, v.channelId));
    let markSubmitted!: () => void;
    const flight: Flight = { before, submitted: new Promise<void>((r) => { markSubmitted = r; }), done: undefined as unknown as Promise<Outcome> };
    for (const c of chans) this.busy.add(c);
    // The settlement's own transaction is the first one submitted; a later one (none today) never replaces it.
    flight.done = onSubmitted((txId) => { flight.txId ??= txId; markSubmitted(); }, async (): Promise<SettleResult[]> => {
      if (p.type === 'close') return [await f.close(vs[0], { lane })];
      if (vs.length === 1) return [await f.settle(vs[0], { lane })];
      const b = await f.settleBatch(vs);
      if (b.refused.length) throw new Error(`claims refused: ${b.refused.map((x) => `${x.voucher.channelId}: ${x.reason}`).join('; ')}`);
      return b.settled;
    }).then((results) => ({ ok: true as const, results }), (error) => ({ ok: false as const, error }))
      .finally(() => { for (const c of chans) this.busy.delete(c); });
    this.flights.set(key, flight);
    const out = await this.within(flight);
    if (out === 'pending') {
      await this.pendingStore.set(key, flight.txId!);
      // Forgotten with the store's entry if the core never retries.
      setTimeout(() => { if (this.flights.get(key) === flight) this.flights.delete(key); }, PENDING_SETTLEMENT_TTL_MS).unref?.();
      return this.refuse(req, SETTLEMENT_PENDING, `transaction ${flight.txId} submitted; finality not established within ${this.settleBudgetMs} ms`, states(), channel, flight.txId);
    }
    this.flights.delete(key);
    if (!out.ok) return this.refuse(req, this.failure(p.type, out.error), String((out.error as Error)?.message ?? out.error), states(), channel, flight.txId ?? '');
    return this.success(req, f, vs, before, out.results!, extra.withdrawDelay);
  }

  /**
   * A pending settlement this process no longer follows (a restart, or another replica recorded it): finished when the
   * chain shows it (claim: totalClaimed reached the voucher; close: the channel closed) within the budget.
   */
  private async reconcile(f: Facilitator, type: 'claim' | 'close', vs: readonly Voucher[]): Promise<Outcome> {
    const landed = () => vs.every((v) => {
      const view = f.chainView(v.channelId);
      return !!view && (type === 'close' ? view.status === 'Closed' || view.status === 'RefundPending' : view.claimed >= v.cumulative);
    });
    const until = Date.now() + this.settleBudgetMs;
    while (!landed()) {
      if (Date.now() >= until) return { ok: false, error: new Error('the pending transaction is not reflected onchain within the budget') };
      await new Promise((r) => setTimeout(r, Math.min(1_000, this.settleBudgetMs)));
    }
    return { ok: true };
  }
}

const send = (res: http.ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
};

/** The stock facilitator wire endpoints over an `x402Facilitator`. Binds where `listen` says (127.0.0.1 by default). */
export function facilitatorServer(fac: x402Facilitator) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://local');
      if (req.method === 'GET' && url.pathname === '/supported') return send(res, 200, fac.getSupported());
      if (req.method === 'POST' && (url.pathname === '/verify' || url.pathname === '/settle')) {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        const r = url.pathname === '/verify'
          ? await fac.verify(body.paymentPayload, body.paymentRequirements)
          : await fac.settle(body.paymentPayload, body.paymentRequirements);
        return send(res, 200, r);
      }
      return send(res, 404, { error: 'not found' });
    } catch (e) {
      return send(res, 400, { error: String((e as Error)?.message ?? e) });
    }
  });
}

/** A refused or unconfirmed remote settlement: the binding's error code, and the channel states it carried, if adoptable. */
export class RemoteSettleError extends Error {
  readonly reason: string;
  readonly transaction: string;
  constructor(type: 'claim' | 'close', r: SettleResponse, readonly channelStates: ChannelStateEntry[] | undefined) {
    super(`shared facilitator ${type} failed: ${r.errorReason}: ${r.errorMessage ?? ''}`);
    this.reason = r.errorReason ?? '';
    this.transaction = r.transaction ?? '';
  }
}

/**
 * `extra.channelStates[]` of a settle response, when a server may adopt it (spec "POST /settle", Response): the response
 * is for the requested network, its entries name exactly the channels submitted, in order and without duplicates, each
 * well formed with totalClaimed <= balance. undefined otherwise: the server then ignores the field.
 */
export function adoptChannelStates(r: Pick<SettleResponse, 'network' | 'extra'>, network: string, submitted: readonly bigint[]): ChannelStateEntry[] | undefined {
  const xs = (r.extra as Record<string, unknown> | undefined)?.channelStates;
  if (r.network !== network || !Array.isArray(xs) || xs.length !== submitted.length) return undefined;
  const statuses = new Set(Object.values(STATUS_WIRE));
  const seen = new Set<string>();
  for (const [i, x] of xs.entries()) {
    if (!x || typeof x !== 'object') return undefined;
    const e = x as Record<string, unknown>;
    if (typeof e.channelId !== 'string' || e.channelId !== fieldToWire(submitted[i]) || seen.has(e.channelId)) return undefined;
    seen.add(e.channelId);
    if (typeof e.status !== 'string' || !statuses.has(e.status as ChannelStateEntry['status'])) return undefined;
    if (typeof e.balance !== 'string' || typeof e.totalClaimed !== 'string' || !/^\d+$/.test(e.balance) || !/^\d+$/.test(e.totalClaimed)) return undefined;
    if (BigInt(e.totalClaimed) > BigInt(e.balance) || !Number.isSafeInteger(e.withdrawRequestedAt)) return undefined;
  }
  return xs as ChannelStateEntry[];
}

/**
 * The payee's channel manager settling through a remote shared facilitator over the stock
 * facilitator wire (`HTTPFacilitatorClient.settle`). `requirements` is this contract's
 * x402 option (the one the payee's 402 lists). `close` stays local when given: the payee
 * builds closeByPayee itself unless it granted close to the facilitator.
 */
export class RemoteSettlement implements SettlementPort {
  private readonly build: BuildName;
  constructor(
    private readonly client: Pick<HTTPFacilitatorClient, 'settle'>,
    private readonly requirements: PaymentRequirements,
    private readonly localClose?: SettlementPort,
    /** Whether the shared facilitator holds this payee's close grant (default: claim-only). */
    private readonly remoteCanClose = false,
  ) {
    this.build = midnightExtra(requirements).build;
    const url = (client as { url?: unknown }).url;
    this.name = typeof url === 'string' ? `remote facilitator ${url}` : 'remote facilitator';
  }
  /** For the channel manager's logs: the facilitator's URL when the client has one. */
  readonly name: string;

  private async remote(type: 'claim' | 'close', v: Voucher, lane?: 'normal' | 'exit'): Promise<SettleResult> {
    const t0 = performance.now();
    // Claims use synthetic requirements: this deployment's option with amount "0".
    const req = { ...this.requirements, amount: '0' };
    const body = { x402Version: 2, accepted: req, payload: settlePayload(this.build, type, v, lane) as unknown as Record<string, unknown> };
    let r = await this.client.settle(body, req);
    // Only settlement_pending is retried, once, with the same payload: the facilitator waits on the same transaction.
    if (!r.success && r.errorReason === SETTLEMENT_PENDING && r.transaction) r = await this.client.settle(body, req);
    if (!r.success) {
      const states = adoptChannelStates(r, req.network, [v.channelId]);
      // A close still pending at the facilitator but already reflected in the channel state it returned (closed, or
      // refund_pending after an unshielded close with a remainder) has landed: report the close, never throw.
      const landed = type === 'close' && r.errorReason === SETTLEMENT_PENDING && !!r.transaction
        && (states?.[0]?.status === 'closed' || states?.[0]?.status === 'refund_pending');
      if (!landed) throw new RemoteSettleError(type, r, states);
    }
    const x = (r.extra ?? {}) as Record<string, any>;
    return {
      txId: r.transaction, status: 'SucceedEntirely', proveMs: x.proveMs, totalMs: Math.round(performance.now() - t0),
      kind: type, channelId: v.channelId, cumulative: v.cumulative, queueWaitMs: x.queueWaitMs ?? 0, queueDepthAtEnqueue: 0,
      contentionRetries: x.contentionRetries ?? 0, contentionDelayMs: 0,
    };
  }
  settle(v: Voucher, opts: { lane?: 'normal' | 'exit' } = {}) { return this.remote('claim', v, opts.lane); }
  close(v: Voucher, opts: { lane?: 'normal' | 'exit' } = {}) { return this.localClose ? this.localClose.close(v, opts) : this.remote('close', v, opts.lane); }
  /** SR-12: exits settle with close; local close (the payee's own) or a remote close grant. */
  canClose(channelId: bigint) { return this.localClose ? (this.localClose.canClose?.(channelId) ?? true) : this.remoteCanClose; }
  /**
   * Opt-in payee refunds (ChannelManager payeeRefunds; finalizeExit, permissionless) go through the local close
   * settlement when there is one. A close, local or remote, never submits the refund: that is the funder's.
   */
  get finalize() { const l = this.localClose; return l?.finalize ? (id: bigint) => l.finalize!(id) : undefined; }
  canFinalize() { return this.localClose?.canFinalize?.() ?? false; }
}
