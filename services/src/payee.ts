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
 * Payee middleware (FR-04, FR-13, FR-14). Returns 402 with batch-settlement
 * terms; verifies vouchers locally with no chain call on the hot path; writes
 * the receipt durably, then serves.
 *
 * Accepts a voucher only if (SPEC "Payee middleware"):
 *   - the payload is a `voucher` (a `deposit` is rejected: channels open out of band),
 *   - the channel is registered with this payee (its terms were checked against the
 *     ledger once, at registration) and is Open in chain state (stop on ExitStarted),
 *   - charge == price, requestHash == H(method, path, body hash, nonce) (v1), or
 *     requestHash == H_v2(method, path, body hash, nonce, agentId) on a shared channel,
 *     which requires v2 (the binding spec, Receipt chain),
 *   - cumulative == lastAccepted + charge, receiptHead == H(lastHead, requestHash, charge),
 *   - cumulative <= deposited (cached chain state; `deposited` only rises),
 *   - the signature verifies over the contract's voucherDigest.
 * Unsettled credit (cumulative - claimed) is a metric, not an acceptance rule.
 *
 * x402 binding (v0.2 wire, packages/sdk/src/wire.ts): the payload's channelConfig is checked against the channel's
 * ledger terms and this gate's requirements (checkChannelConfig); a cumulative or receipt-chain mismatch is answered
 * with the corrective state (correctiveState); a voucher equal to the channel's latest accepted one is a retry,
 * served again without a second charge. `withdrawDelay` is exact, 900–2,592,000 s and >= maxTimeoutSeconds unless the
 * gate runs the non-conformant drill profile (devnet only).
 *
 * Shared channels (several agents, one channel sequenced by the policy signer):
 *   - Arrival order can differ from signing order. A voucher whose predecessor has not arrived waits for it
 *     (reorderWaitMs). If it never comes (an agent that signed and crashed), the voucher is refused with the
 *     corrective 402; the client's signer then returns the vouchers it issued after this payee's count and the client
 *     resends them, in order, with their original receipts (`resend`). Each is verified like any link (signature,
 *     sequence, cap, and the request hash recomputed from its facts) and recorded as paid, not served
 *     (`served: false, refusal: 'resent'`). The payee never reads the signer's log.
 *   - The payee can refuse an agentId (blockAgent) without closing the channel. A blocked agent's valid voucher
 *     is recorded as an unserved link (`refusal: 'agent-blocked'`) and its request is refused: the chain goes on.
 *     A blocked agent that sends its id on the unpaid request (x-mn-agent-id) gets 403 before anything is signed.
 *   - Each receipt stores the agentId and the request facts (never the body: its hash), so exports split spend
 *     per agent and the audit viewer can recompute requestHash v2 (a changed agentId no longer matches).
 */
import path from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ChainState, ChannelRegistry } from '@mn-x402/chain';
import type { BuildName } from '@mn-x402/contracts/channel';
import { checkRevision, manifestContractOf, type RevisionResult, type RevisionSource } from '@mn-x402/contracts/verifier-keys';
import {
  SCHEME, X402_VERSION, HEADER_PAYMENT, HEADER_PAYMENT_RESPONSE, HEADER_AGENT_ID, decodeEnvelope, decodePayload, requestHash, requestHashV2, requestHashServerId, bodyHash,
  nextReceiptHead, voucherVerifier, keyToWire, isAgentId, requestHashFromFacts, payToWire, payToHex, voucherSchemeOf, checkWithdrawDelay, keyToWireHex,
  channelIdOf, fieldFromWire, fieldToWire, amountToWire, sigToWire, x402Error, MAX_RESEND, MAX_AMOUNT,
  type PaymentRequired, type PaymentRequirements, type Receipt, type Voucher, type VoucherPayload, type RequestHashVersion, type SignRequestFacts,
  type ChannelConfigWire, type ConformanceProfile, type ServerIdFacts,
} from '@mn-x402/sdk';
import { RequestIdRefused, type RequestIds } from './request-ids.js';
import { GroupCommitLog, Mutex, DurableState } from './store.js';
import { captureResponse, replayResponse, sameFacts, type CachedResponse, type RetryFacts } from './response-cache.js';
import type { Attribution } from './signer-store.js';

export interface PayeeConfig {
  readonly build: BuildName;
  readonly network: string;
  readonly contractAddress: string;
  /** tokenColor, hex. */
  readonly asset: string;
  /** This payee's unshielded address, hex (the channel's payeeAddress). */
  readonly payTo: string;
  /** This payee's payeeAuth, hex. */
  readonly payeeAuth: string;
  /** Price per request (the x402 `amount`). */
  readonly price: bigint;
  /** The x402 `withdrawDelay`: every channel served has exactly this dispute window (seconds). */
  readonly withdrawDelay: bigint;
  /** The x402 `maxTimeoutSeconds` (default 300); withdrawDelay must be at least this. */
  readonly maxTimeoutSeconds?: number;
  /** 'non-conformant-drill' allows a window outside 900–2,592,000 s, on the local devnet only. */
  readonly profile?: ConformanceProfile;
  readonly dataDir: string;
  /** 'shielded': payTo is the payee's payout coin public key (hex), proven by the opening. */
  readonly custody?: 'unshielded' | 'shielded';
  /**
   * How long a voucher above the cached deposit waits for this payee's chain state to see a
   * top-up the policy signer has already seen (ms; default 60 s, 0 disables). `deposited`
   * only rises, so waiting cannot accept anything the chain does not back.
   */
  readonly depositLagMs?: number;
  /** How long a voucher waits for a predecessor that has not arrived yet (ms; default 2 s). Shared channels. */
  readonly reorderWaitMs?: number;
  /** Largest response replayed to a retry from the cache (bytes; default 1 MiB). Larger ones may be re-served once. */
  readonly retryCacheBytes?: number;
  /** Refuse a contract that is not frozen (maintenance authority that can never sign). Default: `MN_REQUIRE_FROZEN=1`, else off. */
  readonly requireFrozenDeployment?: boolean;
  /** Receipt timestamps (default wall clock); the scale bench runs a simulated month. */
  readonly now?: () => number;
}

export interface StoredReceipt extends Receipt {
  readonly t: string;
  readonly channelId: bigint;
  readonly requestNonce: string;
  readonly sig: unknown;
  /** v2 receipts: the agent and the request facts that recompute requestHash. */
  readonly requestHashVersion?: RequestHashVersion;
  readonly agentId?: string;
  readonly request?: SignRequestFacts;
  /** false: a valid link of the chain whose request was not served (`refusal` says why). Absent = served. */
  readonly served?: boolean;
  /** 'resent': paid, not served (the client resent it after a corrective 402); 'agent-blocked': a refused agent's link. */
  readonly refusal?: 'agent-blocked' | 'resent';
  /** A server-id receipt: the request id, nonce and agent its requestHash covers (spec "Request binding by server id"). */
  readonly serverId?: ServerIdFacts;
}

export type RejectCode =
  | 'not-voucher' | 'bad-payload' | 'unknown-channel' | 'channel-not-open' | 'wrong-charge' | 'wrong-request-hash'
  | 'wrong-cumulative' | 'wrong-receipt-head' | 'over-cap' | 'bad-signature' | 'attribution-required' | 'agent-blocked'
  | 'channel-config' | 'channel-id-mismatch' | 'receiver-mismatch' | 'receiver-authorizer-mismatch' | 'token-mismatch' | 'withdraw-delay-mismatch'
  | 'retry-exhausted' | 'request-id-unknown' | 'channel-exiting' | 'channel-over-limit';

export class VoucherRejected extends Error {
  constructor(readonly code: RejectCode, detail: string) { super(`${code}: ${detail}`); }
}

/** The binding's error code (`invalid_batch_settlement_midnight_*`) for each rejection. */
export const X402_CODES: Record<RejectCode, string> = {
  'not-voucher': x402Error('payload_type'), 'bad-payload': x402Error('payload'), 'unknown-channel': x402Error('channel_not_found'),
  // Exiting: the funder started an exit; the server stops accepting and closes before the deadline (spec v0.5,
  // *Pending withdrawals*). Refund-pending or Closed: nothing is left to settle.
  'channel-exiting': x402Error('withdrawal_pending'),
  'channel-not-open': x402Error('channel_closed'), 'wrong-charge': x402Error('charge_mismatch'), 'wrong-request-hash': x402Error('request_hash_mismatch'),
  // A cumulative or receipt-chain mismatch is the corrective 402.
  'wrong-cumulative': x402Error('cumulative_amount_mismatch'), 'wrong-receipt-head': x402Error('cumulative_amount_mismatch'),
  'over-cap': x402Error('cumulative_exceeds_balance'), 'bad-signature': x402Error('voucher_signature'),
  'attribution-required': x402Error('attribution_required'), 'agent-blocked': x402Error('agent_blocked'),
  'channel-config': x402Error('channel_config'), 'channel-id-mismatch': x402Error('channel_id_mismatch'), 'receiver-mismatch': x402Error('receiver_mismatch'),
  'receiver-authorizer-mismatch': x402Error('receiver_authorizer_mismatch'), 'token-mismatch': x402Error('token_mismatch'),
  'withdraw-delay-mismatch': x402Error('withdraw_delay_mismatch'),
  // A retry that can be neither replayed nor re-served again: the corrective 402 (counts equal) lets the client pay anew.
  'retry-exhausted': x402Error('cumulative_amount_mismatch'),
  // A server-id receipt whose id this server did not issue for the request, or that expired or already paid.
  'request-id-unknown': x402Error('request_id_unknown'),
  // A channel whose deposits total more than 2^127 - 1 (spec v0.5, Encoding): its balance does not fit the wire.
  'channel-over-limit': x402Error('channel_config'),
};
/** The rejections answered with the corrective 402 (channelState and voucherState in the matching `accepts[].extra`). */
export const CORRECTIVE: ReadonlySet<RejectCode> = new Set(['wrong-cumulative', 'wrong-receipt-head', 'retry-exhausted']);

/** One voucher: channel, amount and signature. */
export const voucherKey = (v: Voucher) => `${v.channelId}:${v.cumulative}:${JSON.stringify(v.sig, (_k, x) => (typeof x === 'bigint' ? x.toString() : x))}`;

/** The x402 corrective state of a channel (spec "Corrective 402"). */
export interface CorrectiveState {
  readonly channelState: { channelId: string; balance: string; totalClaimed: string; withdrawRequestedAt: number; chargedCumulativeAmount: string; receiptHead: string };
  readonly voucherState?: { signedMaxClaimable: string; receiptHead: string; signature: string };
}

const sigKey = (s: unknown) => JSON.stringify(s, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
const fingerprint = (p: VoucherPayload) =>
  JSON.stringify([p.channelId, p.cumulative, p.receiptHead, p.sig], (_k, v) => (typeof v === 'bigint' ? v.toString() : v));

export interface RequestFacts { readonly method: string; readonly path: string; readonly body?: Uint8Array | string }

interface Registered {
  readonly verify: (v: Voucher) => boolean; readonly attribution: Attribution; readonly keyFp: string;
  /** The channel's ledger terms the x402 channelConfig must match. */
  readonly funderAuth: string; readonly payeeAuth: string; readonly voucherKeyWire: string;
}

export class PayeeGate {
  private readonly receipts: GroupCommitLog<StoredReceipt>;
  /**
   * Payloads whose signature already verified, with a fingerprint of the signed fields: the
   * signature is checked once per payload (verify hook, then accept), and re-checked if the
   * object changed in between. Sequencing is always re-checked at accept.
   */
  private readonly sigVerified = new WeakMap<VoucherPayload, string>();
  /** Set when a receipt could not be made durable: the gate then refuses everything (fail closed). */
  private storeFailure?: unknown;
  private readonly mutex = new Mutex();
  /** Per channel: the latest accepted voucher, or (with no receipt yet, e.g. after lost state) the last on-chain anchor. */
  private readonly last = new Map<bigint, { cumulative: bigint; head: bigint; voucher?: Voucher; receipt?: StoredReceipt }>();
  /** Accepted vouchers per channel, in order, with their receipt time (period-end cut-offs). */
  private readonly history = new Map<bigint, Array<{ tMs: number; voucher: Voucher }>>();
  private readonly channels = new Map<bigint, Registered>();
  private readonly blocks: DurableState<{ agents: string[] }>;
  private blocked: Set<string>;
  private readonly turnWaiters = new Map<bigint, Set<() => void>>();
  private readonly now: () => number;
  /** Verify latency samples (ms), for the FR-04 p95: one per payload, the call that checked its signature. */
  readonly verifyMs: number[] = [];
  /** Vouchers that waited for a predecessor. */
  reorderWaits = 0;
  /** Resent vouchers recorded as paid, not served; and refused agents' links. */
  resentLinks = 0;
  unservedLinks = 0;
  /**
   * The request ids this server issues in its 402s (server-id binding). Set by the x402 server scheme, which issues
   * them; without it, server-id receipts are refused.
   */
  requestIds?: RequestIds;

  constructor(readonly cfg: PayeeConfig, private readonly chain: ChainState, private readonly registry: ChannelRegistry) {
    this.now = cfg.now ?? Date.now;
    checkWithdrawDelay({ withdrawDelay: cfg.withdrawDelay, maxTimeoutSeconds: this.maxTimeoutSeconds, network: cfg.network, profile: cfg.profile });
    this.receipts = new GroupCommitLog(path.join(cfg.dataDir, 'payee-receipts.jsonl'));
    for (const r of this.receipts.readAll()) this.advance(r);
    this.blocks = new DurableState(path.join(cfg.dataDir, 'payee-blocks.json'), { agents: [] });
    this.blocked = new Set(this.blocks.load().agents);
  }

  private advance(r: StoredReceipt) {
    const voucher = { channelId: r.channelId, cumulative: r.cumulative, receiptHead: r.receiptHead, sig: r.sig };
    this.last.set(r.channelId, { cumulative: r.cumulative, head: r.receiptHead, voucher, receipt: r });
    const h = this.history.get(r.channelId) ?? [];
    h.push({ tMs: Date.parse(r.t), voucher });
    this.history.set(r.channelId, h);
    for (const w of this.turnWaiters.get(r.channelId) ?? []) w();
  }

  /**
   * Registers a channel this payee serves: reads its immutable terms once from the
   * ledger (through the chain package) and checks they name this payee.
   * `opts` (or a bare payeeAuth string): this channel's payee auth hash when the payee uses a fresh payee secret
   * per channel, and its attribution ('v2' for a shared channel: every voucher must name its agent).
   * A shared channel's voucher key must not be any other served channel's (one key per channel).
   */
  async register(channelId: bigint, opts: string | { payeeAuth?: string; attribution?: Attribution } = {}) {
    await this.verifyRevision();
    const o = typeof opts === 'string' ? { payeeAuth: opts } : opts;
    const payeeAuth = o.payeeAuth ?? this.cfg.payeeAuth;
    const attribution = o.attribution ?? 'any';
    const t = await this.registry.terms(channelId);
    if (!t) throw new Error(`channel ${channelId} not found on ledger`);
    if (t.payeeAddress.toLowerCase() !== this.cfg.payTo.toLowerCase()) throw new Error(`channel ${channelId} pays ${t.payeeAddress}, not this payee`);
    if (t.payeeAuth.toLowerCase() !== payeeAuth.toLowerCase()) throw new Error(`channel ${channelId} has another payeeAuth`);
    if (t.disputeWindow !== this.cfg.withdrawDelay) throw new Error(`channel ${channelId} dispute window ${t.disputeWindow} != withdrawDelay ${this.cfg.withdrawDelay}`);
    const keyFp = JSON.stringify(keyToWire(t.voucherKey));
    for (const [id, c] of this.channels) {
      if (id !== channelId && c.keyFp === keyFp && (attribution === 'v2' || c.attribution === 'v2')) {
        throw new Error(`channel ${channelId} has the same voucher key as channel ${id}: a shared channel's key must be its own`);
      }
    }
    this.channels.set(channelId, {
      verify: voucherVerifier(this.cfg.build, this.cfg.contractAddress, t.voucherKey), attribution, keyFp,
      funderAuth: t.funderAuth.toLowerCase(), payeeAuth: t.payeeAuth.toLowerCase(), voucherKeyWire: keyToWireHex(this.cfg.build, t.voucherKey),
    });
    // With no receipt for this channel (a new channel, or this payee lost its store), start from the last on-chain
    // anchor: a corrective 402 then asks the client to resend only what was signed after the last claim.
    const view = this.chain.channel(channelId), l = this.last.get(channelId);
    if (view && (!l || l.cumulative < view.claimed)) this.last.set(channelId, { cumulative: view.claimed, head: view.receiptHead });
  }

  /** Where this gate's revision check reads the deployed contract (its registry). */
  get revisionSource(): RevisionSource {
    return {
      contract: manifestContractOf(this.cfg.build, this.custody), address: this.cfg.contractAddress, deployment: () => this.registry.deployment(),
      ...(this.cfg.requireFrozenDeployment !== undefined ? { requireFrozen: this.cfg.requireFrozenDeployment } : {}),
    };
  }

  /**
   * Revision check, at service startup and at every registration, in both custody modes: the deployed contract's
   * verifier keys must be exactly this build's (contracts/verifier-keys.json), and its maintenance authority must not
   * be open to anyone (threshold 0), nor anything but frozen when `requireFrozenDeployment` is set. A contract of
   * another revision runs other circuits (before option A, a payee close also paid the refund), so its channels are
   * refused with ContractRevisionError. Not cached: the maintenance authority can replace verifier keys after
   * deployment. Returns the authority's status ('frozen', 'one-key' (logged as a warning) or 'other').
   */
  async verifyRevision(): Promise<RevisionResult> { return checkRevision(this.revisionSource); }

  get maxTimeoutSeconds() { return this.cfg.maxTimeoutSeconds ?? 300; }
  get custody() { return this.cfg.custody ?? 'unshielded'; }

  /** The x402 option for this deployment (payTo in Bech32m, the v0.2 `extra`). */
  requirements(): PaymentRequirements {
    return {
      scheme: SCHEME, network: this.cfg.network, asset: this.cfg.asset, amount: this.cfg.price.toString(),
      payTo: payToWire(this.custody, this.cfg.network, this.cfg.payTo), maxTimeoutSeconds: this.maxTimeoutSeconds,
      extra: {
        contractAddress: this.cfg.contractAddress, custody: this.custody, voucherScheme: voucherSchemeOf(this.cfg.build),
        receiverAuthorizer: this.cfg.payeeAuth, withdrawDelay: Number(this.cfg.withdrawDelay),
      },
    };
  }

  /**
   * The x402 channelConfig check: it must derive the voucher's channelId and match the channel's ledger terms and this
   * gate's requirements (receiver = payTo, token = asset, withdrawDelay). The receiverAuthorizer must be the channel's own
   * payeeAuth, which is the requirement's unless the payee registered the channel with a per-channel payee secret.
   */
  checkChannelConfig(c: ChannelConfigWire, channelId: bigint) {
    const reg = this.channels.get(channelId);
    if (!reg) throw new VoucherRejected('unknown-channel', String(channelId));
    let receiver: string;
    try { receiver = payToHex(this.custody, this.cfg.network, c.receiver); } catch (e) { throw new VoucherRejected('receiver-mismatch', (e as Error).message); }
    if (receiver !== this.cfg.payTo.toLowerCase()) throw new VoucherRejected('receiver-mismatch', 'channelConfig.receiver is not payTo');
    if (c.token !== this.cfg.asset.toLowerCase()) throw new VoucherRejected('token-mismatch', 'channelConfig.token is not asset');
    if (BigInt(c.withdrawDelay) !== this.cfg.withdrawDelay) throw new VoucherRejected('withdraw-delay-mismatch', `${c.withdrawDelay} != ${this.cfg.withdrawDelay}`);
    if (c.receiverAuthorizer !== reg.payeeAuth) throw new VoucherRejected('receiver-authorizer-mismatch', 'not the channel\'s payeeAuth');
    if (c.payer !== reg.funderAuth) throw new VoucherRejected('channel-config', 'channelConfig.payer is not the channel\'s funderAuth');
    if (c.payerAuthorizer !== reg.voucherKeyWire) throw new VoucherRejected('channel-config', 'channelConfig.payerAuthorizer is not the channel\'s voucher key');
    if (channelIdOf(c.payer, c.receiverAuthorizer, fieldFromWire(c.salt, 'channelConfig.salt')) !== channelId) {
      throw new VoucherRejected('channel-id-mismatch', 'channelConfig does not derive voucher.channelId');
    }
  }

  /** The corrective 402's state for a channel: the chain mirror and this payee's latest accepted voucher. */
  correctiveState(channelId: bigint): CorrectiveState {
    const view = this.chain.channel(channelId);
    const last = this.last.get(channelId);
    const requestedAt = view?.status === 'Exiting' && view.exitDeadline !== undefined ? Number(view.exitDeadline - this.cfg.withdrawDelay) : 0;
    return {
      channelState: {
        channelId: fieldToWire(channelId), balance: amountToWire(view?.deposited ?? 0n), totalClaimed: amountToWire(view?.claimed ?? 0n),
        withdrawRequestedAt: requestedAt, chargedCumulativeAmount: amountToWire(last?.cumulative ?? 0n), receiptHead: fieldToWire(last?.head ?? 0n),
      },
      ...(last?.voucher ? { voucherState: { signedMaxClaimable: amountToWire(last.cumulative), receiptHead: fieldToWire(last.head), signature: sigToWire(this.cfg.build, last.voucher.sig) } } : {}),
    };
  }

  /**
   * The snapshot an `invalid_batch_settlement_midnight_withdrawal_pending` refusal carries in `extra.channelState`
   * (spec v0.5, *Pending withdrawals*): the corrective snapshot with `status: "exiting"`; the exit deadline is
   * `withdrawRequestedAt + withdrawDelay`.
   */
  exitingState(channelId: bigint): CorrectiveState['channelState'] & { status: 'exiting' } {
    return { ...this.correctiveState(channelId).channelState, status: 'exiting' };
  }

  /**
   * A voucher equal to the channel's latest accepted one (amount, head and signature), within maxTimeoutSeconds of its
   * acceptance: a retry, served again without a new charge. The request binding is still checked, so only the same
   * request is answered again; after the window, or once a newer voucher was accepted, it is refused as before.
   */
  isRetry(p: Voucher): boolean {
    const l = this.last.get(p.channelId);
    return !!l?.voucher && !!l.receipt && l.cumulative === p.cumulative && l.head === p.receiptHead && sigKey(l.voucher.sig) === sigKey(p.sig)
      && this.now() - Date.parse(l.receipt.t) <= this.maxTimeoutSeconds * 1000;
  }

  paymentRequired(error?: string): PaymentRequired {
    return { x402Version: X402_VERSION, ...(error ? { error } : {}), accepts: [this.requirements()] };
  }

  // ---- agent blocks (payee side) ----------------------------------------------------------

  /** Refuses this agent on every channel of this gate; the channels stay open for everyone else. */
  blockAgent(agentId: string, blocked = true) {
    if (!isAgentId(agentId)) throw new Error('agentId must be 32 lowercase hex characters');
    if (blocked) this.blocked.add(agentId); else this.blocked.delete(agentId);
    this.blocks.save({ agents: [...this.blocked].sort() });
  }
  isAgentBlocked(agentId: string | undefined) { return agentId !== undefined && this.blocked.has(agentId); }
  blockedAgents() { return [...this.blocked].sort(); }

  // ---- checks ------------------------------------------------------------------------------

  /**
   * The request binding: requestHash v1, or v2 with the payload's agentId (required on shared channels), or the
   * server-id binding: an id this server issued for this request, unexpired and not paid by another voucher.
   */
  private bindingOk(p: VoucherPayload, req: RequestFacts, reg: Registered) {
    if (p.requestId !== undefined) {
      if (reg.attribution === 'v2' && p.agentId === undefined) throw new VoucherRejected('attribution-required', `channel ${p.channelId} is shared: a server-id receipt must carry the agentId`);
      if (!this.requestIds) throw new VoucherRejected('request-id-unknown', 'this server does not issue request ids');
      try { this.requestIds.check(p.requestId, { method: req.method, path: req.path, bodyHash: bodyHash(req.body) }, voucherKey(p)); }
      catch (e) { if (e instanceof RequestIdRefused) throw new VoucherRejected('request-id-unknown', e.message); throw e; }
      let rh: bigint;
      try { rh = requestHashServerId({ requestId: p.requestId, nonce: p.requestNonce, agentId: p.agentId }); }
      catch (e) { throw new VoucherRejected('wrong-request-hash', String((e as Error).message)); }
      if (p.requestHash !== rh) throw new VoucherRejected('wrong-request-hash', 'payload does not bind this request id');
      return;
    }
    if ((p.requestHashVersion ?? 1) === 2) {
      let rh: bigint;
      try { rh = requestHashV2({ method: req.method, path: req.path, bodyHash: bodyHash(req.body), nonce: p.requestNonce, agentId: p.agentId! }); }
      catch (e) { throw new VoucherRejected('wrong-request-hash', String((e as Error).message)); }
      if (p.requestHash !== rh) throw new VoucherRejected('wrong-request-hash', 'payload does not bind this request and agent');
      return;
    }
    if (reg.attribution === 'v2') throw new VoucherRejected('attribution-required', `channel ${p.channelId} is shared: vouchers must carry requestHash v2 and the agentId`);
    if (p.requestHash !== requestHash({ method: req.method, url: req.path, body: req.body, nonce: p.requestNonce })) {
      throw new VoucherRejected('wrong-request-hash', 'payload does not bind this request');
    }
  }

  /** The chain link: sequencing, cap and signature (everything except the request binding). */
  private linkOk(p: Voucher & { charge: bigint }, reg: Registered, t0: number, payload?: VoucherPayload) {
    const view = this.chain.channel(p.channelId)!;
    const last = this.last.get(p.channelId) ?? { cumulative: 0n, head: 0n };
    if (p.cumulative !== last.cumulative + p.charge) throw new VoucherRejected('wrong-cumulative', `${p.cumulative} != ${last.cumulative} + ${p.charge}`);
    if (p.receiptHead !== nextReceiptHead(last.head, (p as any).requestHash, p.charge)) throw new VoucherRejected('wrong-receipt-head', 'does not chain from the last accepted receipt');
    if (p.cumulative > view.deposited) throw new VoucherRejected('over-cap', `cumulative ${p.cumulative} > deposited ${view.deposited}`);
    const fp = payload ? fingerprint(payload) : undefined;
    if (!payload || this.sigVerified.get(payload) !== fp) {
      try { if (!reg.verify(p)) throw new VoucherRejected('bad-signature', 'voucher signature does not verify'); }
      finally { if (payload) this.verifyMs.push(performance.now() - t0); } // FR-04: the full local verification, once per payload
      if (payload) this.sigVerified.set(payload, fp!);
    }
  }

  private channelOk(channelId: bigint): Registered {
    if (this.storeFailure) throw new Error(`receipt store failed; refusing all vouchers: ${String((this.storeFailure as any)?.message ?? this.storeFailure)}`);
    const reg = this.channels.get(channelId);
    if (!reg) throw new VoucherRejected('unknown-channel', String(channelId));
    const view = this.chain.channel(channelId);
    if (!view) throw new VoucherRejected('unknown-channel', `${channelId} has no events yet`);
    if (view.status === 'Exiting') throw new VoucherRejected('channel-exiting', `channel ${channelId} is exiting: close before the deadline`);
    if (view.status !== 'Open') throw new VoucherRejected('channel-not-open', view.status);
    if (view.deposited > MAX_AMOUNT) throw new VoucherRejected('channel-over-limit', `channel ${channelId} holds ${view.deposited}, past 2^127 - 1: not served`);
    return reg;
  }

  /**
   * Pure check of a payload against the current state; throws VoucherRejected. No side effects.
   * Order: channel, charge, request binding, chain link (sequencing, cap, signature), then the agent block.
   */
  check(p: VoucherPayload, req: RequestFacts) {
    const t0 = performance.now();
    const reg = this.channelOk(p.channelId);
    if (p.charge !== this.cfg.price) throw new VoucherRejected('wrong-charge', `${p.charge} != ${this.cfg.price}`);
    this.bindingOk(p, req, reg);
    if (!this.isRetry(p)) this.linkOk(p, reg, t0, p);
    else if ((this.reserves.get(voucherKey(p)) ?? 0) >= 1) {
      throw new VoucherRejected('retry-exhausted', 'this voucher\'s response could not be cached and was already re-served once: pay again');
    }
    if (this.isAgentBlocked(p.agentId)) throw new VoucherRejected('agent-blocked', `agent ${p.agentId} is refused by this payee`);
  }

  /**
   * When a voucher is above the cached deposit, waits (bounded) for this payee's chain state to
   * catch up before checking: the policy signer reads its own chain state and may already have
   * seen a top-up this payee has not, and a refused-but-signed voucher would break the
   * cumulative chain. A no-op on the hot path.
   */
  async awaitDeposit(p: VoucherPayload): Promise<void> {
    const lag = this.cfg.depositLagMs ?? 60_000;
    const view = this.chain.channel(p.channelId);
    if (!lag || !view || view.status !== 'Open' || p.cumulative <= view.deposited) return;
    this.depositWaits++;
    await this.chain.waitFor(p.channelId, (v) => (v?.deposited ?? 0n) >= p.cumulative || v?.status !== 'Open', lag).catch(() => undefined);
  }
  /** Vouchers that had to wait for this payee's chain state to see a top-up. */
  depositWaits = 0;

  /**
   * Shared channels: waits (bounded) until this voucher's predecessor has been accepted. If it never comes, the checks
   * answer the corrective 402 and the client resends it. A no-op when the voucher is next in line (or stale: the
   * checks then refuse it).
   */
  async awaitTurn(p: VoucherPayload): Promise<void> {
    const prev = p.cumulative - p.charge;
    const at = () => this.last.get(p.channelId)?.cumulative ?? 0n;
    if (prev <= at() || !this.channels.has(p.channelId)) return;
    this.reorderWaits++;
    const wait = this.cfg.reorderWaitMs ?? 2_000;
    await new Promise<void>((resolve) => {
      const set = this.turnWaiters.get(p.channelId) ?? new Set();
      this.turnWaiters.set(p.channelId, set);
      const done = () => { set.delete(check); clearTimeout(timer); resolve(); };
      const check = () => { if (at() >= prev) done(); };
      const timer = setTimeout(done, wait);
      set.add(check);
      check();
    });
  }

  /**
   * Corrective-402 recovery: the vouchers the client resends (signed earlier, never received here), in order. Each must
   * extend this payee's chain exactly; it is verified like any voucher (charge, request hash recomputed from its facts
   * when it has them and always for v2, sequence, cap, signature) and recorded as paid, not served. Entries this payee
   * already holds are skipped. Throws VoucherRejected on the first entry that does not check out (nothing after it is
   * recorded).
   */
  async acceptResent(p: VoucherPayload): Promise<number> {
    const list = p.resend ?? [];
    if (!list.length) return 0;
    if (list.length > MAX_RESEND) throw new VoucherRejected('bad-payload', `at most ${MAX_RESEND} resent vouchers`);
    const durable = await this.mutex.run(async () => {
      const reg = this.channelOk(p.channelId);
      const writes: Promise<void>[] = [];
      for (const r of list) {
        if (r.channelId !== p.channelId) throw new VoucherRejected('bad-payload', 'a resent voucher is for another channel');
        const last = this.last.get(p.channelId) ?? { cumulative: 0n, head: 0n };
        if (r.cumulative <= last.cumulative) continue; // already here
        if (r.charge !== this.cfg.price) throw new VoucherRejected('wrong-charge', `resent ${r.charge} != ${this.cfg.price}`);
        const v2 = (r.requestHashVersion ?? 1) === 2;
        const sid: ServerIdFacts | undefined = r.requestId !== undefined ? { requestId: r.requestId, nonce: r.requestNonce!, ...(r.agentId !== undefined ? { agentId: r.agentId } : {}) } : undefined;
        if (reg.attribution === 'v2' && !v2 && !sid?.agentId) throw new VoucherRejected('attribution-required', 'a resent voucher on a shared channel must be v2, or server-id with its agentId');
        if (sid) {
          // The id need not still be outstanding: the entry did not pay for the request being served.
          let rh: bigint;
          try { rh = requestHashServerId(sid); }
          catch (e) { throw new VoucherRejected('wrong-request-hash', `resent: ${(e as Error).message}`); }
          if (rh !== r.requestHash) throw new VoucherRejected('wrong-request-hash', 'a resent voucher\'s request id does not give its requestHash');
        } else if (v2) {
          let rh: bigint;
          try { rh = requestHashV2({ ...r.request!, nonce: r.requestNonce!, agentId: r.agentId! }); }
          catch (e) { throw new VoucherRejected('wrong-request-hash', `resent: ${(e as Error).message}`); }
          if (rh !== r.requestHash) throw new VoucherRejected('wrong-request-hash', 'a resent voucher\'s facts do not give its requestHash');
        } else if (r.request && r.requestNonce !== undefined) {
          const rh = requestHashFromFacts(r.request.method, r.request.path, r.request.bodyHash, r.requestNonce);
          if (rh !== r.requestHash) throw new VoucherRejected('wrong-request-hash', 'a resent voucher\'s facts do not give its requestHash');
        }
        this.linkOk({ ...r } as any, reg, performance.now());
        const rec: StoredReceipt = {
          t: new Date(this.now()).toISOString(), channelId: p.channelId, requestHash: r.requestHash, requestNonce: r.requestNonce ?? '', charge: r.charge,
          cumulative: r.cumulative, receiptHead: r.receiptHead, sig: r.sig,
          ...(v2 ? { requestHashVersion: 2 as const, agentId: r.agentId, request: { ...r.request!, nonce: r.requestNonce! } } : {}),
          ...(sid ? { serverId: sid, ...(sid.agentId ? { agentId: sid.agentId } : {}) } : {}),
          served: false, refusal: 'resent',
        };
        writes.push(this.receipts.append(rec));
        this.advance(rec);
        this.resentLinks++;
      }
      return writes;
    });
    try { await Promise.all(durable); } catch (e) { this.storeFailure ??= e; throw e; }
    return durable.length;
  }

  /**
   * Verify, then write the receipt durably; resolves only once it is on disk (serve after).
   * Checks and the in-memory advance happen under the mutex in arrival order; the fsync is
   * group-committed with concurrent receipts. A failed write fails the gate closed.
   * A blocked agent's valid voucher is written as an unserved link, then refused (agent-blocked).
   */
  async accept(p: VoucherPayload, req: RequestFacts): Promise<StoredReceipt & { retry?: true }> {
    await this.acceptResent(p);
    await this.awaitDeposit(p);
    await this.awaitTurn(p);
    const { rec, durable, refused, retry } = await this.mutex.run(() => {
      let refused: VoucherRejected | undefined;
      try { this.check(p, req); } catch (e) { if (e instanceof VoucherRejected && e.code === 'agent-blocked') refused = e; else throw e; }
      // A retry of the latest voucher (same request, checked by the binding): nothing new is charged or stored. Without a
      // cached response (retryReplay / the middleware answer from the cache first), it is re-served at most once.
      if (!refused && this.isRetry(p)) {
        const k = voucherKey(p), n = this.reserves.get(k) ?? 0;
        if (n >= 1) throw new VoucherRejected('retry-exhausted', 'this voucher\'s response could not be cached and was already re-served once: pay again');
        this.reserves.set(k, n + 1);
        return { rec: this.last.get(p.channelId)!.receipt!, durable: Promise.resolve(), refused, retry: true as const };
      }
      const v2 = (p.requestHashVersion ?? 1) === 2;
      const rec: StoredReceipt = {
        t: new Date(this.now()).toISOString(), channelId: p.channelId, requestHash: p.requestHash, requestNonce: p.requestNonce,
        charge: p.charge, cumulative: p.cumulative, receiptHead: p.receiptHead, sig: p.sig,
        ...(v2 ? { requestHashVersion: 2 as const, agentId: p.agentId, request: { method: req.method.toUpperCase(), path: req.path, bodyHash: bodyHash(req.body), nonce: p.requestNonce } } : {}),
        ...(p.requestId !== undefined ? { serverId: { requestId: p.requestId, nonce: p.requestNonce, ...(p.agentId !== undefined ? { agentId: p.agentId } : {}) }, ...(p.agentId !== undefined ? { agentId: p.agentId } : {}) } : {}),
        ...(refused ? { served: false, refusal: 'agent-blocked' as const } : {}),
      };
      // The id has paid for this voucher: another voucher can no longer use it (a retry of this one still can).
      if (p.requestId !== undefined) this.requestIds?.pay(p.requestId, voucherKey(p));
      const durable = this.receipts.append(rec);
      this.advance(rec);
      if (refused) this.unservedLinks++;
      return { rec, durable, refused, retry: undefined };
    });
    try { await durable; } catch (e) { this.storeFailure ??= e; throw e; }
    if (refused) throw refused;
    if (retry) { this.retries++; return { ...rec, retry }; }
    return rec;
  }
  /** Retries answered without a new charge (re-served), and retries answered from the response cache (replayed). */
  retries = 0;
  replays = 0;

  // ---- retry answers: the first response, replayed (spec "Retries") ------------------------------------

  /** Per channel, the latest voucher's first response (key = voucherKey), with the request it answered. */
  private readonly responses = new Map<bigint, { key: string; facts: RetryFacts; res: CachedResponse }>();
  /** First requests of a voucher still being answered: a concurrent retry waits for them. */
  private readonly pending = new Map<string, Promise<void>>();
  /** Re-serves of an uncached response, per voucher (at most one). */
  private readonly reserves = new Map<string, number>();

  /**
   * The cached first response for a retry of the latest voucher for the same request (within maxTimeoutSeconds), waiting
   * for the first request if it is still being answered. undefined: not a replayable retry (the gate decides the rest).
   */
  async replay(p: Voucher, facts: RetryFacts): Promise<CachedResponse | undefined> {
    const k = voucherKey(p);
    const inFlight = this.pending.get(k);
    if (inFlight) await inFlight;
    const c = this.responses.get(p.channelId);
    if (!c || c.key !== k || !sameFacts(c.facts, facts) || !this.isRetry(p)) return undefined;
    this.replays++;
    return c.res;
  }

  /**
   * Marks a voucher's first request as being answered and returns its finisher: give it the captured response (or
   * undefined when it cannot be cached). The response is kept only if the voucher was accepted (it is the channel's
   * latest), with a 2xx status. Returns undefined when another request for the same voucher is already in flight.
   */
  beginResponse(p: Voucher, facts: RetryFacts): ((r: CachedResponse | undefined) => void) | undefined {
    const k = voucherKey(p);
    if (this.pending.has(k)) return undefined;
    let release!: () => void;
    this.pending.set(k, new Promise<void>((r) => { release = r; }));
    return (r) => {
      const l = this.last.get(p.channelId);
      const accepted = !!l?.voucher && voucherKey(l.voucher) === k;
      if (accepted && r && r.status >= 200 && r.status < 300) this.responses.set(p.channelId, { key: k, facts, res: r });
      this.pending.delete(k);
      release();
    };
  }

  /** The latest accepted voucher for a channel (what the channel manager settles). */
  latestVoucher(channelId: bigint): Voucher | undefined { return this.last.get(channelId)?.voucher; }

  /** The last voucher accepted strictly before `tMs` (a period-end claim settles exactly this one). */
  voucherBefore(channelId: bigint, tMs: number): Voucher | undefined {
    const h = this.history.get(channelId) ?? [];
    let lo = 0, hi = h.length; // first index with tMs >= cut
    while (lo < hi) { const mid = (lo + hi) >> 1; if (h[mid].tMs < tMs) lo = mid + 1; else hi = mid; }
    return lo > 0 ? h[lo - 1].voucher : undefined;
  }

  /** Unsettled credit, cumulative - claimed (metric only). */
  unsettled(channelId: bigint): bigint {
    const last = this.last.get(channelId)?.cumulative ?? 0n;
    const claimed = this.chain.channel(channelId)?.claimed ?? 0n;
    return last - claimed;
  }

  servedChannels(): bigint[] { return [...this.channels.keys()]; }
  /** Stops serving a channel (it was closed or rotated away); its receipts stay. */
  unregister(channelId: bigint) { this.channels.delete(channelId); }

  /** The receipt export (FR-22). */
  exportReceipts(): StoredReceipt[] { return this.receipts.readAll(); }

  /** Revenue per agent per channel from the receipts (unserved links counted apart). v1 receipts are 'unattributed'. */
  spendByAgent(): Array<{ agentId: string; channelId: bigint; served: number; servedAmount: bigint; unserved: number; unservedAmount: bigint }> {
    const m = new Map<string, { agentId: string; channelId: bigint; served: number; servedAmount: bigint; unserved: number; unservedAmount: bigint }>();
    for (const r of this.exportReceipts()) {
      const agentId = r.agentId ?? 'unattributed';
      const k = `${agentId}|${r.channelId}`;
      const e = m.get(k) ?? { agentId, channelId: r.channelId, served: 0, servedAmount: 0n, unserved: 0, unservedAmount: 0n };
      if (r.served === false) { e.unserved++; e.unservedAmount += r.charge; } else { e.served++; e.servedAmount += r.charge; }
      m.set(k, e);
    }
    return [...m.values()];
  }

  /**
   * Node http middleware: serves `handler` only after a voucher is accepted and
   * its receipt is durable. Anything else gets 402 with the terms (403 for a blocked agent).
   */
  middleware(handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>) {
    return async (req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = Buffer.concat(chunks);
      const reply402 = (error?: string) => {
        res.writeHead(402, { 'content-type': 'application/json' });
        res.end(JSON.stringify(this.paymentRequired(error)));
      };
      // Corrective 402: the channel's state and the latest accepted voucher in the matching option's extra.
      const reply402Corrective = (error: string, channelId: bigint) => {
        const pr = this.paymentRequired(error);
        res.writeHead(402, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ...pr, accepts: pr.accepts.map((a) => ({ ...a, extra: { ...a.extra, ...this.correctiveState(channelId) } })) }));
      };
      const reply403 = (agentId: string) => {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `agent-blocked: agent ${agentId} is refused by this payee`, code: 'agent-blocked' }));
      };
      const header = req.headers[HEADER_PAYMENT];
      if (typeof header !== 'string') {
        const hint = req.headers[HEADER_AGENT_ID];
        if (typeof hint === 'string' && this.isAgentBlocked(hint)) return reply403(hint);
        return reply402();
      }
      let payload: VoucherPayload;
      try {
        const env = decodeEnvelope(header);
        if (env.kind !== 'voucher') return reply402('deposit payloads are not accepted: channels open out of band');
        if (env.scheme !== SCHEME || env.network !== this.cfg.network) return reply402('wrong scheme or network');
        payload = decodePayload(this.cfg.build, env.payload);
      } catch (e) { return reply402(`bad-payload: ${String((e as any)?.message ?? e)}`); }
      const facts: RetryFacts = { method: (req.method ?? 'GET').toUpperCase(), path: req.url ?? '/', bodyHash: bodyHash(body) };
      // A retry of the latest voucher for the same request: replay the first response (waiting for it if in flight).
      const cached = await this.replay(payload, facts);
      if (cached) return replayResponse(res, cached);
      const finish = this.beginResponse(payload, facts);
      try {
        const rec = await this.accept(payload, { method: req.method ?? 'GET', path: req.url ?? '/', body });
        res.setHeader(HEADER_PAYMENT_RESPONSE, Buffer.from(JSON.stringify(keyToWire({ channelId: rec.channelId, cumulative: rec.cumulative, receiptHead: rec.receiptHead }))).toString('base64'));
      } catch (e) {
        finish?.(undefined);
        if (e instanceof VoucherRejected && e.code === 'agent-blocked') return reply403(payload.agentId!);
        if (e instanceof VoucherRejected && CORRECTIVE.has(e.code)) return reply402Corrective(e.message, payload.channelId);
        return reply402(e instanceof VoucherRejected ? e.message : `error: ${String((e as any)?.message ?? e)}`);
      }
      if (finish) captureResponse(res, this.cfg.retryCacheBytes ?? 1 << 20, finish);
      await handler(req, res);
    };
  }
}
