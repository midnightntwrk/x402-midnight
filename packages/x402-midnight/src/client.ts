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
 * Client side of x402-midnight: a `SchemeNetworkClient` for the stock `x402Client`
 * (`@x402/core/client`, used through `@x402/fetch`). It holds no keys: on a 402 it asks
 * the agent's policy signer for a voucher over this request and returns it as the
 * payload, with the channel config (the signer's channel facts plus the 402's terms). The
 * agent picks the custody mode through a stock client policy (`preferCustody`).
 *
 * Adapter (RESULTS "Decisions taken unattended (M3)"): a voucher binds the request
 * (`requestHash = H(method, path?query, body hash, nonce)`, SPEC "Agent controls"), but
 * the stock `createPaymentPayload(x402Version, requirements, context)` does not receive
 * the HTTP request. `withRequestBinding(fetchWithPayment)` wraps the stock paid fetch,
 * puts the request in an AsyncLocalStorage for the duration of the call, and serializes
 * calls per agent (a voucher's cumulative must follow the last one the payee accepted).
 * Upstream draft: docs/notes/x402-request-context-for-scheme-clients.md.
 *
 * Server-id fallback (spec "Request binding by server id"): without withRequestBinding the client cannot see the request,
 * so it binds the voucher to the `extra.requestId` the resource server issued in its 402 instead (requestBinding 'auto',
 * the default; 'server-id' always does). The signer computes that hash, with the agent's id on a shared channel, and the
 * client checks it before paying. Calls are not serialized then (on a per-agent channel, pay one request at a time).
 * The corrective-402 recovery keys its state by the request id: the stock retry reuses the 402, and with it the id.
 *
 * Corrective 402: the policy signer is the sequencer (on a shared channel, of every agent), so the client hands the
 * server's channelState and voucherState to the signer (POST /corrective): it adopts a higher count (state loss) or returns the
 * vouchers it signed after a lower one, which the retry resends (paid, not served); the request is
 * then retried once.
 *
 * Enforced audit (C8): with `sealedAuditorKey`, a shielded option is paid only if the 402's `enforced-audit`
 * declaration names the key sealed in the deployment (`requireEnforcedAudit`: and only if one covers it). The key is
 * read and compared before the first payment on an option, then again only if the declared key changes.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import type { PaymentPolicy } from '@x402/core/client';
import type { PaymentPayloadContext, PaymentPayloadResult, PaymentRequirements, SchemeClientHooks, SchemeNetworkClient } from '@x402/core/types';
import {
  requestHash, requestHashV2, requestHashServerId, isRequestId, bodyHash, PaymentRefusedError, x402Error,
  resentFromSigner, resendToWire, type SignRequest, type SignResponse, type RequestHashVersion, type ChannelConfigWire, type CorrectiveRequest,
  type CorrectiveResponse, type ResendRecord,
} from '@mn-x402/sdk';
import type { BuildName } from '@mn-x402/contracts/channel';
import { SCHEME, midnightExtra, toWirePayload, isMidnight, type Custody } from './payload.js';
import { checkEnforcedAudit, auditorFor } from './enforced-audit.js';

/** Corrective-402 recovery state for one request (in the AsyncLocalStorage, or keyed by its server-issued request id). */
interface Recovery {
  correctives: number;
  /** Corrective 402 recovery: the vouchers the signer returned, attached to the retried request's payload. */
  resend?: readonly ResendRecord[];
  /** The payload sent for this request (its voucher may be re-sent unchanged after the missing ones). */
  sent?: Record<string, any>;
  /** Re-send `sent` instead of signing a new voucher (it was the last voucher the signer issued). */
  reuse?: boolean;
}
interface BoundRequest extends Recovery { readonly method: string; readonly pathAndQuery: string; readonly body?: Uint8Array | string }
const requests = new AsyncLocalStorage<BoundRequest>();

/**
 * Wraps a stock `wrapFetchWithPayment(...)` fetch so the Midnight scheme client can bind
 * each voucher to its request, and serializes the calls (one channel per agent). With
 * `parallel` (shared channels, requestHash v2: the policy signer sequences the channel) calls
 * run concurrently.
 */
export function withRequestBinding(paidFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>, opts: { parallel?: boolean } = {}) {
  let chain: Promise<unknown> = Promise.resolve();
  const bound = async (input: RequestInfo | URL, init: RequestInit) => {
    const req = new Request(input, init);
    const u = new URL(req.url);
    const body = init.body === undefined || init.body === null ? undefined
      : typeof init.body === 'string' ? init.body : new Uint8Array(await req.arrayBuffer());
    return requests.run({ method: req.method, pathAndQuery: u.pathname + u.search, body, correctives: 0 }, () => paidFetch(input, init));
  };
  return (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    if (opts.parallel) return bound(input, init);
    const run = chain.then(() => bound(input, init));
    chain = run.catch(() => undefined);
    return run;
  };
}

export interface MidnightClientOptions {
  readonly agentId: string;
  readonly signerUrl: string;
  /**
   * Contracts this agent may pay on, keyed by contract address. v1: the channel the treasury opened for this agent.
   * v2 (shared channels): the channel is optional; the policy signer routes to the agent's shard for the vendor.
   */
  readonly channels: Readonly<Record<string, { channelId?: bigint; build: BuildName }>>;
  /** 2 = shared channels: the signer computes requestHash v2 with this agent's id. Default 1. */
  readonly requestHashVersion?: RequestHashVersion;
  /** Bearer token the policy signer knows this agent by (when it requires one). */
  readonly signerToken?: string;
  /** The auditor key sealed in a shielded deployment (its ledger `auditorKey`): enables the enforced-audit check. */
  readonly sealedAuditorKey?: (contractAddress: string) => Promise<{ x: bigint; y: bigint } | undefined>;
  /** Refuse a shielded option that no enforced-audit declaration covers. */
  readonly requireEnforcedAudit?: boolean;
  /**
   * How a voucher binds its request. 'request' (content: v1, or v2 on shared channels) needs withRequestBinding;
   * 'server-id' binds the resource server's `extra.requestId`; 'auto' (default) binds the content when the request is
   * known and the server's id when it is not.
   */
  readonly requestBinding?: 'auto' | 'request' | 'server-id';
  readonly fetch?: typeof fetch;
}

export class MidnightBatchClientScheme implements SchemeNetworkClient {
  readonly scheme = SCHEME;
  private readonly f: typeof fetch;
  /** Corrective 402s handed to the signer, and how many it adopted. */
  correctives = 0;
  adopted = 0;
  /** Vouchers resent after corrective 402s. */
  resent = 0;
  /** Options whose enforced-audit declaration already checked out (contract and declared key): checked before the first payment only. */
  private readonly auditChecked = new Set<string>();
  constructor(private readonly o: MidnightClientOptions) { this.f = o.fetch ?? fetch; }

  private headers() {
    return { 'content-type': 'application/json', ...(this.o.signerToken ? { authorization: `Bearer ${this.o.signerToken}` } : {}) };
  }

  async createPaymentPayload(x402Version: number, req: PaymentRequirements, context?: PaymentPayloadContext): Promise<PaymentPayloadResult> {
    const bound = requests.getStore();
    const binding = this.o.requestBinding ?? 'auto';
    const serverId = binding === 'server-id' || (binding === 'auto' && !bound);
    if (!serverId && !bound) throw new Error('x402-midnight: wrap the paid fetch with withRequestBinding() so vouchers can bind the request');
    const requestId = (req.extra as Record<string, unknown>).requestId;
    if (serverId && !isRequestId(requestId)) {
      throw new PaymentRefusedError('x402-midnight: the 402 carries no request id, and this client cannot see the request (wrap the paid fetch with withRequestBinding())', 402);
    }
    const extra = midnightExtra(req);
    const ch = this.o.channels[extra.contractAddress];
    if (!ch) throw new PaymentRefusedError(`no channel configured for contract ${extra.contractAddress}`, 402);
    if (extra.custody === 'shielded' && (this.o.sealedAuditorKey || this.o.requireEnforcedAudit)) {
      if (!this.o.sealedAuditorKey) throw new PaymentRefusedError('requireEnforcedAudit needs sealedAuditorKey to check the declared key', 402);
      const entry = auditorFor(context?.extensions, req);
      const key = `${extra.contractAddress}|${entry?.publicKey ?? '-'}`;
      if (!this.auditChecked.has(key)) {
        try { await checkEnforcedAudit(context?.extensions, req, this.o.sealedAuditorKey, !!this.o.requireEnforcedAudit); }
        catch (e) { throw new PaymentRefusedError(`enforced-audit: ${(e as Error).message}`, 402, 'enforced-audit'); }
        if (entry) this.auditChecked.add(key);
      }
    }
    if (serverId || !bound) return this.payServerId(x402Version, req, extra, ch, requestId as string);
    if (bound.reuse && bound.sent) {
      // Corrective recovery: send the voucher refused for this request again, unchanged, after the vouchers that never
      // arrived: no new signature, nothing charged twice.
      const resend = bound.resend ?? [];
      bound.reuse = false; bound.resend = undefined;
      const payload = { ...bound.sent, ...(resend.length ? { resend: resend.map((r) => resendToWire(extra.build, resentFromSigner(extra.build, r))) } : {}) };
      return { x402Version, payload };
    }
    const nonce = randomBytes(16).toString('hex');
    const v2 = (this.o.requestHashVersion ?? 1) === 2;
    const facts = { method: bound.method.toUpperCase(), path: bound.pathAndQuery, bodyHash: bodyHash(bound.body), nonce };
    const rh = v2 ? requestHashV2({ ...facts, agentId: this.o.agentId }) : requestHash({ method: bound.method, url: bound.pathAndQuery, body: bound.body, nonce });
    const signReq: SignRequest = v2
      ? { agentId: this.o.agentId, contractAddress: extra.contractAddress, ...(ch.channelId !== undefined ? { channelId: ch.channelId.toString() } : {}), payee: req.payTo, request: facts, charge: req.amount }
      : { agentId: this.o.agentId, contractAddress: extra.contractAddress, channelId: ch.channelId!.toString(), payee: req.payTo, requestHash: rh.toString(), charge: req.amount };
    const sr = await this.f(new URL('/sign', this.o.signerUrl), { method: 'POST', headers: this.headers(), body: JSON.stringify(signReq) });
    if (!sr.ok) { const e = await sr.json().catch(() => ({})); throw new PaymentRefusedError(`policy signer refused: ${e.error ?? sr.status}`, sr.status, e.code); }
    const v = (await sr.json()) as SignResponse;
    const resend = bound.resend;
    bound.resend = undefined;
    if (v2 && v.requestHash !== undefined && BigInt(v.requestHash) !== rh) throw new PaymentRefusedError('policy signer signed another requestHash', 502);
    if (!v.channel) throw new PaymentRefusedError(`the policy signer has no channel facts for channel ${v.channelId}: register the funder auth hash and open nonce with it`, 502);
    const channelConfig: ChannelConfigWire = {
      payer: v.channel.payer, payerAuthorizer: v.channel.payerAuthorizer, receiver: req.payTo,
      // The channel's own payeeAuth when the payee gave it a per-channel secret (from the signer); else the requirement's.
      receiverAuthorizer: v.channel.receiverAuthorizer ?? extra.receiverAuthorizer,
      token: req.asset, withdrawDelay: extra.withdrawDelay, salt: v.channel.salt,
    };
    const wirePayload = toWirePayload(extra.build, {
        channelId: BigInt(v.channelId), cumulative: BigInt(v.cumulative), receiptHead: BigInt(v.receiptHead),
        requestHash: rh, requestNonce: nonce, charge: BigInt(req.amount), sig: sigFromSigner(extra.build, v.sig),
        ...(v2 ? { requestHashVersion: 2 as const, agentId: this.o.agentId } : {}),
        ...(resend?.length ? { resend: resend.map((r) => resentFromSigner(extra.build, r)) } : {}),
      }, channelConfig) as unknown as Record<string, any>;
    const { resend: _r, ...unchanged } = wirePayload;
    bound.sent = unchanged;
    return { x402Version, payload: wirePayload };
  }

  /**
   * The server-id fallback: the signer signs a voucher whose requestHash covers the server's request id (and, on a
   * shared channel, this agent's id, which it returns); the client recomputes the hash before paying with it.
   */
  private async payServerId(x402Version: number, req: PaymentRequirements, extra: ReturnType<typeof midnightExtra>, ch: { channelId?: bigint }, requestId: string): Promise<PaymentPayloadResult> {
    const st = this.byRequestId.get(requestId);
    if (st?.reuse && st.sent) {
      // Corrective recovery, as with withRequestBinding: the refused voucher again, after the vouchers that never arrived.
      const resend = st.resend ?? [];
      st.reuse = false; st.resend = undefined;
      return { x402Version, payload: { ...st.sent, ...(resend.length ? { resend: resend.map((r) => resendToWire(extra.build, resentFromSigner(extra.build, r))) } : {}) } };
    }
    const nonce = randomBytes(16).toString('hex');
    const shared = (this.o.requestHashVersion ?? 1) === 2;
    const signReq: SignRequest = {
      agentId: this.o.agentId, contractAddress: extra.contractAddress, payee: req.payTo, serverId: { requestId, nonce }, charge: req.amount,
      ...(ch.channelId !== undefined ? { channelId: ch.channelId.toString() } : {}),
    };
    if (!shared && ch.channelId === undefined) throw new PaymentRefusedError(`no channel configured for contract ${extra.contractAddress}`, 402);
    const sr = await this.f(new URL('/sign', this.o.signerUrl), { method: 'POST', headers: this.headers(), body: JSON.stringify(signReq) });
    if (!sr.ok) { const e = await sr.json().catch(() => ({})); throw new PaymentRefusedError(`policy signer refused: ${e.error ?? sr.status}`, sr.status, e.code); }
    const v = (await sr.json()) as SignResponse;
    const rh = requestHashServerId({ requestId, nonce, agentId: v.agentId });
    if (v.requestHash === undefined || BigInt(v.requestHash) !== rh) throw new PaymentRefusedError('policy signer signed another requestHash', 502);
    if (!v.channel) throw new PaymentRefusedError(`the policy signer has no channel facts for channel ${v.channelId}: register the funder auth hash and open nonce with it`, 502);
    const channelConfig: ChannelConfigWire = {
      payer: v.channel.payer, payerAuthorizer: v.channel.payerAuthorizer, receiver: req.payTo,
      receiverAuthorizer: v.channel.receiverAuthorizer ?? extra.receiverAuthorizer,
      token: req.asset, withdrawDelay: extra.withdrawDelay, salt: v.channel.salt,
    };
    const payload = toWirePayload(extra.build, {
      channelId: BigInt(v.channelId), cumulative: BigInt(v.cumulative), receiptHead: BigInt(v.receiptHead),
      requestHash: rh, requestNonce: nonce, charge: BigInt(req.amount), sig: sigFromSigner(extra.build, v.sig),
      requestId, ...(v.agentId !== undefined ? { agentId: v.agentId } : {}),
    }, channelConfig) as unknown as Record<string, any>;
    this.serverIdPayments++;
    // Kept until this request's answer: a corrective 402 resends before this voucher, then sends it again.
    if (this.byRequestId.size >= 1024) this.byRequestId.delete(this.byRequestId.keys().next().value!);
    this.byRequestId.set(requestId, { correctives: st?.correctives ?? 0, sent: payload });
    return { x402Version, payload };
  }
  /** Vouchers bound to a server-issued request id (the fallback). */
  serverIdPayments = 0;
  /** The fallback's recovery state per request id (the stock fetch retries once, with the same 402). */
  private readonly byRequestId = new Map<string, Recovery>();

  /**
   * Corrective 402: hand the server's state to the signer. Its count above the signer's: the signer adopts it (state
   * loss). Below: the signer returns the vouchers it already signed after the server's count, which the retried request
   * resends with their original receipts. Then the request is retried once.
   */
  readonly schemeHooks: SchemeClientHooks = {
    onPaymentResponse: async (ctx) => {
      const rid = (ctx.requirements.extra as Record<string, unknown>)?.requestId;
      const bound: Recovery | undefined = requests.getStore() ?? (typeof rid === 'string' ? this.byRequestId.get(rid) : undefined);
      const pr = ctx.paymentRequired;
      if (!pr || pr.error !== x402Error('cumulative_amount_mismatch')) { if (typeof rid === 'string') this.byRequestId.delete(rid); return; }
      if (!bound || bound.correctives >= 1) return;
      const contract = (ctx.requirements.extra as any)?.contractAddress;
      const entry = pr.accepts.find((a) => (a.extra as any)?.contractAddress === contract && (a.extra as any)?.channelState);
      if (!entry) return;
      bound.correctives++;
      this.correctives++;
      const body: CorrectiveRequest = {
        agentId: this.o.agentId, contractAddress: contract, payee: ctx.requirements.payTo,
        channelState: (entry.extra as any).channelState, voucherState: (entry.extra as any).voucherState ?? {},
      };
      const r = await this.f(new URL('/corrective', this.o.signerUrl), { method: 'POST', headers: this.headers(), body: JSON.stringify(body) }).catch(() => undefined);
      if (!r?.ok) return;
      const a = (await r.json()) as CorrectiveResponse;
      if (a.action === 'adopted') this.adopted++;
      if (a.action === 'resend') {
        const list = a.resend ?? [];
        const own = bound.sent?.voucher;
        // Never a second voucher for one request: resend what the signer issued before this request's own voucher (it
        // was refused because those never arrived), then send that voucher again. Later ones (other agents', on a shared
        // channel) are theirs to send. A gap above MAX_RESEND leaves the retry refused; the next request goes on.
        bound.reuse = !!own;
        bound.resend = own ? list.filter((x) => BigInt(x.cumulative) < BigInt(own.maxClaimableAmount)) : list;
        this.resent += bound.resend.length;
      }
      // Adopted or current (the server caught up meanwhile): one retry with a fresh voucher. Resend: with this one.
      if (a.action !== 'refused') return { recovered: true };
    },
  };
}

/** The signer returns signatures as decimal-string JSON (keyToWire); the wire codec takes bigints. */
function sigFromSigner(build: BuildName, s: any): unknown {
  const n = (x: unknown) => BigInt(String(x));
  return build === 'jubjub' ? { announcement: { x: n(s.announcement.x), y: n(s.announcement.y) }, response: n(s.response) } : { r: n(s.r), s: n(s.s) };
}

/**
 * Stock client policy: keep only Midnight options in the given custody mode on a
 * contract this agent has a channel on (FR-18: the agent picks the mode by config).
 */
export const preferCustody = (custody: Custody, channels: MidnightClientOptions['channels']): PaymentPolicy =>
  (_v, reqs) => reqs.filter((r) => isMidnight(r) && (r.extra as any)?.custody === custody && !!channels[(r.extra as any)?.contractAddress]);
