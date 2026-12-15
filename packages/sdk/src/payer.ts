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
 * Payer SDK (agent side). Wraps fetch: on a 402 with Midnight batch-settlement
 * terms it asks the policy signer for a voucher and retries with it. It holds no
 * keys: the voucher key lives in the policy signer, funds in the treasury.
 *
 * Two attribution modes:
 *   - v1 (per-agent channels, today's behavior): the agent names its own channel and
 *     sends requestHash v1. Calls are serialized: each voucher's cumulative must equal
 *     the payee's last accepted cumulative plus this charge.
 *   - v2 (shared channels, the default funder setting): the agent sends the request facts
 *     (method, path, body hash, nonce) and the signer computes requestHash v2 with the
 *     agent's id and routes it to the agent's channel (shard) for that vendor. The signer
 *     sequences the channel, so agents (and one agent's calls, with `parallel`) may run
 *     concurrently; the payee reorders arrivals.
 */
import { randomBytes } from 'node:crypto';
import type { ChannelFacts } from './wire.js';
import { requestHash, requestHashV2, bodyHash, type RequestHashVersion } from './receipts.js';
import { encodePayload, resentFrom, MAX_RESEND, type VoucherPayload, type ResentVoucher } from './voucher.js';
import {
  SCHEME, X402_VERSION, HEADER_PAYMENT, HEADER_AGENT_ID, encodeEnvelope, type PaymentRequired, type PaymentRequirements,
} from './x402.js';
import type { BuildName } from '@mn-x402/contracts/channel';

/** The request facts a v2 sign request carries (never the body: its hash). */
export interface SignRequestFacts { readonly method: string; readonly path: string; readonly bodyHash: string; readonly nonce: string }

export interface SignRequest {
  readonly agentId: string;
  readonly contractAddress: string;
  /** v1: the agent's own channel. v2: optional (the signer routes); if given it must be the routed channel. */
  readonly channelId?: string;
  readonly payee: string;
  /** v1: requestHash v1, computed by the agent. */
  readonly requestHash?: string;
  /** v2: the signer computes requestHash v2 from these facts and the agent's id. */
  readonly request?: SignRequestFacts;
  /**
   * Server-id binding (the client cannot see the request): the signer computes requestHash from the resource server's
   * request id and the nonce, with the agent's id on a shared channel, and returns that agentId when it used it.
   */
  readonly serverId?: { readonly requestId: string; readonly nonce: string };
  readonly charge: string;
}
export interface SignResponse {
  readonly channelId: string;
  readonly contractAddress?: string;
  readonly cumulative: string;
  readonly receiptHead: string;
  readonly sig: unknown;
  readonly requestHash?: string;
  readonly requestHashVersion?: RequestHashVersion;
  readonly agentId?: string;
  /** The channel's x402 facts (funder auth hash, voucher key, open nonce), when the treasury registered them. */
  readonly channel?: ChannelFacts;
}

/** POST /corrective: the corrective 402's state, sent on to the agent's policy signer by its client. */
export interface CorrectiveRequest {
  readonly agentId: string;
  readonly contractAddress: string;
  readonly channelId?: string;
  readonly payee: string;
  readonly channelState: unknown;
  readonly voucherState?: unknown;
}
/** A voucher from the signer's log, as JSON (decimal strings), with its original receipt. */
export interface ResendRecord {
  readonly channelId: string; readonly cumulative: string; readonly receiptHead: string; readonly sig: unknown;
  readonly requestHash: string; readonly charge: string; readonly requestNonce?: string;
  readonly requestHashVersion?: RequestHashVersion; readonly agentId?: string;
  /** A server-id entry: its request id (with requestNonce, and agentId when the hash covers one). */
  readonly requestId?: string;
  readonly request?: { readonly method: string; readonly path: string; readonly bodyHash: string };
}
/**
 * The signer's answer: `adopted` (the server's count was above the signer's: state loss, moved forward), `current`
 * (equal), `resend` (below: the vouchers to resend, in order, at most MAX_RESEND), or `refused` (the server's state is
 * not on the signer's chain).
 */
export interface CorrectiveResponse {
  readonly action: 'adopted' | 'current' | 'resend' | 'refused';
  readonly reason?: string;
  readonly resend?: readonly ResendRecord[];
  readonly latestSignedCumulative: string;
}

/** A resend record from the signer, as the payload carries it. */
export function resentFromSigner(build: BuildName, r: ResendRecord): ResentVoucher {
  const n = (x: unknown) => BigInt(String(x));
  const s: any = r.sig;
  return resentFrom({ ...r }, (x) => n(x), () => (build === 'jubjub'
    ? { announcement: { x: n(s.announcement.x), y: n(s.announcement.y) }, response: n(s.response) }
    : { r: n(s.r), s: n(s.s) }));
}

/** Signer refusals that clear by themselves (a channel being replaced, a busy sequencer). */
const TRANSIENT = new Set(['channel-retired', 'no-channel', 'sequencer-busy']);

export class PaymentRefusedError extends Error {
  constructor(message: string, readonly status: number, readonly code?: string) { super(message); }
}

export interface PayerOptions {
  readonly agentId: string;
  readonly signerUrl: string;
  /**
   * Contracts this agent may pay on. v1: the channel the treasury opened for this agent. v2: the channel is
   * optional (the signer routes to the agent's shard for the vendor), only the build is needed.
   */
  readonly channels: Readonly<Record<string, { channelId?: bigint; build: BuildName }>>;
  readonly network: string;
  /** 2 = shared channels (agent attribution). Default 1. */
  readonly requestHashVersion?: RequestHashVersion;
  /** Bearer token the policy signer knows this agent by (when it requires one). */
  readonly signerToken?: string;
  /** v2 only: let this agent's own calls run concurrently (the signer sequences the channel). Default false. */
  readonly parallel?: boolean;
  /**
   * Retries of a sign request the signer refused for a transient reason: its channel is being replaced (key
   * rotation or compromise: 'channel-retired', 'no-channel') or another signer instance holds it ('sequencer-busy').
   * Default: none.
   */
  readonly signRetry?: { readonly attempts: number; readonly delayMs: number };
  readonly fetch?: typeof fetch;
}

export class PayerClient {
  private readonly f: typeof fetch;
  private chain: Promise<unknown> = Promise.resolve();
  /** Number of 402s answered with a voucher. */
  paid = 0;

  constructor(private readonly o: PayerOptions) {
    this.f = o.fetch ?? fetch;
    if (o.parallel && (o.requestHashVersion ?? 1) !== 2) throw new Error('parallel calls need requestHashVersion 2 (the signer sequences shared channels)');
  }

  /** fetch with automatic payment. v1 calls are serialized (one channel per agent). */
  fetch(url: string, init: RequestInit = {}): Promise<Response> {
    if (this.o.parallel) return this.fetchOnce(url, init);
    const run = this.chain.then(() => this.fetchOnce(url, init));
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async fetchOnce(url: string, init: RequestInit): Promise<Response> {
    const v2 = (this.o.requestHashVersion ?? 1) === 2;
    // v2: the agent id is a hint on the unpaid request, so a payee that blocks this agent answers 403 before a voucher is signed.
    const firstHeaders = new Headers(init.headers);
    if (v2) firstHeaders.set(HEADER_AGENT_ID, this.o.agentId);
    const first = await this.f(url, { ...init, headers: firstHeaders });
    if (first.status !== 402) return first;
    const terms = (await first.json()) as PaymentRequired;
    const req = this.pick(terms);
    const ch = this.o.channels[req.extra.contractAddress];
    const nonce = randomBytes(16).toString('hex');
    const body = typeof init.body === 'string' ? init.body : init.body ? Buffer.from(init.body as ArrayBuffer) : undefined;
    const u = new URL(url);
    const method = (init.method ?? 'GET').toUpperCase(), pathQ = u.pathname + u.search;
    const facts: SignRequestFacts = { method, path: pathQ, bodyHash: bodyHash(body), nonce };
    const rh = v2 ? requestHashV2({ ...facts, agentId: this.o.agentId }) : requestHash({ method, url: pathQ, body, nonce });
    const signReq: SignRequest = v2
      ? { agentId: this.o.agentId, contractAddress: req.extra.contractAddress, ...(ch.channelId !== undefined ? { channelId: ch.channelId.toString() } : {}), payee: req.payTo, request: facts, charge: req.amount }
      : { agentId: this.o.agentId, contractAddress: req.extra.contractAddress, channelId: ch.channelId!.toString(), payee: req.payTo, requestHash: rh.toString(), charge: req.amount };
    let sent: VoucherPayload | undefined;
    const send = async (resend?: readonly ResentVoucher[], reuse?: VoucherPayload) => {
      if (reuse) {
        // The voucher refused for this request is the last one the signer issued: send it again, after the missing ones.
        const headers = new Headers(init.headers);
        headers.set(HEADER_PAYMENT, encodeEnvelope({ x402Version: X402_VERSION, scheme: SCHEME, network: req.network, kind: 'voucher', payload: encodePayload({ ...reuse, ...(resend?.length ? { resend } : {}) }) }));
        return this.f(url, { ...init, headers });
      }
      const v = await this.signWithRetry(signReq);
      // The signer computed requestHash v2 itself; it must be the hash of what this agent sends.
      if (v2 && v.requestHash !== undefined && BigInt(v.requestHash) !== rh) throw new PaymentRefusedError('policy signer signed another requestHash', 502);
      const payload: VoucherPayload = {
        channelId: BigInt(v.channelId), cumulative: BigInt(v.cumulative), receiptHead: BigInt(v.receiptHead),
        requestHash: rh, requestNonce: nonce, charge: BigInt(req.amount), sig: v.sig,
        ...(v2 ? { requestHashVersion: 2 as const, agentId: this.o.agentId } : {}),
        ...(resend?.length ? { resend } : {}),
      };
      sent = payload;
      const headers = new Headers(init.headers);
      headers.set(HEADER_PAYMENT, encodeEnvelope({ x402Version: X402_VERSION, scheme: SCHEME, network: req.network, kind: 'voucher', payload: encodePayload(payload) }));
      return this.f(url, { ...init, headers });
    };
    let paid = await send();
    // Corrective 402: hand the server's state to the signer. Adopted or current: retry once with a fresh voucher. Resend:
    // resend what the signer issued before this request's own voucher, then that voucher again (never a second one for
    // this request); a gap above MAX_RESEND takes further rounds, each moving the server's count forward.
    let serverCount = -1n;
    while (paid.status === 402) {
      const body = (await paid.json().catch(() => ({}))) as Partial<PaymentRequired>;
      const entry = body.accepts?.find((a) => a.extra?.contractAddress === req.extra.contractAddress && a.extra?.channelState);
      const count = entry ? BigInt((entry.extra.channelState as { chargedCumulativeAmount?: string })?.chargedCumulativeAmount ?? -1) : -1n;
      if (serverCount >= 0n && count <= serverCount) throw new PaymentRefusedError(`payee refused the voucher after the corrective retry: ${body.error ?? 'unknown'}`, 402);
      const r = entry ? await this.corrective({ agentId: this.o.agentId, contractAddress: req.extra.contractAddress, payee: req.payTo, channelState: entry.extra.channelState, voucherState: entry.extra.voucherState }) : undefined;
      if (!r || r.action === 'refused') throw new PaymentRefusedError(`payee refused the voucher: ${body.error ?? 'unknown'}${r?.reason ? ` (signer: ${r.reason})` : ''}`, 402);
      this.correctives++;
      if (r.action !== 'resend' || !sent) {
        paid = await send();
        if (paid.status === 402) throw new PaymentRefusedError(`payee refused the voucher after the corrective retry: ${(await paid.json().catch(() => ({}))).error ?? 'unknown'}`, 402);
        break;
      }
      const own = sent;
      const resend = (r.resend ?? []).map((x) => resentFromSigner(ch.build, x)).filter((x) => x.cumulative < own.cumulative);
      this.resent += resend.length;
      serverCount = count;
      paid = await send(resend, { ...own, resend: undefined });
      if (paid.status === 402 && resend.length < MAX_RESEND) throw new PaymentRefusedError(`payee refused the voucher after the corrective retry: ${(await paid.json().catch(() => ({}))).error ?? 'unknown'}`, 402);
    }
    this.paid++;
    return paid;
  }

  /** Corrective 402s handed to the signer, and the vouchers resent because of them. */
  correctives = 0;
  resent = 0;

  private async corrective(body: CorrectiveRequest): Promise<CorrectiveResponse | undefined> {
    const r = await this.f(new URL('/corrective', this.o.signerUrl), {
      method: 'POST', headers: { 'content-type': 'application/json', ...(this.o.signerToken ? { authorization: `Bearer ${this.o.signerToken}` } : {}) }, body: JSON.stringify(body),
    }).catch(() => undefined);
    return r?.ok ? ((await r.json()) as CorrectiveResponse) : undefined;
  }

  /** Sign requests refused while their channel is being replaced (or held by another signer instance) are retried. */
  signRetries = 0;

  private async signWithRetry(signReq: SignRequest): Promise<SignResponse> {
    const retry = this.o.signRetry ?? { attempts: 0, delayMs: 0 };
    for (let attempt = 0; ; attempt++) {
      const sr = await this.f(new URL('/sign', this.o.signerUrl), {
        method: 'POST', headers: { 'content-type': 'application/json', ...(this.o.signerToken ? { authorization: `Bearer ${this.o.signerToken}` } : {}) }, body: JSON.stringify(signReq),
      });
      if (sr.ok) return (await sr.json()) as SignResponse;
      const e = await sr.json().catch(() => ({}));
      if (TRANSIENT.has(e.code) && attempt < retry.attempts) {
        this.signRetries++;
        await new Promise((r) => setTimeout(r, retry.delayMs));
        continue;
      }
      throw new PaymentRefusedError(`policy signer refused: ${e.error ?? sr.status}`, sr.status, e.code);
    }
  }

  private pick(t: PaymentRequired): PaymentRequirements {
    const opt = t.accepts.find((a) => a.scheme === SCHEME && a.network === this.o.network && this.o.channels[a.extra.contractAddress]);
    if (!opt) throw new PaymentRefusedError('no acceptable batch-settlement option for a configured channel', 402);
    return opt;
  }
}
