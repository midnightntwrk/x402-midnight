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
 * Resource-server side of x402-midnight: a `SchemeNetworkServer` for the stock
 * `x402ResourceServer` (`@x402/core/server`, mounted with `@x402/express`'s
 * `paymentMiddleware`). Like the EVM batch-settlement server it never calls the
 * facilitator per request: the scheme hooks run the payee middleware rules locally
 * (PayeeGate: channelConfig against the ledger and the requirements, channel Open, charge,
 * requestHash over this request, cumulative and receiptHead chain, cap, voucherDigest
 * signature) and skip the facilitator.
 *
 * Flow: `upfront` (settle before the handler). The before-settle hook writes the receipt
 * durably (PayeeGate.accept), then the handler serves (commit before serve, spec "Request
 * processing"). A voucher equal to the channel's latest accepted one is a retry: served
 * again, nothing charged twice. A cumulative or receipt-chain mismatch is answered with the
 * corrective 402: `channelState` and `voucherState` in the matching `accepts[].extra`
 * (enrichPaymentRequiredResponse). An Exiting channel is refused with `withdrawal_pending`, its `channelState`
 * (status "exiting", withdrawRequestedAt) in the same place.
 *
 * One scheme instance serves every Midnight contract of this payee on one network (the
 * SDK registers one implementation per network and scheme); requirements are routed to
 * the right gate by `extra.contractAddress`, so a 402 can list one option per custody mode.
 *
 * Server-id binding (spec "Request binding by server id"), for clients that cannot see the request: every 402 carries
 * a fresh `extra.requestId` in this payee's options, issued for the request it answers; `requestIdHeader` also sends it
 * as `PAYMENT-REQUEST-ID`, listed in `Access-Control-Expose-Headers`. The gates check a receipt that carries one: issued here for this request, unexpired, and not
 * paid by another voucher (`request_id_unknown` otherwise).
 */
import type {
  AssetAmount, Network, PaymentRequirements, Price, SchemeNetworkServer, SchemeServerHooks, PaymentPayload, DeepReadonly,
} from '@x402/core/types';
import type { PaymentOption, HTTPTransportContext } from '@x402/core/http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { VoucherRejected, X402_CODES, RequestIds, captureResponse, replayResponse, type PayeeGate, type RequestFacts } from '@mn-x402/services';
import { WireError, fieldToWire, x402Error, bodyHash, type ChannelConfigWire, type VoucherPayload } from '@mn-x402/sdk';
import { SCHEME, midnightExtra, fromWirePayload, DepositRejected, ExtraRejected } from './payload.js';

/** The binding's error code for anything the scheme refuses. */
export function errorCode(e: unknown): string {
  if (e instanceof VoucherRejected) return X402_CODES[e.code];
  if (e instanceof DepositRejected) return x402Error('payload_type');
  if (e instanceof ExtraRejected) return x402Error('extra');
  if (e instanceof WireError) return x402Error('payload');
  return x402Error('payload');
}
/** Kept for callers of the v0.1 name. */
export const DEPOSIT_REASON = x402Error('payload_type');

type Decoded = { payload: VoucherPayload; channelConfig: ChannelConfigWire };

export class MidnightBatchServerScheme implements SchemeNetworkServer {
  readonly scheme = SCHEME;
  readonly defaultAssetTransferMethod = 'default';
  readonly paymentFlows = { default: { supported: ['upfront'], default: 'upfront' } } as const;
  /** A 402's request id differs per 402: the stock SDK leaves it out when it matches a payment to the route's terms. */
  readonly dynamicExtraFields = ['requestId'];
  private readonly gates = new Map<string, PayeeGate>();
  /** The request ids this payee issues (server-id binding), shared by its gates; absent with `requestIds: false`. */
  readonly requestIds?: RequestIds;

  /**
   * `requestIds`: the registry to use (default: a new one whose ids live as long as the longest `maxTimeoutSeconds` of
   * these deployments), or false to issue none (server-id receipts are then refused).
   */
  constructor(gates: readonly PayeeGate[], opts: { requestIds?: RequestIds | false } = {}) {
    for (const g of gates) this.gates.set(g.cfg.contractAddress, g);
    if (opts.requestIds === false || gates.length === 0) return;
    // A gate another scheme already issues ids for keeps that registry (both schemes then issue into it).
    this.requestIds = opts.requestIds ?? gates.find((g) => g.requestIds)?.requestIds
      ?? new RequestIds({ ttlMs: 1000 * Math.max(...gates.map((g) => g.requirements().maxTimeoutSeconds)) });
    for (const g of gates) g.requestIds ??= this.requestIds;
  }

  /** Service startup: the revision check of every deployment this payee serves (PayeeGate.verifyRevision). */
  async verifyRevisions(): Promise<void> { for (const g of this.gates.values()) await g.verifyRevision(); }

  /** The stock route option for one of this payee's deployments (one per custody mode). */
  option(gate: PayeeGate): PaymentOption {
    const r = gate.requirements();
    return { scheme: SCHEME, network: r.network as Network, payTo: r.payTo, price: { asset: r.asset, amount: r.amount }, maxTimeoutSeconds: r.maxTimeoutSeconds, extra: { ...r.extra } };
  }

  gateFor(req: DeepReadonly<PaymentRequirements>) {
    const g = this.gates.get(midnightExtra(req as PaymentRequirements).contractAddress);
    if (!g) throw new WireError(`no payee gate for contract ${(req.extra as any).contractAddress}`);
    return g;
  }

  /** Prices are explicit token amounts (the deployment's test token); no money strings. */
  async parsePrice(price: Price, _network: Network): Promise<AssetAmount> {
    if (typeof price === 'object' && price && 'asset' in price) return price;
    throw new Error('x402-midnight: price must be { asset: tokenColor, amount } (no USD conversion on Midnight test tokens)');
  }

  async enhancePaymentRequirements(r: PaymentRequirements): Promise<PaymentRequirements> { return r; }

  private facts(transport: unknown): RequestFacts {
    const t = transport as HTTPTransportContext | undefined;
    if (!t?.request?.adapter) throw new Error('x402-midnight: no HTTP request in the transport context');
    const a = t.request.adapter;
    const u = new URL(a.getUrl());
    // requestHash covers the raw body bytes: paid routes with a body need a raw body parser (express.raw).
    const raw = a.getBody?.();
    let body: Uint8Array | string | undefined;
    if (typeof raw === 'string' || raw instanceof Uint8Array) body = raw;
    else if (raw !== undefined && raw !== null && !(typeof raw === 'object' && Object.keys(raw).length === 0)) {
      throw new Error('x402-midnight: the request body was parsed; use a raw body parser so requestHash covers the bytes sent');
    }
    return { method: a.getMethod(), path: u.pathname + u.search, body };
  }

  /** Decoded once per request: the same object reaches verify and settle, so the gate verifies the signature once. */
  private readonly decoded = new WeakMap<object, Decoded>();
  private payload(gate: PayeeGate, p: DeepReadonly<PaymentPayload>): Decoded {
    const hit = this.decoded.get(p as object);
    if (hit) return hit;
    const d = fromWirePayload(gate.cfg.build, p.payload as Record<string, unknown>);
    this.decoded.set(p as object, d);
    return d;
  }

  /**
   * Corrective 402 (spec "Request processing"): on a cumulative or receipt-chain mismatch, the matching `accepts[]`
   * entry carries the channel's `channelState` and the latest accepted voucher's `voucherState`.
   */
  async enrichPaymentRequiredResponse(ctx: { requirements: DeepReadonly<PaymentRequirements>[]; paymentPayload?: DeepReadonly<PaymentPayload>; error?: string; transportContext?: unknown }) {
    let reqs = ctx.requirements as PaymentRequirements[], changed = false;
    const corrective = ctx.error === X402_CODES['wrong-cumulative'], exiting = ctx.error === X402_CODES['channel-exiting'];
    if ((corrective || exiting) && ctx.paymentPayload) {
      try {
        const accepted = ctx.paymentPayload.accepted as PaymentRequirements;
        const gate = this.gateFor(accepted);
        const { payload } = this.payload(gate, ctx.paymentPayload);
        // withdrawal_pending (spec v0.5, *Pending withdrawals*): the snapshot with status "exiting" and withdrawRequestedAt.
        const st = exiting ? { channelState: gate.exitingState(payload.channelId) } : gate.correctiveState(payload.channelId);
        reqs = reqs.map((r) => ((r.extra as any)?.contractAddress === gate.cfg.contractAddress ? { ...r, extra: { ...r.extra, ...st } } : r));
        changed = true;
      } catch { /* not ours to correct */ }
    }
    const withId = this.withRequestId(reqs, ctx.transportContext, ctx.error);
    return withId ?? (changed ? reqs : undefined);
  }

  /**
   * A fresh request id in each of this payee's options, issued for the request this 402 answers (one id per 402: the
   * hook runs once per matching option, and later runs find it set). undefined when there is nothing to add: no
   * registry, none of our options, the id already set, or no request to issue it for. Only a 402 gets one: the stock
   * SDK also builds the terms, with no error, for a paid request it then matches against them.
   */
  private withRequestId(reqs: PaymentRequirements[], transport: unknown, error: string | undefined): PaymentRequirements[] | undefined {
    if (!this.requestIds || error === undefined) return undefined;
    const ours = (r: PaymentRequirements) => r.scheme === SCHEME && this.gates.has((r.extra as any)?.contractAddress);
    if (!reqs.some((r) => ours(r) && (r.extra as any).requestId === undefined)) return undefined;
    let facts: RequestFacts;
    try { facts = this.facts(transport); } catch { return undefined; }
    const id = (reqs.find((r) => ours(r) && (r.extra as any).requestId !== undefined)?.extra as any)?.requestId
      ?? this.requestIds.issue({ method: facts.method, path: facts.path, bodyHash: bodyHash(facts.body) });
    return reqs.map((r) => (ours(r) && (r.extra as any).requestId === undefined ? { ...r, extra: { ...r.extra, requestId: id } } : r));
  }

  readonly schemeHooks: SchemeServerHooks = {
    // Local verification (no facilitator call on the hot path, FR-04).
    onBeforeVerify: async (ctx) => {
      try {
        const gate = this.gateFor(ctx.requirements);
        const { payload: p, channelConfig } = this.payload(gate, ctx.paymentPayload);
        gate.checkChannelConfig(channelConfig, p.channelId);
        await gate.acceptResent(p); // corrective-402 recovery: earlier vouchers, recorded as paid, not served
        await gate.awaitDeposit(p);
        await gate.awaitTurn(p); // shared channels: wait for (or fill from the signer) an earlier voucher still in flight
        const facts = this.facts(ctx.transportContext);
        try { gate.check(p, facts); } catch (e) {
          // A blocked agent's valid voucher stays a link of the chain (recorded unserved); the request is refused.
          if (e instanceof VoucherRejected && e.code === 'agent-blocked') await gate.accept(p, facts).catch(() => undefined);
          throw e;
        }
        return { skip: true, result: { isValid: true, payer: channelConfig.payer } };
      } catch (e) {
        return { skip: true, result: { isValid: false, invalidReason: errorCode(e), invalidMessage: String((e as Error)?.message ?? e) } };
      }
    },
    // Settle = accept the voucher and write the receipt durably; on-chain settlement is batched (channel manager).
    onBeforeSettle: async (ctx) => {
      try {
        const gate = this.gateFor(ctx.requirements);
        const { payload, channelConfig } = this.payload(gate, ctx.paymentPayload);
        const rec = await gate.accept(payload, this.facts(ctx.transportContext));
        // A retry repeats the response it was given: the same chargedAmount and commitment, nothing charged again.
        return {
          skip: true,
          result: {
            success: true, transaction: '', network: ctx.requirements.network, payer: channelConfig.payer, amount: '',
            extra: {
              chargedAmount: rec.charge.toString(), commitmentId: `${fieldToWire(rec.channelId)}:${rec.cumulative}`,
              channelState: gate.correctiveState(rec.channelId).channelState, ...(rec.retry ? { retry: true } : {}),
            },
          },
        };
      } catch (e) {
        return { abort: true, reason: errorCode(e), message: String((e as Error)?.message ?? e) };
      }
    },
  };
}

/**
 * Adds a header to `Access-Control-Expose-Headers`, keeping what is already listed: a browser client reads only the
 * response headers a cross-origin response exposes (spec "Request binding by server id", browsers).
 */
export function exposeHeader(res: Pick<ServerResponse, 'getHeader' | 'setHeader'>, name: string) {
  const cur = res.getHeader('access-control-expose-headers');
  const list = (Array.isArray(cur) ? cur.join(',') : cur === undefined ? '' : String(cur)).split(',').map((x) => x.trim()).filter(Boolean);
  if (list.includes('*') || list.some((x) => x.toLowerCase() === name.toLowerCase())) return;
  res.setHeader('Access-Control-Expose-Headers', [...list, name].join(', '));
}

/**
 * Sends a 402's server-issued request id as `PAYMENT-REQUEST-ID` too (spec "Request binding by server id"), for clients
 * that read headers. Mount it before `paymentMiddleware`: it copies `extra.requestId` of the first Midnight option of the
 * `PAYMENT-REQUIRED` header the middleware sets.
 */
export function requestIdHeader() {
  return (_req: IncomingMessage, res: ServerResponse, next: (e?: unknown) => void) => {
    const setHeader = res.setHeader.bind(res);
    res.setHeader = ((name: string, value: number | string | readonly string[]) => {
      if (name.toLowerCase() === 'payment-required' && typeof value === 'string') {
        try {
          const pr = JSON.parse(Buffer.from(value, 'base64').toString('utf8'));
          const id = pr?.accepts?.find((a: any) => a?.scheme === SCHEME && typeof a?.extra?.requestId === 'string')?.extra.requestId;
          if (id) { setHeader('PAYMENT-REQUEST-ID', id); exposeHeader(res, 'PAYMENT-REQUEST-ID'); }
        } catch { /* not a header this binding reads */ }
      }
      return setHeader(name, value);
    }) as typeof res.setHeader;
    next();
  };
}

/**
 * Retry answers for the stock express stack (spec "Retries"). Mount it before `paymentMiddleware`: a retry of the
 * latest voucher for the same request, within maxTimeoutSeconds, gets the identical first response (no charge, no
 * second computation); a retry that arrives while the first is still being answered waits for it. The first response is
 * captured as it is written; one too large to keep (over `maxBytes`) may instead be re-served once by the gate.
 */
export function retryReplay(scheme: MidnightBatchServerScheme, opts: { maxBytes?: number } = {}) {
  return async (req: IncomingMessage & { originalUrl?: string; body?: unknown }, res: ServerResponse, next: (e?: unknown) => void) => {
    const h = req.headers['payment-signature'];
    if (typeof h !== 'string') return next();
    let gate: PayeeGate, payload: VoucherPayload;
    try {
      const pp = JSON.parse(Buffer.from(h, 'base64').toString('utf8'));
      gate = scheme.gateFor(pp.accepted);
      payload = fromWirePayload(gate.cfg.build, pp.payload).payload;
    } catch { return next(); } // not ours, or malformed: the payment middleware answers
    const raw = req.body;
    const facts = { method: (req.method ?? 'GET').toUpperCase(), path: req.originalUrl ?? req.url ?? '/', bodyHash: bodyHash(typeof raw === 'string' || raw instanceof Uint8Array ? raw : undefined) };
    try {
      const cached = await gate.replay(payload, facts);
      if (cached) return replayResponse(res, cached);
      const finish = gate.beginResponse(payload, facts);
      if (finish) captureResponse(res, opts.maxBytes ?? gate.cfg.retryCacheBytes ?? 1 << 20, finish);
    } catch (e) { return next(e); }
    next();
  };
}
