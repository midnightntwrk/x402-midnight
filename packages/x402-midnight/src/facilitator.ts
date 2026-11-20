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
import type { x402Facilitator } from '@x402/core/facilitator';
import type { Network, PaymentPayload, PaymentRequirements, SchemeNetworkFacilitator, SettleResponse, VerifyResponse } from '@x402/core/types';
import {
  voucherToWire, voucherFromWire, voucherPayloadFromWire, voucherVerifier, keyToWireHex, payToHex, channelIdOf, fieldFromWire, fieldToWire,
  amountToWire, x402Error, WireError, type Voucher,
} from '@mn-x402/sdk';
import type { BuildName } from '@mn-x402/contracts/channel';
import type { ChannelRegistry } from '@mn-x402/chain';
import type { Facilitator, SettlementPort, SettleResult } from '@mn-x402/services';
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

const invalid = (reason: string, message: string, payer?: string): VerifyResponse => ({ isValid: false, invalidReason: x402Error(reason), invalidMessage: message, ...(payer ? { payer } : {}) });

export class MidnightBatchFacilitatorScheme implements SchemeNetworkFacilitator {
  readonly scheme = SCHEME;
  readonly caipFamily = 'midnight:*';
  private readonly targets = new Map<string, SettleTarget>();
  private readonly registries = new Map<string, ChannelRegistry>();

  /**
   * @param targets per contract address: one Facilitator, or a per-channel resolver (a shared
   *   shielded facilitator follows each delegated channel with that channel's record key).
   * @param signers the facilitator wallet's public addresses (reported in /supported).
   * @param registries per contract address: the ledger terms, for the signature and config checks of /verify.
   */
  constructor(targets: Record<string, SettleTarget>, private readonly signers: readonly string[] = [], registries: Record<string, ChannelRegistry> = {}) {
    for (const [addr, f] of Object.entries(targets)) this.targets.set(addr, f);
    for (const [addr, r] of Object.entries(registries)) this.registries.set(addr, r);
  }

  add(contractAddress: string, f: SettleTarget, registry?: ChannelRegistry) { this.targets.set(contractAddress, f); if (registry) this.registries.set(contractAddress, registry); }

  getExtra(_network: Network) { return undefined; }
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

  /** The voucher's signature under the channel's ledger voucher key (when this facilitator has the deployment's registry). */
  private async signatureOk(contract: string, build: BuildName, v: Voucher): Promise<boolean | undefined> {
    const reg = this.registries.get(contract);
    if (!reg) return undefined;
    const t = await reg.terms(v.channelId);
    return !!t && voucherVerifier(build, contract, t.voucherKey)(v);
  }

  async verify(payload: PaymentPayload, req: PaymentRequirements): Promise<VerifyResponse> {
    let extra: ReturnType<typeof midnightExtra>;
    try { extra = midnightExtra(req); } catch (e) { return invalid('extra', String((e as Error).message)); }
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
        const statusOk = p.type === 'close' ? view.status === 'Open' || view.status === 'Exiting' : view.status === 'Open';
        if (!statusOk) return invalid('channel_closed', `channel ${view.status}`);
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
    if (!view || view.status !== 'Open') return invalid('channel_closed', `channel ${view?.status ?? 'unknown'}`, c.payer);
    if (v.cumulative <= view.claimed) return invalid('cumulative_below_claimed', `cumulative ${v.cumulative} <= claimed ${view.claimed}`, c.payer);
    if (v.cumulative > view.deposited) return invalid('cumulative_exceeds_balance', `cumulative ${v.cumulative} > deposited ${view.deposited}`, c.payer);
    if (!voucherVerifier(extra.build, extra.contractAddress, t.voucherKey)(v)) return invalid('voucher_signature', 'voucher signature does not verify', c.payer);
    return { isValid: true, payer: c.payer, extra: this.snapshot(f, v.channelId, extra.withdrawDelay) } as VerifyResponse;
  }

  async settle(payload: PaymentPayload, req: PaymentRequirements): Promise<SettleResponse> {
    let channel: string | undefined;
    try {
      const extra = midnightExtra(req);
      const p = payload.payload as Record<string, any>;
      if (p.type === 'voucher') return { success: false, transaction: '', network: req.network, errorReason: x402Error('payload_type'), errorMessage: 'vouchers are stored by the server, not broadcast' };
      if (p.type !== 'claim' && p.type !== 'close') throw new WireError(`settle payload type must be claim or close, got ${String(p.type)}`);
      const lane = p.lane === 'exit' ? 'exit' as const : 'normal' as const;
      const vs = p.type === 'close' ? [voucherFromWire(extra.build, p.voucher)] : (Array.isArray(p.claims) ? p.claims : []).map((c: any) => voucherFromWire(extra.build, c?.voucher));
      if (!vs.length) throw new WireError('claim payload has no claims');
      const f = this.target(extra.contractAddress, vs[0].channelId);
      channel = `channel:${fieldToWire(vs[0].channelId)}`;
      const before = vs.map((v) => f.chainView(v.channelId)?.claimed ?? 0n);
      let r: SettleResult;
      let results: SettleResult[];
      if (p.type === 'close') { r = await f.close(vs[0], { lane }); results = [r]; }
      else if (vs.length === 1) { r = await f.settle(vs[0], { lane }); results = [r]; }
      else {
        // Several claims, each on its own channel, in one transaction (one claim per channel per transaction).
        if (new Set(vs.map((v) => v.channelId)).size !== vs.length) throw new WireError('a claim batch takes each channel once');
        for (const v of vs.slice(1)) if (this.target(extra.contractAddress, v.channelId) !== f) throw new WireError('a claim batch must settle through one facilitator');
        const b = await f.settleBatch(vs);
        if (b.refused.length) throw new Error(`claims refused: ${b.refused.map((x) => `${x.voucher.channelId}: ${x.reason}`).join('; ')}`);
        results = b.settled; r = results[0];
      }
      const paid = vs.reduce((t, v, i) => t + (v.cumulative > before[i] ? v.cumulative - before[i] : 0n), 0n);
      return {
        success: true, transaction: r.txId, network: req.network, payer: channel, amount: paid.toString(),
        extra: {
          channelState: this.snapshot(f, vs[0].channelId, extra.withdrawDelay), kind: r.kind, cumulative: r.cumulative.toString(),
          proveMs: r.proveMs, totalMs: r.totalMs, queueWaitMs: r.queueWaitMs, contentionRetries: r.contentionRetries,
          ...(vs.length > 1 ? { claims: results.map((x) => ({ channelId: fieldToWire(x.channelId), cumulative: x.cumulative.toString(), transaction: x.txId })) } : {}),
        },
      } as SettleResponse;
    } catch (e) {
      return { success: false, transaction: '', network: req.network, payer: channel, errorReason: e instanceof WireError ? x402Error('payload') : x402Error('transaction_failed'), errorMessage: String((e as Error)?.message ?? e).slice(0, 400) };
    }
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
  ) { this.build = midnightExtra(requirements).build; }

  private async remote(type: 'claim' | 'close', v: Voucher, lane?: 'normal' | 'exit'): Promise<SettleResult> {
    const t0 = performance.now();
    // Claims use synthetic requirements: this deployment's option with amount "0".
    const req = { ...this.requirements, amount: '0' };
    const r = await this.client.settle({ x402Version: 2, accepted: req, payload: settlePayload(this.build, type, v, lane) as unknown as Record<string, unknown> }, req);
    if (!r.success) throw new Error(`shared facilitator ${type} failed: ${r.errorReason}: ${r.errorMessage ?? ''}`);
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
}
