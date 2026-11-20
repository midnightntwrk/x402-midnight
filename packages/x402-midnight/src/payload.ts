/**
 * The Midnight batch-settlement payload inside a stock x402 v2 `PaymentPayload.payload` and the `extra` fields of its
 * `PaymentRequirements` (spec v0.2: docs/upstream/x402/specs/schemes/batch-settlement/). The wire codecs themselves
 * live in `@mn-x402/sdk` (wire.ts).
 */
import type { PaymentRequirements } from '@x402/core/types';
import type { BuildName } from '@mn-x402/contracts/channel';
import {
  buildOf, voucherPayloadFromWire, voucherPayloadToWire, NETWORK_IDS, WireError,
  type ChannelConfigWire, type VoucherPayload, type VoucherPayloadWire, type VoucherScheme,
} from '@mn-x402/sdk';

export const SCHEME = 'batch-settlement';
/** `midnight:undeployed` (local devnet) and `midnight:stagenet`: usable, not conformant references. */
export const NETWORKS = NETWORK_IDS;
export type MidnightNetwork = (typeof NETWORKS)[keyof typeof NETWORKS];
export type Custody = 'unshielded' | 'shielded';

/** `PaymentRequirements.extra` for a Midnight batch-settlement option (spec "402 response"). */
export interface MidnightExtra {
  readonly contractAddress: string;
  readonly custody: Custody;
  readonly voucherScheme: VoucherScheme;
  readonly receiverAuthorizer: string;
  readonly withdrawDelay: number;
}

/** The option's `extra`, checked, plus the build it implies. Throws on anything that is not a Midnight option. */
export const midnightExtra = (r: { extra: Record<string, unknown> }): MidnightExtra & { build: BuildName } => {
  const e = r.extra as Partial<MidnightExtra>;
  if (typeof e.contractAddress !== 'string' || !/^[0-9a-f]{64}$/.test(e.contractAddress) || (e.custody !== 'unshielded' && e.custody !== 'shielded')
    || typeof e.receiverAuthorizer !== 'string' || !Number.isSafeInteger(e.withdrawDelay)) {
    throw new Error('not a Midnight batch-settlement option (extra.contractAddress / custody / voucherScheme / receiverAuthorizer / withdrawDelay)');
  }
  return { ...(e as MidnightExtra), build: buildOf(e.voucherScheme) };
};

export const isMidnight = (r: PaymentRequirements) => r.scheme === SCHEME && r.network.startsWith('midnight:');

/** Request-path payload: a voucher, with its channel config and receipt. */
export type WirePayload = VoucherPayloadWire;

export const toWirePayload = (build: BuildName, p: VoucherPayload, channelConfig: ChannelConfigWire): WirePayload => voucherPayloadToWire(build, p, channelConfig);

/** A `deposit` or `refund` payload: refused with `payload_type` (channels open out of band; refunds are `close`). */
export class DepositRejected extends Error {
  constructor(readonly type: string) { super(`${type} payloads are not accepted: Midnight channels open out of band, and unused funds return with close`); }
}

export function fromWirePayload(build: BuildName, payload: Record<string, unknown>): { payload: VoucherPayload; channelConfig: ChannelConfigWire } {
  if (payload.type === 'deposit' || payload.type === 'refund') throw new DepositRejected(String(payload.type));
  if (payload.type !== 'voucher') throw new WireError(`unknown batch-settlement payload type ${String(payload.type)}`);
  return voucherPayloadFromWire(build, payload);
}
