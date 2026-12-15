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
/** `midnight:undeployed` (local devnet, not a conformant reference) and `midnight:preprod`. */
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
  /** Absent or "server": this binding is self-managed only (spec "Voucher Management"). */
  readonly voucherManager?: 'server';
  /** Copied from the facilitator's /supported `extra`; absent means 1 (spec "POST /settle", batch capacity). */
  readonly maxClaimChannels?: number;
}

/** A requirement whose `extra` this binding refuses: `invalid_batch_settlement_midnight_extra`. */
export class ExtraRejected extends Error {}

/** The option's `extra`, checked, plus the build it implies. Throws on anything that is not a Midnight option. */
export const midnightExtra = (r: { extra: Record<string, unknown> }): MidnightExtra & { build: BuildName } => {
  const e = r.extra as Partial<MidnightExtra>;
  if (typeof e.contractAddress !== 'string' || !/^[0-9a-f]{64}$/.test(e.contractAddress) || (e.custody !== 'unshielded' && e.custody !== 'shielded')
    || typeof e.receiverAuthorizer !== 'string' || !Number.isSafeInteger(e.withdrawDelay)) {
    throw new ExtraRejected('not a Midnight batch-settlement option (extra.contractAddress / custody / voucherScheme / receiverAuthorizer / withdrawDelay)');
  }
  const x = r.extra as Record<string, unknown>;
  if (x.voucherManager !== undefined && x.voucherManager !== 'server') {
    throw new ExtraRejected(`extra.voucherManager ${JSON.stringify(x.voucherManager)}: this binding is self-managed only (absent or "server")`);
  }
  if (x.maxClaimChannels !== undefined && !(Number.isSafeInteger(x.maxClaimChannels) && (x.maxClaimChannels as number) >= 1)) {
    throw new ExtraRejected('extra.maxClaimChannels must be an integer >= 1');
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
