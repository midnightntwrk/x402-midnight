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
 * x402 batch-settlement terms and envelopes for the Midnight network (SPEC "x402
 * binding"). M2 carries them over plain HTTP with the x402 v2 header names; M3
 * registers the same payloads with the stock x402 TypeScript SDK (FR-09), so the
 * shapes and names live only here.
 */
import type { VoucherScheme } from './wire.js';

export const X402_VERSION = 2;
export const SCHEME = 'batch-settlement';
/**
 * Network ids in the `midnight` CAIP-2 namespace (registered by MIP-0008: mainnet, preprod and preview). The local
 * devnet uses Midnight's own local id `undeployed`, which is not a conformant reference.
 */
export const NETWORK_IDS = { local: 'midnight:undeployed', preprod: 'midnight:preprod' } as const;
export const HEADER_PAYMENT = 'payment-signature';
export const HEADER_PAYMENT_RESPONSE = 'payment-response';
/** Optional hint on an unpaid request (shared channels): the agent's pseudonymous id, so a payee that blocks it answers 403 before a voucher is signed. */
export const HEADER_AGENT_ID = 'x-mn-agent-id';

export interface PaymentRequirements {
  readonly scheme: typeof SCHEME;
  readonly network: string;
  /** tokenColor, hex. */
  readonly asset: string;
  /** Per-request price, decimal string. */
  readonly amount: string;
  /** Bech32m: the unshielded payee address (mn_addr…) or the shielded payout coin public key (mn_shield-cpk…). */
  readonly payTo: string;
  readonly maxTimeoutSeconds: number;
  readonly extra: {
    readonly contractAddress: string;
    readonly custody: 'unshielded' | 'shielded';
    readonly voucherScheme: VoucherScheme;
    /** The resource server's payeeAuth, hex. */
    readonly receiverAuthorizer: string;
    /** The channel's dispute window, seconds: exact, 900–2,592,000 and >= maxTimeoutSeconds. */
    readonly withdrawDelay: number;
    /** Corrective 402 only. */
    readonly channelState?: unknown;
    readonly voucherState?: unknown;
  };
}

export interface PaymentRequired {
  readonly x402Version: typeof X402_VERSION;
  readonly error?: string;
  readonly accepts: readonly PaymentRequirements[];
}

/** Request-path payload kinds. Only `voucher` is accepted: channels open out of band. */
export interface PaymentEnvelope {
  readonly x402Version: typeof X402_VERSION;
  readonly scheme: typeof SCHEME;
  readonly network: string;
  readonly kind: 'voucher' | 'deposit';
  /** encodePayload(VoucherPayload) for kind 'voucher'. */
  readonly payload: string;
}

export const encodeEnvelope = (e: PaymentEnvelope) => Buffer.from(JSON.stringify(e)).toString('base64');
export const decodeEnvelope = (h: string): PaymentEnvelope => JSON.parse(Buffer.from(h, 'base64').toString('utf8'));
