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
 * The x402 wire encoding of the Midnight batch-settlement binding
 * (docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md):
 *
 *   Field values   "0x" + 64 lowercase hex digits, big-endian: channelId, receiptHead, requestHash, salt
 *   amounts        decimal strings: maxClaimableAmount, charge, amount
 *   byte strings   lowercase hex, no prefix: payer (funderAuth), receiverAuthorizer (payeeAuth), token, contractAddress
 *   signatures     jubjub-schnorr: 96 bytes R.x || R.y || response, each 32 bytes little-endian
 *                  p256-ecdsa: 64 bytes r || s, each 32 bytes big-endian
 *   voucher keys   jubjub-schnorr: 64 bytes x || y, each 32 bytes little-endian; p256-ecdsa: 65 bytes SEC1 uncompressed
 *   payTo          Bech32m: the unshielded address (mn_addr…) or the shielded payout coin public key (mn_shield-cpk…)
 *
 * Internally the services keep bigints and the build name; only this module knows the wire.
 */
import * as RT from '@midnight-ntwrk/compact-runtime';
import { MidnightBech32m, UnshieldedAddress, ShieldedCoinPublicKey, mainnet } from '@midnightntwrk/wallet-sdk-address-format';
import type { BuildName } from '@mn-x402/contracts/channel';
import { isAgentId, isRequestId, type RequestHashVersion } from './receipts.js';
import { resentFrom } from './voucher.js';
import { MAX_RESEND, type ResentVoucher, type Voucher, type VoucherPayload } from './voucher.js';

// ---- scalars ------------------------------------------------------------------------------

/** The BLS12-381 scalar field modulus (Compact's Field). */
export const FIELD_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export const fieldToWire = (x: bigint): string => {
  if (x < 0n || x >= FIELD_MODULUS) throw new Error(`not a Field value: ${x}`);
  return '0x' + x.toString(16).padStart(64, '0');
};
export function fieldFromWire(s: unknown, what: string): bigint {
  if (typeof s !== 'string' || !/^0x[0-9a-f]{64}$/.test(s)) throw new WireError(`${what} must be a Field: 0x and 64 lowercase hex digits`);
  const x = BigInt(s);
  if (x >= FIELD_MODULUS) throw new WireError(`${what} is not below the field modulus`);
  return x;
}
export const amountToWire = (x: bigint): string => x.toString();
/** The largest amount on the wire (spec v0.5, Encoding): 2^127 - 1. */
export const MAX_AMOUNT = (1n << 127n) - 1n;
export function amountFromWire(s: unknown, what: string): bigint {
  if (typeof s !== 'string' || !/^(0|[1-9][0-9]{0,38})$/.test(s)) throw new WireError(`${what} must be a decimal amount`);
  const x = BigInt(s);
  // Ledger 9 balances in i128: no transfer or coin exceeds 2^127 - 1, and the spec (v0.5, Encoding) caps wire amounts there.
  if (x > MAX_AMOUNT) throw new WireError(`${what} exceeds 2^127 - 1`);
  return x;
}
export function bytesFromWire(s: unknown, n: number, what: string): string {
  if (typeof s !== 'string' || !new RegExp(`^[0-9a-f]{${n * 2}}$`).test(s)) throw new WireError(`${what} must be ${n} bytes of lowercase hex`);
  return s;
}

/** A malformed wire value: the server answers `invalid_batch_settlement_midnight_payload`. */
export class WireError extends Error {}

// ---- voucher schemes, signatures and keys --------------------------------------------------

export type VoucherScheme = 'jubjub-schnorr' | 'p256-ecdsa';
export const voucherSchemeOf = (b: BuildName): VoucherScheme => (b === 'jubjub' ? 'jubjub-schnorr' : 'p256-ecdsa');
export function buildOf(s: unknown): BuildName {
  if (s === 'jubjub-schnorr') return 'jubjub';
  if (s === 'p256-ecdsa') return 'p256';
  throw new WireError(`unknown voucherScheme ${String(s)}`);
}

const le = (x: bigint, n: number) => { const o = Buffer.alloc(n); for (let i = 0; i < n; i++) { o[i] = Number(x & 0xffn); x >>= 8n; } return o; };
const fromLe = (b: Buffer) => { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; };
const be32 = (x: bigint) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');

export function sigToWire(build: BuildName, sig: any): string {
  if (build === 'jubjub') return Buffer.concat([le(sig.announcement.x, 32), le(sig.announcement.y, 32), le(sig.response, 32)]).toString('hex');
  return Buffer.concat([be32(sig.r), be32(sig.s)]).toString('hex');
}
export function sigFromWire(build: BuildName, s: unknown): unknown {
  if (build === 'jubjub') {
    const b = Buffer.from(bytesFromWire(s, 96, 'signature'), 'hex');
    return { announcement: { x: fromLe(b.subarray(0, 32)), y: fromLe(b.subarray(32, 64)) }, response: fromLe(b.subarray(64, 96)) };
  }
  const b = Buffer.from(bytesFromWire(s, 64, 'signature'), 'hex');
  return { r: BigInt('0x' + b.subarray(0, 32).toString('hex')), s: BigInt('0x' + b.subarray(32, 64).toString('hex')) };
}
export function keyToWireHex(build: BuildName, k: any): string {
  if (build === 'jubjub') return Buffer.concat([le(k.x, 32), le(k.y, 32)]).toString('hex');
  return Buffer.concat([Buffer.from([4]), be32(k.x), be32(k.y)]).toString('hex');
}
export function keyFromWireHex(build: BuildName, s: unknown): unknown {
  if (build === 'jubjub') {
    const b = Buffer.from(bytesFromWire(s, 64, 'payerAuthorizer'), 'hex');
    return { x: fromLe(b.subarray(0, 32)), y: fromLe(b.subarray(32, 64)) };
  }
  const b = Buffer.from(bytesFromWire(s, 65, 'payerAuthorizer'), 'hex');
  if (b[0] !== 4) throw new WireError('payerAuthorizer must be an uncompressed SEC1 point');
  return { x: BigInt('0x' + b.subarray(1, 33).toString('hex')), y: BigInt('0x' + b.subarray(33, 65).toString('hex')), identity: false };
}

// ---- networks and payTo --------------------------------------------------------------------

/** Networks a conformant deployment may use (CAIP-2 `midnight` namespace, as drafted for registration). */
export const CONFORMANT_NETWORKS = ['midnight:mainnet', 'midnight:preprod', 'midnight:preview'] as const;
/** Local and test networks: usable, never conformant references. */
export const NON_CONFORMANT_NETWORKS = ['midnight:undeployed', 'midnight:stagenet'] as const;
export const isConformantNetwork = (n: string) => (CONFORMANT_NETWORKS as readonly string[]).includes(n);

/** The Bech32m network id of a `midnight:*` network (mainnet has none). */
export function bech32NetworkOf(network: string): string | typeof mainnet {
  const m = /^midnight:([a-z0-9-]+)$/.exec(network);
  if (!m) throw new WireError(`not a midnight:* network: ${network}`);
  return m[1] === 'mainnet' ? mainnet : m[1];
}

export type Custody = 'unshielded' | 'shielded';

/** payTo on the wire: Bech32m of the 32-byte unshielded address or shielded payout coin public key (hex inside the services). */
export function payToWire(custody: Custody, network: string, hex: string): string {
  const data = Buffer.from(bytesFromWire(hex.toLowerCase(), 32, 'payTo'), 'hex');
  const net = bech32NetworkOf(network);
  return custody === 'shielded'
    ? ShieldedCoinPublicKey.codec.encode(net, new ShieldedCoinPublicKey(data)).asString()
    : UnshieldedAddress.codec.encode(net, new UnshieldedAddress(data)).asString();
}
/** The 32-byte hex inside a wire payTo, checked against the custody mode and network. */
export function payToHex(custody: Custody, network: string, wire: unknown): string {
  if (typeof wire !== 'string') throw new WireError('payTo must be a Bech32m string');
  let p: MidnightBech32m;
  try { p = MidnightBech32m.parse(wire); } catch (e) { throw new WireError(`payTo is not Bech32m: ${(e as Error).message}`); }
  const want = custody === 'shielded' ? 'shield-cpk' : 'addr';
  if (p.type !== want) throw new WireError(`payTo is a ${p.type}, expected ${want} for ${custody} custody`);
  const net = bech32NetworkOf(network);
  if (String(p.network) !== String(net)) throw new WireError(`payTo is for network ${String(p.network)}, not ${String(net)}`);
  return custody === 'shielded'
    ? ShieldedCoinPublicKey.codec.decode(net, p).toHexString()
    : Buffer.from(UnshieldedAddress.codec.decode(net, p).data).toString('hex');
}
/** Normalizes a payee given either as Bech32m (wire) or as 32-byte hex (internal), to hex. */
export function payeeHex(s: string): string {
  if (/^[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  const p = MidnightBech32m.parse(s);
  return p.type === 'shield-cpk'
    ? ShieldedCoinPublicKey.codec.decode(p.network, p).toHexString()
    : Buffer.from(UnshieldedAddress.codec.decode(p.network, p).data).toString('hex');
}

// ---- withdrawDelay ---------------------------------------------------------------------------

export const WITHDRAW_DELAY_MIN = 900;
export const WITHDRAW_DELAY_MAX = 2_592_000;
/** The binding's default and the value every conformance claim of the reference implementation uses. */
export const CONFORMANT_WITHDRAW_DELAY = 900;

/**
 * 'conformant': upstream rules. 'non-conformant-drill': a shorter window for exit-liveness and key-compromise drills
 * on the local devnet only; it refuses every public network, and results under it are labeled non-conformant.
 */
export type ConformanceProfile = 'conformant' | 'non-conformant-drill';

export function checkWithdrawDelay(o: { withdrawDelay: bigint | number; maxTimeoutSeconds: number; network: string; profile?: ConformanceProfile }) {
  const d = Number(o.withdrawDelay);
  if ((o.profile ?? 'conformant') === 'non-conformant-drill') {
    if (o.network !== 'midnight:undeployed') throw new Error(`the non-conformant drill profile runs on the local devnet only, not ${o.network}`);
    if (d < o.maxTimeoutSeconds) throw new Error(`withdrawDelay ${d} < maxTimeoutSeconds ${o.maxTimeoutSeconds}`);
    return;
  }
  if (d < WITHDRAW_DELAY_MIN || d > WITHDRAW_DELAY_MAX) throw new Error(`withdrawDelay ${d} s is outside ${WITHDRAW_DELAY_MIN}–${WITHDRAW_DELAY_MAX} s (use the non-conformant drill profile for a shorter test window)`);
  if (d < o.maxTimeoutSeconds) throw new Error(`withdrawDelay ${d} < maxTimeoutSeconds ${o.maxTimeoutSeconds}`);
}

// ---- error codes ------------------------------------------------------------------------------

export const ERROR_PREFIX = 'invalid_batch_settlement_midnight_';
export const x402Error = (code: string) => ERROR_PREFIX + code;

// ---- channel config, voucher and receipt -------------------------------------------------------

export interface ChannelConfigWire {
  readonly payer: string;
  readonly payerAuthorizer: string;
  readonly receiver: string;
  readonly receiverAuthorizer: string;
  readonly token: string;
  readonly withdrawDelay: number;
  readonly salt: string;
}
export interface VoucherWire { readonly channelId: string; readonly maxClaimableAmount: string; readonly receiptHead: string; readonly signature: string }
export interface ReceiptWire {
  readonly charge: string;
  readonly requestHash: string;
  readonly requestNonce: string;
  /** Shared channels: 2, with the paying agent's pseudonymous id. Absent = 1. */
  readonly requestHashVersion?: 2;
  /** v2, or a server-id receipt's agent (required on a shared channel). */
  readonly agentId?: string;
  /** A server-id receipt: the resource server's id that requestHash binds (no requestHashVersion). */
  readonly requestId?: string;
}
/** A resent voucher: signed earlier, never received by the server; its receipt may lack a nonce (v1 from a signer log). */
export interface ResendWire {
  readonly voucher: VoucherWire;
  readonly receipt: Omit<ReceiptWire, 'requestNonce'> & { readonly requestNonce?: string; readonly request?: { readonly method: string; readonly path: string; readonly bodyHash: string } };
}
export interface VoucherPayloadWire {
  readonly type: 'voucher'; readonly channelConfig: ChannelConfigWire; readonly voucher: VoucherWire; readonly receipt: ReceiptWire;
  /** Corrective 402 recovery: vouchers already signed after the server's count, in order (at most MAX_RESEND). */
  readonly resend?: readonly ResendWire[];
}

export const resendToWire = (build: BuildName, r: ResentVoucher): ResendWire => ({
  voucher: voucherToWire(build, r),
  receipt: {
    charge: amountToWire(r.charge), requestHash: fieldToWire(r.requestHash),
    ...(r.requestNonce !== undefined ? { requestNonce: r.requestNonce } : {}),
    ...((r.requestHashVersion ?? 1) === 2 ? { requestHashVersion: 2 as const, agentId: r.agentId! } : {}),
    ...(r.requestId !== undefined ? { requestId: r.requestId, ...(r.agentId !== undefined ? { agentId: r.agentId } : {}) } : {}),
    ...(r.request ? { request: r.request } : {}),
  },
});

/** The channel facts only the funder's side knows; the client completes the config from the 402. */
/**
 * The x402 channel facts a voucher signer returns with a voucher. `receiverAuthorizer` is present only when the channel
 * was opened with a per-channel payee secret: the client then uses it instead of the requirement's.
 */
export interface ChannelFacts { readonly payer: string; readonly payerAuthorizer: string; readonly salt: string; readonly receiverAuthorizer?: string }

export const voucherToWire = (build: BuildName, v: Voucher): VoucherWire => ({
  channelId: fieldToWire(v.channelId), maxClaimableAmount: amountToWire(v.cumulative), receiptHead: fieldToWire(v.receiptHead), signature: sigToWire(build, v.sig),
});
export function voucherFromWire(build: BuildName, o: any): Voucher {
  if (!o || typeof o !== 'object') throw new WireError('voucher must be an object');
  return {
    channelId: fieldFromWire(o.channelId, 'voucher.channelId'), cumulative: amountFromWire(o.maxClaimableAmount, 'voucher.maxClaimableAmount'),
    receiptHead: fieldFromWire(o.receiptHead, 'voucher.receiptHead'), sig: sigFromWire(build, o.signature),
  };
}

export function channelConfigFromWire(o: any): ChannelConfigWire {
  if (!o || typeof o !== 'object') throw new WireError('channelConfig must be an object');
  if (typeof o.payerAuthorizer !== 'string' || !/^[0-9a-f]+$/.test(o.payerAuthorizer)) throw new WireError('channelConfig.payerAuthorizer must be hex');
  if (typeof o.receiver !== 'string') throw new WireError('channelConfig.receiver must be a string');
  if (!Number.isSafeInteger(o.withdrawDelay) || o.withdrawDelay <= 0) throw new WireError('channelConfig.withdrawDelay must be a positive integer');
  fieldFromWire(o.salt, 'channelConfig.salt');
  return {
    payer: bytesFromWire(o.payer, 32, 'channelConfig.payer'), payerAuthorizer: o.payerAuthorizer, receiver: o.receiver,
    receiverAuthorizer: bytesFromWire(o.receiverAuthorizer, 32, 'channelConfig.receiverAuthorizer'),
    token: bytesFromWire(o.token, 32, 'channelConfig.token'), withdrawDelay: o.withdrawDelay, salt: o.salt,
  };
}

export function voucherPayloadToWire(build: BuildName, p: VoucherPayload, channelConfig: ChannelConfigWire): VoucherPayloadWire {
  return {
    type: 'voucher', channelConfig, voucher: voucherToWire(build, p),
    receipt: {
      charge: amountToWire(p.charge), requestHash: fieldToWire(p.requestHash), requestNonce: p.requestNonce,
      ...((p.requestHashVersion ?? 1) === 2 ? { requestHashVersion: 2 as const, agentId: p.agentId! } : {}),
      ...(p.requestId !== undefined ? { requestId: p.requestId, ...(p.agentId !== undefined ? { agentId: p.agentId } : {}) } : {}),
    },
    ...(p.resend?.length ? { resend: p.resend.map((r) => resendToWire(build, r)) } : {}),
  };
}

export function voucherPayloadFromWire(build: BuildName, o: any): { payload: VoucherPayload; channelConfig: ChannelConfigWire } {
  if (!o || typeof o !== 'object' || o.type !== 'voucher') throw new WireError('not a voucher payload');
  const channelConfig = channelConfigFromWire(o.channelConfig);
  const v = voucherFromWire(build, o.voucher);
  const r = o.receipt;
  if (!r || typeof r !== 'object') throw new WireError('receipt must be an object');
  if (typeof r.requestNonce !== 'string' || !/^[0-9a-f]{32,64}$/.test(r.requestNonce)) throw new WireError('receipt.requestNonce must be 32-64 lowercase hex characters (at least 128 bits)');
  const version: RequestHashVersion = r.requestHashVersion ?? 1;
  if (version !== 1 && version !== 2) throw new WireError('receipt.requestHashVersion must be 1 or 2');
  if (version === 2 && !isAgentId(r.agentId)) throw new WireError('a v2 receipt needs agentId (32 lowercase hex characters)');
  const rid = r.requestId;
  if (rid !== undefined) {
    // A server-id receipt (spec "Request binding by server id"): no requestHashVersion; agentId optional.
    if (!isRequestId(rid)) throw new WireError('receipt.requestId must be 32-64 lowercase hex characters');
    if (r.requestHashVersion !== undefined) throw new WireError('a server-id receipt carries no requestHashVersion');
    if (r.agentId !== undefined && !isAgentId(r.agentId)) throw new WireError('receipt.agentId must be 32 lowercase hex characters');
  } else if (version === 1 && r.agentId !== undefined) throw new WireError('receipt.agentId needs requestHashVersion 2 or a requestId');
  if (o.resend !== undefined && (!Array.isArray(o.resend) || o.resend.length > MAX_RESEND)) throw new WireError(`resend must be an array of at most ${MAX_RESEND}`);
  let resend: ResentVoucher[] | undefined;
  try {
    resend = o.resend?.map((e: any) => {
      const v = voucherFromWire(build, e?.voucher);
      const r = e?.receipt ?? {};
      return resentFrom({ ...r, channelId: v.channelId, cumulative: v.cumulative, receiptHead: v.receiptHead, sig: v.sig, requestHash: fieldFromWire(r.requestHash, 'resend receipt.requestHash'), charge: amountFromWire(r.charge, 'resend receipt.charge') },
        (x) => x as bigint, (sg) => sg);
    });
  } catch (e) { throw e instanceof WireError ? e : new WireError((e as Error).message); }
  return {
    channelConfig,
    payload: {
      ...v, requestHash: fieldFromWire(r.requestHash, 'receipt.requestHash'), requestNonce: r.requestNonce, charge: amountFromWire(r.charge, 'receipt.charge'),
      ...(version === 2 ? { requestHashVersion: 2 as const, agentId: r.agentId as string } : {}),
      ...(rid !== undefined ? { requestId: rid as string, ...(r.agentId !== undefined ? { agentId: r.agentId as string } : {}) } : {}),
      ...(resend?.length ? { resend } : {}),
    },
  };
}

// ---- channel id ---------------------------------------------------------------------------------

const F = RT.CompactTypeField, B32 = new RT.CompactTypeBytes(32);
const pad32 = (s: string) => { const b = new Uint8Array(32); b.set(new TextEncoder().encode(s)); return b; };
const CHANNEL_ID_DOMAIN = RT.transientHash(B32, pad32('x402:midnight:batch:channel-id'));
/** transientHash<[Field, Bytes<32>, Bytes<32>, Field]>: the tuple's field representation is its members' in order. */
const CHANNEL_ID_TYPE: RT.CompactType<[bigint, Uint8Array, Uint8Array, bigint]> = {
  alignment: () => [...F.alignment(), ...B32.alignment(), ...B32.alignment(), ...F.alignment()],
  toValue: ([d, a, b, n]) => [...F.toValue(d), ...B32.toValue(a), ...B32.toValue(b), ...F.toValue(n)],
  fromValue: () => { throw new Error('not used'); },
};
/** channelId = transientHash([domain("channel-id"), funderAuth, payeeAuth, nonce]), as the contract's channelIdOf computes it. */
export const channelIdOf = (payerHex: string, receiverAuthorizerHex: string, salt: bigint): bigint =>
  RT.transientHash(CHANNEL_ID_TYPE, [CHANNEL_ID_DOMAIN, Buffer.from(payerHex, 'hex'), Buffer.from(receiverAuthorizerHex, 'hex'), salt]);
