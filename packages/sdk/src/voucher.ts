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
 * Voucher wire format and off-chain verification (FR-04).
 *
 * The signed message ALWAYS comes from the contract's exported pure
 * `voucherDigest` circuit (contracts/src/channel.ts -> managed bindings); this
 * module never reimplements it. Verification then uses the same primitive the
 * contract's verifier checks:
 *   jubjub  compact-runtime jubjubSchnorrVerify over Vector<5, Field>
 *   p256    ECDSA P-256 over the 32-byte digest, no prehash (as a KMS signs it)
 *
 * Signature shapes differ per build (SPEC lists the Schnorr shape
 * `{announcement, response}`; P-256 is `{r, s}`), so `sig` is build-specific.
 */
import * as RT from '@midnight-ntwrk/compact-runtime';
import { p256 } from '@noble/curves/nist.js';
import { contractModule, type BuildName } from '@mn-x402/contracts/channel';
import { isAgentId, isRequestId, type RequestHashVersion } from './receipts.js';

export interface Voucher {
  readonly channelId: bigint;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
  readonly sig: unknown;
}

/** The x402 voucher payload (SPEC "x402 binding"), plus the request nonce the payee needs to recompute requestHash. */
export interface VoucherPayload extends Voucher {
  readonly requestHash: bigint;
  readonly requestNonce: string;
  readonly charge: bigint;
  /** 2 on shared channels: requestHash is v2 and binds `agentId` (the binding spec, Receipt chain). Absent = 1. */
  readonly requestHashVersion?: RequestHashVersion;
  /** The paying agent's pseudonymous id (v2; or a server-id receipt's on a shared channel). */
  readonly agentId?: string;
  /** A server-id receipt (spec "Request binding by server id"): the resource server's id that requestHash binds. */
  readonly requestId?: string;
  /**
   * Corrective 402 recovery: vouchers the agent's signer already signed between the resource server's count and its
   * own, in order, with their original receipts. The server records each as paid, not served (spec "Corrective 402").
   */
  readonly resend?: readonly ResentVoucher[];
}

/** A voucher the signer signed earlier that never reached the resource server, with its original receipt. */
export interface ResentVoucher extends Voucher {
  readonly requestHash: bigint;
  readonly charge: bigint;
  /** v1 entries from a signer log carry no nonce (the agent computed the hash). */
  readonly requestNonce?: string;
  readonly requestHashVersion?: RequestHashVersion;
  readonly agentId?: string;
  /** A server-id entry: the id its requestHash binds (with requestNonce, and agentId when it has one). */
  readonly requestId?: string;
  /** The request facts that recompute requestHash (always for v2: the signer computed it from them). */
  readonly request?: { readonly method: string; readonly path: string; readonly bodyHash: string };
}

/** At most this many resent vouchers ride on one request (they travel in the payment header). */
export const MAX_RESEND = 16;

// ---- wire (JSON) encoding: bigints as decimal strings ----------------------------

const toWire = (v: unknown): unknown => {
  if (typeof v === 'bigint') return v.toString();
  if (typeof v === 'boolean' || typeof v === 'string' || typeof v === 'number' || v === null || v === undefined) return v;
  if (Array.isArray(v)) return v.map(toWire);
  return Object.fromEntries(Object.entries(v as object).map(([k, x]) => [k, toWire(x)]));
};

function sigFromWire(build: BuildName, s: any): unknown {
  const n = (x: unknown) => { if (typeof x !== 'string' || !/^\d+$/.test(x)) throw new Error('bad signature field'); return BigInt(x); };
  if (build === 'jubjub') return { announcement: { x: n(s?.announcement?.x), y: n(s?.announcement?.y) }, response: n(s?.response) };
  return { r: n(s?.r), s: n(s?.s) };
}

export const encodePayload = (p: VoucherPayload): string => JSON.stringify(toWire(p));

export function decodePayload(build: BuildName, json: string): VoucherPayload {
  const o = JSON.parse(json);
  const n = (x: unknown, what: string) => {
    if (typeof x !== 'string' || !/^\d+$/.test(x)) throw new Error(`payload: ${what} must be a decimal string`);
    return BigInt(x);
  };
  if (typeof o?.requestNonce !== 'string' || !/^[0-9a-f]{32,64}$/.test(o.requestNonce)) throw new Error('payload: requestNonce must be 32-64 hex chars (at least 128 bits)');
  const version = o.requestHashVersion ?? 1;
  if (version !== 1 && version !== 2) throw new Error('payload: requestHashVersion must be 1 or 2');
  if (version === 2 && !isAgentId(o.agentId)) throw new Error('payload: a v2 payload needs agentId (32 lowercase hex chars)');
  if (version === 1 && o.agentId !== undefined) throw new Error('payload: agentId needs requestHashVersion 2');
  if (o.resend !== undefined && (!Array.isArray(o.resend) || o.resend.length > MAX_RESEND)) throw new Error(`payload: resend must be an array of at most ${MAX_RESEND}`);
  return {
    channelId: n(o.channelId, 'channelId'), cumulative: n(o.cumulative, 'cumulative'), receiptHead: n(o.receiptHead, 'receiptHead'),
    requestHash: n(o.requestHash, 'requestHash'), requestNonce: o.requestNonce, charge: n(o.charge, 'charge'),
    sig: sigFromWire(build, o.sig), ...(version === 2 ? { requestHashVersion: 2 as const, agentId: o.agentId as string } : {}),
    ...(o.resend?.length ? { resend: o.resend.map((r: any) => resentFrom(r, (x, w) => n(x, `resend ${w}`), (s) => sigFromWire(build, s))) } : {}),
  };
}

/** Checks one resent entry (shared by both wire encodings); numbers and signatures are parsed by the caller's codec. */
export function resentFrom(r: any, num: (x: unknown, what: string) => bigint, sig: (s: unknown) => unknown): ResentVoucher {
  const version = r?.requestHashVersion ?? 1;
  if (version !== 1 && version !== 2) throw new Error('resend: requestHashVersion must be 1 or 2');
  if (version === 2 && !isAgentId(r.agentId)) throw new Error('resend: a v2 entry needs agentId');
  if (r.requestNonce !== undefined && (typeof r.requestNonce !== 'string' || !/^[0-9a-f]{32,64}$/.test(r.requestNonce))) throw new Error('resend: requestNonce must be 32-64 hex chars (at least 128 bits)');
  const q = r.request;
  if (q !== undefined && (typeof q?.method !== 'string' || typeof q?.path !== 'string' || typeof q?.bodyHash !== 'string')) throw new Error('resend: request must be { method, path, bodyHash }');
  if (version === 2 && (!q || r.requestNonce === undefined)) throw new Error('resend: a v2 entry needs its request facts and nonce');
  const rid = r.requestId;
  if (rid !== undefined) {
    if (!isRequestId(rid)) throw new Error('resend: requestId must be 32-64 lowercase hex characters');
    if (version !== 1 || r.requestNonce === undefined) throw new Error('resend: a server-id entry has no requestHashVersion and needs its nonce');
    if (r.agentId !== undefined && !isAgentId(r.agentId)) throw new Error('resend: agentId must be 32 lowercase hex characters');
  }
  return {
    channelId: num(r.channelId, 'channelId'), cumulative: num(r.cumulative, 'cumulative'), receiptHead: num(r.receiptHead, 'receiptHead'),
    sig: sig(r.sig), requestHash: num(r.requestHash, 'requestHash'), charge: num(r.charge, 'charge'),
    ...(r.requestNonce !== undefined ? { requestNonce: r.requestNonce } : {}),
    ...(version === 2 ? { requestHashVersion: 2 as const, agentId: r.agentId } : {}),
    ...(rid !== undefined ? { requestId: rid, ...(r.agentId !== undefined ? { agentId: r.agentId } : {}) } : {}),
    ...(q ? { request: { method: q.method, path: q.path, bodyHash: q.bodyHash } } : {}),
  };
}

/** A bare voucher (what a facilitator settles): channelId, cumulative, receiptHead, sig. */
export const encodeVoucher = (v: Voucher): string => JSON.stringify(toWire({ channelId: v.channelId, cumulative: v.cumulative, receiptHead: v.receiptHead, sig: v.sig }));

export function decodeVoucher(build: BuildName, json: string): Voucher {
  const o = JSON.parse(json);
  const n = (x: unknown, what: string) => {
    if (typeof x !== 'string' || !/^\d+$/.test(x)) throw new Error(`voucher: ${what} must be a decimal string`);
    return BigInt(x);
  };
  return { channelId: n(o.channelId, 'channelId'), cumulative: n(o.cumulative, 'cumulative'), receiptHead: n(o.receiptHead, 'receiptHead'), sig: sigFromWire(build, o.sig) };
}

export const keyToWire = (k: unknown) => toWire(k);
export function keyFromWire(build: BuildName, k: any): unknown {
  const n = (x: unknown) => BigInt(x as string);
  return build === 'jubjub' ? { x: n(k.x), y: n(k.y) } : { x: n(k.x), y: n(k.y), identity: Boolean(k.identity) };
}

// ---- verification ----------------------------------------------------------------

const addrArg = (hex: string) => ({ bytes: RT.encodeContractAddress(hex) });
const MSG5 = new RT.CompactTypeVector(5, RT.CompactTypeField);
const be32 = (x: bigint) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');

/** voucherDigest from the build's compiled contract (the exported pure circuit). */
export const voucherDigest = (build: BuildName, contractAddress: string, v: Pick<Voucher, 'channelId' | 'cumulative' | 'receiptHead'>) =>
  contractModule(build).pureCircuits.voucherDigest(addrArg(contractAddress), v.channelId, v.cumulative, v.receiptHead);

/** Returns a verifier bound to one deployment and voucher key. Never throws: malformed input is `false`. */
export function voucherVerifier(build: BuildName, contractAddress: string, voucherKey: any): (v: Voucher) => boolean {
  if (build === 'jubjub') {
    return (v) => {
      try { return RT.jubjubSchnorrVerify(MSG5, voucherDigest(build, contractAddress, v), voucherKey, v.sig as any); } catch { return false; }
    };
  }
  if (voucherKey?.identity) return () => false;
  const pub = Buffer.concat([Buffer.from([4]), be32(voucherKey.x), be32(voucherKey.y)]);
  return (v) => {
    try {
      const { r, s } = v.sig as { r: bigint; s: bigint };
      const sig = Buffer.concat([be32(r), be32(s)]);
      // lowS: false -- the contract's secp256r1EcdsaVerify does not require low-S, and a KMS may return high-S.
      return p256.verify(sig, voucherDigest(build, contractAddress, v), pub, { prehash: false, lowS: false });
    } catch { return false; }
  };
}
