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
 * Per-payment evidence (SPEC "Agent controls", FR-13, FR-22).
 *
 *   requestHash v1 = H(method, url, body hash, nonce)            off-chain only (per-agent channels)
 *   requestHash v2 = H(tag, method, url, body hash, nonce, agentId) (shared channels; the binding spec, Receipt chain)
 *   requestHash (server id) = H(tag, requestId, nonce[, agentId])  (fallback when the client can't see the request)
 *   receiptHead' = transientHash<Vector<4, Field>>([receiptDomain, receiptHead, requestHash, charge])
 *   receiptDomain = transientHash<Bytes<32>>(pad(32, "x402:midnight:batch:receipt"))
 *
 * receiptHead is signed inside every voucher and anchored on-chain at each claim
 * (Claimed / ChannelClosed events). The chain step uses the compact-runtime's own
 * transientHash (the same Poseidon the contract's transientHash uses), not a
 * reimplementation. The contract never recomputes the chain; it stores the head
 * the voucher signed. The step starts with a domain tag like every other Poseidon
 * input (SR-14), so a receipt step can never equal another hash of three Fields.
 */
import { createHash } from 'node:crypto';
import * as RT from '@midnight-ntwrk/compact-runtime';

export interface RequestDescriptor {
  readonly method: string;
  /** Path and query only ("/v1/data?x=1"), so payer and payee hash the same string. */
  readonly url: string;
  /** Raw request body (empty for GET). Hashed, never stored. */
  readonly body?: Uint8Array | string;
  /** Per-request random nonce chosen by the payer, hex. */
  readonly nonce: string;
}

export interface Receipt {
  readonly requestHash: bigint;
  readonly charge: bigint;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
}

const sha256 = (b: Uint8Array | string) => createHash('sha256').update(b).digest();

/** First 31 bytes of SHA-256 of the line, big-endian: always below the field modulus. */
const lineToField = (line: string) => BigInt('0x' + sha256(line).subarray(0, 31).toString('hex'));

/**
 * A Field from SHA-256 of the canonical request line: the first 31 bytes of the
 * digest, big-endian, so the value is always below the field modulus.
 */
export function requestHash(r: RequestDescriptor): bigint {
  return lineToField([r.method.toUpperCase(), r.url, bodyHash(r.body), r.nonce].join('\n'));
}

/** requestHash v1 from the request facts (the body's hash, not the body): what a resent receipt can be checked with. */
export const requestHashFromFacts = (method: string, path: string, bodyHashHex: string, nonce: string): bigint =>
  lineToField([method.toUpperCase(), path, bodyHashHex, nonce].join('\n'));

/** Lowercase hex SHA-256 of the raw request body (empty body for GET). */
export const bodyHash = (body?: Uint8Array | string): string => sha256(body ?? '').toString('hex');

// ---- requestHash v2: agent attribution (shared channels) --------------------------------

export type RequestHashVersion = 1 | 2;

/** Domain tag: the first line of every v2 preimage. */
export const REQUEST_HASH_V2_TAG = 'x402:midnight:batch:request:v2';

/**
 * A pseudonymous agent id: 32 lowercase hex characters (128 random bits), drawn per funder and kept for the
 * agent's lifetime. Never the agent's internal name.
 */
export const AGENT_ID_RE = /^[0-9a-f]{32}$/;
export const isAgentId = (s: unknown): s is string => typeof s === 'string' && AGENT_ID_RE.test(s);

/** The request facts a v2 hash covers. `bodyHash` replaces the body so a signer never needs the body itself. */
export interface RequestFacts2 {
  readonly method: string;
  /** Path and query, as sent ("/v1/data?x=1"). Must start with "/". */
  readonly path: string;
  /** Lowercase hex SHA-256 of the raw body (bodyHash()). */
  readonly bodyHash: string;
  /** Per-request random nonce chosen by the payer, 32-64 lowercase hex characters (at least 128 bits). */
  readonly nonce: string;
  readonly agentId: string;
}

/**
 * requestHash v2 (the binding spec, Receipt chain: docs/upstream/x402/specs/schemes/batch-settlement/scheme_batch_settlement_midnight.md). The preimage is the UTF-8 line
 *
 *   "x402:midnight:batch:request:v2" LF METHOD LF path LF bodyHash LF nonce LF agentId
 *
 * with METHOD upper-cased, LF = 0x0a and no trailing LF; the hash is the first 31 bytes of its SHA-256,
 * read big-endian (always below the field modulus). Every field is checked so the line splits back into
 * exactly six fields: none may contain LF, and a v1 line can never equal a v2 line (v1's third field is a
 * 64-character hex body hash, v2's third field is a path starting with "/").
 */
export function requestHashV2(f: RequestFacts2): bigint {
  const method = f.method.toUpperCase();
  if (!/^[A-Z]{1,16}$/.test(method)) throw new Error('requestHash v2: method must be 1-16 letters');
  if (!f.path.startsWith('/') || /[\n\r]/.test(f.path)) throw new Error('requestHash v2: path must start with "/" and contain no line break');
  if (!/^[0-9a-f]{64}$/.test(f.bodyHash)) throw new Error('requestHash v2: bodyHash must be 64 lowercase hex characters');
  if (!/^[0-9a-f]{32,64}$/.test(f.nonce)) throw new Error('requestHash v2: nonce must be 32-64 lowercase hex characters (at least 128 bits)');
  if (!isAgentId(f.agentId)) throw new Error('requestHash v2: agentId must be 32 lowercase hex characters');
  return lineToField([REQUEST_HASH_V2_TAG, method, f.path, f.bodyHash, f.nonce, f.agentId].join('\n'));
}

// ---- requestHash bound to a server-issued request id (fallback; spec v0.3) ---------------

/** Domain tag: the first line of every server-id preimage. */
export const REQUEST_HASH_RID_TAG = 'x402:midnight:batch:request:rid';

/** A request id the resource server issues in its 402: 32-64 lowercase hex characters (128-256 random bits). */
export const REQUEST_ID_RE = /^[0-9a-f]{32,64}$/;
export const isRequestId = (s: unknown): s is string => typeof s === 'string' && REQUEST_ID_RE.test(s);

/**
 * requestHash bound to the resource server's request id, for a client whose scheme code cannot see the HTTP
 * request. The preimage is the UTF-8 line
 *
 *   "x402:midnight:batch:request:rid" LF requestId LF nonce [LF agentId]
 *
 * (agentId only when the receipt carries one), hashed like v1 and v2. It binds the payment to the server's id, not
 * to the request's content. It never equals a v1 or v2 line: its first field is the lowercase tag, which an
 * upper-cased v1 method cannot be, and v2's tag differs.
 */
export function requestHashServerId(f: { readonly requestId: string; readonly nonce: string; readonly agentId?: string }): bigint {
  if (!isRequestId(f.requestId)) throw new Error('requestHash (server id): requestId must be 32-64 lowercase hex characters');
  if (!/^[0-9a-f]{32,64}$/.test(f.nonce)) throw new Error('requestHash (server id): nonce must be 32-64 lowercase hex characters (at least 128 bits)');
  if (f.agentId !== undefined && !isAgentId(f.agentId)) throw new Error('requestHash (server id): agentId must be 32 lowercase hex characters');
  return lineToField([REQUEST_HASH_RID_TAG, f.requestId, f.nonce, ...(f.agentId !== undefined ? [f.agentId] : [])].join('\n'));
}

const STEP_TYPE = new RT.CompactTypeVector(4, RT.CompactTypeField);
const pad32 = (s: string) => { const b = new Uint8Array(32); b.set(new TextEncoder().encode(s)); return b; };
/** The receipt-chain domain tag: transientHash<Bytes<32>>(pad(32, "x402:midnight:batch:receipt")). */
export const RECEIPT_DOMAIN: bigint = RT.transientHash(new RT.CompactTypeBytes(32), pad32('x402:midnight:batch:receipt'));

/** What a server-id record's requestHash covers: the resource server's request id, the nonce, and the agent when it had one. */
export interface ServerIdFacts { readonly requestId: string; readonly nonce: string; readonly agentId?: string }

/** Request facts of a v2 receipt or signer record (no body: its hash), or a server-id record's id. */
export interface AttributedRecord {
  readonly requestHash: bigint;
  readonly requestHashVersion?: RequestHashVersion;
  readonly agentId?: string;
  readonly request?: { readonly method: string; readonly path: string; readonly bodyHash: string; readonly nonce: string };
  readonly serverId?: ServerIdFacts;
}

/**
 * Attribution check for one exported record: a v2 record's requestHash must be recomputable from its request
 * facts and its agentId, so an agentId changed after the fact no longer matches the hash that the receipt chain
 * (and through it the on-chain anchor) commits to. v1 records carry no verifiable attribution and pass.
 */
export function checkAttribution(r: AttributedRecord): { ok: true } | { ok: false; reason: string } {
  // A server-id record: the hash covers the server's id (and the agent when there was one), recomputed from them.
  if (r.serverId) {
    try {
      return requestHashServerId(r.serverId) === r.requestHash ? { ok: true } : { ok: false, reason: 'requestHash does not match the request id, nonce and agentId' };
    } catch (e) { return { ok: false, reason: String((e as Error).message) }; }
  }
  // v1: the hash does not cover an agent; an agentId on a v1 record (the signer's own log) is informational.
  if ((r.requestHashVersion ?? 1) === 1) return { ok: true };
  if (!r.request || !isAgentId(r.agentId)) return { ok: false, reason: 'v2 record without request facts or agentId' };
  try {
    return requestHashV2({ ...r.request, agentId: r.agentId }) === r.requestHash ? { ok: true } : { ok: false, reason: 'requestHash does not match the request facts and agentId' };
  } catch (e) { return { ok: false, reason: String((e as Error).message) }; }
}

export const nextReceiptHead = (prevHead: bigint, reqHash: bigint, charge: bigint): bigint =>
  RT.transientHash(STEP_TYPE, [RECEIPT_DOMAIN, prevHead, reqHash, charge]);

export type ReceiptCheck = { ok: true } | { ok: false; index: number; reason: string };

/**
 * Receipt inclusion check (SPEC): given receipts r_i..r_k, the head before them
 * (H_{i-1}) and the cumulative before them, recompute the chain and require that
 * it ends at the on-chain anchored head H_k. Each receipt's own head and
 * cumulative must match the recomputation, so a missing, extra or reordered
 * payment fails at the first receipt it disturbs.
 */
export function verifyReceipt(
  receipts: readonly Receipt[],
  anchor: { startHead: bigint; startCumulative: bigint; anchoredHead: bigint },
): ReceiptCheck {
  let head = anchor.startHead;
  let cum = anchor.startCumulative;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (r.charge <= 0n) return { ok: false, index: i, reason: 'non-positive charge' };
    head = nextReceiptHead(head, r.requestHash, r.charge);
    cum += r.charge;
    if (r.receiptHead !== head) return { ok: false, index: i, reason: 'receiptHead does not chain from the previous receipt' };
    if (r.cumulative !== cum) return { ok: false, index: i, reason: 'cumulative is not previous cumulative + charge' };
  }
  if (head !== anchor.anchoredHead) return { ok: false, index: receipts.length, reason: 'chain does not end at the anchored head' };
  return { ok: true };
}
