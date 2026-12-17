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
 * TypeScript side of the channel contract, shared by tests, bench and (from M2)
 * the SDK and services.
 *
 *  - Per-build voucher schemes. The signed message ALWAYS comes from the
 *    contract's exported pure `voucherDigest` circuit (SPEC build rule); this
 *    module never reimplements it.
 *  - funderAuth / payeeAuth: computed with the runtime's own persistentHash over
 *    the same Compact type the contract hashes (Vector<2, Bytes<32>>).
 *  - Misc event decoding, encoding v1 (documented below and in channel-core.compact).
 */
import * as RT from '@midnight-ntwrk/compact-runtime';
import * as Jubjub from './managed/channel-jubjub/contract/index.js';
import * as P256 from './managed/channel-p256/contract/index.js';
import { LocalP256Kms, type DigestSigner } from './signers.js';

export type BuildName = 'jubjub' | 'p256';
export const BUILDS: readonly BuildName[] = ['jubjub', 'p256'];
export const MANAGED_DIR: Record<BuildName, string> = {
  jubjub: 'managed/channel-jubjub',
  p256: 'managed/channel-p256',
};
export const contractModule = (build: BuildName): any => (build === 'jubjub' ? Jubjub : P256);

// ---- auth hashes ----------------------------------------------------------

/** Compact's pad(32, s): UTF-8 bytes, zero-padded on the right. */
export function pad32(s: string): Uint8Array {
  const out = new Uint8Array(32);
  const b = new TextEncoder().encode(s);
  if (b.length > 32) throw new Error('pad32: string longer than 32 bytes');
  out.set(b);
  return out;
}
const AUTH_TYPE = new RT.CompactTypeVector(2, new RT.CompactTypeBytes(32));
export const funderAuthOf = (secret: Uint8Array) => RT.persistentHash(AUTH_TYPE, [pad32('x402:midnight:batch:funder-auth'), secret]);
export const payeeAuthOf = (secret: Uint8Array) => RT.persistentHash(AUTH_TYPE, [pad32('x402:midnight:batch:payee-auth'), secret]);

// ---- voucher schemes ------------------------------------------------------

export interface VoucherScheme {
  readonly build: BuildName;
  /** The key to register in `open`. */
  voucherKey(): Promise<unknown>;
  /** Signs (contract, channel, cumulative, head) via the contract's voucherDigest. */
  sign(contractAddress: string, channelId: bigint, cumulative: bigint, receiptHead: bigint): Promise<unknown>;
}

const addrArg = (hex: string) => ({ bytes: RT.encodeContractAddress(hex) });

export function jubjubScheme(sk: bigint = RT.sampleJubjubSchnorrSk()): VoucherScheme {
  const msgType = new RT.CompactTypeVector(5, RT.CompactTypeField);
  return {
    build: 'jubjub',
    voucherKey: async () => RT.jubjubSchnorrVerifyingKey(sk),
    sign: async (addr, id, cum, head) =>
      RT.jubjubSchnorrSign(msgType, Jubjub.pureCircuits.voucherDigest(addrArg(addr), id, cum, head), sk),
  };
}

export function p256Scheme(kms: DigestSigner = new LocalP256Kms()): VoucherScheme {
  return {
    build: 'p256',
    voucherKey: () => kms.publicKey(),
    sign: (addr, id, cum, head) => kms.signDigest(P256.pureCircuits.voucherDigest(addrArg(addr), id, cum, head)),
  };
}

export const schemeFor = (build: BuildName): VoucherScheme => (build === 'jubjub' ? jubjubScheme() : p256Scheme());

// ---- events ---------------------------------------------------------------

/**
 * Misc event encoding, version 1 (SPEC "Events"; mirrored in channel-core.compact).
 *
 *   name     32 bytes: ASCII "x402mb/<EventName>", zero-padded.
 *   payload  256 bytes, integers little-endian:
 *     [0]       version     Uint<8>   must be 1; any other value is rejected
 *     [1..33)   channelId   Field
 *     then the event's fields, packed, then zeros:
 *   x402mb/ChannelOpened  [33..49) deposited Uint<128>
 *   x402mb/ToppedUp       [33..49) deposited Uint<128> (after the top-up)
 *   x402mb/Claimed        [33..49) cumulative Uint<128>, [49..81) receiptHead Field
 *   x402mb/ExitStarted    [33..41) exitDeadline Uint<64> (Unix seconds)
 *   x402mb/ChannelClosed  [33..49) refunded Uint<128>, [49..65) claimed Uint<128>,
 *                       [65..97) receiptHead Field, [97] closeKind:
 *                         1 = closeByPayee, nothing left to refund (status Closed):
 *                             receiptHead is the final anchored head
 *                         3 = closeByPayee with a remainder (status RefundPending, decoded as
 *                             a RefundPending event): [33..49) is the pending refund, which
 *                             finalizeExit pays later; receiptHead is the final anchored head
 *                         2 = finalizeExit (from Exiting or RefundPending): receiptHead unused
 *                             (zero); unchanged since the last Claimed event or close
 */
export const EVENT_VERSION = 1;
export const EVENT_PREFIX = 'x402mb/';

export type ChannelEvent =
  | { type: 'ChannelOpened'; channelId: bigint; deposited: bigint }
  | { type: 'ToppedUp'; channelId: bigint; deposited: bigint }
  | { type: 'Claimed'; channelId: bigint; cumulative: bigint; receiptHead: bigint }
  | { type: 'ExitStarted'; channelId: bigint; exitDeadline: bigint }
  | { type: 'ChannelClosed'; channelId: bigint; refunded: bigint; claimed: bigint; by: 'payee'; receiptHead: bigint }
  | { type: 'ChannelClosed'; channelId: bigint; refunded: bigint; claimed: bigint; by: 'exit' }
  /** closeByPayee with a remainder (on-chain: ChannelClosed, close kind 3); finalizeExit pays `pending` later. */
  | { type: 'RefundPending'; channelId: bigint; pending: bigint; claimed: bigint; receiptHead: bigint };

export class EventDecodeError extends Error {}

const le = (b: Uint8Array) => b.reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n);

/**
 * Decodes a Misc event from its 32-byte name and 256-byte payload.
 * Returns null for events that are not this contract's (no "x402mb/" prefix);
 * throws EventDecodeError for an unknown version, event name or close kind.
 */
export function decodeChannelEvent(name: Uint8Array, payload: Uint8Array): ChannelEvent | null {
  const n = new TextDecoder().decode(name).replace(/\0+$/, '');
  if (!n.startsWith(EVENT_PREFIX)) return null;
  if (payload.length !== 256) throw new EventDecodeError(`${n}: payload is ${payload.length} bytes, expected 256`);
  if (payload[0] !== EVENT_VERSION) throw new EventDecodeError(`${n}: unknown event version ${payload[0]}`);
  const at = (from: number, to: number) => le(payload.slice(from, to));
  const channelId = at(1, 33);
  const type = n.slice(EVENT_PREFIX.length);
  switch (type) {
    case 'ChannelOpened': return { type, channelId, deposited: at(33, 49) };
    case 'ToppedUp': return { type, channelId, deposited: at(33, 49) };
    case 'Claimed': return { type, channelId, cumulative: at(33, 49), receiptHead: at(49, 81) };
    case 'ExitStarted': return { type, channelId, exitDeadline: at(33, 41) };
    case 'ChannelClosed':
      if (payload[97] === 1) return { type, channelId, refunded: at(33, 49), claimed: at(49, 65), by: 'payee', receiptHead: at(65, 97) };
      if (payload[97] === 2) return { type, channelId, refunded: at(33, 49), claimed: at(49, 65), by: 'exit' };
      if (payload[97] === 3) return { type: 'RefundPending', channelId, pending: at(33, 49), claimed: at(49, 65), receiptHead: at(65, 97) };
      throw new EventDecodeError(`${n}: unknown close kind ${payload[97]}`);
    default: throw new EventDecodeError(`unknown event ${n}`);
  }
}

/** From the indexer / midnight-js ContractEvent (eventType 'Misc', hex name and payload). */
export const decodeIndexerEvent = (ev: { name: string; payload: string }) =>
  decodeChannelEvent(Buffer.from(ev.name, 'hex'), Buffer.from(ev.payload.padEnd(512, '0'), 'hex'));

/** From the simulator's CircuitContext.events entries (288 bytes, trailing zeros trimmed). */
export function decodeSimulatorEvent(ev: any): ChannelEvent | null {
  const raw: Uint8Array = ev?.data?.content?.value?.[0] ?? new Uint8Array();
  const full = new Uint8Array(288);
  full.set(raw);
  return decodeChannelEvent(full.slice(0, 32), full.slice(32, 288));
}
