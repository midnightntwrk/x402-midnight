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
 * TypeScript side of the M1.5 shielded-custody spike (channel-shielded-jubjub).
 *
 *  - Party private state and witnesses: each party holds its auth secret, and per
 *    channel the channel secret, the current hidden state, the party keys and the
 *    channel coin's commitment-tree index (mt_index, recovered from chain data).
 *  - Encryption keys: Jubjub keypairs for the auditor, funder and payee.
 *  - Record decryption with the runtime's own primitives (ecMul, transientHash),
 *    mirroring the contract: K = transientHash([domain, x(s*R), y(s*R)]),
 *    m_i = c_i - transientHash([K, i]).
 *  - State openings are checked with the contract's own pure circuits
 *    (shielded-pure.compact, compiled from the same shielded-core source as the
 *    deployed contract), never a reimplemented hash.
 */
import { randomBytes } from 'node:crypto';
import * as RT from '@midnight-ntwrk/compact-runtime';
import type { WitnessContext } from '@midnight-ntwrk/compact-runtime';
import * as SJ from './managed/channel-shielded-jubjub/contract/index.js';
import * as SP from './managed/shielded-pure/contract/index.js';
import { pad32 } from './channel.js';

export const shieldedModule: any = SJ;
export const SHIELDED_MANAGED_DIR = 'managed/channel-shielded-jubjub';

export interface ChannelState { deposited: bigint; claimed: bigint; receiptHead: bigint; coinNonce: Uint8Array }
export interface CoinKey { bytes: Uint8Array }
/** What one party knows about one channel. The payee has no refund key; the funder needs both at open. */
export interface ChannelSecrets {
  secret: bigint; state: ChannelState; payoutKey?: CoinKey; refundKey?: CoinKey; coinIndex: bigint;
  /** Funder only: salts the refund-key commitment (SR-15); never in a party record. */
  refundSalt?: bigint;
}

export interface ShieldedPrivateState {
  readonly funderSecret?: Uint8Array;
  readonly payeeSecret?: Uint8Array;
  /** Per channel id (decimal string). 'pending' is used by `open` before the id exists. */
  readonly channels: Readonly<Record<string, ChannelSecrets>>;
}

const need = <T>(v: T | undefined, what: string): T => { if (v === undefined) throw new Error(`${what} is not available in this party's private state`); return v; };
// 'pending' serves only a private state that holds nothing else (the shape `open` passes): a stale
// pending entry next to real channels is never reused, so no secret or key links two channels (review L-5).
const entry = (ps: ShieldedPrivateState, id: bigint) => {
  const own = ps.channels[id.toString()];
  const pending = Object.keys(ps.channels).length === 1 ? ps.channels.pending : undefined;
  return need(own ?? pending, `channel ${id}`);
};

type Ctx = WitnessContext<any, ShieldedPrivateState>;
export const shieldedWitnesses = {
  funderSecret: ({ privateState }: Ctx): [ShieldedPrivateState, Uint8Array] => [privateState, need(privateState.funderSecret, 'funderSecret')],
  payeeSecret: ({ privateState }: Ctx): [ShieldedPrivateState, Uint8Array] => [privateState, need(privateState.payeeSecret, 'payeeSecret')],
  channelSecret: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, bigint] => [privateState, entry(privateState, id).secret],
  channelState: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, ChannelState] => [privateState, entry(privateState, id).state],
  payoutKey: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, CoinKey] => [privateState, need(entry(privateState, id).payoutKey, 'payoutKey')],
  refundKey: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, CoinKey] => [privateState, need(entry(privateState, id).refundKey, 'refundKey')],
  refundSalt: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, bigint] => [privateState, need(entry(privateState, id).refundSalt, 'refundSalt')],
  coinIndex: ({ privateState }: Ctx, id: bigint): [ShieldedPrivateState, bigint] => [privateState, entry(privateState, id).coinIndex],
  // The caller's entropy for the records' ephemeral scalar, fresh from the CSPRNG on every call (review L-1: the
  // circuit derives r from it, a checked secret and the call's seq; the simulator alone has a test hook).
  ephemeralEntropy: ({ privateState }: Ctx): [ShieldedPrivateState, bigint] => [privateState, randomField()],
};

// ---- keys and canonical values ------------------------------------------------------

export interface EncKeypair { sk: bigint; pk: { x: bigint; y: bigint } }
export function encKeypair(sk: bigint = RT.jubjubSampleScalar()): EncKeypair {
  return { sk, pk: RT.ecMulGenerator(sk) as any };
}

/** A random Field, reduced from 32 random bytes. */
export const randomField = () => RT.degradeToTransient(randomBytes(32));

/**
 * A coin nonce whose 32 bytes are a canonical field encoding, so the party record
 * (degradeToTransient(nonce)) round-trips losslessly. sendShielded's evolved change
 * nonces are canonical by construction (upgradeFromTransient).
 */
export const canonicalNonce = () => RT.upgradeFromTransient(randomField());

// ---- openings, via the contract's exported pure circuits ------------------------------

export const stateCommitment = (st: ChannelState, secret: bigint, seq: bigint): bigint => SP.pureCircuits.stateCommitment(st as any, secret, seq);
export const secretCommitment = (secret: bigint): bigint => SP.pureCircuits.secretCommitment(secret);
/** role 1 = payout key. (Role 2 is no longer used on chain: the refund key has its own salt, SR-15.) */
export const keyCommitment = (k: CoinKey, secret: bigint, role: 1 | 2): bigint => SP.pureCircuits.keyCommitment(k as any, secret, BigInt(role));
/** The refund key's commitment, salted with the funder-only refund salt (SR-15). */
export const refundCommitment = (k: CoinKey, refundSalt: bigint): bigint => SP.pureCircuits.refundCommitment(k as any, refundSalt);

// ---- records ------------------------------------------------------------------------

const V2 = new RT.CompactTypeVector(2, RT.CompactTypeField);
const V3 = new RT.CompactTypeVector(3, RT.CompactTypeField);
/** domainOf(tag) in shielded-core.compact. */
const domain = (tag: string) => RT.transientHash(new RT.CompactTypeBytes(32), pad32(tag));
const RECORD_DOMAIN = domain('x402:midnight:batch:record');
// SR-14 domain tags, as in channel-shielded-jubjub.compact.
const RECORD_BASE = domain('x402:midnight:batch:record-base'), RECORD_SLOT = domain('x402:midnight:batch:record-slot'), KEYSTREAM = domain('x402:midnight:batch:keystream');

export const recordBase = (id: bigint, seq: bigint) => RT.transientHash(V3, [RECORD_BASE, id, seq]);

// The records' ephemeral scalar, as channel-shielded-jubjub.compact derives it (review L-1, contract revision v0.4.0).
const V5 = new RT.CompactTypeVector(5, RT.CompactTypeField);
/** transientHash<[Field, Bytes<32>, Field, Field, Field]>: the tuple's field representation is its members' in order. */
const B32 = new RT.CompactTypeBytes(32), FF = RT.CompactTypeField;
const FUNDER_TUPLE: RT.CompactType<[bigint, Uint8Array, bigint, bigint, bigint]> = {
  alignment: () => [...FF.alignment(), ...B32.alignment(), ...FF.alignment(), ...FF.alignment(), ...FF.alignment()],
  toValue: ([d, s, id, seq, e]) => [...FF.toValue(d), ...B32.toValue(s), ...FF.toValue(id), ...FF.toValue(seq), ...FF.toValue(e)],
  fromValue: () => { throw new Error('not used'); },
};
const EPHEMERAL = domain('x402:midnight:batch:ephemeral'), EPHEMERAL_FUNDER = domain('x402:midnight:batch:eph-funder');
/** r for claim and closeByPayee (secret: the channel secret) and finalizeExit (secret: the refund salt). */
export const ephemeralScalarOf = (secret: bigint, id: bigint, seq: bigint, entropy: bigint): bigint =>
  RT.convertNumericToJubjubScalar(RT.transientHash(V5, [EPHEMERAL, secret, id, seq, entropy]));
/** r for open, topUp and startExit (secret: the funder secret). */
export const ephemeralScalarOfFunder = (funderSecret: Uint8Array, id: bigint, seq: bigint, entropy: bigint): bigint =>
  RT.convertNumericToJubjubScalar(RT.transientHash(FUNDER_TUPLE, [EPHEMERAL_FUNDER, funderSecret, id, seq, entropy]));
/** recipient: 0 auditor, 1 funder, 2 payee. */
export const recordKeyOf = (id: bigint, seq: bigint, recipient: 0 | 1 | 2) => RT.transientHash(V3, [RECORD_SLOT, recordBase(id, seq), BigInt(recipient)]);

export function decryptRecord(cipher: readonly bigint[], ephemeral: any, sk: bigint): bigint[] {
  const shared = RT.ecMul(ephemeral, sk);
  const k = RT.transientHash(V3, [RECORD_DOMAIN, RT.jubjubPointX(shared), RT.jubjubPointY(shared)]);
  return cipher.map((c, i) => RT.subField(c, RT.transientHash(V3, [KEYSTREAM, k, BigInt(i)])));
}

const le16 = (x: bigint) => { const b = Buffer.alloc(16); let v = x; for (let i = 0; i < 16; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const keyFromHalves = (lo: bigint, hi: bigint) => new Uint8Array(Buffer.concat([le16(lo), le16(hi)]));

export const ACTIONS = { 1: 'open', 2: 'claim', 3: 'exitStarted', 4: 'closedByExit', 5: 'toppedUp', 6: 'closedByPayee' } as const;
export type ShieldedAction = typeof ACTIONS[keyof typeof ACTIONS];
/** On-ledger ChannelStatus ordinals. */
export const SHIELDED_STATUS = ['Open', 'Exiting', 'Closed', 'RefundPending'] as const;

export interface AuditRecord {
  action: string; amount: bigint; deposited: bigint; claimed: bigint; cumulative: bigint; receiptHead: bigint;
  /** Full keys in the open record; afterwards the digest (transientHash) of the key the call paid. */
  payoutKey?: Uint8Array; refundKey?: Uint8Array; payoutKeyDigest?: bigint; refundKeyDigest?: bigint;
}
export function decodeAuditRecord(m: bigint[]): AuditRecord {
  const action = ACTIONS[Number(m[0]) as keyof typeof ACTIONS] ?? `unknown(${m[0]})`;
  const base = { action, amount: m[1], deposited: m[2], claimed: m[3], cumulative: m[4], receiptHead: m[5] };
  return action === 'open'
    ? { ...base, payoutKey: keyFromHalves(m[6], m[7]), refundKey: keyFromHalves(m[8], m[9]) }
    : action === 'claim' || action === 'closedByPayee' ? { ...base, payoutKeyDigest: m[6] }
    : action === 'closedByExit' ? { ...base, refundKeyDigest: m[6] }
    : base;
}

export interface PartyRecord { action: string; deposited: bigint; claimed: bigint; receiptHead: bigint; coinNonce: Uint8Array; channelSecret: bigint; cumulative: bigint }
export function decodePartyRecord(m: bigint[]): PartyRecord {
  return {
    action: ACTIONS[Number(m[0]) as keyof typeof ACTIONS] ?? `unknown(${m[0]})`, deposited: m[1], claimed: m[2], receiptHead: m[3],
    coinNonce: RT.upgradeFromTransient(m[4]), channelSecret: m[5], cumulative: m[6],
  };
}

/** The contract's keyDigest (tagged, SR-14), through its pure circuit. */
export const keyDigest = (k: { bytes: Uint8Array }): bigint => SP.pureCircuits.keyDigest(k as any);

// ---- events (Misc v1, shielded mode) --------------------------------------------------

/**
 * Shielded-mode Misc v1: name "x402mb/<Event>", payload [0] version (must be 1),
 * [1..33) channelId (Field, LE), [33..37) seq (Uint<32>, LE), then zeros. Amounts and
 * keys never appear; the records for (channelId, seq) live in the `records` map.
 */
export type ShieldedEventType = 'ChannelOpened' | 'ToppedUp' | 'Claimed' | 'ExitStarted' | 'RefundPending' | 'ChannelClosed';
const SHIELDED_EVENTS: readonly ShieldedEventType[] = ['ChannelOpened', 'ToppedUp', 'Claimed', 'ExitStarted', 'RefundPending', 'ChannelClosed'];
export interface ShieldedEvent { type: ShieldedEventType; channelId: bigint; seq: bigint }

/** The binding's event-name prefix (shared with the unshielded build): neutral, and short enough for every name to fit 32 bytes. */
export const SHIELDED_EVENT_PREFIX = 'x402mb/';

export function decodeShieldedEvent(nameHex: string, payloadHex: string): ShieldedEvent | null {
  const name = Buffer.from(nameHex, 'hex').toString('utf8').replace(/\0+$/, '');
  if (!name.startsWith(SHIELDED_EVENT_PREFIX)) return null;
  const p = Buffer.from(payloadHex.padEnd(512, '0'), 'hex');
  if (p.length !== 256) throw new Error(`${name}: payload is ${p.length} bytes, expected 256`);
  if (p[0] !== 1) throw new Error(`${name}: unknown event version ${p[0]}`);
  const type = name.slice(SHIELDED_EVENT_PREFIX.length) as ShieldedEventType;
  if (!SHIELDED_EVENTS.includes(type)) throw new Error(`unknown event ${name}`);
  const le = (b: Buffer) => b.reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n);
  return { type, channelId: le(p.subarray(1, 33)), seq: le(p.subarray(33, 37)) };
}

/** Which party records an action writes (startExit and finalizeExit write the auditor record only). */
export const writesPartyRecords = (t: ShieldedEventType) => t !== 'ExitStarted' && t !== 'ChannelClosed';
