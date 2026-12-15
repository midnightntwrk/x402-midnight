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
 * Policy signer (FR-11, SPEC "Component rules") and, for shared channels, the per-channel sequencer.
 * Holds the voucher keys (one per channel; the v0.1.0-poc single key still works for pinned per-agent
 * channels); nothing else does. Signs `cumulative = last + charge` on the agent's channel only if:
 *   - the agent is known and not revoked (kill switch, POST /revoke: that agent only; its channels stay open),
 *   - the vendor (payee) is on the agent's allowlist and not blocked for this agent (POST /block),
 *   - the request names the agent's channel (pinned), or the signer routes it to the agent's slot
 *     (shared: the vendor's shard for this agent; per-agent: the agent's own channel),
 *   - 0 < charge <= per-call max, and period spend + charge <= period budget,
 *   - the channel is active here (not retired by a key rotation or compromise) and Open in chain state,
 *   - cumulative <= deposited (same rule as the contract; `deposited` only rises),
 *   - on a shared channel, the request carries the facts for requestHash v2, which the signer computes itself
 *     with the agent's id (an agent cannot attribute its spend to another agent).
 *
 * Several agents sign against one channel concurrently: requests are serialized per channel in process and,
 * across signer instances sharing one store, by a per-channel lease with a fencing token (signer-store.ts).
 * Exactly one writer per channel; every voucher is committed (one fsynced transaction) before it is answered,
 * so no cumulative value is reused or skipped. A signature whose commit fails is discarded unseen.
 *
 * Chain reads go through ChainState only (SPEC rule 13). In the P-256 build the VoucherScheme wraps a
 * DigestSigner (KMS/HSM interface): only digests leave.
 */
import path from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { p256 } from '@noble/curves/nist.js';
import type { ChainState } from '@mn-x402/chain';
import { jubjubScheme, p256Scheme, type BuildName, type VoucherScheme } from '@mn-x402/contracts/channel';
import { LocalP256Kms } from '@mn-x402/contracts/signers';
import {
  nextReceiptHead, keyToWire, requestHashV2, requestHashServerId, isAgentId, isRequestId, payeeHex, keyToWireHex, fieldToWire, fieldFromWire, amountFromWire, sigFromWire, voucherVerifier,
  type SignRequest, type SignResponse, type SignRequestFacts, type RequestHashVersion, type ServerIdFacts, type ChannelFacts, type CorrectiveRequest, type CorrectiveResponse, type ResendRecord, MAX_RESEND,
} from '@mn-x402/sdk';
import { SignerStore, StaleLeaseError, SequenceConflictError, CommitRefusal, channelKey, type ChannelRow, type ChannelFactsRow, type Attribution } from './signer-store.js';
import { slotFor, attributionFor, modeOf, type FunderSettings } from './channel-plan.js';

export interface AgentPolicy {
  readonly agentId: string;
  readonly perCallMax: bigint;
  readonly periodBudget: bigint;
  readonly periodMs: number;
  /** Pinned channel (the v0.1.0-poc shape, per-agent): this agent pays `payee` on exactly this channel. */
  readonly contractAddress?: string;
  readonly channelId?: bigint;
  readonly payee?: string;
  /** Allowlisted vendors (payee addresses, hex) for routed channels (shared or per-agent slots). */
  readonly vendors?: readonly string[];
  /** SHA-256 (hex) of the agent's bearer token; when set, POST /sign requires it. */
  readonly tokenHash?: string;
  /**
   * The pinned channel's x402 facts: the funder's auth hash (`payer`, hex) and the open nonce (`salt`); with a
   * per-channel payee secret, also the channel's payeeAuth (`receiverAuthorizer`, hex).
   */
  readonly channelFacts?: ChannelFactsRow;
}

export type RefusalCode =
  | 'unknown-agent' | 'revoked' | 'wrong-channel' | 'wrong-payee' | 'bad-charge' | 'over-per-call-max'
  | 'over-budget' | 'channel-unknown' | 'channel-not-open' | 'over-cap' | 'bad-request'
  | 'blocked' | 'no-channel' | 'channel-retired' | 'attribution-required' | 'sequencer-busy' | 'no-key' | 'unauthorized';

export class PolicyRefusal extends Error {
  constructor(readonly code: RefusalCode, detail: string) { super(`${code}: ${detail}`); }
}

/** One line of the signer's voucher log / export (FR-22). */
export interface SignedVoucherRecord {
  readonly t: string;
  readonly agentId: string;
  readonly contractAddress: string;
  readonly channelId: bigint;
  readonly payee?: string;
  readonly requestHash: bigint;
  /** 2: `request` and `agentId` recompute requestHash (checkAttribution). Absent = 1. */
  readonly requestHashVersion?: RequestHashVersion;
  readonly request?: SignRequestFacts;
  /** A server-id voucher: the request id, nonce and (shared channel) agent its requestHash covers. */
  readonly serverId?: ServerIdFacts;
  readonly charge: bigint;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
  readonly sig: unknown;
  /** Budget bookkeeping after this voucher (ms epoch / amount). */
  readonly periodStart: number;
  readonly periodSpent: bigint;
  /** Position in the channel's sequence (1-based), the lease's fencing token and the writing instance. */
  readonly seq?: number;
  readonly fence?: number;
  readonly instance?: string;
}

/** Makes per-channel voucher keys. The local factory keeps key material in the signer store (PoC); a KMS factory keeps a reference. */
export interface VoucherKeyFactory {
  readonly build: BuildName;
  create(): Promise<{ secret: string; voucherKey: unknown }>;
  scheme(secret: string): VoucherScheme;
}

export function localKeyFactory(build: BuildName): VoucherKeyFactory {
  if (build === 'jubjub') {
    return {
      build,
      async create() { const sk = RT.sampleJubjubSchnorrSk(); return { secret: sk.toString(), voucherKey: await jubjubScheme(sk).voucherKey() }; },
      scheme: (secret) => jubjubScheme(BigInt(secret)),
    };
  }
  return {
    build,
    async create() {
      const sk = p256.utils.randomSecretKey();
      return { secret: Buffer.from(sk).toString('hex'), voucherKey: await new LocalP256Kms(sk).publicKey() };
    },
    scheme: (secret) => p256Scheme(new LocalP256Kms(Uint8Array.from(Buffer.from(secret, 'hex')))),
  };
}

export interface PolicySignerOptions {
  /** The single shared key of v0.1.0-poc, used for pinned channels that have no per-channel key. */
  readonly scheme?: VoucherScheme;
  /** Verifier build (defaults to the scheme's). */
  readonly build?: BuildName;
  /** Per-channel keys (default: local keys of the build). */
  readonly keyFactory?: VoucherKeyFactory;
  readonly policies: readonly AgentPolicy[];
  /** The funder's channel mode and shards (default: shared, one shard per vendor). */
  readonly settings?: FunderSettings;
  /** Chain state per contract address. */
  readonly chain: Readonly<Record<string, ChainState>>;
  /** The store lives here (signer.db); several instances may share it. */
  readonly dataDir: string;
  /** Policy clock (budget periods). Leases always use the wall clock. */
  readonly now?: () => number;
  /** This instance's id in leases and the log (default: random). */
  readonly instanceId?: string;
  /** Lease time to live (ms, default 2,000) and how long to wait for another instance's lease (ms, default 10,000). */
  readonly leaseMs?: number;
  readonly leaseWaitMs?: number;
  /** Test hook: runs after signing and before the commit (to stall an instance past its lease). */
  readonly beforeCommit?: (ckey: string, cumulative: bigint) => Promise<void>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export const tokenHash = (token: string) => createHash('sha256').update(token).digest('hex');

export class PolicySigner {
  readonly store: SignerStore;
  private readonly policies: Map<string, AgentPolicy>;
  /** Sign latency samples (ms), policy checks + sequencing + signing + the durable commit. */
  readonly signMs: number[] = [];
  /** Commits that lost the lease or the sequence and were retried (their signatures discarded). */
  staleCommits = 0;
  /** Sign requests that had to wait for another instance's lease. */
  leaseWaits = 0;
  private readonly now: () => number;
  private readonly keys: VoucherKeyFactory;
  private readonly schemes = new Map<string, VoucherScheme>();
  private readonly queues = new Map<string, { tail: Promise<unknown>; n: number }>();
  private readonly held = new Map<string, number>();
  readonly instance: string;

  constructor(private readonly o: PolicySignerOptions) {
    this.instance = o.instanceId ?? randomBytes(6).toString('hex');
    this.store = new SignerStore(path.join(o.dataDir, 'signer.db'), this.instance);
    this.policies = new Map(o.policies.map((p) => [p.agentId, p]));
    this.now = o.now ?? Date.now;
    this.keys = o.keyFactory ?? localKeyFactory(o.build ?? o.scheme?.build ?? 'jubjub');
  }

  get build(): BuildName { return this.o.build ?? this.o.scheme?.build ?? this.keys.build; }
  /** The shared v0.1.0-poc key (pinned channels without a per-channel key). */
  voucherKey() {
    if (!this.o.scheme) throw new Error('this signer has no shared key: every channel has its own (createChannelKey)');
    return this.o.scheme.voucherKey();
  }
  get settings(): FunderSettings { return this.o.settings ?? {}; }

  /** Adds (or replaces) an agent's policy, e.g. after the treasury opens its channel. */
  addPolicy(p: AgentPolicy) { this.policies.set(p.agentId, p); }
  policy(agentId: string) { return this.policies.get(agentId); }

  /** Whether `bearer` is this agent's token (true when the agent has none configured). */
  authorize(agentId: string, bearer: string | undefined): boolean {
    const p = this.policies.get(agentId);
    if (!p?.tokenHash) return true;
    return bearer !== undefined && tokenHash(bearer) === p.tokenHash;
  }

  // ---- per-channel keys, routes and rotation ------------------------------------------

  /** A fresh voucher key for a channel about to be opened (never used for any other channel). */
  async createChannelKey(): Promise<{ keyId: string; voucherKey: unknown }> {
    const { secret, voucherKey } = await this.keys.create();
    const keyId = randomBytes(8).toString('hex');
    this.store.addKey({ keyId, build: this.keys.build, secret, publicKey: JSON.stringify(keyToWire(voucherKey)) });
    return { keyId, voucherKey };
  }

  /**
   * Binds a key to the channel opened with it and (unless `activate` is false) routes `slot` to it. The channel's
   * attribution follows the funder mode: shared channels require v2 (agent-attributed) requests.
   */
  bindChannel(b: {
    keyId: string; contractAddress: string; channelId: bigint; payee: string; slot?: string; activate?: boolean; attribution?: Attribution;
    /** The x402 channel facts (funder auth hash and open nonce), returned with every voucher on this channel. */
    facts?: { payer: string; salt: bigint };
  }) {
    const row = this.store.bindKey(b.keyId, { contract: b.contractAddress, channelId: b.channelId, payee: payeeHex(b.payee), attribution: b.attribution ?? attributionFor(modeOf(this.o.settings)) });
    if (b.facts) this.store.setFacts(row.ckey, b.facts);
    if (b.slot && b.activate !== false) this.store.setRoute(b.slot, row.ckey);
    return row;
  }

  /** Records a channel's x402 facts (the funder's auth hash and open nonce) after the fact. */
  setChannelFacts(contractAddress: string, channelId: bigint, facts: ChannelFactsRow) {
    this.store.setFacts(channelKey(contractAddress, channelId), facts);
  }

  /** The x402 channel facts returned with a voucher (undefined when the treasury never registered them). */
  private async channelFacts(ch: ChannelRow, p?: AgentPolicy): Promise<ChannelFacts | undefined> {
    let f = this.store.facts(ch.ckey);
    if (!f && p?.channelFacts && p.channelId === ch.channelId) { this.store.setFacts(ch.ckey, p.channelFacts); f = p.channelFacts; }
    if (!f) return undefined;
    return {
      payer: f.payer, payerAuthorizer: keyToWireHex(this.build, await this.schemeFor(ch).voucherKey()), salt: fieldToWire(f.salt),
      ...(f.receiverAuthorizer ? { receiverAuthorizer: f.receiverAuthorizer } : {}),
    };
  }

  /**
   * Corrective 402 (spec "Corrective 402"), at the signer, the channel's sequencer. The resource server's count and head
   * are compared with this signer's chain:
   *   - above its count (this signer lost state): adopt it, forward, when voucherState is a voucher this channel's key
   *     signed, the count equals its signedMaxClaimable and is at least totalClaimed;
   *   - equal (same head): nothing to do, the client retries;
   *   - below (vouchers this signer issued never reached the server): the server's state must be a voucher in this
   *     signer's log (or the genesis); return the vouchers signed after it, in order, at most MAX_RESEND, for the client
   *     to resend with their original receipts. No rollback and no new signature: one voucher per cumulative.
   */
  async corrective(req: CorrectiveRequest): Promise<CorrectiveResponse> {
    const p = this.policies.get(req.agentId);
    if (!p) throw new PolicyRefusal('unknown-agent', String(req.agentId));
    const r = this.route(p, { agentId: req.agentId, contractAddress: req.contractAddress, payee: req.payee, charge: '1', ...(req.channelId ? { channelId: req.channelId } : {}) });
    const ch = this.store.channel(r.ckey)!;
    const cs = req.channelState as any, vs = req.voucherState as any;
    let count: bigint, head: bigint, claimed: bigint, channelId: bigint;
    try {
      channelId = fieldFromWire(cs?.channelId, 'channelState.channelId');
      count = amountFromWire(cs?.chargedCumulativeAmount, 'channelState.chargedCumulativeAmount');
      head = fieldFromWire(cs?.receiptHead, 'channelState.receiptHead');
      claimed = amountFromWire(cs?.totalClaimed, 'channelState.totalClaimed');
    } catch (e) { throw new PolicyRefusal('bad-request', (e as Error).message); }
    if (channelId !== ch.channelId) throw new PolicyRefusal('wrong-channel', 'channelState is for another channel');
    const latest = () => this.store.channel(ch.ckey)!.last.toString();
    if (count === ch.last) {
      return head === ch.head ? { action: 'current', latestSignedCumulative: latest() } : { action: 'refused', reason: 'same count, another receipt head', latestSignedCumulative: latest() };
    }
    if (count > ch.last) {
      let signed: bigint, sHead: bigint, sig: unknown;
      try {
        signed = amountFromWire(vs?.signedMaxClaimable, 'voucherState.signedMaxClaimable');
        sHead = fieldFromWire(vs?.receiptHead, 'voucherState.receiptHead');
        sig = sigFromWire(this.build, vs?.signature);
      } catch (e) { return { action: 'refused', reason: (e as Error).message, latestSignedCumulative: latest() }; }
      if (count !== signed || sHead !== head) return { action: 'refused', reason: 'count is not voucherState.signedMaxClaimable', latestSignedCumulative: latest() };
      if (count < claimed) return { action: 'refused', reason: 'count is below totalClaimed', latestSignedCumulative: latest() };
      const verify = voucherVerifier(this.build, ch.contract, await this.schemeFor(ch).voucherKey());
      if (!verify({ channelId, cumulative: signed, receiptHead: head, sig })) return { action: 'refused', reason: 'voucherState is not signed by this channel\'s key', latestSignedCumulative: latest() };
      const adopted = this.store.adopt(ch.ckey, signed, head);
      if (adopted) this.adoptions++;
      return adopted ? { action: 'adopted', latestSignedCumulative: latest() } : { action: 'current', latestSignedCumulative: latest() };
    }
    // Below this signer's count: the server's state must be on this signer's chain.
    const log = this.store.vouchers<any>({ ckey: ch.ckey, afterCumulative: count > 0n ? count - 1n : 0n });
    const at = count === 0n ? { receiptHead: '0' } : log.find((x) => BigInt(x.cumulative) === count);
    if (!at || BigInt(at.receiptHead) !== head) return { action: 'refused', reason: 'the server\'s count and head are not a voucher this signer issued', latestSignedCumulative: latest() };
    const after = log.filter((x) => BigInt(x.cumulative) > count).slice(0, MAX_RESEND);
    this.resendsServed++;
    return {
      action: 'resend', latestSignedCumulative: latest(),
      resend: after.map((x): ResendRecord => ({
        channelId: String(x.channelId), cumulative: String(x.cumulative), receiptHead: String(x.receiptHead), sig: x.sig,
        requestHash: String(x.requestHash), charge: String(x.charge),
        ...(x.requestHashVersion === 2 ? { requestHashVersion: 2 as const, agentId: x.agentId, requestNonce: x.request?.nonce, request: { method: x.request.method, path: x.request.path, bodyHash: x.request.bodyHash } } : {}),
        ...(x.serverId ? { requestId: x.serverId.requestId, requestNonce: x.serverId.nonce, ...(x.serverId.agentId ? { agentId: x.serverId.agentId } : {}) } : {}),
      })),
    };
  }
  adoptions = 0;
  /** Corrective 402s answered with vouchers to resend. */
  resendsServed = 0;

  /** Moves a slot (its agents) to another bound channel: the next request of each agent signs there. */
  switchSlot(slot: string, contractAddress: string, channelId: bigint) {
    const ckey = channelKey(contractAddress, channelId);
    const ch = this.store.channel(ckey);
    if (!ch?.keyId || ch.status !== 'active') throw new Error(`channel ${ckey} is not a bound, active channel`);
    this.store.setRoute(slot, ckey);
  }

  /**
   * Stops signing on a channel (key rotation or compromise). Resolves once this instance's in-flight signs on it
   * have committed, so the channel's last voucher is final here. `destroyKey` also erases its key material;
   * `drain` lets requests already queued on it finish first (a planned rotation, after switchSlot).
   */
  async retireChannel(contractAddress: string, channelId: bigint, opts: { destroyKey?: boolean; drain?: boolean } = {}) {
    const ckey = channelKey(contractAddress, channelId);
    // drain (planned rotation, after the slot moved): requests already queued here still sign on this channel.
    if (opts.drain) await (this.queues.get(ckey)?.tail ?? Promise.resolve()).catch(() => undefined);
    this.store.setChannelStatus(ckey, 'retired');
    if (opts.destroyKey) { this.store.destroyKey(ckey); this.schemes.delete(ckey); }
    await (this.queues.get(ckey)?.tail ?? Promise.resolve()).catch(() => undefined);
    return this.latestSigned(channelId, contractAddress);
  }

  /** The channel an agent's next payment to `payee` on `contract` goes to (shared / per-agent routing). */
  routeOf(agentId: string, contractAddress: string, payee: string): ChannelRow | undefined {
    const p = this.policies.get(agentId);
    if (p?.channelId !== undefined && p.contractAddress) return this.store.channel(channelKey(p.contractAddress, p.channelId));
    const ckey = this.store.route(slotFor(this.o.settings, contractAddress, payee, agentId));
    return ckey ? this.store.channel(ckey) : undefined;
  }

  // ---- signing --------------------------------------------------------------------------

  sign(req: SignRequest): Promise<SignResponse> {
    const t0 = performance.now();
    return this.signImpl(req).finally(() => this.signMs.push(performance.now() - t0));
  }

  private route(p: AgentPolicy, req: SignRequest): { ckey: string; contract: string; channelId: bigint; payee: string } {
    let payee: string;
    try { payee = payeeHex(String(req.payee ?? '')); } catch { throw new PolicyRefusal('wrong-payee', `${req.payee} is not a payee address`); }
    if (p.channelId !== undefined) {
      let channelId: bigint;
      try { channelId = BigInt(req.channelId ?? p.channelId); } catch { throw new PolicyRefusal('bad-request', 'channelId must be an integer'); }
      if (req.contractAddress !== p.contractAddress || channelId !== p.channelId) throw new PolicyRefusal('wrong-channel', `${req.contractAddress}/${channelId}`);
      if (payee !== payeeHex(String(p.payee))) throw new PolicyRefusal('wrong-payee', req.payee);
      const row = this.store.channel(channelKey(p.contractAddress!, p.channelId)) ?? this.store.ensureChannel({ contract: p.contractAddress!, channelId: p.channelId, payee, attribution: 'any' });
      return { ckey: row.ckey, contract: row.contract, channelId: p.channelId, payee };
    }
    if (!(p.vendors ?? []).some((v) => payeeHex(v) === payee)) throw new PolicyRefusal('wrong-payee', `${req.payee} is not on ${p.agentId}'s allowlist`);
    const ckey = this.store.route(slotFor(this.o.settings, String(req.contractAddress), payee, p.agentId));
    const row = ckey ? this.store.channel(ckey) : undefined;
    if (!row) throw new PolicyRefusal('no-channel', `no channel open for ${p.agentId} at ${payee}`);
    if (req.channelId !== undefined && req.channelId !== row.channelId.toString()) throw new PolicyRefusal('wrong-channel', `${req.channelId} is not this agent's channel at ${payee} (${row.channelId})`);
    return { ckey: row.ckey, contract: row.contract, channelId: row.channelId, payee };
  }

  private schemeFor(ch: ChannelRow): VoucherScheme {
    if (!ch.keyId) {
      if (!this.o.scheme) throw new PolicyRefusal('no-key', `channel ${ch.ckey} has no voucher key`);
      return this.o.scheme;
    }
    const hit = this.schemes.get(ch.ckey);
    if (hit) return hit;
    const k = this.store.key(ch.keyId);
    if (!k?.secret) throw new PolicyRefusal('channel-retired', `channel ${ch.ckey}: voucher key destroyed`);
    const s = this.keys.scheme(k.secret);
    this.schemes.set(ch.ckey, s);
    return s;
  }

  private async signImpl(req: SignRequest): Promise<SignResponse> {
    const p = this.policies.get(req.agentId);
    if (!p) throw new PolicyRefusal('unknown-agent', String(req.agentId));
    if (this.store.agent(p.agentId)?.revoked) throw new PolicyRefusal('revoked', p.agentId);
    let charge: bigint;
    try { charge = BigInt(req.charge); } catch { throw new PolicyRefusal('bad-request', 'charge must be an integer'); }
    const r = this.route(p, req);
    if (this.store.isBlocked(p.agentId, r.payee)) throw new PolicyRefusal('blocked', `${p.agentId} is blocked at ${r.payee}`);
    if (charge <= 0n) throw new PolicyRefusal('bad-charge', String(charge));
    if (charge > p.perCallMax) throw new PolicyRefusal('over-per-call-max', `${charge} > ${p.perCallMax}`);
    const row = this.store.channel(r.ckey)!;
    if (row.status !== 'active') throw new PolicyRefusal('channel-retired', `channel ${r.channelId} is retired (key rotation)`);

    let rh: bigint, version: RequestHashVersion, facts: SignRequestFacts | undefined, sid: ServerIdFacts | undefined;
    try {
      if (req.serverId) {
        // Server-id binding: the agent cannot see the request; the hash covers the resource server's id, and on a shared
        // channel this agent's id.
        if (!isRequestId(req.serverId.requestId)) throw new PolicyRefusal('bad-request', 'serverId.requestId must be 32-64 lowercase hex characters');
        if (row.attribution === 'v2' && !isAgentId(p.agentId)) throw new PolicyRefusal('bad-request', 'a shared channel needs a pseudonymous agentId (32 hex chars)');
        sid = { requestId: req.serverId.requestId, nonce: String(req.serverId.nonce), ...(row.attribution === 'v2' ? { agentId: p.agentId } : {}) };
        rh = requestHashServerId(sid);
        version = 1;
      } else if (req.request) {
        if (!isAgentId(p.agentId)) throw new PolicyRefusal('bad-request', 'v2 attribution needs a pseudonymous agentId (32 hex chars)');
        facts = { method: String(req.request.method).toUpperCase(), path: String(req.request.path), bodyHash: String(req.request.bodyHash), nonce: String(req.request.nonce) };
        rh = requestHashV2({ ...facts, agentId: p.agentId });
        version = 2;
        if (req.requestHash !== undefined && BigInt(req.requestHash) !== rh) throw new PolicyRefusal('bad-request', 'requestHash is not the v2 hash of the request facts');
      } else {
        if (row.attribution === 'v2') throw new PolicyRefusal('attribution-required', `channel ${r.channelId} is shared: send the request facts (requestHash v2)`);
        rh = BigInt(String(req.requestHash));
        version = 1;
      }
    } catch (e) { if (e instanceof PolicyRefusal) throw e; throw new PolicyRefusal('bad-request', String((e as Error).message)); }

    const agent = this.store.agent(p.agentId);
    const now = this.now();
    const spent = !agent || now - agent.periodStart >= p.periodMs ? 0n : agent.periodSpent;
    if (spent + charge > p.periodBudget) throw new PolicyRefusal('over-budget', `${spent} + ${charge} > ${p.periodBudget}`);
    const view = this.o.chain[r.contract]?.channel(r.channelId) ?? this.o.chain[req.contractAddress]?.channel(r.channelId);
    if (!view) throw new PolicyRefusal('channel-unknown', String(r.channelId));
    if (view.status !== 'Open') throw new PolicyRefusal('channel-not-open', view.status);

    return this.inQueue(r.ckey, () => this.sequence({ p, r, charge, rh, version, facts, sid, deposited: view.deposited, contractAddress: req.contractAddress }));
  }

  /** In-process FIFO per channel; the lease is released when this instance has nothing more queued for it. */
  private inQueue<T>(ckey: string, f: () => Promise<T>): Promise<T> {
    const q = this.queues.get(ckey) ?? { tail: Promise.resolve() as Promise<unknown>, n: 0 };
    this.queues.set(ckey, q);
    q.n++;
    const run = q.tail.then(f);
    q.tail = run.catch(() => undefined).finally(() => {
      if (--q.n === 0) {
        const l = this.held.get(ckey);
        if (l !== undefined) { this.held.delete(ckey); try { this.store.release(ckey, l); } catch { /* it expires on its own */ } }
      }
    });
    return run;
  }

  private async lease(ckey: string): Promise<number> {
    const leaseMs = this.o.leaseMs ?? 2_000;
    const deadline = Date.now() + (this.o.leaseWaitMs ?? 10_000);
    for (let delay = 1, waited = false; ; delay = Math.min(delay * 2, 25)) {
      const l = this.store.acquire(ckey, leaseMs);
      if (l) { this.held.set(ckey, l.token); return l.token; }
      if (!waited) { waited = true; this.leaseWaits++; }
      if (Date.now() > deadline) throw new PolicyRefusal('sequencer-busy', `channel ${ckey} is held by another signer instance`);
      await sleep(delay);
    }
  }

  private async sequence(a: {
    p: AgentPolicy; r: { ckey: string; contract: string; channelId: bigint; payee: string }; charge: bigint; rh: bigint;
    version: RequestHashVersion; facts?: SignRequestFacts; sid?: ServerIdFacts; deposited: bigint; contractAddress: string;
  }): Promise<SignResponse> {
    for (let attempt = 0; ; attempt++) {
      const token = await this.lease(a.r.ckey);
      const ch = this.store.channel(a.r.ckey)!;
      if (ch.status !== 'active') throw new PolicyRefusal('channel-retired', `channel ${a.r.channelId} is retired`);
      const cumulative = ch.last + a.charge;
      if (cumulative > a.deposited) throw new PolicyRefusal('over-cap', `cumulative ${cumulative} > deposited ${a.deposited}`);
      const receiptHead = nextReceiptHead(ch.head, a.rh, a.charge);
      const sig = await this.schemeFor(ch).sign(a.contractAddress, a.r.channelId, cumulative, receiptHead);
      await this.o.beforeCommit?.(a.r.ckey, cumulative);
      const now = this.now();
      try {
        this.store.commit({
          ckey: a.r.ckey, token, leaseMs: this.o.leaseMs ?? 2_000, expectSeq: ch.seq, agentId: a.p.agentId, payee: a.r.payee, charge: a.charge, cumulative, receiptHead,
          periodMs: a.p.periodMs, periodBudget: a.p.periodBudget, now,
          record: (periodStart, periodSpent, seq): SignedVoucherRecord => ({
            t: new Date(now).toISOString(), agentId: a.p.agentId, contractAddress: a.contractAddress, channelId: a.r.channelId, payee: a.r.payee,
            requestHash: a.rh, ...(a.version === 2 ? { requestHashVersion: 2 as const, request: a.facts } : {}), ...(a.sid ? { serverId: a.sid } : {}), charge: a.charge, cumulative, receiptHead, sig,
            periodStart, periodSpent, seq, fence: token, instance: this.instance,
          }),
        });
      } catch (e) {
        if ((e instanceof StaleLeaseError || e instanceof SequenceConflictError) && attempt < 20) {
          // The signature never left this process: discard it and sequence again from the store.
          this.staleCommits++;
          this.held.delete(a.r.ckey);
          continue;
        }
        if (e instanceof CommitRefusal) throw new PolicyRefusal(e.code, e.message);
        throw e;
      }
      const channel = await this.channelFacts(ch, a.p);
      return {
        channelId: a.r.channelId.toString(), contractAddress: a.contractAddress, cumulative: cumulative.toString(), receiptHead: receiptHead.toString(), sig: keyToWire(sig),
        requestHash: a.rh.toString(), requestHashVersion: a.version, ...(a.version === 2 || a.sid?.agentId ? { agentId: a.p.agentId } : {}), ...(channel ? { channel } : {}),
      };
    }
  }

  // ---- kill switch and blocks ---------------------------------------------------------

  /** Kill switch for one agent: every channel stays open for the other agents. */
  async revoke(agentId: string) {
    if (!this.policies.has(agentId)) throw new PolicyRefusal('unknown-agent', agentId);
    this.store.setRevoked(agentId, true);
  }

  /** Per-agent, per-vendor block (an allowlist entry switched off): the agent keeps paying other vendors. */
  async block(agentId: string, payee: string, blocked = true) {
    if (!this.policies.has(agentId)) throw new PolicyRefusal('unknown-agent', agentId);
    this.store.setBlocked(agentId, payee, blocked);
  }

  // ---- reads ------------------------------------------------------------------------------

  /** GET /channels/:id -- the latest signed cumulative (the drip funder's headroom input). */
  latestSigned(channelId: bigint, contractAddress?: string) {
    const ch = contractAddress ? this.store.channel(channelKey(contractAddress, channelId)) : this.store.channelById(channelId);
    return { channelId, latestSignedCumulative: ch?.last ?? 0n, receiptHead: ch?.head ?? 0n };
  }

  /** The channel's signed vouchers above `afterCumulative` (the payee fills a gap left by an undelivered voucher from this). */
  channelLog(channelId: bigint, afterCumulative = 0n, contractAddress?: string): SignedVoucherRecord[] {
    const ch = contractAddress ? this.store.channel(channelKey(contractAddress, channelId)) : this.store.channelById(channelId);
    return ch ? this.store.vouchers<SignedVoucherRecord>({ ckey: ch.ckey, afterCumulative }) : [];
  }

  /** The signed-voucher export (FR-22): every channel, signing order. */
  exportLog(): SignedVoucherRecord[] { return this.store.vouchers<SignedVoucherRecord>(); }

  /** Spend per agent per vendor (and channel), from the log. */
  spendByAgent(): Array<{ agentId: string; payee: string; contractAddress: string; channelId: bigint; payments: number; amount: bigint }> {
    const m = new Map<string, { agentId: string; payee: string; contractAddress: string; channelId: bigint; payments: number; amount: bigint }>();
    for (const r of this.exportLog()) {
      const k = `${r.agentId}|${r.payee}|${r.contractAddress}|${r.channelId}`;
      const e = m.get(k) ?? { agentId: r.agentId, payee: r.payee ?? '', contractAddress: r.contractAddress, channelId: r.channelId, payments: 0, amount: 0n };
      e.payments++; e.amount += r.charge;
      m.set(k, e);
    }
    return [...m.values()];
  }
}
