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
 * Audit viewer, unshielded mode (FR-21, FR-22). Needs no key: the public Misc
 * events are the audit record. From the event history it rebuilds every
 * channel's timeline, reconciles it with on-chain state, and verifies the
 * policy signer's voucher export and the payee's receipt export against the
 * on-chain receiptHead anchors with verifyReceipt(). Output: a JSON report, CSV
 * rows and a discrepancy list. It never writes to the chain and holds no wallet.
 */
import type { ChannelRegistry, ChannelView, ObservedEvent, AuditedEvent } from '@mn-x402/chain';
import type { BuildName } from '@mn-x402/contracts/channel';
import { verifyReceipt, voucherVerifier, checkAttribution, type Receipt, type RequestHashVersion, type ServerIdFacts } from '@mn-x402/sdk';

export interface ExportRecord extends Receipt {
  readonly channelId: bigint;
  readonly sig?: unknown;
  readonly t?: string;
  /** Shared channels: the agent and the request facts (requestHash v2), and the vendor (signer log). */
  readonly requestHashVersion?: RequestHashVersion;
  readonly agentId?: string;
  readonly request?: { readonly method: string; readonly path: string; readonly bodyHash: string; readonly nonce: string };
  /** A server-id record: the request id, nonce and agent its requestHash covers (spec "Request binding by server id"). */
  readonly serverId?: ServerIdFacts;
  readonly payee?: string;
  /** Payee receipts: false for a valid link whose request was not served (`refusal`: 'resent' = paid, not served, resent by the client after a corrective 402; 'agent-blocked'). */
  readonly served?: boolean;
  readonly refusal?: string;
}

/** A period-end cut-off record (the payee watcher's cut-off log; watcher.ts PeriodCutoff). */
export interface CutoffRecord {
  readonly kind: 'period-cutoff';
  readonly boundary: string;
  readonly channelId: bigint;
  readonly contractAddress?: string;
  readonly cumulative: bigint;
  readonly receiptHead: bigint;
  readonly anchored: string;
  readonly txId?: string;
}

/** Spend of one agent on one channel (in a period, or over every anchored record). */
export interface AgentSpend {
  readonly agentId: string; readonly payments: number; readonly amount: bigint; readonly unserved: number; readonly unservedAmount: bigint;
  /** Of the unserved: paid, not served (resent after a corrective 402). */
  readonly paidNotServed: number; readonly paidNotServedAmount: bigint;
}

export interface PeriodReport {
  readonly boundary: string;
  /** The period covers cumulatives above the previous period's cut-off up to this one. */
  readonly fromCumulative: bigint;
  readonly toCumulative: bigint;
  readonly receiptHead: bigint;
  /** Whether an on-chain anchor (Claimed / ChannelClosed, or the channel's start) carries exactly this cut-off. */
  readonly anchored: boolean;
  readonly agents: AgentSpend[];
}

export interface TimelineEntry {
  readonly eventId: number;
  readonly transactionId?: number | string;
  readonly action: string;
  readonly deposited: bigint;
  readonly claimed: bigint;
  /** Value moved by this action: deposit/top-up amount, claim delta, refund. */
  readonly amount: bigint;
  readonly receiptHead: bigint;
  readonly status: string;
}

export interface Discrepancy { readonly channelId: bigint; readonly check: string; readonly detail: string }

export interface ChannelReport {
  readonly channelId: bigint;
  readonly timeline: TimelineEntry[];
  readonly final: ChannelView;
  readonly anchors: Array<{ eventId: number; cumulative: bigint; receiptHead: bigint }>;
  readonly exports: Record<string, { records: number; verifiedUpToAnchor: number; unanchored: number; attributed?: number; paidNotServed?: number }>;
  /** The vendor (payee address or payout key, hex) when an export or the ledger names it. */
  readonly payee?: string;
  /** Spend per agent over the anchored records, from the payee export when given, else the first export. */
  readonly agents?: AgentSpend[];
  /** Period reports bounded by the anchored heads of the period-end claims (when cut-offs are given). */
  readonly periods?: PeriodReport[];
}

export interface AuditReport {
  readonly contractAddress: string;
  readonly channels: ChannelReport[];
  readonly discrepancies: Discrepancy[];
}

export async function auditUnshielded(input: {
  contractAddress: string;
  build: BuildName;
  history: readonly ObservedEvent[];
  /** Ledger reconciliation and signature checks (optional). */
  registry?: ChannelRegistry;
  /** Named exports, e.g. { signer: [...], payee: [...] }. */
  exports?: Record<string, readonly ExportRecord[]>;
  /** Period-end cut-offs: period reports bounded by their anchored heads. */
  cutoffs?: readonly CutoffRecord[];
}): Promise<AuditReport> {
  const discrepancies: Discrepancy[] = [];
  const flag = (channelId: bigint, check: string, detail: string) => discrepancies.push({ channelId, check, detail });
  const byChannel = new Map<bigint, ObservedEvent[]>();
  for (const e of input.history) {
    const l = byChannel.get(e.event.channelId) ?? [];
    l.push(e);
    byChannel.set(e.event.channelId, l);
  }

  const channels: ChannelReport[] = [];
  for (const [id, evs] of byChannel) {
    const timeline: TimelineEntry[] = [];
    const anchors: ChannelReport['anchors'] = [{ eventId: 0, cumulative: 0n, receiptHead: 0n }];
    let prev: ChannelView | undefined;
    let claimDeltas = 0n;
    for (const o of evs) {
      const e = o.event, v = o.view;
      let amount = 0n;
      if (e.type === 'ChannelOpened') amount = e.deposited;
      if (e.type === 'ToppedUp') amount = e.deposited - (prev?.deposited ?? 0n);
      // A payee close anchors its final voucher: ChannelClosed(payee) with nothing to refund, or RefundPending with a
      // remainder (contract revision v0.4.0, option A: the refund leaves later, through finalizeExit).
      const payeeClose = (e.type === 'ChannelClosed' && e.by === 'payee') || e.type === 'RefundPending';
      if (e.type === 'Claimed' || (payeeClose && v.claimed > (prev?.claimed ?? 0n))) {
        const delta = v.claimed - (prev?.claimed ?? 0n);
        claimDeltas += delta;
        if (e.type === 'Claimed') amount = delta;
        else timeline.push({ eventId: o.id, transactionId: o.transactionId, action: 'FinalClaim', deposited: v.deposited, claimed: v.claimed, amount: delta, receiptHead: v.receiptHead, status: 'Open' });
        anchors.push({ eventId: o.id, cumulative: v.claimed, receiptHead: v.receiptHead });
      }
      if (e.type === 'ChannelClosed') {
        amount = e.refunded;
        if (e.refunded !== v.deposited - v.claimed) flag(id, 'refund = deposited - claimed', `${e.refunded} != ${v.deposited} - ${v.claimed}`);
      }
      if (e.type === 'RefundPending') {
        amount = e.pending;
        if (e.pending !== v.deposited - v.claimed) flag(id, 'pending refund = deposited - claimed', `${e.pending} != ${v.deposited} - ${v.claimed}`);
      }
      timeline.push({ eventId: o.id, transactionId: o.transactionId, action: e.type === 'ChannelClosed' ? `ChannelClosed(${e.by})` : e.type,
        deposited: v.deposited, claimed: v.claimed, amount, receiptHead: v.receiptHead, status: v.status });
      prev = v;
    }
    const final = prev!;
    if (claimDeltas !== final.claimed) flag(id, 'sum of claim deltas = final claimed', `${claimDeltas} != ${final.claimed}`);

    let verify: ((r: any) => boolean) | undefined;
    if (input.registry) {
      const snap = await input.registry.ledgerSnapshot(id);
      if (!snap) flag(id, 'on-chain state', 'channel missing from ledger');
      else {
        for (const k of ['deposited', 'claimed', 'receiptHead', 'status'] as const) {
          if (snap[k] !== final[k]) flag(id, `on-chain ${k}`, `events say ${final[k]}, ledger says ${snap[k]}`);
        }
        verify = voucherVerifier(input.build, input.contractAddress, snap.voucherKey);
      }
    }

    const x = verifyExports(id, anchors, input.exports ?? {}, flag, verify, input.cutoffs);
    const payee = x.payee ?? (input.registry ? (await input.registry.terms(id))?.payeeAddress || undefined : undefined);
    channels.push({ channelId: id, timeline, final, anchors: anchors.slice(1), exports: x.exports, ...(payee ? { payee } : {}), ...(x.agents ? { agents: x.agents } : {}), ...(x.periods ? { periods: x.periods } : {}) });
  }
  return { contractAddress: input.contractAddress, channels, discrepancies };
}

/**
 * Export checks shared by both custody modes, for one channel:
 *   - each segment between on-chain anchors chains from the previous anchor to the next (verifyReceipt);
 *   - every v2 record recomputes its requestHash from its request facts and agentId (a changed agentId fails);
 *   - every voucher signature verifies (when the verifier is known);
 *   - two exports that both hold a cumulative agree on its agent;
 *   - spend per agent (anchored records) and, given cut-offs, per period between the period-end anchors.
 */
function verifyExports(
  id: bigint, anchors: Array<{ eventId: number; cumulative: bigint; receiptHead: bigint }>, exports: Record<string, readonly ExportRecord[]>,
  flag: (channelId: bigint, check: string, detail: string) => void, verify?: (r: any) => boolean, cutoffs?: readonly CutoffRecord[],
): { exports: ChannelReport['exports']; payee?: string; agents?: AgentSpend[]; periods?: PeriodReport[] } {
  const out: ChannelReport['exports'] = {};
  const agentAt = new Map<bigint, { name: string; agentId?: string }>();
  let primary: { name: string; recs: ExportRecord[] } | undefined;
  let payee: string | undefined;
  for (const [name, all] of Object.entries(exports)) {
    const recs = all.filter((r) => r.channelId === id);
    if (recs.length === 0) continue; // this export holds no record of this channel (another channel's or contract's file)
    let verifiedUpToAnchor = 0, i = 0;
    for (let a = 1; a < anchors.length; a++) {
      const from = anchors[a - 1], to = anchors[a];
      const seg: ExportRecord[] = [];
      while (i < recs.length && recs[i].cumulative <= to.cumulative) seg.push(recs[i++]);
      const chk = verifyReceipt(seg, { startHead: from.receiptHead, startCumulative: from.cumulative, anchoredHead: to.receiptHead });
      if (!chk.ok) { flag(id, `${name} export vs anchor at event ${to.eventId}`, `${chk.reason} (record ${chk.index} of segment ${from.cumulative}..${to.cumulative})`); break; }
      verifiedUpToAnchor += seg.length;
    }
    let attributed = 0;
    for (const r of recs) {
      const a = checkAttribution(r);
      if (!a.ok) flag(id, `${name} export agent attribution`, `record at cumulative ${r.cumulative}: ${a.reason}`);
      else if (r.requestHashVersion === 2 || r.serverId?.agentId) attributed++;
      if (r.requestHashVersion === 2) {
        const seen = agentAt.get(r.cumulative);
        if (seen && seen.agentId !== r.agentId) flag(id, 'exports agree on the agent', `cumulative ${r.cumulative}: ${seen.name} says ${seen.agentId}, ${name} says ${r.agentId}`);
        else if (!seen) agentAt.set(r.cumulative, { name, agentId: r.agentId });
      }
      if (verify && r.sig !== undefined && !verify({ channelId: id, cumulative: r.cumulative, receiptHead: r.receiptHead, sig: r.sig })) {
        flag(id, `${name} export signature`, `voucher at cumulative ${r.cumulative} does not verify`);
      }
      payee ??= r.payee;
    }
    const pns = recs.filter((r) => r.served === false && r.refusal === 'resent').length;
    out[name] = { records: recs.length, verifiedUpToAnchor, unanchored: recs.length - i, ...(attributed ? { attributed } : {}), ...(pns ? { paidNotServed: pns } : {}) };
    // Spend comes from the payee's receipts when present (they say what was served), else the first export.
    if (!primary || /payee/i.test(name)) primary = { name, recs };
  }
  if (!primary) return { exports: out, payee };
  const lastAnchor = anchors[anchors.length - 1]?.cumulative ?? 0n;
  const spend = (recs: readonly ExportRecord[]): AgentSpend[] => {
    const m = new Map<string, { agentId: string; payments: number; amount: bigint; unserved: number; unservedAmount: bigint; paidNotServed: number; paidNotServedAmount: bigint }>();
    for (const r of recs) {
      const agentId = r.agentId ?? 'unattributed';
      const e = m.get(agentId) ?? { agentId, payments: 0, amount: 0n, unserved: 0, unservedAmount: 0n, paidNotServed: 0, paidNotServedAmount: 0n };
      if (r.served === false) {
        e.unserved++; e.unservedAmount += r.charge;
        if (r.refusal === 'resent') { e.paidNotServed++; e.paidNotServedAmount += r.charge; }
      } else { e.payments++; e.amount += r.charge; }
      m.set(agentId, e);
    }
    return [...m.values()].sort((a, b) => (a.agentId < b.agentId ? -1 : 1));
  };
  const agents = spend(primary.recs.filter((r) => r.cumulative <= lastAnchor));
  let periods: PeriodReport[] | undefined;
  const cuts = (cutoffs ?? []).filter((c) => c.channelId === id).sort((a, b) => (a.boundary < b.boundary ? -1 : 1));
  if (cuts.length) {
    periods = [];
    let from = 0n;
    for (const c of cuts) {
      const anchored = (c.cumulative === 0n && c.receiptHead === 0n) || anchors.some((a) => a.cumulative === c.cumulative && a.receiptHead === c.receiptHead);
      if (!anchored) flag(id, `period ending ${c.boundary} is anchored on chain`, `cut-off at cumulative ${c.cumulative} matches no Claimed/ChannelClosed anchor (${c.anchored})`);
      if (c.cumulative < from) flag(id, `period ending ${c.boundary} follows the previous one`, `cut-off ${c.cumulative} < ${from}`);
      periods.push({ boundary: c.boundary, fromCumulative: from, toCumulative: c.cumulative, receiptHead: c.receiptHead, anchored, agents: spend(primary.recs.filter((r) => r.cumulative > from && r.cumulative <= c.cumulative)) });
      if (c.cumulative > from) from = c.cumulative;
    }
  }
  return { exports: out, payee, agents, ...(periods ? { periods } : {}) };
}

/** Per-agent spend rows (all anchored records, and per period when cut-offs were given). */
export function agentsCsv(r: AuditReport): string {
  const rows = [['contract', 'channelId', 'payee', 'period', 'fromCumulative', 'toCumulative', 'anchored', 'agentId', 'payments', 'amount', 'unserved', 'unservedAmount', 'paidNotServed', 'paidNotServedAmount'].join(',')];
  for (const c of r.channels) {
    for (const a of c.agents ?? []) rows.push([r.contractAddress, c.channelId, c.payee ?? '', 'all-anchored', '', '', '', a.agentId, a.payments, a.amount, a.unserved, a.unservedAmount, a.paidNotServed, a.paidNotServedAmount].join(','));
    for (const p of c.periods ?? []) for (const a of p.agents) rows.push([r.contractAddress, c.channelId, c.payee ?? '', p.boundary, p.fromCumulative, p.toCumulative, p.anchored, a.agentId, a.payments, a.amount, a.unserved, a.unservedAmount, a.paidNotServed, a.paidNotServedAmount].join(','));
  }
  return rows.join('\n') + '\n';
}

export function auditCsv(r: AuditReport): string {
  const rows = [['contract', 'channelId', 'eventId', 'transactionId', 'action', 'amount', 'deposited', 'claimed', 'receiptHead', 'status'].join(',')];
  for (const c of r.channels) {
    for (const t of c.timeline) {
      rows.push([r.contractAddress, c.channelId, t.eventId, t.transactionId ?? '', t.action, t.amount, t.deposited, t.claimed, t.receiptHead, t.status].join(','));
    }
  }
  return rows.join('\n') + '\n';
}

// ---- shielded mode (FR-20, FR-21) --------------------------------------------------------

/**
 * Audit viewer, shielded mode. Input: the contract's events with the auditor's decrypted
 * record for each (packages/chain `shieldedAuditLog`, auditor secret key only). Rebuilds
 * every channel's timeline, reconciles it (records chain seq 0..n with no gap and
 * match the event actions; open + top-ups = deposited; sum of claim deltas = final
 * claimed; the refund = deposited - claimed; final status matches the public ledger),
 * and verifies exports against the anchored receiptHeads.
 */
const ACTION_OF: Record<string, string> = {
  ChannelOpened: 'open', ToppedUp: 'toppedUp', Claimed: 'claim', ExitStarted: 'exitStarted', RefundPending: 'closedByPayee', ChannelClosed: 'closedByExit',
};

export async function auditShielded(input: {
  contractAddress: string;
  log: readonly AuditedEvent[];
  exports?: Record<string, readonly ExportRecord[]>;
  cutoffs?: readonly CutoffRecord[];
}): Promise<AuditReport> {
  const discrepancies: Discrepancy[] = [];
  const flag = (channelId: bigint, check: string, detail: string) => discrepancies.push({ channelId, check, detail });
  const byChannel = new Map<bigint, AuditedEvent[]>();
  for (const e of input.log) { const l = byChannel.get(e.event.channelId) ?? []; l.push(e); byChannel.set(e.event.channelId, l); }

  const channels: ChannelReport[] = [];
  for (const [id, evs] of byChannel) {
    evs.sort((a, b) => Number(a.event.seq - b.event.seq));
    const timeline: TimelineEntry[] = [];
    const anchors: ChannelReport['anchors'] = [{ eventId: 0, cumulative: 0n, receiptHead: 0n }];
    let deposits = 0n, claims = 0n, refund: bigint | undefined, status = 'Open';
    evs.forEach((e, i) => {
      const r = e.record;
      if (e.event.seq !== BigInt(i)) flag(id, 'record sequence', `expected seq ${i}, got ${e.event.seq}`);
      if (ACTION_OF[e.event.type] !== r.action) flag(id, 'record matches event', `event ${e.event.type}, record ${r.action}`);
      if (r.action === 'open' || r.action === 'toppedUp') deposits += r.amount;
      if (r.action === 'claim' || r.action === 'closedByPayee') {
        claims += r.amount;
        if (r.amount > 0n) anchors.push({ eventId: e.eventId, cumulative: r.claimed, receiptHead: r.receiptHead });
      }
      if (r.action === 'closedByExit') refund = r.amount;
      status = { open: 'Open', toppedUp: status, claim: status, exitStarted: 'Exiting', closedByPayee: 'RefundPending', closedByExit: 'Closed' }[r.action] ?? status;
      timeline.push({ eventId: e.eventId, transactionId: e.transactionId, action: r.action, deposited: r.deposited, claimed: r.claimed, amount: r.amount, receiptHead: r.receiptHead, status });
    });
    const last = evs[evs.length - 1].record;
    if (deposits !== last.deposited) flag(id, 'open + top-ups = deposited', `${deposits} != ${last.deposited}`);
    if (claims !== last.claimed) flag(id, 'sum of claim deltas = final claimed', `${claims} != ${last.claimed}`);
    if (refund !== undefined && refund !== last.deposited - last.claimed) flag(id, 'refund = deposited - claimed', `${refund} != ${last.deposited} - ${last.claimed}`);
    const ledger = evs[evs.length - 1];
    if (ledger.ledgerStatus !== status) flag(id, 'final status matches the public ledger', `records say ${status}, ledger says ${ledger.ledgerStatus}`);
    if (ledger.ledgerSeq !== evs[evs.length - 1].event.seq) flag(id, 'last record seq matches the public ledger', `${evs[evs.length - 1].event.seq} != ${ledger.ledgerSeq}`);

    const x = verifyExports(id, anchors, input.exports ?? {}, flag, undefined, input.cutoffs);
    const final: ChannelView = { channelId: id, deposited: last.deposited, claimed: last.claimed, receiptHead: last.receiptHead, status: status as any, ...(refund !== undefined ? { refunded: refund } : {}) };
    channels.push({ channelId: id, timeline, final, anchors: anchors.slice(1), exports: x.exports, ...(x.payee ? { payee: x.payee } : {}), ...(x.agents ? { agents: x.agents } : {}), ...(x.periods ? { periods: x.periods } : {}) });
  }
  return { contractAddress: input.contractAddress, channels, discrepancies };
}
