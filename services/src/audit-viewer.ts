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
 * Audit viewer service (FR-21): the CLI core and the localhost web page server.
 *
 * The auditor secret key lives only in this process. It is loaded from the audit viewer's own
 * env file (audit-viewer-main.ts) and used here to decrypt shielded audit records; no response
 * carries it, no request can supply it, and the page never sees it. The page sends contract
 * addresses and optional export files, and gets back the timeline, reconciliation and
 * discrepancy report (JSON and CSV). Read-only: no wallet, nothing written to the chain.
 *
 * Network hygiene: binds 127.0.0.1 and answers only requests whose Host header is a loopback
 * name (blocks DNS rebinding from a page on another origin); no CORS headers.
 */
import http from 'node:http';
import * as RT from '@midnight-ntwrk/compact-runtime';
import type { AuditSources, Custody } from '@mn-x402/chain';
import type { BuildName } from '@mn-x402/contracts/channel';
import { auditUnshielded, auditShielded, auditCsv, agentsCsv, type AuditReport, type ExportRecord, type CutoffRecord } from './audit.js';
import { jsonReviver } from './store.js';
import { auditViewerPage } from './audit-viewer-page.js';

export interface AuditTarget { readonly address: string; readonly custody?: Custody | 'auto'; readonly build?: BuildName | 'auto' }
export interface ExportFile { readonly name: string; readonly text: string }
/** A party's `.night` name, shown beside its key: display context only; the keys stay the source of truth. */
export interface PartyName { readonly role: string; readonly name: string; readonly verified: boolean; readonly key: string }
export interface AuditRequest { readonly contracts: readonly AuditTarget[]; readonly exports?: readonly ExportFile[]; readonly names?: readonly PartyName[] }
export interface ContractAudit { readonly address: string; readonly custody: Custody; readonly build: BuildName; readonly report: AuditReport }
export interface AuditResult {
  readonly network: string; readonly generatedAt: string; readonly seconds: number; readonly contracts: ContractAudit[];
  readonly csv: string;
  /** Spend per agent per vendor (channel), and per period when a cut-off file was given. */
  readonly agentsCsv: string;
  readonly exportNames: string[];
  /** Period-end cut-off records found among the uploaded files. */
  readonly cutoffs: number;
  /** The parties' names, as given (display only). */
  readonly names: PartyName[];
}

/** Parses a signer or payee export: JSONL as the services write it (bigints as `123n`), or a JSON array. */
export function parseExport(text: string): ExportRecord[] {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith('[')) return JSON.parse(t, jsonReviver);
  return t.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l, jsonReviver));
}

const isHex64 = (s: string) => /^[0-9a-f]{64}$/i.test(s);

export class AuditViewer {
  constructor(private readonly sources: AuditSources, private readonly auditorSk: bigint | undefined, readonly network: string) {}

  /** The auditor's PUBLIC key (what a shielded deployment seals), or undefined without a key. */
  get publicKey(): { x: string; y: string } | undefined {
    if (this.auditorSk === undefined) return undefined;
    const p: any = RT.ecMulGenerator(this.auditorSk);
    return { x: String(p.x), y: String(p.y) };
  }

  async audit(req: AuditRequest): Promise<AuditResult> {
    const t0 = performance.now();
    if (!Array.isArray(req.contracts) || req.contracts.length === 0) throw new Error('give at least one contract address');
    const parsed = (req.exports ?? []).map((f) => ({ name: String(f.name).replace(/\.(jsonl|json)$/, '') || 'export', records: parseExport(String(f.text)) }));
    // A file of period-end cut-offs (the payee watcher's cut-off log) bounds period reports; it is not an export.
    const cutoffs = parsed.flatMap((f) => f.records.filter((r: any) => r?.kind === 'period-cutoff')) as unknown as CutoffRecord[];
    const files = parsed.map((f) => ({ ...f, records: f.records.filter((r: any) => r?.kind !== 'period-cutoff') })).filter((f, i) => f.records.length > 0 || parsed[i].records.length === 0);
    const contracts: ContractAudit[] = [];
    for (const target of req.contracts) {
      const address = String(target.address).trim().toLowerCase();
      if (!isHex64(address)) throw new Error(`not a contract address: ${target.address}`);
      const found = await this.sources.detect(address);
      if (!found) throw new Error(`no channel contract at ${address} on ${this.network}`);
      const custody = target.custody && target.custody !== 'auto' ? target.custody : found.custody;
      const build = target.build && target.build !== 'auto' ? target.build : found.build;
      // Exports: only this contract's records (the signer log spans every contract it signs for).
      const exports: Record<string, ExportRecord[]> = {};
      for (const f of files) {
        const mine = f.records.filter((r: any) => r.contractAddress === undefined || String(r.contractAddress).toLowerCase() === address);
        if (mine.length) exports[f.name] = mine;
      }
      const myCutoffs = cutoffs.filter((c) => c.contractAddress === undefined || String(c.contractAddress).toLowerCase() === address);
      let report: AuditReport;
      if (custody === 'shielded') {
        if (this.auditorSk === undefined) throw new Error('this audit viewer has no auditor key (set MN_AUDITOR_SK in its env file); shielded records cannot be read');
        // SR-13: the deployment must be sealed to THIS viewer's key (the constructor's point check is not proven).
        const sealed = await this.sources.shieldedAuditorKey(address), mine = RT.ecMulGenerator(this.auditorSk) as any;
        if (sealed.x !== mine.x || sealed.y !== mine.y) throw new Error(`contract ${address} is sealed to another auditor key (${String(sealed.x).slice(0, 12)}…), not this audit viewer's`);
        report = await auditShielded({ contractAddress: address, log: await this.sources.shieldedLog(address, this.auditorSk), exports, cutoffs: myCutoffs });
      } else {
        report = await auditUnshielded({ contractAddress: address, build, history: await this.sources.unshieldedHistory(address), registry: this.sources.registry(address, build), exports, cutoffs: myCutoffs });
      }
      contracts.push({ address, custody, build, report });
    }
    const join = (f: (r: AuditReport) => string) => contracts.map((c, i) => { const s = f(c.report); return i === 0 ? s : s.split('\n').slice(1).join('\n'); }).join('');
    return {
      network: this.network, generatedAt: new Date().toISOString(), seconds: +((performance.now() - t0) / 1000).toFixed(2), contracts,
      csv: join(auditCsv), agentsCsv: join(agentsCsv), exportNames: files.map((f) => f.name), cutoffs: cutoffs.length,
      names: (Array.isArray(req.names) ? req.names : []).slice(0, 8).map((n) => ({
        role: String(n.role).slice(0, 20), name: String(n.name).slice(0, 64), verified: n.verified === true, key: String(n.key).toLowerCase().replace(/[^0-9a-f]/g, '').slice(0, 64),
      })),
    };
  }
}

/** JSON with bigints (and byte arrays) as strings. */
export const toJson = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x instanceof Uint8Array ? Buffer.from(x).toString('hex') : x));

const LOOPBACK = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;

export function auditViewerServer(viewer: AuditViewer, opts: { maxBodyBytes?: number } = {}) {
  const max = opts.maxBodyBytes ?? 64 * 1024 * 1024;
  const send = (res: http.ServerResponse, status: number, body: string, type = 'application/json') => {
    res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
      ...(type.startsWith('text/html') ? { 'content-security-policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'" } : {}) });
    res.end(body);
  };
  return http.createServer(async (req, res) => {
    try {
      if (!LOOPBACK.test(req.headers.host ?? '')) return send(res, 403, toJson({ error: 'localhost only' }));
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (req.method === 'GET' && url.pathname === '/') return send(res, 200, auditViewerPage(), 'text/html; charset=utf-8');
      if (req.method === 'GET' && url.pathname === '/api/info') {
        return send(res, 200, toJson({ network: viewer.network, hasAuditorKey: viewer.publicKey !== undefined, auditorPublicKey: viewer.publicKey ?? null }));
      }
      if (req.method === 'POST' && url.pathname === '/api/audit') {
        if (!(req.headers['content-type'] ?? '').startsWith('application/json')) return send(res, 415, toJson({ error: 'send application/json' }));
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const c of req) { size += (c as Buffer).length; if (size > max) return send(res, 413, toJson({ error: 'request too large' })); chunks.push(c as Buffer); }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        // The key is never accepted from a client.
        if (body && typeof body === 'object' && Object.keys(body).some((k) => /key|secret|sk/i.test(k))) return send(res, 400, toJson({ error: 'keys are not accepted here: the auditor key is loaded from the audit viewer\'s own environment' }));
        return send(res, 200, toJson(await viewer.audit({ contracts: body.contracts, exports: body.exports, names: body.names })));
      }
      return send(res, 404, toJson({ error: 'not found' }));
    } catch (e) {
      return send(res, 400, toJson({ error: String((e as Error)?.message ?? e) }));
    }
  });
}
