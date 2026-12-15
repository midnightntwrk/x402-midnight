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
 * Static, self-contained HTML for one demo run (demo/out/<run>/index.html): the
 * per-1,000-payments comparison of both custody modes, then for each mode the public
 * observer's pane (indexer data, no key) beside the auditor's pane (audit viewer).
 */
const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const short = (v: unknown, n = 10) => { const s = String(v ?? ''); return s.length > 2 * n + 1 ? `${s.slice(0, n)}…${s.slice(-6)}` : s; };
const num = (v: unknown) => { const s = String(v ?? ''); return /^\d+$/.test(s) ? BigInt(s).toLocaleString('en-US') : s; };

function channelEvent(e: any): string {
  const { kind: _k, type, channelId, ...rest } = e;
  const fields = Object.entries(rest).map(([k, v]) => `${esc(k)}=<b>${esc(/^\d+$/.test(String(v)) && String(v).length > 20 ? short(v) : num(v))}</b>`).join(' ');
  return `<span class="tag">${esc(type ?? 'event')}</span> ch ${esc(short(channelId, 6))} ${fields}`;
}

function tokenEvent(e: any): string {
  const { kind, contractAddress: _c, transactionId: _t, ...rest } = e;
  const fields = Object.entries(rest).filter(([, v]) => v !== null && v !== undefined)
    .map(([k, v]) => `${esc(k)}=<b>${esc(k === 'amount' ? num(v) : short(v, 8))}</b>`).join(' ');
  return `<span class="tag muted">${esc(String(kind).replace(/Event$/, ''))}</span> ${fields}`;
}

function observerPane(v: any): string {
  const rows = v.transactions.map((t: any) => `<tr>
      <td>${esc(t.height)}</td><td><code>${esc(t.entryPoints.join(', ') || '—')}</code></td><td class="r">${esc(t.feeDust.toFixed(3))}</td>
      <td>${t.events.map((e: any) => `<div>${e.kind === 'channel' ? channelEvent(e) : tokenEvent(e)}</div>`).join('')}
        ${t.unshieldedOutputs.length ? `<div class="muted small">unshielded outputs: ${t.unshieldedOutputs.map((o: any) => `${esc(short(o.owner, 6))} ← <b>${esc(num(o.value))}</b>`).join('; ')}</div>` : ''}</td>
    </tr>`).join('');
  return `<table><thead><tr><th>block</th><th>entry point</th><th class="r">fee (DUST)</th><th>what the indexer shows</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function auditorPane(rows: any[], rep: any): string {
  const body = rows.map((r) => `<tr><td><span class="tag">${esc(r.action)}</span></td><td class="r"><b>${esc(num(r.amount))}</b></td>
    <td class="r">${esc(num(r.deposited))}</td><td class="r">${esc(num(r.claimed))}</td><td><code>${esc(short(r.receiptHead, 6))}</code></td><td>${esc(r.status)}</td></tr>`).join('');
  const ch = rep.channels[0];
  const ex = ch ? Object.entries(ch.exports).map(([k, x]: any) => `${esc(k)} export: ${x.verifiedUpToAnchor}/${x.records} payments verified against on-chain anchors`).join('<br>') : '';
  return `<table><thead><tr><th>action</th><th class="r">amount</th><th class="r">deposited</th><th class="r">claimed</th><th>receiptHead</th><th>status</th></tr></thead><tbody>${body}</tbody></table>
    <p class="small">${rep.discrepancies.length === 0 ? '<span class="ok">✓</span> reconciled with the ledger, zero discrepancies' : `<span class="bad">✗</span> ${rep.discrepancies.length} discrepancies`}<br>${ex}</p>`;
}

export function renderReport(r: any): string {
  const c = r.comparison;
  const modes = ['unshielded', 'shielded'] as const;
  const row = (label: string, f: (m: any) => string) => `<tr><th>${label}</th>${modes.map((m) => `<td class="r">${f(c[m])}</td>`).join('')}</tr>`;
  const passed = r.checks.filter((x: any) => x.ok).length;
  const intro: Record<string, string> = {
    unshielded: 'Settlement is public: the observer reads every amount, the payee address and the refund straight from events and outputs.',
    shielded: 'Amounts and parties are hidden: the observer sees that a channel transaction happened, when, against which contract, the channel id and a sequence number. The auditor, with only its own key, sees everything.',
  };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>x402 Midnight Demo</title>
<style>
:root{--bg:#fbfbfa;--fg:#1b1d1f;--muted:#6b7075;--line:#e3e4e2;--card:#ffffff;--accent:#3b4cca;--ok:#1d7a46;--bad:#b3261e;--tag:#eef0fb}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#121416;--fg:#e8eaed;--muted:#9aa0a6;--line:#2c3035;--card:#1a1d20;--accent:#8b9cff;--ok:#5cc28a;--bad:#ff8a80;--tag:#262b45}}
:root[data-theme="dark"]{--bg:#121416;--fg:#e8eaed;--muted:#9aa0a6;--line:#2c3035;--card:#1a1d20;--accent:#8b9cff;--ok:#5cc28a;--bad:#ff8a80;--tag:#262b45}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1280px;margin:0 auto;padding:24px 16px 64px}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 8px}h3{font-size:14px;margin:0 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.sub{color:var(--muted)}.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:900px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600}
.r{text-align:right;font-variant-numeric:tabular-nums}code{font-size:12px}.small{font-size:12px}.muted{color:var(--muted)}
.tag{display:inline-block;background:var(--tag);color:var(--accent);border-radius:4px;padding:0 5px;font-size:12px;font-weight:600}.tag.muted{color:var(--muted)}
.ok{color:var(--ok);font-weight:700}.bad{color:var(--bad);font-weight:700}ul.checks{list-style:none;padding:0;margin:0}ul.checks li{padding:2px 0}
</style></head><body><main>
<h1>Agent pays an API over x402, on Midnight</h1>
<p class="sub">Network <b>${esc(r.network)}</b> · scheme <code>batch-settlement</code> on <code>${esc(r.x402.network)}</code> · ${esc(r.x402.sdk)} · run ${esc(r.run)} · checks ${passed}/${r.checks.length}</p>

<h2>Per ${esc(c.unshielded.payments.toLocaleString?.() ?? c.unshielded.payments)} payments, each mode</h2>
<div class="card"><table><thead><tr><th></th><th class="r">unshielded</th><th class="r">shielded</th></tr></thead><tbody>
${row('on-chain transactions', (m) => `<b>${m.onChainTxs}</b>`)}
${row('DUST spent, total', (m) => `<b>${m.dust.toFixed(3)}</b>`)}
${row('… by the treasury (open, refund)', (m) => (m.dustByParty.treasury ?? 0).toFixed(3))}
${row('… by the shared facilitator (claims)', (m) => (m.dustByParty.facilitator ?? 0).toFixed(3))}
${row('… by the payee (close)', (m) => (m.dustByParty.payee ?? 0).toFixed(3))}
${row(`same payments as ${esc(c.unshielded.payments)} direct transfers: txs / DUST`, (m) => `${m.payments} / ${m.directTransfer.dustFor1000.toFixed(1)} <span class="muted">(${m.directTransfer.feeDust.toFixed(3)} each)</span>`)}
${row('channel DUST vs direct transfers', (m) => `${((m.dust / m.directTransfer.dustFor1000) * 100).toFixed(2)}%`)}
${row('paid-call round trip p50 / p95 (ms)', (m) => `${m.rttP50} / ${m.rttP95}`)}
${row('paid calls per second (one agent, serial)', (m) => String(m.callsPerS))}
${row('transactions', (m) => m.txs.map((t: any) => `${esc(t.label)} <span class="muted">${t.feeDust.toFixed(3)}</span>`).join('<br>'))}
</tbody></table></div>

${modes.map((m) => `<h2>${m === 'unshielded' ? 'Unshielded custody' : 'Shielded custody'}</h2><p class="sub">${intro[m]}</p>
<div class="grid"><div class="card"><h3>Public observer · stock indexer, no key</h3>${observerPane(r.observer[m])}</div>
<div class="card"><h3>Auditor · ${m === 'shielded' ? 'auditor secret key only' : 'public events, no key'}</h3>${auditorPane(r.auditor[m], r.auditor.reports[m])}</div></div>`).join('')}

<h2>Checks</h2><div class="card"><ul class="checks">${r.checks.map((x: any) => `<li>${x.ok ? '<span class="ok">✓</span>' : '<span class="bad">✗</span>'} ${esc(x.what)}</li>`).join('')}</ul>
<p class="small muted">Leak scan: ${r.leakScan.needles} needles; shielded hits ${r.leakScan.shieldedHits}, unshielded (positive control) hits ${r.leakScan.unshieldedHits}. Audit reconstruction of both channels: ${r.auditor.reconstructionS} s.</p></div>
</main></body></html>`;
}
