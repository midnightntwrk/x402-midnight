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
 * The audit viewer's localhost page (FR-21). Self-contained: no external scripts or styles.
 * It holds no key: it only shows whether the audit viewer process has one (and its public
 * part). Inputs: contract addresses, optional build override, optional export files read in
 * the browser and posted as text. Output: per contract and channel, the timeline, the
 * reconciliation and the discrepancy list; downloadable as JSON and CSV.
 */
export const auditViewerPage = () => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Channel Audit Viewer</title>
<style>
:root{--bg:#f7f7f5;--fg:#1b1d1f;--muted:#6b7075;--line:#e2e3e0;--card:#fff;--accent:#3b4cca;--accent-fg:#fff;--ok:#1d7a46;--bad:#b3261e;--tag:#eef0fb;--input:#fff}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#121416;--fg:#e8eaed;--muted:#9aa0a6;--line:#2c3035;--card:#1a1d20;--accent:#8b9cff;--accent-fg:#0b0d1a;--ok:#5cc28a;--bad:#ff8a80;--tag:#262b45;--input:#15181b}}
:root[data-theme="dark"]{--bg:#121416;--fg:#e8eaed;--muted:#9aa0a6;--line:#2c3035;--card:#1a1d20;--accent:#8b9cff;--accent-fg:#0b0d1a;--ok:#5cc28a;--bad:#ff8a80;--tag:#262b45;--input:#15181b}
a{color:var(--accent)}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}h1{font-size:21px;margin:0 0 2px}h2{font-size:16px;margin:0 0 6px}h3{font-size:12px;margin:14px 0 6px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.sub{color:var(--muted);margin:0 0 18px}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:14px 0;overflow-x:auto}
label{display:block;font-weight:600;margin:10px 0 4px}textarea,select,input[type=file]{width:100%;font:13px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--input);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px}
textarea{min-height:76px}.row{display:flex;gap:12px;flex-wrap:wrap}.row>div{flex:1 1 220px}
button{font:inherit;font-weight:600;border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);border-radius:8px;padding:8px 14px;cursor:pointer}button.ghost{background:transparent;color:var(--accent)}button:disabled{opacity:.5;cursor:default}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}th{font-weight:600;color:var(--muted);font-size:12px}
.r{text-align:right;font-variant-numeric:tabular-nums}code{font-size:12px}.muted{color:var(--muted)}.small{font-size:12px}
.tag{display:inline-block;background:var(--tag);color:var(--accent);border-radius:4px;padding:0 6px;font-size:12px;font-weight:600}.ok{color:var(--ok);font-weight:700}.bad{color:var(--bad);font-weight:700}
.keybox{border-left:3px solid var(--accent);padding:6px 10px;background:var(--tag);border-radius:4px}.err{color:var(--bad);white-space:pre-wrap}
</style></head><body><main>
<h1>Channel audit viewer</h1>
<p class="sub">Read-only. Rebuilds every channel of the given contracts from the indexer, reconciles it with the ledger and checks exported payments against on-chain receipt anchors.</p>
<div class="card"><div id="keyinfo" class="keybox small">Loading…</div></div>
<div class="card">
  <label for="addrs">Contract addresses (one per line)</label>
  <textarea id="addrs" placeholder="64 hex characters per line" spellcheck="false"></textarea>
  <div class="row">
    <div><label for="build">Verifier build (unshielded contracts)</label><select id="build"><option value="auto">detect</option><option value="jubjub">Jubjub</option><option value="p256">P-256</option></select></div>
    <div><label for="files">Export files (optional: policy-signer and payee .jsonl; a period cut-off log bounds period reports)</label><input id="files" type="file" multiple accept=".jsonl,.json,application/json,text/plain"></div>
  </div>
  <p><button id="run">Run audit</button> <span id="status" class="muted small"></span></p>
  <div id="error" class="err"></div>
</div>
<div id="downloads" hidden><button class="ghost" id="dljson">Download JSON</button> <button class="ghost" id="dlcsv">Download CSV</button> <button class="ghost" id="dlagents">Download per-agent CSV</button></div>
<div id="results"></div>
<script>
const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...kids) => { const e = document.createElement(tag); for (const [k, v] of Object.entries(attrs)) { if (k === 'class') e.className = v; else e.setAttribute(k, v); } for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k ?? ''))); return e; };
const num = (s) => /^\\d+$/.test(String(s)) ? BigInt(s).toLocaleString('en-US') : String(s ?? '');
const short = (s, n = 8) => { s = String(s ?? ''); return s.length > 2 * n + 1 ? s.slice(0, n) + '…' + s.slice(-6) : s; };
let last = null;

fetch('/api/info').then((r) => r.json()).then((i) => {
  const k = $('keyinfo');
  k.textContent = '';
  k.append(el('b', {}, 'Network: '), i.network, el('br'));
  if (i.hasAuditorKey) k.append('Auditor key loaded by the audit viewer process from its own env file (it never reaches this page). Public key x: ', el('code', {}, short(i.auditorPublicKey.x, 10)));
  else k.append('No auditor key in this audit viewer\\'s environment: unshielded contracts only.');
});

function table(head, rows) {
  const t = el('table');
  t.append(el('thead', {}, el('tr', {}, ...head.map((h) => el('th', h.startsWith('#') ? { class: 'r' } : {}, h.replace(/^#/, ''))))));
  const b = el('tbody');
  for (const r of rows) b.append(el('tr', {}, ...r.map((c, i) => el('td', head[i].startsWith('#') ? { class: 'r' } : {}, c))));
  t.append(b);
  return t;
}

function render(res) {
  const out = $('results'); out.textContent = '';
  // Names are display context only: each sits beside the key that stays the source of truth.
  if (res.names && res.names.length) {
    const card = el('div', { class: 'card' });
    card.append(el('h2', {}, 'Parties'), el('p', { class: 'small' }, 'Names from the .night registry, shown only when the forward and reverse lookups agree; the keys are what the audit checks.'));
    card.append(table(['role', 'name', 'key'], res.names.map((n) => [n.role, n.verified ? el('span', { class: 'ok' }, n.name + ' ✓') : el('span', { class: 'small' }, 'not verified'), el('code', {}, short(n.key, 8))])));
    out.append(card);
  }
  for (const c of res.contracts) {
    const rep = c.report;
    const card = el('div', { class: 'card' });
    card.append(el('h2', {}, short(c.address, 12), ' ', el('span', { class: 'tag' }, c.custody), ' ', el('span', { class: 'tag' }, c.build)));
    const d = rep.discrepancies.length;
    card.append(el('p', { class: 'small' }, rep.channels.length + ' channel(s) · ', d === 0 ? el('span', { class: 'ok' }, '✓ zero discrepancies') : el('span', { class: 'bad' }, '✗ ' + d + ' discrepancies')));
    for (const ch of rep.channels) {
      card.append(el('h3', {}, 'Channel ' + short(ch.channelId, 10)));
      card.append(table(['action', '#amount', '#deposited', '#claimed', 'receiptHead', 'status', 'event'], ch.timeline.map((t) => [el('span', { class: 'tag' }, t.action), num(t.amount), num(t.deposited), num(t.claimed), el('code', {}, short(t.receiptHead, 6)), t.status, t.eventId])));
      const f = ch.final;
      card.append(el('p', { class: 'small' }, 'Final: deposited ' + num(f.deposited) + ', claimed ' + num(f.claimed) + (f.refunded !== undefined ? ', refunded ' + num(f.refunded) : '') + ', status ' + f.status + ' · ' + ch.anchors.length + ' receiptHead anchor(s)'));
      for (const [name, x] of Object.entries(ch.exports)) card.append(el('p', { class: 'small' }, (x.verifiedUpToAnchor === x.records ? '✓ ' : '• ') + name + ' export: ' + x.verifiedUpToAnchor + '/' + x.records + ' payments verified against on-chain anchors' + (x.unanchored ? ' (' + x.unanchored + ' after the last anchor)' : '') + (x.attributed ? ' · ' + x.attributed + ' agent-attributed (requestHash v2 recomputed)' : '') + (x.paidNotServed ? ' · ' + x.paidNotServed + ' paid, not served (resent by the client)' : '')));
      if (ch.agents && ch.agents.length) {
        card.append(el('h3', {}, 'Spend per agent' + (ch.payee ? ' at vendor ' + short(ch.payee, 8) : '') + ' (anchored payments)'));
        card.append(table(['agent', '#payments', '#amount', '#paid, not served', '#paid, not served amount', '#unserved (all)'], ch.agents.map((a) => [el('code', {}, a.agentId), a.payments, num(a.amount), a.paidNotServed ?? 0, num(a.paidNotServedAmount ?? 0), a.unserved])));
      }
      for (const p of ch.periods || []) {
        card.append(el('h3', {}, 'Period ending ' + p.boundary + ' · cumulative ' + num(p.fromCumulative) + ' → ' + num(p.toCumulative) + ' ', p.anchored ? el('span', { class: 'ok' }, '✓ anchored') : el('span', { class: 'bad' }, '✗ not anchored')));
        card.append(table(['agent', '#payments', '#amount', '#paid, not served', '#unserved (all)'], p.agents.map((a) => [el('code', {}, a.agentId), a.payments, num(a.amount), a.paidNotServed ?? 0, a.unserved])));
      }
    }
    if (d) { card.append(el('h3', {}, 'Discrepancies')); card.append(table(['channel', 'check', 'detail'], rep.discrepancies.map((x) => [short(x.channelId, 8), x.check, x.detail]))); }
    out.append(card);
  }
  out.append(el('p', { class: 'muted small' }, 'Generated ' + res.generatedAt + ' in ' + res.seconds + ' s' + (res.exportNames.length ? ' · exports: ' + res.exportNames.join(', ') : '')));
}

function download(name, type, text) { const a = el('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name }); document.body.append(a); a.click(); a.remove(); }
$('dljson').onclick = () => last && download('audit-report.json', 'application/json', JSON.stringify(last, null, 2));
$('dlcsv').onclick = () => last && download('audit-report.csv', 'text/csv', last.csv);
$('dlagents').onclick = () => last && download('audit-agents.csv', 'text/csv', last.agentsCsv);

$('run').onclick = async () => {
  $('error').textContent = ''; $('status').textContent = 'Reading the indexer…'; $('run').disabled = true;
  try {
    const contracts = $('addrs').value.split(/\\s+/).map((s) => s.trim()).filter(Boolean).map((address) => ({ address, build: $('build').value }));
    const exports = await Promise.all([...$('files').files].map(async (f) => ({ name: f.name, text: await f.text() })));
    const r = await fetch('/api/audit', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ contracts, exports }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    last = j; render(j); $('downloads').hidden = false; $('status').textContent = '';
  } catch (e) { $('error').textContent = String(e.message || e); $('status').textContent = ''; }
  finally { $('run').disabled = false; }
};
const q = new URLSearchParams(location.search).get('contracts'); if (q) $('addrs').value = q.split(',').join('\\n');
</script></main></body></html>`;
