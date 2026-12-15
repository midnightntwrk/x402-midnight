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
 * HTTP endpoints of the policy signer (SPEC "Component rules"):
 *   POST /sign                      SignRequest -> SignResponse | 403 {error, code}; 401 without the agent's
 *                                   bearer token when its policy names one
 *   POST /corrective                CorrectiveRequest -> CorrectiveResponse: the corrective 402's state; the answer
 *                                   adopts forward (state loss) or lists the vouchers to resend (same bearer token as /sign)
 *   POST /revoke                    {agentId}  (kill switch for one agent; needs the admin token when one is set)
 *   POST /block                     {agentId, payee, blocked?}  (per-agent, per-vendor block; admin token)
 *   GET  /channels/:id              {channelId, latestSignedCumulative, receiptHead}  (read-only, drip funder)
 *   GET  /channels/:id/vouchers?after=N  the channel's signed vouchers above cumulative N (the payee fills a gap
 *                                   left by a voucher an agent never delivered; log token when one is set)
 * Binds to 127.0.0.1 by default: the agent, payer SDK and drip funder run beside it.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { PolicyRefusal, type PolicySigner } from './policy-signer.js';

const send = (res: http.ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
};

async function readJson(req: http.IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

const bearer = (req: http.IncomingMessage) => { const a = req.headers.authorization; return a?.startsWith('Bearer ') ? a.slice(7) : undefined; };

export function policySignerServer(signer: PolicySigner, opts: { adminToken?: string; logToken?: string } = {}) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://local');
      if (req.method === 'POST' && url.pathname === '/sign') {
        const body = await readJson(req);
        if (!signer.authorize(String(body?.agentId), bearer(req))) return send(res, 401, { error: 'unauthorized: this agent signs with its own bearer token', code: 'unauthorized' });
        return send(res, 200, await signer.sign(body));
      }
      if (req.method === 'POST' && url.pathname === '/corrective') {
        const body = await readJson(req);
        if (!signer.authorize(String(body?.agentId), bearer(req))) return send(res, 401, { error: 'unauthorized: this agent signs with its own bearer token', code: 'unauthorized' });
        return send(res, 200, await signer.corrective(body));
      }
      if (req.method === 'POST' && (url.pathname === '/revoke' || url.pathname === '/block')) {
        if (opts.adminToken && req.headers.authorization !== `Bearer ${opts.adminToken}`) return send(res, 401, { error: 'unauthorized' });
        const b = await readJson(req);
        if (url.pathname === '/revoke') { await signer.revoke(String(b.agentId)); return send(res, 200, { revoked: b.agentId }); }
        await signer.block(String(b.agentId), String(b.payee), b.blocked !== false);
        return send(res, 200, { agentId: b.agentId, payee: b.payee, blocked: b.blocked !== false });
      }
      const v = /^\/channels\/(\d+)\/vouchers$/.exec(url.pathname);
      if (req.method === 'GET' && v) {
        if (opts.logToken && req.headers.authorization !== `Bearer ${opts.logToken}`) return send(res, 401, { error: 'unauthorized' });
        return send(res, 200, { vouchers: signer.channelLog(BigInt(v[1]), BigInt(url.searchParams.get('after') ?? '0')) });
      }
      const m = /^\/channels\/(\d+)$/.exec(url.pathname);
      if (req.method === 'GET' && m) return send(res, 200, signer.latestSigned(BigInt(m[1])));
      return send(res, 404, { error: 'not found' });
    } catch (e) {
      if (e instanceof PolicyRefusal) return send(res, 403, { error: e.message, code: e.code });
      return send(res, 400, { error: String((e as any)?.message ?? e) });
    }
  });
}

/** Listens on 127.0.0.1 (port 0 = ephemeral) and resolves with the base URL. */
export function listen(server: http.Server, port = 0, host = '127.0.0.1'): Promise<string> {
  return new Promise((resolve) => server.listen(port, host, () => resolve(`http://${host}:${(server.address() as AddressInfo).port}`)));
}
