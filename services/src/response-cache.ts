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
 * Retry answers (spec "Retries"): the first response to a paid request is captured so that a retry of the same voucher
 * for the same request, within maxTimeoutSeconds, is answered with the identical response: no charge, no second
 * computation. Used by the payee's own middleware and by the x402 express adapter (x402-midnight `retryReplay`).
 */
import type { ServerResponse } from 'node:http';

/** A captured response: status, headers and body, plus the request it answered. */
export interface CachedResponse {
  readonly status: number;
  readonly headers: Record<string, string | number | string[]>;
  readonly body: Buffer;
}

/** The request a voucher paid for, as a retry must match it. */
export interface RetryFacts { readonly method: string; readonly path: string; readonly bodyHash: string }
export const sameFacts = (a: RetryFacts, b: RetryFacts) => a.method.toUpperCase() === b.method.toUpperCase() && a.path === b.path && a.bodyHash === b.bodyHash;

/**
 * Captures what `res` writes. `done` gets the response once it has finished, or `undefined` when it was larger than
 * `maxBytes` (streamed or big: not replayable) or the connection closed early.
 */
export function captureResponse(res: ServerResponse, maxBytes: number, done: (r: CachedResponse | undefined) => void) {
  const chunks: Buffer[] = [];
  let size = 0, tooBig = false, finished = false;
  const keep = (c: unknown, enc?: BufferEncoding) => {
    if (c === undefined || c === null || tooBig || typeof c === 'function') return;
    const b = Buffer.isBuffer(c) ? c : typeof c === 'string' ? Buffer.from(c, enc) : Buffer.from(c as Uint8Array);
    size += b.length;
    if (size > maxBytes) { tooBig = true; chunks.length = 0; return; }
    chunks.push(b);
  };
  const write = res.write.bind(res), end = res.end.bind(res);
  res.write = ((c: any, e?: any, cb?: any) => { keep(c, typeof e === "string" ? (e as BufferEncoding) : undefined); return write(c, e, cb); }) as typeof res.write;
  res.end = ((c?: any, e?: any, cb?: any) => { keep(c, typeof e === "string" ? (e as BufferEncoding) : undefined); return end(c, e, cb); }) as typeof res.end;
  res.once('finish', () => {
    finished = true;
    done(tooBig ? undefined : { status: res.statusCode, headers: { ...(res.getHeaders() as Record<string, string | number | string[]>) }, body: Buffer.concat(chunks) });
  });
  res.once('close', () => { if (!finished) done(undefined); });
}

/** Writes a cached response. */
export function replayResponse(res: ServerResponse, r: CachedResponse) {
  res.writeHead(r.status, r.headers as any);
  res.end(r.body);
}
