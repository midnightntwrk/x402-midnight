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

/** v0.2 domain tags: the receipt-chain step is tagged like every other Poseidon input (SR-14). */
import { describe, it, expect } from 'vitest';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { nextReceiptHead, RECEIPT_DOMAIN } from '@mn-x402/sdk';

const pad32 = (s: string) => { const b = new Uint8Array(32); b.set(new TextEncoder().encode(s)); return b; };

describe('receipt-chain domain tag', () => {
  it('the tag is transientHash<Bytes<32>>(pad(32, "x402:midnight:batch:receipt"))', () => {
    expect(RECEIPT_DOMAIN).toBe(RT.transientHash(new RT.CompactTypeBytes(32), pad32('x402:midnight:batch:receipt')));
  });
  it('a step is transientHash<Vector<4, Field>>([tag, head, requestHash, charge]), never the untagged three-Field hash', () => {
    const [head, rh, charge] = [7n, 11n, 13n];
    expect(nextReceiptHead(head, rh, charge)).toBe(RT.transientHash(new RT.CompactTypeVector(4, RT.CompactTypeField), [RECEIPT_DOMAIN, head, rh, charge]));
    expect(nextReceiptHead(head, rh, charge)).not.toBe(RT.transientHash(new RT.CompactTypeVector(3, RT.CompactTypeField), [head, rh, charge]));
  });
});
