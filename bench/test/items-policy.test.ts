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

/** Which devnet-items.ts items run on Preprod, and under which rules (items-policy.ts). */
import { describe, it, expect } from 'vitest';
import { itemPolicy, redact, PREPROD_ITEMS, PREPROD_MARGIN } from '../src/items-policy.js';

const sealed = { MN_NETWORK: 'preprod', MN_SEALED_ENV_FILES: 'a.sealed,b.sealed', MN_BLOCKFROST_PROJECT_ID: 'x', MN_SEED: 'x', MN_HARNESS_MASTER: 'x', MN_PRIVATE_STATE_PASSWORD: 'x', MN_DEPLOY_AUTHORITY: 'frozen' };

describe('devnet-items policy', () => {
  it('local devnet: every item, no cap', () => {
    for (const item of ['sr04c', 'widths', 'bundle', 'race', 'revision', 'cma-empty', 'refusals', 'frozen-maintenance', 'sr04c-diag-selftest', 'close-channel']) {
      expect(itemPolicy(item, [], { MN_NETWORK: 'local' })).toMatchObject({ allowed: true, network: 'local' });
    }
    expect(itemPolicy('sr04c', [], {})).toMatchObject({ allowed: true, network: 'local' });
  });

  it('Preprod allows the planned items, each capped at its planned transactions plus the margin', () => {
    expect(itemPolicy('sr04c', ['jubjub'], sealed)).toEqual({ allowed: true, network: 'preprod', txCap: PREPROD_ITEMS.sr04c + PREPROD_MARGIN });
    expect(itemPolicy('refusals', ['/preA'], sealed)).toEqual({ allowed: true, network: 'preprod', txCap: PREPROD_ITEMS.refusals + PREPROD_MARGIN });
    expect(itemPolicy('frozen-maintenance', [], sealed)).toEqual({ allowed: true, network: 'preprod', txCap: PREPROD_ITEMS['frozen-maintenance'] + PREPROD_MARGIN });
    expect(PREPROD_ITEMS).toEqual({ sr04c: 9, refusals: 2, 'frozen-maintenance': 2, 'close-channel': 2 });
    expect(itemPolicy('close-channel', ['/run', 'jubjub', 'ab', '1'], sealed)).toEqual({ allowed: true, network: 'preprod', txCap: 4 });
  });

  it('Preprod refuses the circuit-key replacement (6(b)), the empty-committee experiment and the devnet-only experiments', () => {
    expect(itemPolicy('revision', [], sealed)).toEqual({ allowed: false, reason: expect.stringMatching(/refused on Preprod: .*replaces a live contract's circuit key/) });
    expect(itemPolicy('cma-empty', [], sealed)).toEqual({ allowed: false, reason: expect.stringMatching(/refused on Preprod: the empty-committee experiment is local only/) });
    for (const item of ['widths', 'bundle', 'race']) expect(itemPolicy(item, [], sealed)).toMatchObject({ allowed: false, reason: expect.stringMatching(/devnet-only/) });
    expect(itemPolicy('sr04c-diag-selftest', [], sealed)).toMatchObject({ allowed: false, reason: expect.stringMatching(/self-test of the SR-04c diagnostic/) });
  });

  it('Preprod refuses without the sealed env, without a secret, without frozen deployment, with another contracts source, or another network', () => {
    const { MN_SEALED_ENV_FILES: _, ...unsealed } = sealed;
    expect(itemPolicy('sr04c', [], unsealed)).toMatchObject({ allowed: false, reason: expect.stringMatching(/sealed env files/) });
    const { MN_HARNESS_MASTER: __, ...noMaster } = sealed;
    expect(itemPolicy('sr04c', [], noMaster)).toMatchObject({ allowed: false, reason: expect.stringMatching(/MN_HARNESS_MASTER/) });
    expect(itemPolicy('sr04c', [], { ...sealed, MN_DEPLOY_AUTHORITY: 'one-key' })).toMatchObject({ allowed: false, reason: expect.stringMatching(/deploys frozen/) });
    expect(itemPolicy('sr04c', ['jubjub', '/preA'], sealed)).toMatchObject({ allowed: false, reason: expect.stringMatching(/option A only/) });
    expect(itemPolicy('sr04c', [], { ...sealed, MN_NETWORK: 'mainnet' })).toMatchObject({ allowed: false, reason: expect.stringMatching(/not mainnet/) });
    expect(itemPolicy('nope', [], sealed)).toMatchObject({ allowed: false, reason: 'unknown item nope' });
  });

  it('redacts the Blockfrost project id from any output line', () => {
    expect(redact('disconnected from wss://rpc.example/?project_id=preprodAbC123:: Normal')).toBe('disconnected from wss://rpc.example/?project_id=<redacted>:: Normal');
    expect(redact('a "x?project_id=k1&y=2" b')).toBe('a "x?project_id=<redacted>&y=2" b');
  });
});
