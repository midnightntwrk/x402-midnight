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

/** Startup revision checks of the payee server scheme and the facilitator scheme (ContractRevisionError fails fast). */
import { describe, it, expect } from 'vitest';
import { ContractRevisionError, expectedVerifierKeys } from '@mn-x402/contracts/verifier-keys';
import { MidnightBatchFacilitatorScheme, MidnightBatchServerScheme } from '../src/index.js';
import { makeWorld } from '../../../services/test/world.js';

describe('startup revision checks (x402 schemes)', () => {
  it('the payee server scheme and the facilitator scheme pass on this build\'s contract and fail fast on another revision', async () => {
    const w = await makeWorld('jubjub');
    const server = new MidnightBatchServerScheme([w.gate]);
    const fac = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: w.facilitator });
    await expect(server.verifyRevisions()).resolves.toBeUndefined();
    await expect(fac.verifyRevisions()).resolves.toBeUndefined();
    w.chain.deployed = { verifierKeys: { ...expectedVerifierKeys('channel-jubjub'), claim: '00'.repeat(32) } };
    await expect(server.verifyRevisions()).rejects.toBeInstanceOf(ContractRevisionError);
    await expect(fac.verifyRevisions()).rejects.toThrow(/claim: deployed 0000000000000000…/);
  });

  it('a per-channel facilitator target needs a revision source; given one in opts.revisions, it is checked', async () => {
    const w = await makeWorld('jubjub');
    const byChannel = () => w.facilitator;
    await expect(new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: byChannel }).verifyRevisions()).rejects.toThrow(/no revision source for contract/);
    const fac = new MidnightBatchFacilitatorScheme({ [w.chain.contractAddress]: byChannel }, [], {}, { revisions: { [w.chain.contractAddress]: w.chain.revision } });
    await expect(fac.verifyRevisions()).resolves.toBeUndefined();
    w.chain.deployed = { authority: { committee: 0, threshold: 0, counter: 0n } };
    await expect(fac.verifyRevisions()).rejects.toThrow(/threshold 0/);
  });
});
