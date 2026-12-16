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
 * Revision check: at service startup and at channel registration, the payee compares the deployed contract's verifier
 * keys with this build's (contracts/verifier-keys.json) and refuses a channel on a contract of another revision.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { ContractRevisionError, expectedVerifierKeys, manifestContractOf, verifierKeyMismatches, verifierManifest } from '@mn-x402/contracts/verifier-keys';
import { makeWorld, type World } from './world.js';

/** closeByPayee and finalizeExit before option A (docs/verifier-keys-v0.4.0.md, "Option A"): a deployment of that revision. */
const BEFORE_OPTION_A = {
  jubjub: { closeByPayee: 'd002b6c3da9abfd4adab838bd14e7862b6f2fe374cfd196cf7af6bd0380b12ff', finalizeExit: 'e348bab915927898cfd0239d2423b1a703ad5cd0b1d125c03a79f8e4e8c6e543' },
  p256: { closeByPayee: '83f76dddd5bf14428ec686ed0b7bf6f2b61bb4a63b12f6e041b70feaaef195e4', finalizeExit: '4ad43947f2af924cb3e0195a19938de227a00ed8377ba483edc8537ff5013e4a' },
} as const;

describe('the manifest', () => {
  it('names the option A keys of both unshielded builds', () => {
    expect(verifierManifest().toolchain).toBe('0.37.0');
    expect(expectedVerifierKeys('channel-jubjub')).toMatchObject({
      closeByPayee: '64d3f55787dcd08f42ab0c8669cfc7512318e54c3c33be091d422e8efd655e53', finalizeExit: expect.stringMatching(/^7f36613e/),
    });
    expect(expectedVerifierKeys('channel-p256')).toMatchObject({
      closeByPayee: expect.stringMatching(/^26f84909/), finalizeExit: '19103a8badc520cc79295b26d4789261f56820ebce743b35cf68d29c5ae40a3a',
    });
    for (const c of ['channel-jubjub', 'channel-p256', 'channel-shielded-jubjub'] as const) {
      expect(Object.keys(expectedVerifierKeys(c)).sort()).toEqual(['claim', 'closeByPayee', 'finalizeExit', 'open', 'startExit', 'topUp']);
    }
  });
  it('lists each differing, missing and unexpected circuit', () => {
    const e = { a: '11', b: '22', c: '33' };
    expect(verifierKeyMismatches(e, { a: '11', b: '99', d: '44' })).toEqual([
      'b: deployed 99…, expected 22…', 'c: not deployed', 'd: deployed but not in this build',
    ]);
    expect(verifierKeyMismatches(e, { ...e })).toEqual([]);
  });
});

describe.each(['jubjub', 'p256'] as const)('revision check (%s)', (build) => {
  let w: World;
  beforeEach(async () => { w = await makeWorld(build); });

  it('a contract with this build\'s keys passes at startup and at registration', async () => {
    await expect(w.gate.verifyRevision()).resolves.toBeUndefined();
    const id2 = await w.open(2n, 100n);
    await expect(w.gate.register(id2)).resolves.toBeUndefined();
  });

  it('a mismatched key (a deployment from before option A) is refused at startup and at registration, with a clear error', async () => {
    w.chain.deployedVerifierKeys = { ...expectedVerifierKeys(manifestContractOf(build)), ...BEFORE_OPTION_A[build] };
    const startup = await w.gate.verifyRevision().catch((e) => e);
    expect(startup).toBeInstanceOf(ContractRevisionError);
    expect(startup.message).toMatch(new RegExp(`contract ${w.chain.contractAddress} does not run this build's circuits \\(channel-${build}`));
    expect(startup.message).toMatch(/closeByPayee: deployed .*, expected .*finalizeExit: deployed .*Refusing to serve its channels/);
    expect(startup.mismatches).toHaveLength(2);
    const id2 = await w.open(2n, 100n);
    await expect(w.gate.register(id2)).rejects.toBeInstanceOf(ContractRevisionError);
    expect(w.gate.servedChannels()).not.toContain(id2);
  });

  it('a contract missing a circuit is refused', async () => {
    const { finalizeExit: _, ...rest } = expectedVerifierKeys(manifestContractOf(build));
    w.chain.deployedVerifierKeys = rest;
    await expect(w.gate.verifyRevision()).rejects.toThrow(/finalizeExit: not deployed/);
  });

  it('keys replaced after a registration are caught at the next one (the check is not cached)', async () => {
    await w.gate.verifyRevision();
    w.chain.deployedVerifierKeys = { ...expectedVerifierKeys(manifestContractOf(build)), finalizeExit: 'ff'.repeat(32) };
    await expect(w.gate.register(await w.open(3n, 100n))).rejects.toThrow(/finalizeExit: deployed ffffffffffffffff…/);
  });
});
