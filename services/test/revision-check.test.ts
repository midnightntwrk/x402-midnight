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
 * Revision check: every component that serves, settles or funds channels compares the deployed contract's verifier
 * keys with this build's (contracts/verifier-keys.json) and refuses a contract of another revision, or one whose
 * maintenance authority anyone can use (threshold 0). The payee gate at startup and at every registration, the
 * facilitator and the channel manager at startup, the funder before every open and top-up; unshielded and shielded.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  ContractRevisionError, authorityProblems, authorityStatus, checkRevision, expectedVerifierKeys, manifestContractOf, setRevisionWarningSink, verifierKeyMismatches, verifierManifest,
} from '@mn-x402/contracts/verifier-keys';
import type { SimShieldedChain } from '@mn-x402/chain';
import { ChannelManager, Facilitator, ProvingQueue, UnshieldedSettlement } from '../src/index.js';
import { makeWorld, WINDOW, type World } from './world.js';
import { sharedWorld, type SharedWorld } from './shared-world.js';

/** closeByPayee and finalizeExit before option A (docs/verifier-keys-v0.4.0.md, "Option A"): a deployment of that revision. */
const BEFORE_OPTION_A = {
  jubjub: { closeByPayee: 'd002b6c3da9abfd4adab838bd14e7862b6f2fe374cfd196cf7af6bd0380b12ff', finalizeExit: 'e348bab915927898cfd0239d2423b1a703ad5cd0b1d125c03a79f8e4e8c6e543' },
  p256: { closeByPayee: '83f76dddd5bf14428ec686ed0b7bf6f2b61bb4a63b12f6e041b70feaaef195e4', finalizeExit: '4ad43947f2af924cb3e0195a19938de227a00ed8377ba483edc8537ff5013e4a' },
} as const;
/** The shielded open's key under toolchain 0.36.1 (docs/verifier-keys-v0.4.0.md, "Toolchain 0.37.0"). */
const SHIELDED_OPEN_0_36_1 = 'bfccd5da54a455f442b142c2b4fd881166b8c91e5448234f96361834e8f1a107';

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
  it('reports the authority as frozen, one-key or other', () => {
    expect(authorityStatus({ committee: 0, threshold: 1, counter: 0n })).toBe('frozen');
    expect(authorityStatus({ committee: 2, threshold: 3, counter: 1n })).toBe('frozen'); // the threshold can never be reached
    expect(authorityStatus({ committee: 1, threshold: 1, counter: 0n })).toBe('one-key');
    expect(authorityStatus({ committee: 3, threshold: 2, counter: 0n })).toBe('other');
    expect(authorityStatus({ committee: 0, threshold: 0, counter: 0n })).toBe('other'); // and refused below
    expect(authorityProblems({ committee: 1, threshold: 1, counter: 0n }, true)).toEqual([expect.stringMatching(/is one-key .*requires a frozen deployment/)]);
    expect(authorityProblems({ committee: 3, threshold: 2, counter: 0n }, true)).toEqual([expect.stringMatching(/is other .*requires a frozen deployment/)]);
    expect(authorityProblems({ committee: 0, threshold: 1, counter: 0n }, true)).toEqual([]);
  });
  it('refuses only a maintenance authority open to anyone (threshold 0); one key at threshold 1 is the deployer trust assumption', () => {
    expect(authorityProblems({ committee: 0, threshold: 0, counter: 0n })).toEqual([expect.stringMatching(/threshold 0 .*anyone can replace its verifier keys/)]);
    expect(authorityProblems({ committee: 3, threshold: 0, counter: 2n })).toHaveLength(1);
    expect(authorityProblems({ committee: 1, threshold: 1, counter: 0n })).toEqual([]);
    expect(authorityProblems({ committee: 0, threshold: 1, counter: 0n })).toEqual([]); // nobody can sign: immutable
  });
});

describe.each(['jubjub', 'p256'] as const)('revision check, unshielded (%s)', (build) => {
  let w: World;
  beforeEach(async () => { w = await makeWorld(build); });
  const mismatch = () => { w.chain.deployed = { verifierKeys: { ...expectedVerifierKeys(manifestContractOf(build)), ...BEFORE_OPTION_A[build] } }; };

  it('a contract with this build\'s keys passes at startup and at registration', async () => {
    await expect(w.gate.verifyRevision()).resolves.toMatchObject({ status: 'one-key' });
    const id2 = await w.open(2n, 100n);
    await expect(w.gate.register(id2)).resolves.toBeUndefined();
  });

  it('the check reports the authority: one-key passes with one warning per contract, frozen passes without one', async () => {
    const warnings: Array<Record<string, unknown>> = [];
    setRevisionWarningSink((e) => warnings.push(e));
    try {
      await expect(w.gate.verifyRevision()).resolves.toMatchObject({ status: 'one-key', authority: { committee: 1, threshold: 1 } });
      await w.gate.verifyRevision();
      expect(warnings).toEqual([expect.objectContaining({ level: 'warning', event: 'contract-maintenance-authority', address: w.chain.contractAddress, status: 'one-key' })]);
      w.chain.deployed = { authority: { committee: 0, threshold: 1, counter: 0n } };
      await expect(w.facilitator.verifyRevision()).resolves.toMatchObject({ status: 'frozen' });
      w.chain.deployed = { authority: { committee: 3, threshold: 2, counter: 0n } };
      // The gate's check reads the chain each time; the facilitator keeps its passed frozen check (a frozen contract
      // cannot change, so this change is the simulator's, not one a real deployment could make).
      await expect(w.gate.verifyRevision()).resolves.toMatchObject({ status: 'other' });
      await expect(w.facilitator.verifyRevision()).resolves.toMatchObject({ status: 'frozen' });
    } finally { setRevisionWarningSink(() => undefined); }
  });

  it('require frozen (the setting, or MN_REQUIRE_FROZEN=1) refuses a one-key contract and accepts a frozen one', async () => {
    const strict = { ...w.chain.revision, requireFrozen: true };
    await expect(checkRevision(strict)).rejects.toThrow(/maintenance authority is one-key \(committee 1, threshold 1\): this service requires a frozen deployment/);
    await expect(checkRevision({ ...w.chain.revision, requireFrozen: false })).resolves.toMatchObject({ status: 'one-key' });
    const prev = process.env.MN_REQUIRE_FROZEN;
    process.env.MN_REQUIRE_FROZEN = '1';
    try {
      await expect(w.gate.verifyRevision()).rejects.toBeInstanceOf(ContractRevisionError); // the default follows the environment
      w.chain.deployed = { authority: { committee: 0, threshold: 1, counter: 0n } };
      await expect(w.gate.verifyRevision()).resolves.toMatchObject({ status: 'frozen' });
      await expect(checkRevision(strict)).resolves.toMatchObject({ status: 'frozen' });
    } finally { if (prev === undefined) delete process.env.MN_REQUIRE_FROZEN; else process.env.MN_REQUIRE_FROZEN = prev; }
  });

  it('a mismatched key (a deployment from before option A) is refused at startup and at registration, with a clear error', async () => {
    mismatch();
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
    w.chain.deployed = { verifierKeys: rest };
    await expect(w.gate.verifyRevision()).rejects.toThrow(/finalizeExit: not deployed/);
  });

  it('a maintenance authority at threshold 0 (anyone can replace the keys) is refused even with the right keys', async () => {
    w.chain.deployed = { authority: { committee: 0, threshold: 0, counter: 0n } };
    await expect(w.gate.verifyRevision()).rejects.toThrow(/threshold 0 .*anyone can replace its verifier keys/);
  });

  it('keys replaced after a registration are caught at the next one (the check is not cached)', async () => {
    await w.gate.verifyRevision();
    w.chain.deployed = { verifierKeys: { ...expectedVerifierKeys(manifestContractOf(build)), finalizeExit: 'ff'.repeat(32) } };
    await expect(w.gate.register(await w.open(3n, 100n))).rejects.toThrow(/finalizeExit: deployed ffffffffffffffff…/);
  });

  it('startup: the facilitator and the channel manager fail fast with ContractRevisionError; the manager does not start', async () => {
    await expect(w.facilitator.verifyRevision()).resolves.toMatchObject({ status: 'one-key' });
    mismatch();
    await expect(w.facilitator.verifyRevision()).rejects.toBeInstanceOf(ContractRevisionError);
    const m = new ChannelManager({ chain: w.state, gate: w.gate, facilitator: w.facilitator, settleThreshold: 1n, settleIntervalMs: 0, idleCloseMs: 0, disputeWindow: () => WINDOW });
    let started = false;
    m.start = () => { started = true; };
    await expect(m.verifyAndStart(0)).rejects.toBeInstanceOf(ContractRevisionError);
    expect(started).toBe(false);
    // A facilitator with no revision source cannot be checked: it fails too, never passes silently.
    const blind = new Facilitator(w.state, new UnshieldedSettlement(w.anyone, w.payee), new ProvingQueue(1));
    await expect(blind.verifyRevision()).rejects.toThrow(/no revision source/);
  });

  it('a contract that cannot be found fails the check', async () => {
    const gone = { ...w.chain.revision, deployment: async () => undefined };
    const f = new Facilitator(w.state, new UnshieldedSettlement(w.anyone, w.payee), new ProvingQueue(1), undefined, undefined, gone);
    await expect(f.verifyRevision()).rejects.toThrow(/contract not found/);
  });
});

describe.each(['unshielded', 'shielded'] as const)('revision check, funder and shielded gates (%s)', (custody) => {
  let w: SharedWorld;
  beforeEach(async () => { w = await sharedWorld({ custody, vendors: 1, agents: 1 }); });
  afterEach(async () => { await w.close(); });
  const breakKeys = () => {
    const c = custody === 'shielded' ? 'channel-shielded-jubjub' as const : manifestContractOf(w.build);
    (w.chain as { deployed?: unknown }).deployed = { verifierKeys: { ...expectedVerifierKeys(c), open: custody === 'shielded' ? SHIELDED_OPEN_0_36_1 : 'ee'.repeat(32) } };
  };

  it('the gate checks the deployed contract, shielded included, read the same way as unshielded', async () => {
    await expect(w.vendors[0].gate.verifyRevision()).resolves.toMatchObject({ status: 'one-key' });
    breakKeys();
    await expect(w.vendors[0].gate.verifyRevision()).rejects.toThrow(/open: deployed .*expected/);
    if (custody === 'shielded') expect((w.chain as SimShieldedChain).revision.contract).toBe('channel-shielded-jubjub');
  });

  it('the funder refuses open and topUp on a mismatched contract before any tokens move, and at startup', async () => {
    await expect(w.funder.verifyRevisions()).resolves.toBeUndefined();
    const ch = w.funder.all()[0];
    const before = w.funderState.channel(ch.channelId)!.deposited;
    const opened = w.funderState.channels().length;
    breakKeys();
    await expect(w.funder.verifyRevisions()).rejects.toBeInstanceOf(ContractRevisionError);
    await expect(w.backend.topUp(ch.channelId, 50n)).rejects.toBeInstanceOf(ContractRevisionError);
    await expect(w.backend.open({ vendor: w.vendors[0].ref, voucherKey: undefined, amount: 10n, disputeWindow: WINDOW })).rejects.toBeInstanceOf(ContractRevisionError);
    expect(w.funderState.channel(ch.channelId)!.deposited).toBe(before);
    expect(w.funderState.channels().length).toBe(opened);
    // Restored: the same top-up goes through (the check is re-read each time).
    (w.chain as { deployed?: unknown }).deployed = undefined;
    await w.backend.topUp(ch.channelId, 50n);
    await w.funderState.waitFor(ch.channelId, (c) => c?.deposited === before + 50n, 5_000);
  });
});
