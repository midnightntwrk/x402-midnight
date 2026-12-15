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

/** Saved wallet state: sealed snapshots, one per wallet and chain instance, discarded by one command. */
import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, readFileSync, statSync, writeFileSync, readdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walletStateDir, walletStateFile, loadWalletState, saveWalletState, discardWalletState, DEFAULT_WALLET_STATE_DIR } from '../src/wallet-state.js';

beforeAll(() => { process.env.MN_SECRETS_PASSPHRASE = 'test-passphrase-at-least-16-chars'; });
const G1 = '0x' + '11'.repeat(32), G2 = '0x' + '22'.repeat(32), SEED = 'ab'.repeat(32);

describe('saved wallet state', () => {
  it('is on by default for Preprod only, can be moved or turned off', () => {
    expect(walletStateDir('preprod', {})).toBe(DEFAULT_WALLET_STATE_DIR);
    expect(walletStateDir('local', {})).toBeUndefined();
    expect(walletStateDir('local', { MN_WALLET_STATE_DIR: '/tmp/x' })).toBe('/tmp/x');
    expect(walletStateDir('preprod', { MN_WALLET_STATE: 'off', MN_WALLET_STATE_DIR: '/tmp/x' })).toBeUndefined();
    expect(DEFAULT_WALLET_STATE_DIR.endsWith(`${path.sep}.wallet-state`)).toBe(true);
  });

  it('one file per wallet and chain instance, named without the seed', () => {
    const f = walletStateFile('/d', 'preprod', G1, SEED);
    expect(path.basename(f)).toMatch(/^preprod-[0-9a-f]{24}\.sealed$/);
    expect(f).not.toContain(SEED.slice(0, 16));
    expect(walletStateFile('/d', 'preprod', G2, SEED)).not.toBe(f); // a reset chain never resumes an old snapshot
    expect(walletStateFile('/d', 'preprod', G1, 'cd'.repeat(32))).not.toBe(f);
  });

  it('round trip sealed at mode 600; an unreadable file is ignored; discard removes everything', () => {
    const dir = path.join(mkdtempSync(path.join(os.tmpdir(), 'mnx402-ws-')), 'state');
    const f = walletStateFile(dir, 'preprod', G1, SEED);
    const snap = { shielded: 'shielded-snapshot-text', unshielded: 'u', dust: 'd' };
    saveWalletState(f, snap);
    expect(statSync(f).mode & 0o777).toBe(0o600);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(readFileSync(f, 'utf8')).not.toContain('shielded-snapshot-text');
    expect(loadWalletState(f)).toEqual(snap);
    const logs: string[] = [];
    const bad = walletStateFile(dir, 'preprod', G2, SEED);
    writeFileSync(bad, 'mnsealed:v1:garbage');
    expect(loadWalletState(bad, (m) => logs.push(m))).toBeUndefined();
    expect(logs[0]).toMatch(/syncing from scratch/);
    expect(loadWalletState(path.join(dir, 'missing.sealed'))).toBeUndefined();
    expect(discardWalletState(dir).sort()).toEqual([path.basename(f), path.basename(bad)].sort());
    expect(readdirSync(dir)).toEqual([]);
    expect(discardWalletState(path.join(dir, 'none'))).toEqual([]);
  });
});
