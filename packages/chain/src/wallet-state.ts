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
 * Saved wallet state: the wallet SDK's own snapshots (shielded, unshielded and DUST), sealed at rest like every other
 * secret here (sealed.ts), so a wallet resumes from its last sync instead of replaying the chain (a new Preprod wallet
 * takes hours to sync).
 *
 * One file per wallet and chain instance: `<dir>/<networkId>-<tag>.sealed`, where the tag is a hash of the network id,
 * the genesis identifier the MIP-0008 check read, and the seed, so the file name reveals neither the seed nor its
 * addresses, and a reset chain (new genesis) never resumes from an old snapshot. The directory is git-ignored.
 *
 *   MN_WALLET_STATE_DIR=<dir>   where (default: `.wallet-state/` in the repository on Preprod; off on the local devnet)
 *   MN_WALLET_STATE=off         never read or write snapshots
 *   npx tsx scripts/wallet-state.ts discard   delete every snapshot (the next run syncs from scratch)
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { seal, unseal } from './sealed.js';

export interface WalletSnapshot { readonly shielded: string; readonly unshielded: string; readonly dust: string }

export const DEFAULT_WALLET_STATE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../.wallet-state');

/** The snapshot directory for this network, or undefined when snapshots are off. */
export function walletStateDir(networkName: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (env.MN_WALLET_STATE === 'off') return undefined;
  if (env.MN_WALLET_STATE_DIR) return path.resolve(env.MN_WALLET_STATE_DIR);
  return networkName === 'preprod' ? DEFAULT_WALLET_STATE_DIR : undefined;
}

export function walletStateFile(dir: string, networkId: string, genesis: string, seed: string): string {
  const tag = createHash('sha256').update(`mn-x402 wallet state\n${networkId}\n${genesis}\n${seed}`).digest('hex').slice(0, 24);
  return path.join(dir, `${networkId}-${tag}.sealed`);
}

/** The saved snapshot, or undefined (none, or unreadable: the wallet then syncs from scratch and overwrites it). */
export function loadWalletState(file: string, log: (m: string) => void = console.warn): WalletSnapshot | undefined {
  if (!existsSync(file)) return undefined;
  try {
    const s = JSON.parse(unseal(readFileSync(file, 'utf8')).toString('utf8'));
    if (typeof s?.shielded !== 'string' || typeof s?.unshielded !== 'string' || typeof s?.dust !== 'string') throw new Error('not a wallet snapshot');
    return s;
  } catch (e) {
    log(`wallet state ${path.basename(file)} not used (${(e as Error).message}); syncing from scratch`);
    return undefined;
  }
}

/** Seals and writes atomically (mode 600; the directory 700). */
export function saveWalletState(file: string, s: WalletSnapshot) {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, seal(JSON.stringify(s)), { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, file);
}

/** Deletes every snapshot in `dir`; returns the file names removed. */
export function discardWalletState(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const gone = readdirSync(dir).filter((f) => f.endsWith('.sealed') || f.endsWith('.tmp'));
  for (const f of gone) rmSync(path.join(dir, f), { force: true });
  return gone;
}
