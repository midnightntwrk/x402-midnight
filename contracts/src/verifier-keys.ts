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
 * Revision check: the verifier keys this build expects a deployed contract to carry. `contracts/verifier-keys.json`
 * holds the sha256 of each channel circuit's verifier key for this revision (generated from a full-key compile by
 * `node scripts/verifier-manifest.mjs`; the hashes are those in docs/verifier-keys-v0.4.0.md and v0.3.0.md). A
 * deployment whose keys differ runs other circuits (an older revision, e.g. before option A, where a payee close
 * paid the refund in the same transaction), and the services must not serve its channels.
 *
 * Maintenance authority (ledger 9): a contract's authority (a committee of signature keys and a threshold) can insert,
 * remove and replace verifier keys and replace itself, so it can change every circuit after deployment. Midnight.js 6
 * deploys every contract with a one-key authority at threshold 1, the key held by the deployer
 * (docs/audit/threat-model-and-coverage.md, *Trust assumption: the deployer*). The check reads the authority and
 * refuses threshold 0, which lets anyone update the contract with no signature at all. A one-key authority is the
 * trust assumption, not a mismatch; the keys are re-read at every check, so a replaced key is caught.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type ManifestContract = 'channel-jubjub' | 'channel-p256' | 'channel-shielded-jubjub';
/** Circuit name -> sha256 (hex) of its verifier key. */
export type VerifierKeyHashes = Readonly<Record<string, string>>;

interface Manifest { readonly revision: string; readonly toolchain: string; readonly builds: Readonly<Record<ManifestContract, VerifierKeyHashes>> }

let manifest: Manifest | undefined;
export function verifierManifest(): Manifest {
  manifest ??= JSON.parse(readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'verifier-keys.json'), 'utf8')) as Manifest;
  return manifest;
}

/** The unshielded build's manifest entry ('jubjub' -> 'channel-jubjub'). */
export const manifestContractOf = (build: 'jubjub' | 'p256', custody: 'unshielded' | 'shielded' = 'unshielded'): ManifestContract =>
  custody === 'shielded' ? 'channel-shielded-jubjub' : build === 'p256' ? 'channel-p256' : 'channel-jubjub';

export function expectedVerifierKeys(contract: ManifestContract): VerifierKeyHashes {
  const k = verifierManifest().builds[contract];
  if (!k) throw new Error(`no expected verifier keys for ${contract} in contracts/verifier-keys.json`);
  return k;
}

export const verifierKeyHash = (key: Uint8Array) => createHash('sha256').update(key).digest('hex');

/** What the revision check reads from a deployed contract (its ContractState, through the indexer or the simulator). */
export interface DeployedContract {
  readonly verifierKeys: VerifierKeyHashes;
  /** The maintenance authority: committee size, signature threshold and update counter. */
  readonly authority: { readonly committee: number; readonly threshold: number; readonly counter: bigint };
}

/** Where a component reads the deployment it serves: its manifest entry, address, and a reader (one query per call). */
export interface RevisionSource {
  readonly contract: ManifestContract;
  readonly address: string;
  deployment(): Promise<DeployedContract | undefined>;
}

/** The authority problems the check refuses (threshold 0: anyone can update the contract with no signature). */
export function authorityProblems(a: DeployedContract['authority']): string[] {
  return a.threshold === 0 ? [`maintenance authority threshold 0 (committee of ${a.committee}): anyone can replace its verifier keys`] : [];
}

/** Each circuit whose deployed key differs from the expected one, is missing, or is not expected. Empty: same revision. */
export function verifierKeyMismatches(expected: VerifierKeyHashes, deployed: VerifierKeyHashes): string[] {
  const out: string[] = [];
  for (const c of [...new Set([...Object.keys(expected), ...Object.keys(deployed)])].sort()) {
    const e = expected[c], d = deployed[c];
    if (e === undefined) out.push(`${c}: deployed but not in this build`);
    else if (d === undefined) out.push(`${c}: not deployed`);
    else if (e.toLowerCase() !== d.toLowerCase()) out.push(`${c}: deployed ${d.slice(0, 16)}…, expected ${e.slice(0, 16)}…`);
  }
  return out;
}

export class ContractRevisionError extends Error {
  constructor(readonly contractAddress: string, readonly contract: ManifestContract, readonly mismatches: readonly string[]) {
    super(`contract ${contractAddress} does not run this build's circuits (${contract}, revision ${verifierManifest().revision}, toolchain ${verifierManifest().toolchain}): `
      + `${mismatches.join('; ')}. Refusing to serve its channels: deploy this revision, or run the services of the deployed one.`);
    this.name = 'ContractRevisionError';
  }
}

/** Throws ContractRevisionError unless the deployed verifier keys are exactly this build's and the authority is not open to anyone. */
export function assertContractRevision(contract: ManifestContract, contractAddress: string, deployed: DeployedContract) {
  const m = [...verifierKeyMismatches(expectedVerifierKeys(contract), deployed.verifierKeys), ...authorityProblems(deployed.authority)];
  if (m.length) throw new ContractRevisionError(contractAddress, contract, m);
}

/** Reads the deployment and checks it; a contract that cannot be found fails too. Fail fast at startup and before writes. */
export async function checkRevision(src: RevisionSource): Promise<DeployedContract> {
  const d = await src.deployment();
  if (!d) throw new ContractRevisionError(src.address, src.contract, ['contract not found: cannot read its verifier keys']);
  assertContractRevision(src.contract, src.address, d);
  return d;
}
