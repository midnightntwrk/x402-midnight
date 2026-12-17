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
 * Which devnet-items.ts items may run where, and under which rules (bench/src/devnet-items.ts).
 *
 * Local devnet: every item, no transaction cap.
 * Preprod: only the items the Preprod plan needs, each under the rules the other harnesses follow:
 *   - secrets only from the sealed env files (scripts/sealed-env.ts run sets MN_SEALED_ENV_FILES), with the Blockfrost
 *     project id, the wallet seed, the harness master and the private-state password present;
 *   - a transaction cap per item, from its planned transactions plus a margin of 2;
 *   - stop on the first unexpected failure (tx-limit.ts stopOnFailure);
 *   - the project_id redaction filter on all output (`redact`, applied to stdout and stderr by the script).
 * Refused on Preprod: the circuit-key replacement (item 6(b), inside `revision`), the empty-committee experiment
 * (`cma-empty`), and the devnet-only experiments (`widths`, `bundle`, `race`).
 */
export type ItemNetwork = 'local' | 'preprod';

/** Planned transactions per item on Preprod (the cap is this plus 2). */
export const PREPROD_ITEMS = {
  // token deploy, 2 mints, channel deploy, open, the attack (topUp + startExit, one transaction; one rebuild on a 104
  // refusal), close, finalizeExit
  sr04c: 9,
  // a pre-option-A deployment and a one-key deployment, both one-key on purpose; the refusals submit nothing
  refusals: 2,
  // a frozen channel deployment and one maintenance attempt (refused by the node)
  'frozen-maintenance': 2,
  // close a channel an earlier item run left open: the payee's close at the claimed total, the funder's finalizeExit
  'close-channel': 2,
} as const;
export const PREPROD_MARGIN = 2;

export const LOCAL_ONLY: Readonly<Record<string, string>> = {
  revision: 'it replaces a live contract\'s circuit key through the maintenance authority (item 6(b)) and swaps a shielded key',
  'cma-empty': 'the empty-committee experiment is local only (Preprod uses the frozen deployment mode instead)',
  widths: 'a devnet-only experiment',
  bundle: 'a devnet-only experiment',
  race: 'a devnet-only experiment',
  'sr04c-diag-selftest': 'the self-test of the SR-04c diagnostic (it builds a transaction it never submits, then makes it stale)',
};

const SECRETS = ['MN_BLOCKFROST_PROJECT_ID', 'MN_SEED', 'MN_HARNESS_MASTER', 'MN_PRIVATE_STATE_PASSWORD'] as const;
const KNOWN = new Set([...Object.keys(PREPROD_ITEMS), ...Object.keys(LOCAL_ONLY)]);

export type ItemPolicy = { allowed: true; network: ItemNetwork; txCap: number } | { allowed: false; reason: string };

export function itemPolicy(item: string, args: readonly string[], env: NodeJS.ProcessEnv): ItemPolicy {
  const network = env.MN_NETWORK ?? 'local';
  if (!KNOWN.has(item)) return { allowed: false, reason: `unknown item ${item}` };
  if (network === 'local') return { allowed: true, network, txCap: Number.MAX_SAFE_INTEGER };
  if (network !== 'preprod') return { allowed: false, reason: `devnet-items runs on the local devnet or Preprod only, not ${network}` };
  if (item in LOCAL_ONLY) return { allowed: false, reason: `${item} is refused on Preprod: ${LOCAL_ONLY[item]}` };
  if (!env.MN_SEALED_ENV_FILES) return { allowed: false, reason: 'on Preprod the secrets must come from the sealed env files (run through scripts/sealed-env.ts run)' };
  const missing = SECRETS.filter((k) => !env[k]);
  if (missing.length) return { allowed: false, reason: `on Preprod these must be set from the sealed env: ${missing.join(', ')}` };
  if (item === 'sr04c' && args.length > 1) return { allowed: false, reason: 'sr04c on Preprod runs option A only (no other contracts source)' };
  if ((item === 'sr04c' || item === 'frozen-maintenance') && env.MN_DEPLOY_AUTHORITY !== 'frozen') return { allowed: false, reason: `${item} on Preprod deploys frozen: set MN_DEPLOY_AUTHORITY=frozen` };
  return { allowed: true, network: 'preprod', txCap: PREPROD_ITEMS[item as keyof typeof PREPROD_ITEMS] + PREPROD_MARGIN };
}

/** The Blockfrost project id travels in RPC URLs (`project_id=`); every output line is filtered. */
export const redact = (s: string) => s.replace(/project_id=[^ :"&\s]+/g, 'project_id=<redacted>');
