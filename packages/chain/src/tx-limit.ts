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
 * A hard limit on the transactions one process may submit. Every submission (each attempt of the 138 fee retry, each
 * transfer, each DUST registration) counts. Past the limit the submission throws TxLimitExceeded instead of reaching the
 * node, so a script that loops on an unexpected state stops instead of spending.
 *
 * Rule for scripts that submit on Preprod (docs/preprod-plan.md): the wallet refuses to open on Preprod until the script
 * has set a limit; retries are bounded and only for named, expected conditions; any other unexpected state stops the
 * script and is reported, never retried.
 */
export class TxLimitExceeded extends Error {
  constructor(readonly limit: number, readonly what: string) {
    super(`transaction limit reached: ${limit} submitted in this process; refusing ${what}. Stop and report (MN_TX_LIMIT raises it)`);
    this.name = 'TxLimitExceeded';
  }
}

let limit = Number.POSITIVE_INFINITY;
let count = 0;

/** Sets this process's limit: MN_TX_LIMIT when set, else the script's own default. */
export function setTxLimit(scriptDefault: number, env: NodeJS.ProcessEnv = process.env): number {
  const n = env.MN_TX_LIMIT !== undefined ? Number(env.MN_TX_LIMIT) : scriptDefault;
  if (!Number.isInteger(n) || n < 0) throw new Error(`transaction limit must be a non-negative integer, got ${env.MN_TX_LIMIT ?? scriptDefault}`);
  limit = n;
  return n;
}

export const txLimit = (): number => limit;
export const txSubmitted = (): number => count;
export const txLimitSet = (): boolean => Number.isFinite(limit);

/** Counts one submission; throws before it is sent once the limit is reached. */
export function countSubmission(what: string): void {
  if (count >= limit) throw new TxLimitExceeded(limit, what);
  count++;
}

/** Tests only. */
export function resetTxLimit(): void { limit = Number.POSITIVE_INFINITY; count = 0; }

/** Thrown by a harness check that fails off the local devnet: the run starts nothing new, cleans up and reports. */
export class StopAndReport extends Error {
  constructor(readonly reason: string) { super(`stop and report: ${reason}`); this.name = 'StopAndReport'; }
}

/** Off the local devnet the first failure stops the run: no further lifecycles; cleanup and read-only checks still run. */
export const stopOnFailure = (network: string): boolean => network !== 'local';

/** Each harness's default limit off the local devnet: about 2.5 times the submissions of its local run (M2s 44, M2 36, M3 19). */
export const PREPROD_TX_LIMITS = { m2s: 110, m2: 90, m3: 48 } as const;
