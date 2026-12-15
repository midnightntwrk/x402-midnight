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
 * Planning a NIGHT split (scripts/preprod-setup.ts split): one self-transfer with n−1 equal outputs; the change is the
 * n-th UTXO.
 *
 * The wallet SDK's default unshielded coin selection (wallet-sdk-capabilities Balancer chooseCoin) adds the smallest
 * coin of the token, again and again, until the outputs are covered; anything over becomes one change output. So the
 * resulting UTXO count is predictable, and the split refuses to submit unless it predicts exactly n.
 *
 * Why: on 2026-11-24 the old split loop sent one output of total/n at a time. Once the wallet held a UTXO of exactly
 * that value, smallest-first selection spent it with no change, the count never grew, and the loop sent 17
 * transactions before it was stopped (docs/evidence-v0.3.0-preprod.md, setup incident).
 */

/** The coins smallest-first selection spends to cover `total`, and the change it returns. */
export function selectSmallestFirst(coins: readonly bigint[], total: bigint): { spent: bigint[]; change: bigint } | undefined {
  const sorted = [...coins].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const spent: bigint[] = [];
  let sum = 0n;
  for (const c of sorted) {
    if (sum >= total) break;
    spent.push(c);
    sum += c;
  }
  return sum >= total ? { spent, change: sum - total } : undefined;
}

/** The UTXO count after sending `outputs` back to the same wallet. */
export function predictUtxoCount(coins: readonly bigint[], outputs: readonly bigint[]): number | undefined {
  const sel = selectSmallestFirst(coins, outputs.reduce((a, b) => a + b, 0n));
  if (!sel) return undefined;
  return coins.length - sel.spent.length + outputs.length + (sel.change > 0n ? 1 : 0);
}

export interface SplitPlan {
  readonly amount: bigint;
  readonly outputs: number;
  readonly predicted: number | undefined;
  readonly ok: boolean;
}

/** n−1 outputs of floor(total/n), and whether smallest-first selection then leaves exactly n UTXOs. */
export function planSplit(coins: readonly bigint[], n: number): SplitPlan {
  if (!Number.isInteger(n) || n < 2) throw new Error(`split into ${n}: need an integer of at least 2`);
  const total = coins.reduce((a, b) => a + b, 0n);
  const amount = total / BigInt(n);
  const outputs = Array.from({ length: n - 1 }, () => amount);
  const predicted = amount > 0n ? predictUtxoCount(coins, outputs) : undefined;
  return { amount, outputs: n - 1, predicted, ok: predicted === n };
}
