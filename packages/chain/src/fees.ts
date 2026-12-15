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
 * DUST fee policy (M1 condition 4).
 *
 * The wallet prices fees on a DRY RUN of the transaction with proofs erased
 * (dust-wallet Transacting.dryRunFee: tx.eraseProofs(), then feesWithMargin +
 * costParameters.additionalFeeOverhead). The real transaction is then charged
 * with its proofs, so large contract proofs are underpriced: an Ed25519 claim
 * was short 0.0092 DUST and the node rejected it (138 BalanceCheckOverspend).
 *
 * Policy:
 *  1. Estimate the overhead from LIVE ledger parameters: the fee the dry run
 *     misses, feesWithMargin(tx) - feesWithMargin(tx.eraseProofs()), plus a
 *     fixed floor that covers the wallet's own (also erased) DUST-spend proofs.
 *  2. On a 138 at submission (e.g. prices moved between building and
 *     inclusion), rebalance the same unbound transaction with the overhead
 *     doubled, up to MAX_ATTEMPTS.
 */
import * as ledger from '@midnightntwrk/ledger-v9';

/** 1 DUST = 1e15 Speck. */
export const SPECK_PER_DUST = 1_000_000_000_000_000n;
/** Floor: 0.002 DUST. Covers the wallet's DUST-spend proofs, which its dry run also erases. */
export const FEE_FLOOR_SPECK = BigInt(process.env.MN_FEE_FLOOR_SPECK ?? 2_000_000_000_000n);
export const FEE_BLOCKS_MARGIN = Number(process.env.MN_FEE_BLOCKS_MARGIN ?? 2);
export const MAX_ATTEMPTS = Number(process.env.MN_FEE_MAX_ATTEMPTS ?? 3);

export class LiveParams {
  private cached?: { at: number; params: ledger.LedgerParameters; height: number };
  constructor(private readonly indexerHttp: string, private readonly ttlMs = 30_000) {}

  async get(): Promise<{ params: ledger.LedgerParameters; height: number }> {
    if (this.cached && Date.now() - this.cached.at < this.ttlMs) return this.cached;
    const r = await fetch(this.indexerHttp, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: '{ block { height ledgerParameters } }' }),
    });
    const { data } = (await r.json()) as any;
    if (!data?.block?.ledgerParameters) throw new Error('indexer returned no ledgerParameters');
    this.cached = { at: Date.now(), params: ledger.LedgerParameters.deserialize(Buffer.from(String(data.block.ledgerParameters).replace(/^0x/, ''), 'hex')), height: data.block.height };
    return this.cached;
  }
}

export interface OverheadEstimate {
  readonly overheadSpeck: bigint;
  readonly provenFeeSpeck: bigint;
  readonly erasedFeeSpeck: bigint;
  readonly paramsHeight: number;
}

/**
 * TEST ONLY: MN_FEE_FIRST_ATTEMPT_OVERRIDE_SPECK forces the first attempt's
 * overhead. A negative value makes the wallet underpay on purpose, so the 138
 * retry path can be exercised against a live node.
 */
export const FIRST_ATTEMPT_OVERRIDE = process.env.MN_FEE_FIRST_ATTEMPT_OVERRIDE_SPECK !== undefined
  ? BigInt(process.env.MN_FEE_FIRST_ATTEMPT_OVERRIDE_SPECK) : undefined;

/** Overhead for the next attempt after a 138: double (negatives clamp to 0), plus the floor. */
export const nextOverhead = (previous: bigint) => (previous > 0n ? previous : 0n) * 2n + FEE_FLOOR_SPECK;

/** Overhead for a proven, unbalanced transaction, from live ledger parameters. */
export async function estimateOverhead(unbound: any, live: Pick<LiveParams, 'get'>): Promise<OverheadEstimate> {
  const { params, height } = await live.get();
  const proven: bigint = unbound.feesWithMargin(params, FEE_BLOCKS_MARGIN);
  const erased: bigint = unbound.eraseProofs().feesWithMargin(params, FEE_BLOCKS_MARGIN);
  const gap = proven > erased ? proven - erased : 0n;
  const overheadSpeck = FIRST_ATTEMPT_OVERRIDE ?? gap + FEE_FLOOR_SPECK;
  return { overheadSpeck, provenFeeSpeck: proven, erasedFeeSpeck: erased, paramsHeight: height };
}

/** The node's ledger error code from a submission failure, if any. */
export function nodeErrorCode(e: unknown): number | null {
  const m = /Custom error: (\d+)/.exec(String((e as any)?.message ?? '') + ' ' + String(e));
  if (m) return Number(m[1]);
  const deep = JSON.stringify(e, (_k, v) => (typeof v === 'bigint' ? String(v) : v)) ?? '';
  const d = /Custom error: (\d+)/.exec(deep);
  return d ? Number(d[1]) : null;
}

export const BALANCE_CHECK_OVERSPEND = 138;
