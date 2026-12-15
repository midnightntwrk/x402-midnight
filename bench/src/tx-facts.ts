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
 * Per-transaction facts from the indexer (authoritative): the fee paid (DUST), the serialized size and the number
 * of contract actions it carries. Retries while the indexer has not caught up with a just-finalized transaction.
 */
export interface TxFacts { readonly feeDust: number; readonly feeSpeck: string; readonly bytes: number; readonly contractActions: number; readonly found: boolean }

export async function txFacts(indexerHttp: string, txId: string, attempts = 20): Promise<TxFacts> {
  for (let i = 0; i < attempts; i++) {
    const r = await fetch(indexerHttp, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: `{ transactions(offset: { identifier: "${txId}" }) { raw ... on RegularTransaction { fee } contractActions { address } } }` }),
    });
    const t = ((await r.json()) as any)?.data?.transactions?.[0];
    if (t) {
      const fee = BigInt(t.fee ?? 0);
      return { feeDust: Number(fee) / 1e15, feeSpeck: fee.toString(), bytes: String(t.raw ?? '').length / 2, contractActions: (t.contractActions ?? []).length, found: true };
    }
    await new Promise((res) => setTimeout(res, 1_500));
  }
  return { feeDust: 0, feeSpeck: '0', bytes: 0, contractActions: 0, found: false };
}
