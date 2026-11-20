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
