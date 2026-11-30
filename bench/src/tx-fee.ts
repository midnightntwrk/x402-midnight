/** Read-only: block time and DUST fee of transactions, by ledger identifier, from the network's indexer. Never prints the URL. */
import { networkConfig, type NetworkName } from '@mn-x402/chain';
const cfg = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
for (const id of process.argv.slice(2)) {
  const r = await fetch(cfg.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: `{ transactions(offset: { identifier: "${id}" }) { hash block { height timestamp } ... on RegularTransaction { fee } } }` }) });
  const j: any = await r.json();
  const t = j?.data?.transactions?.[0];
  console.log(JSON.stringify(t ? { identifier: id, height: t.block.height, time: new Date(Number(t.block.timestamp)).toISOString(), feeDust: t.fee != null ? Number(BigInt(t.fee)) / 1e15 : null }
    : { identifier: id, errors: (j?.errors ?? []).map((e: any) => String(e.message).slice(0, 160)) }));
}
process.exit(0);
