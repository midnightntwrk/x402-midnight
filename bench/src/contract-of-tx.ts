/** Read-only: the contract address(es) a transaction (by hash) acted on, from the network's indexer. */
import { networkConfig, type NetworkName } from '@mn-x402/chain';
const cfg = networkConfig((process.env.MN_NETWORK ?? 'local') as NetworkName);
const r = await fetch(cfg.indexerHttp, { method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ query: `{ transactions(offset: { hash: "${process.argv[2]}" }) { block { height } contractActions { address __typename } } }` }) });
const j: any = await r.json();
console.log(JSON.stringify(j?.data ?? { errors: (j?.errors ?? []).map((e: any) => String(e.message).slice(0, 160)) }));
process.exit(0);
