/**
 * Block-explorer links (docs/passport/EXPLORER.md).
 *
 *   stagenet   the 1AM Explorer (explorer.1am.xyz), whose Stagenet network reads the same indexer as ours
 *              (indexer.stagenet.shielded.tools). Routes, from its own client: /tx/<hash>, /contract/<hex address>
 *              and /block/<height>, each with ?network=stagenet; /address/<mn_addr…> (the address names its network).
 *   local      no explorer: no links.
 *
 * The explorer finds a transaction by its hash. A wallet or a contract call reports the transaction's identifier;
 * `txHash` resolves one through the indexer.
 */
import type { NetworkName } from './config.js';

/** URL templates: `{hash}`, `{address}` or `{height}` is replaced. Plain data, so a page can use it as is. */
export interface Explorer {
  readonly name: string;
  readonly tx: string;
  readonly contract: string;
  readonly address: string;
  readonly block: string;
}

const EXPLORERS: Partial<Record<NetworkName, Explorer>> = {
  stagenet: {
    name: '1AM Explorer',
    tx: 'https://explorer.1am.xyz/tx/{hash}?network=stagenet',
    contract: 'https://explorer.1am.xyz/contract/{address}?network=stagenet',
    address: 'https://explorer.1am.xyz/address/{address}',
    block: 'https://explorer.1am.xyz/block/{height}?network=stagenet',
  },
};

export const explorerFor = (network: NetworkName): Explorer | undefined => EXPLORERS[network];

const fill = (template: string, key: string, value: string | number) => template.replace(`{${key}}`, encodeURIComponent(String(value)));
export const explorerTx = (e: Explorer, hash: string) => fill(e.tx, 'hash', hash.toLowerCase().replace(/^0x/, ''));
export const explorerContract = (e: Explorer, address: string) => fill(e.contract, 'address', address.toLowerCase().replace(/^0x/, ''));
export const explorerAddress = (e: Explorer, bech32: string) => fill(e.address, 'address', bech32);
export const explorerBlock = (e: Explorer, height: number) => fill(e.block, 'height', height);

/** What the indexer knows of a transaction, by its identifier: its hash (the explorer's key), block and fee. */
export interface TxInfo { hash?: string; block?: number; feeSpeck?: bigint }
export async function txInfo(indexerHttp: string, identifier: string): Promise<TxInfo | undefined> {
  const r: any = await (await fetch(indexerHttp, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: `{ transactions(offset: { identifier: "${identifier}" }) { hash block { height } ... on RegularTransaction { fee } } }` }),
  })).json();
  const t = r?.data?.transactions?.[0];
  if (!t) return undefined;
  return { hash: t.hash, block: t.block?.height, ...(t.fee !== undefined && t.fee !== null ? { feeSpeck: BigInt(t.fee) } : {}) };
}
