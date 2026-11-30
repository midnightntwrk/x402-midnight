/**
 * Devnet only: funds a payee wallet with ONE registered NIGHT UTXO (so one DUST coin, one transaction in flight),
 * the shape of the Preprod payee in the 2026-11-24 M2s run. Used to reproduce the concurrent-settle failure.
 *   npx tsx src/repro-one-dust-coin.ts <seed>
 */
import { benchWallet } from './devnet-wallets.js';
const seed = process.argv[2];
if (!/^[0-9a-f]{64}$/.test(seed ?? '')) { console.error('usage: repro-one-dust-coin.ts <64-hex devnet seed>'); process.exit(2); }
const w = await benchWallet(seed, 1, (e) => console.log(JSON.stringify(e)));
const s = await w.dustStatus();
console.log(JSON.stringify({ event: 'ready', nightUtxos: s.nightUtxos.length, dustCoins: (s as any).dustCoinDetail?.length }));
process.exit(0);
