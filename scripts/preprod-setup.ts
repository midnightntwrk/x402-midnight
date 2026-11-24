/**
 * Preprod wallet setup for the evidence runs. Refuses to run unless MN_NETWORK=preprod and the node passes MIP-0008's
 * instance check for midnight:preprod (so it can never act on Mainnet or a wrong chain).
 *
 *   status          read-only: sync the three wallets; NIGHT UTXOs (registered or not) and DUST per wallet
 *   register        registers each wallet's unregistered NIGHT for DUST generation (one tx per wallet; the first
 *                   registration pays its fee from the DUST the NIGHT generated since it arrived, so no DUST is needed)
 *   split <n>       treasury only: self-transfers until it holds n NIGHT UTXOs (each a DUST coin), so it can run
 *                   transactions in parallel. Each new UTXO arrives registered and generates DUST from zero.
 *
 * Seeds and the Blockfrost project id come from sealed env files:
 *   npx tsx scripts/sealed-env.ts run .env.preprod-wallets.sealed .env.preprod-blockfrost.sealed -- \
 *     env MN_NETWORK=preprod npx tsx scripts/preprod-setup.ts status
 * Needs the local proof server (npm run devnet:up starts one on :16300) for DUST spends; `status` does not.
 * Each wallet's synced state is saved, sealed, in .wallet-state/ (packages/chain/src/wallet-state.ts), so later runs resume
 * from it; `npx tsx scripts/wallet-state.ts discard` deletes it.
 */
import { openWallet, networkConfig, checkChainInstance, NIGHT_TOKEN, type ChainWallet } from '../packages/chain/src/index.js';

const [cmd, arg] = process.argv.slice(2);
if (!['status', 'register', 'split'].includes(cmd ?? '')) { console.error('usage: preprod-setup.ts status | register | split <n>'); process.exit(2); }
if (process.env.MN_NETWORK !== 'preprod') { console.error('MN_NETWORK must be preprod'); process.exit(2); }
const cfg = networkConfig('preprod');
if (cfg.networkId !== 'preprod') throw new Error(`network id ${cfg.networkId}, expected preprod`);
const inst = await checkChainInstance('preprod', cfg.nodeRpc);
const log = (o: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
log({ event: 'instance-ok', chain: inst.chain, genesis: inst.genesis });

const SYNC_MS = Number(process.env.MN_SYNC_TIMEOUT_MS ?? 6 * 3600_000); // a new wallet's first Preprod sync can take hours
const roles = cmd === 'split' ? [['treasury', 'MN_SEED']] as const : [['treasury', 'MN_SEED'], ['payee', 'MN_PAYEE_SEED'], ['facilitator', 'MN_FACILITATOR_SEED']] as const;
const t0 = Date.now();
const wallets: Array<[string, ChainWallet]> = await Promise.all(roles.map(async ([role, k]) => {
  const seed = process.env[k];
  if (!seed) throw new Error(`${k} is not set`);
  const w = await openWallet('preprod', seed);
  await w.synced(SYNC_MS); // in parallel: each wallet's first sync can take hours
  log({ event: 'synced', role, seconds: Math.round((Date.now() - t0) / 1000), resumedFromSnapshot: !!w.resumedFromSnapshot });
  return [role, w] as [string, ChainWallet];
}));
const status = async (role: string, w: ChainWallet) => {
  const d = await w.dustStatus();
  log({ event: 'status', role, night: (await w.unshieldedBalances())[NIGHT_TOKEN] ?? 0n, nightUtxos: d.nightUtxos.length,
    registered: d.nightUtxos.filter((u) => u.registered).length, dustCoins: d.dustCoins, dust: Number(d.dustBalanceSpeck) / 1e15 });
};
for (const [role, w] of wallets) {
  await status(role, w);
  if (cmd === 'register') {
    const tx = await w.registerNightForDust!(Number(process.env.MN_REGISTER_WAIT_MS ?? 3600_000));
    log({ event: tx ? 'registered' : 'nothing-to-register', role, txId: tx });
  }
  if (cmd === 'split') {
    const n = Number(arg);
    if (!Number.isInteger(n) || n < 2 || n > 12) throw new Error('split <n>: 2..12');
    await w.ready(SYNC_MS);
    for (;;) {
      const d = await w.dustStatus();
      if (d.nightUtxos.length >= n) break;
      const total = (await w.unshieldedBalances())[NIGHT_TOKEN] ?? 0n;
      const tx = await w.transfer('unshielded', NIGHT_TOKEN, total / BigInt(n), { unshieldedAddress: w.unshieldedAddress });
      log({ event: 'split-transfer', role, amount: total / BigInt(n), txId: tx });
      for (let i = 0; i < 60 && (await w.dustStatus()).nightUtxos.length <= d.nightUtxos.length; i++) await new Promise((r) => setTimeout(r, 10_000));
    }
  }
  if (cmd !== 'status') await status(role, w);
}
for (const [, w] of wallets) await w.stop();
process.exit(0);
