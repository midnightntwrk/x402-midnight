/**
 * Saved wallet state (packages/chain/src/wallet-state.ts): list or discard the sealed snapshots.
 *
 *   npx tsx scripts/wallet-state.ts list      # file names, sizes and times (no contents)
 *   npx tsx scripts/wallet-state.ts discard   # delete them all; the next run syncs every wallet from scratch
 *
 * The directory is MN_WALLET_STATE_DIR, or `.wallet-state/` in the repository.
 */
import { existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { DEFAULT_WALLET_STATE_DIR, discardWalletState } from '../packages/chain/src/wallet-state.js';

const dir = process.env.MN_WALLET_STATE_DIR ? path.resolve(process.env.MN_WALLET_STATE_DIR) : DEFAULT_WALLET_STATE_DIR;
const cmd = process.argv[2];
if (cmd === 'list') {
  const files = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.sealed')) : [];
  console.log(JSON.stringify({ dir, files: files.map((f) => { const s = statSync(path.join(dir, f)); return { file: f, bytes: s.size, saved: s.mtime.toISOString() }; }) }, null, 2));
} else if (cmd === 'discard') {
  const gone = discardWalletState(dir);
  console.log(`discarded ${gone.length} wallet snapshot(s) from ${dir}`);
} else {
  console.error('usage: wallet-state.ts list | discard');
  process.exit(2);
}
