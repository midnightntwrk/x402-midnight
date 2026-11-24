/**
 * Generates the private-state store password (MN_PRIVATE_STATE_PASSWORD) straight into a sealed env file, never
 * printing it. Refuses to overwrite: the same password is needed to reopen stores from earlier runs (closing or
 * recovering their channels).
 *
 *   npx tsx scripts/gen-private-state-password.ts .env.preprod-private-state.sealed
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { validatePassword } from '@midnightntwrk/midnight-js-utils';
import { writeSealedEnv } from '../packages/chain/src/sealed.js';

const file = process.argv[2];
if (!file?.endsWith('.sealed')) { console.error('usage: gen-private-state-password.ts <file.sealed>'); process.exit(2); }
if (existsSync(file)) { console.error(`${file} exists; left as is`); process.exit(1); }
let p: string | undefined;
// midnight-js rejects sequential or repeated runs: draw until one passes.
for (let i = 0; !p && i < 100; i++) {
  const c = `Aa1!${randomBytes(32).toString('base64url')}`;
  try { validatePassword(c); p = c; } catch { /* draw again */ }
}
if (!p) throw new Error('no valid password in 100 draws');
const out = writeSealedEnv(file, { MN_PRIVATE_STATE_PASSWORD: p });
console.log(`wrote ${out} (mode 600, sealed); the password was not printed`);
