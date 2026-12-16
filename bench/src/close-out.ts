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
 * close-out.ts -- ends every channel a harness run (M2s, M2, M3) left open, from a FRESH process that holds only the
 * sealed master seed (MN_HARNESS_MASTER), the wallets' sealed seeds and the run's channel journal (channels.jsonl).
 * Nothing from the run's memory or private-state stores is used: every secret is re-derived from the master, the
 * run label and the channel's nonce (packages/chain/src/channel-keys.ts), and shielded openings are rebuilt from the
 * chain with the derived record keys.
 *
 *   MN_NETWORK=local   npx tsx src/close-out.ts <run out dir> [--dry-run]
 *   MN_NETWORK=preprod (MN_HARNESS_MASTER and the wallet seeds from the sealed env files)
 *
 * Per channel still open:
 *   unshielded  closeByPayee with the payee's latest voucher (settles what is owed; refunds the rest in the same tx),
 *               or at the claimed total when nothing is owed
 *   shielded    closeByPayee likewise (RefundPending), then the funder's finalizeExit to the channel's derived refund
 *               key, and the refund is decrypted with that key's derived secret keys (proof it is spendable)
 * Transaction limit: 2 per channel still open (MN_TX_LIMIT overrides). Any unexpected state stops the run and is
 * reported; nothing is retried. Writes close-out-<time>.json in the run dir.
 */
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as ledger from '@midnightntwrk/ledger-v9';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import {
  ChannelJournal, ChannelKeyring, harnessMaster, openWallet, networkChannelOps, networkShieldedOps, unshieldedChainState, shieldedChainState,
  indexerEventSource, indexerShieldedAccess, RecordKeyring, LOCAL_GENESIS_SEED, setTxLimit, txSubmitted,
  type ChainWallet, type NetworkName, type CoinKey, type JournalIntent, type TxOutcome,
} from '@mn-x402/chain';
import { GroupCommitLog } from '@mn-x402/services';
import { schemeFor } from '../../contracts/src/channel.js';

const NETWORK = (process.env.MN_NETWORK ?? 'local') as NetworkName;
const [dirArg, ...flags] = process.argv.slice(2);
if (!dirArg) throw new Error('usage: close-out.ts <run out dir> [--dry-run]');
const DIR = path.resolve(dirArg);
const DRY = flags.includes('--dry-run');
const here = path.dirname(fileURLToPath(import.meta.url));
const CONTRACTS = path.resolve(here, '../../contracts/src');
const STAMP = new Date().toISOString().replace(/[:.]/g, '-');
const big = (_k: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
const log = (rec: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), network: NETWORK, ...rec }, big));
class Stop extends Error {}
const stop = (why: string, detail?: unknown): never => { log({ event: 'STOP', why, detail }); throw new Stop(why); };

const LOCAL_SEEDS: Record<string, string> = { MN_SEED: LOCAL_GENESIS_SEED, MN_PAYEE_SEED: `${'0'.repeat(63)}2`, MN_FACILITATOR_SEED: `${'0'.repeat(63)}3` };
const wallets = new Map<string, ChainWallet>();
async function wallet(env: string): Promise<ChainWallet> {
  if (!wallets.has(env)) {
    const seed = process.env[env] ?? (NETWORK === 'local' ? LOCAL_SEEDS[env] : undefined);
    if (!seed) stop(`${env} is not set`);
    const w = await openWallet(NETWORK, seed);
    await w.ready();
    wallets.set(env, w);
  }
  return wallets.get(env)!;
}

/** The payee's latest accepted voucher for the channel, from the run's receipts (the gate's own durable log). */
function latestVoucher(c: JournalIntent, id: bigint) {
  const rs = new GroupCommitLog<any>(path.join(DIR, c.gateDir, 'payee-receipts.jsonl')).readAll().filter((r) => r.channelId === id);
  const r = rs.at(-1);
  return r ? { channelId: id, cumulative: r.cumulative as bigint, receiptHead: r.receiptHead as bigint, sig: r.sig } : undefined;
}
/** A close at the claimed total settles nothing, so the contract never checks its signature: any well-formed one will do. */
async function noSettleVoucher(c: JournalIntent, id: bigint, claimed: bigint) {
  return { channelId: id, cumulative: claimed, receiptHead: 0n, sig: await schemeFor(c.build).sign(c.contract, id, claimed, 0n) };
}
/** Value a landed transaction paid to the holder of `keys`, any token. */
function receivedBy(tx: any, keys: ledger.ZswapSecretKeys): bigint {
  let st = new ledger.ZswapLocalState(), total = 0n;
  for (const offer of [tx?.guaranteedOffer, ...(tx?.fallibleOffer ? [...tx.fallibleOffer.values()] : [])].filter(Boolean)) {
    const r = st.applyWithChanges(keys, offer);
    st = r.state;
    for (const ch of r.changes) for (const coin of ch.receivedCoins) total += coin.value;
  }
  return total;
}

async function main() {
  setTxLimit(0); // reading only, until the plan below sets the limit from the channels still open
  const { header, channels } = ChannelJournal.read(DIR);
  if (header.network !== NETWORK) stop(`the run was on ${header.network}, not ${NETWORK}`);
  const keys = new ChannelKeyring(harnessMaster(NETWORK), header.run);
  log({ event: 'journal', harness: header.harness, run: header.run, channels: channels.length, withoutId: channels.filter((c) => c.channelId === undefined).length });
  const report: Array<Record<string, unknown>> = [];
  const secretOf = (s: { role: string; scope: string } | 'channel', nonce: bigint) => (s === 'channel' ? keys.channel(nonce).payeeSecret : keys.partySecret(s.role, s.scope));

  // Read every channel's state first; the transaction limit is set from what is still open.
  const states = new Map<string, any>();
  const pdpFor = async (env: string) => { const w = await wallet(env); return { w, pdp: indexerPublicDataProvider(w.config.indexerHttp, w.config.indexerWs) }; };
  const plan: Array<{ c: (typeof channels)[number]; nonce: bigint; before: any; view: any }> = [];
  for (const c of channels) {
    const nonce = keys.nonce(c.scope, c.index);
    if (c.channelId === undefined) { report.push({ scope: c.scope, index: c.index, outcome: 'no channel id in the journal: the open may not have landed (secrets re-derivable; find it by its funderAuth)' }); continue; }
    const id = c.channelId;
    const { w, pdp } = await pdpFor(c.payeeSeedEnv);
    const key = `${c.kind}:${c.contract}:${c.kind === 'shielded' ? id : ''}`;
    let view: any;
    if (c.kind === 'unshielded') {
      if (!states.has(key)) { const s = unshieldedChainState(c.contract, indexerEventSource(pdp, c.contract)); await s.ready(); states.set(key, s); }
      view = states.get(key);
    } else {
      // Rebuilt from the chain with this channel's derived record keys (payee and funder each read their own records).
      const cs = keys.channel(nonce);
      const access = indexerShieldedAccess(pdp, w.config.indexerHttp, c.contract);
      const payeeView = shieldedChainState(c.contract, indexerEventSource(pdp, c.contract), access, new RecordKeyring(2).add(cs.payeeRecordSk).reader());
      const funderView = shieldedChainState(c.contract, indexerEventSource(pdp, c.contract), access, new RecordKeyring(1).add(cs.funderRecordSk).reader());
      await Promise.all([payeeView.ready(), funderView.ready()]);
      view = { payee: payeeView, funder: funderView };
    }
    const before = c.kind === 'unshielded' ? view.channel(id) : view.payee.channel(id);
    if (!before) stop('a journaled channel is not on chain (or its records do not decrypt with the derived keys)', { scope: c.scope, index: c.index, channelId: id });
    plan.push({ c, nonce, before, view });
  }
  const open = plan.filter((p) => p.before.status !== 'Closed');
  setTxLimit(2 * open.length);
  log({ event: 'plan', open: open.map((p) => ({ scope: p.c.scope, index: p.c.index, kind: p.c.kind, channelId: p.c.channelId, status: p.before.status, deposited: p.before.deposited, claimed: p.before.claimed })), closed: plan.length - open.length, txLimit: 2 * open.length, dryRun: DRY });

  for (const { c, nonce, before, view } of plan) {
    const id = c.channelId!;
    const row: Record<string, unknown> = { scope: c.scope, index: c.index, kind: c.kind, channelId: id, before: { status: before.status, deposited: before.deposited, claimed: before.claimed }, txs: [] as unknown[] };
    report.push(row);
    if (before.status === 'Closed' || DRY) { row.outcome = before.status === 'Closed' ? 'already closed' : 'dry run'; continue; }
    const tx = (label: string, r: TxOutcome) => { (row.txs as unknown[]).push({ label, txId: r.txId, status: r.status, proveMs: r.proveMs, totalMs: r.totalMs }); log({ event: 'tx', scope: c.scope, index: c.index, label, txId: r.txId, status: r.status }); return r; };
    const payeeW = await wallet(c.payeeSeedEnv);
    const payeeSecret = secretOf(c.payeeSecret, nonce);
    const owed = latestVoucher(c, id);
    const partyName = `closeout-${c.kind[0]}-${c.scope}-${c.index}`;

    if (c.kind === 'unshielded') {
      if (before.status !== 'Open' && before.status !== 'Exiting') stop('unexpected unshielded status', row);
      const ops = await networkChannelOps({ wallet: payeeW, build: c.build, contractsSrc: CONTRACTS, contractAddress: c.contract, party: { payeeSecret }, partyName, stateDir: path.join(DIR, `.state-${partyName}`) });
      const v = owed && owed.cumulative > before.claimed ? owed : await noSettleVoucher(c, id, before.claimed);
      tx(v === owed ? 'closeByPayee (latest voucher)' : 'closeByPayee (at claimed)', await ops.closeByPayee(v));
      // Contract revision v0.4.0 (option A): the close pays only the payee; a remainder waits RefundPending for
      // finalizeExit (anyone may submit it; it pays only the channel's committed refund address).
      if (before.deposited > v.cumulative) {
        await view.waitFor(id, (x: any) => x?.status === 'RefundPending', 300_000);
        tx('finalizeExit (refund)', await ops.finalizeExit(id));
      }
      const after = await view.waitFor(id, (x: any) => x?.status === 'Closed', 300_000);
      row.after = { status: after?.status, claimed: after?.claimed, refunded: after?.refunded };
      if (after?.status !== 'Closed' || after.claimed + after.refunded !== after.deposited) stop('the close did not settle and refund exactly', row);
      row.outcome = 'closed';
      continue;
    }

    // Shielded: the payee closes (RefundPending), then the funder withdraws the refund to the derived refund key.
    let st = before;
    if (st.status === 'Open' || st.status === 'Exiting') {
      const opening = view.payee.opening(id) ?? stop('no opening for the channel from the payee records', row);
      const payoutKey: CoinKey = { bytes: Buffer.from(payeeW.coinPublicKey, 'hex') };
      const ops = await networkShieldedOps({ wallet: payeeW, contractsSrc: CONTRACTS, contractAddress: c.contract, party: {}, partyName, stateDir: path.join(DIR, `.state-${partyName}`) });
      const v = owed && owed.cumulative > opening.state.claimed ? owed : await noSettleVoucher(c, id, opening.state.claimed);
      tx(v === owed ? 'closeByPayee (latest voucher)' : 'closeByPayee (at claimed)', await ops.closeByPayee(v, opening, payoutKey, payeeSecret));
      st = await view.funder.waitFor(id, (x: any) => x?.status === 'RefundPending', 300_000);
    }
    if (st?.status !== 'RefundPending') stop('unexpected shielded status', { ...row, status: st?.status });
    const funderW = await wallet(c.funderSeedEnv);
    const fo = view.funder.opening(id) ?? stop('no opening for the channel from the funder records', row);
    const rk = keys.refundKey(nonce, funderW.config.networkId);
    const refund = BigInt(fo.state.deposited) - BigInt(fo.state.claimed);
    const fops = await networkShieldedOps({ wallet: funderW, contractsSrc: CONTRACTS, contractAddress: c.contract, party: { funderSecret: keys.partySecret(c.funderSecret.role, c.funderSecret.scope) }, partyName: `${partyName}-f`, stateDir: path.join(DIR, `.state-${partyName}-f`) });
    const out = tx('finalizeExit', await fops.finalizeExit(id, fo, rk.key, rk.encPk));
    const after = await view.funder.waitFor(id, (x: any) => x?.status === 'Closed', 300_000);
    const got = receivedBy(out.tx, rk.secretKeys);
    row.after = { status: after?.status, claimed: fo.state.claimed, refund, refundDecryptedAtDerivedKey: got };
    if (after?.status !== 'Closed' || got !== refund) stop('the refund did not land, whole, at the derived refund key', row);
    row.outcome = 'closed';
  }

  const file = path.join(DIR, `close-out-${STAMP}.json`);
  writeFileSync(file, JSON.stringify({ network: NETWORK, run: header.run, harness: header.harness, dryRun: DRY, txSubmitted: txSubmitted(), channels: report }, big, 2));
  log({ event: 'summary', ok: true, txSubmitted: txSubmitted(), closed: report.filter((r) => r.outcome === 'closed').length, already: report.filter((r) => r.outcome === 'already closed').length, file });
}

main().then(async () => { for (const w of wallets.values()) await w.stop(); process.exit(0); })
  .catch(async (e) => { if (!(e instanceof Stop)) log({ event: 'failed', error: String((e as any)?.message ?? e).slice(0, 800), kind: (e as any)?.kind, cause: (e as any)?.causes, txSubmitted: txSubmitted() }); process.exit(2); });
