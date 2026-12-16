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
 * The wallet backend: wallet-sdk 2.0.1 in process (WalletFacade), behind one interface, so the services, the tests
 * and the evidence harnesses use the same code on the local devnet and on Preprod.
 *
 * It applies the fee policy in fees.ts: a live-parameter overhead estimate per transaction, and a
 * rebalance-and-resubmit on 138 BalanceCheckOverspend.
 */
import { reportSubmitted, txIdentifier } from './submitted.js';
import { requireChainInstance } from './instance.js';
import { countSubmission, txLimitSet } from './tx-limit.js';
import { walletStateDir, walletStateFile, loadWalletState, saveWalletState, type WalletSnapshot } from './wallet-state.js';
import path from 'node:path';
import { createHash } from 'node:crypto';
import * as ledger from '@midnightntwrk/ledger-v9';
import {
  WalletFacade, WalletSeeds, ShieldedWallet, UnshieldedWallet, DustWallet, PublicKey,
  createKeystore, InMemoryTransactionHistoryStorage, WalletEntrySchema, mergeWalletEntries, WalletTransaction, ProtocolVersion,
  ShieldedAddress, ShieldedCoinPublicKey, ShieldedEncryptionPublicKey, UnshieldedAddress,
} from '@midnightntwrk/wallet-sdk';
import {
  createLedger9WalletProvider, createLedger9MidnightProvider, type WalletProvider, type MidnightProvider,
} from '@midnightntwrk/midnight-js-types';
import { WebSocket as WsPolyfill } from 'ws';
import { networkConfig, type NetworkConfig, type NetworkName, type WalletBackend } from './config.js';
import {
  LiveParams, estimateOverhead, nodeErrorCode, nextOverhead, BALANCE_CHECK_OVERSPEND, MAX_ATTEMPTS, FEE_BLOCKS_MARGIN,
  FEE_FLOOR_SPECK,
} from './fees.js';

if (typeof (globalThis as any).WebSocket !== 'function') (globalThis as any).WebSocket = WsPolyfill;

/** Public dev-preset genesis seed; only meaningful on the local devnet. */
export const LOCAL_GENESIS_SEED = '0000000000000000000000000000000000000000000000000000000000000001';

export interface FeeRecord {
  readonly attempt: number;
  readonly overheadSpeck: bigint;
  readonly provenFeeSpeck: bigint;
  readonly erasedFeeSpeck: bigint;
  readonly outcome: 'submitted' | 'retry-138' | 'failed' | 'reverted';
  readonly txId?: string;
  /** For `reverted`: why the reservation was released. */
  readonly note?: string;
}

export interface TransferTarget { readonly unshieldedAddress?: Uint8Array; readonly coinPublicKey?: string; readonly encryptionPublicKey?: string }

export interface ChainWallet {
  readonly config: NetworkConfig;
  readonly backend: WalletBackend;
  readonly coinPublicKey: string;
  readonly encryptionPublicKey: string;
  /** This wallet's unshielded address (Compact UserAddress bytes). */
  readonly unshieldedAddress: Uint8Array;
  readonly walletProvider: WalletProvider;
  readonly midnightProvider: MidnightProvider;
  readonly feeLog: FeeRecord[];
  /**
   * Balances `tx` for the given token kinds alone and finalizes it (a sponsor pays DUST for a transaction another wallet
   * balanced).
   */
  balanceOnly?(tx: any, form: 'unbound' | 'finalized', kinds: Array<'shielded' | 'unshielded' | 'dust'>, ttl?: Date): Promise<any>;
  /** Resolves when the wallet can pay fees (DUST synced and available). */
  ready(timeoutMs?: number): Promise<void>;
  /** Resolves when the wallet has synced, DUST or not (a fresh wallet before its first registration). */
  synced(timeoutMs?: number): Promise<void>;
  /** Unshielded balances by token color (hex). */
  unshieldedBalances(): Promise<Record<string, bigint>>;
  /** Shielded balances by token color (hex), from the wallet's own synced state. */
  shieldedBalances(): Promise<Record<string, bigint>>;
  /**
   * A plain wallet-to-wallet token transfer (no contract), fees paid in DUST: the M3
   * "1,000 direct transfers" baseline. Returns the transaction id.
   */
  transfer(kind: 'unshielded' | 'shielded', color: string, amount: bigint, to: TransferTarget): Promise<string>;
  /** One transaction with several outputs of one token (e.g. splitting NIGHT into UTXOs). Returns the transaction id. */
  transferMany(kind: 'unshielded' | 'shielded', color: string, outputs: ReadonlyArray<{ readonly amount: bigint; readonly to: TransferTarget }>): Promise<string>;
  /**
   * Read-only: this wallet's NIGHT UTXOs (registered for DUST generation or not), its spendable DUST coins and
   * DUST balance. SPEC rule 11: one transaction in flight per DUST coin.
   */
  dustStatus(): Promise<DustStatus>;
  /**
   * Read-only: the values of this wallet's spendable coins of one token (unshielded UTXOs or shielded coins). Like
   * DUST, a coin is pending while a transaction spending it is in flight, so concurrent spends need several coins.
   */
  tokenUtxos(kind: 'unshielded' | 'shielded', color: string): Promise<bigint[]>;
  /** Registers every unregistered NIGHT UTXO for DUST generation (in-process backend only). Returns the tx id, or undefined if none. */
  registerNightForDust?(timeoutMs?: number): Promise<string | undefined>;
  stop(): Promise<void>;
  /** Writes the sealed wallet snapshot now (saved state on); returns its file name. Also done on synced, ready, stop and every 5 min. */
  saveState?(): Promise<string | undefined>;
  /** Whether this wallet started from a saved snapshot. */
  readonly resumedFromSnapshot?: boolean;
}

export interface DustStatus {
  readonly nightUtxos: ReadonlyArray<{ readonly value: bigint; readonly registered: boolean; readonly ctime?: string }>;
  /** NIGHT UTXOs held by a transaction in flight (spent by it, not yet final). */
  readonly pendingNight: number;
  readonly dustCoins: number;
  readonly dustBalanceSpeck: bigint;
  /** Each spendable DUST coin: DUST now, and whether its backing NIGHT UTXO is spent (the coin then decays). */
  readonly dustCoinDetail?: ReadonlyArray<{ readonly speck: bigint; readonly decaying: boolean }>;
}

/** The native NIGHT token type (unshielded). */
export const NIGHT_TOKEN: string = ledger.nativeToken().raw;

export function seedFromEnv(network: NetworkName): string {
  const seed = process.env.MN_SEED ?? (network === 'local' ? LOCAL_GENESIS_SEED : undefined);
  if (!seed) throw new Error(`MN_SEED is not set (required on ${network}); load it from a git-ignored .env file`);
  return seed;
}

const hexBytes = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));

/** Address/keys derivable from a seed without starting a wallet (UserAddress bytes). */
export function deriveAddresses(seed: string, networkId: string) {
  const seeds = WalletSeeds.fromMasterSeed(hexBytes(seed));
  const zswap = ledger.ZswapSecretKeys.fromSeed(seeds.shielded);
  const keystore = createKeystore({ kind: 'schnorr', secret: seeds.unshielded }, networkId);
  return {
    seeds, zswap, keystore,
    unshieldedAddress: hexBytes(String(keystore.getAddress())),
    coinPublicKey: String(zswap.coinPublicKey),
    encryptionPublicKey: String(zswap.encryptionPublicKey),
  };
}

/**
 * A rejection that proves the transaction did not land (the node refused it), as opposed to a lost connection, after
 * which it may still land. Only the first kind releases the wallet's reservation of the coins it spends.
 */
/**
 * The node's error code on the error a caller sees. The code is readable here (the submission error's own chain) but
 * midnight-js re-wraps the error, so it is put into the message, which survives the wrapping: a caller then tells a
 * transcript mismatch (104, a call built on stale state: retryable) from other refusals. Unchanged when the message
 * already carries it.
 */
export function withNodeCode(e: unknown, code: number | null): unknown {
  if (code === null) return e;
  const m = String((e as any)?.message ?? e);
  if (/Custom error: \d+/.test(m)) return e;
  const w = new Error(`${m} (node: Custom error: ${code})`, { cause: e });
  w.name = (e as any)?.name ?? 'Error';
  return w;
}

/** Node error 104 (InvalidError::Transcript): "guaranteed execution would fail: mismatch between expected …". */
export const TRANSCRIPT_MISMATCH = 104;

export function definiteRejection(e: unknown): boolean {
  const msg = `${(e as any)?.message ?? ''} ${String(e)}`;
  if (/disconnected from|ECONNRESET|socket hang up|timed out|timeout|fetch failed/i.test(msg)) return false;
  return nodeErrorCode(e) !== null || /1002: Verification Error|1010: Invalid Transaction|Invalid Transaction|rejected by the node|InputNotInUtxos|BalanceCheck/i.test(msg);
}

/**
 * Shared submit-with-retry: on 138 rebalance the original unbound tx with a larger overhead. Exported for tests.
 * `revert` releases the wallet's reservation of a balanced transaction that will never land: the one a 138 replaced,
 * or one the node refused outright. Without it the reserved DUST coins stay out of the balance until the wallet
 * restarts or their TTL passes (the treasury's usable DUST fell by about 1,000 in a Stagenet rehearsal, 2026-10-20).
 */
export function retryingProviders(
  keys: { coinPublicKey: string; encryptionPublicKey: string },
  live: Pick<LiveParams, 'get'>,
  feeLog: FeeRecord[],
  balance: (unbound: any, overheadSpeck: bigint, ttl?: Date) => Promise<any>,
  submit: (finalized: any) => Promise<string>,
  revert?: (finalized: any) => Promise<void>,
) {
  const core = retryingCore(live, feeLog, balance, submit, revert);
  const walletProvider = createLedger9WalletProvider({
    getCoinPublicKey: () => keys.coinPublicKey as any,
    getEncryptionPublicKey: () => keys.encryptionPublicKey as any,
    balanceTx: (handle: any, ttl?: Date) => core.balanceTx(asLedgerTx(handle), ttl),
  });
  const midnightProvider = createLedger9MidnightProvider((finalized: any) => core.submitTx(finalized) as any);
  return { walletProvider, midnightProvider };
}

/**
 * The fee policy over ledger transactions: balance with the estimated overhead, and on 138 rebalance the original
 * unbound transaction with a larger one and resubmit. retryingProviders wraps it in midnight-js 5's ledger-9
 * providers. Exported for tests.
 */
export function retryingCore(
  live: Pick<LiveParams, 'get'>,
  feeLog: FeeRecord[],
  balance: (unbound: any, overheadSpeck: bigint, ttl?: Date) => Promise<any>,
  submit: (finalized: any) => Promise<string>,
  revert?: (finalized: any) => Promise<void>,
) {
  const release = (tx: any, why: string) => (revert ? revert(tx) : Promise.reject(new Error('no revert'))).then(() => { feeLog.push({ attempt: 0, overheadSpeck: 0n, provenFeeSpeck: 0n, erasedFeeSpeck: 0n, outcome: 'reverted', note: why }); }, () => undefined);
  // midnight-js 5 hands the providers LedgerTransaction handles and seals what they return into new handles, so a
  // balanced transaction is remembered by the digest of its bytes, not by object identity.
  const origin = new Map<string, { unbound: any; ttl?: Date; overheadSpeck: bigint; est: any; attempt: number }>();
  const balanceTx = async (unbound: any, ttl?: Date) => {
      const est = await estimateOverhead(unbound, live);
      const finalized = await balance(unbound, est.overheadSpeck, ttl);
      origin.set(txDigest(finalized), { unbound, ttl, overheadSpeck: est.overheadSpeck, est, attempt: 1 });
      return finalized;
  };
  const submitTx = async (finalized: any): Promise<string> => {
    let current = finalized;
    let info = origin.get(txDigest(finalized));
    origin.delete(txDigest(finalized));
    for (;;) {
      try {
        reportSubmitted(txIdentifier(asLedgerTx(current)));
        const txId = await submit(current);
        if (info) feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'submitted', txId });
        return txId as any;
      } catch (e) {
        const code = nodeErrorCode(e);
        if (!info || code !== BALANCE_CHECK_OVERSPEND || info.attempt >= MAX_ATTEMPTS) {
          if (info) feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'failed' });
          if (definiteRejection(e)) await release(current, `refused: ${String((e as any)?.message ?? e).slice(0, 80)}`);
          throw withNodeCode(e, code);
        }
        feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'retry-138' });
        await release(current, 'replaced after 138');
        const overheadSpeck = nextOverhead(info.overheadSpeck);
        current = await balance(info.unbound, overheadSpeck, info.ttl);
        info = { ...info, overheadSpeck, attempt: info.attempt + 1 };
      }
    }
  };
  return { balanceTx, submitTx };
}

/** A ledger-v9 Transaction from a midnight-js LedgerTransaction handle (or the transaction itself). */
export function asLedgerTx(tx: any): any {
  return tx && typeof tx.deserialize === 'function' && typeof tx.era === 'string' ? tx.deserialize({ v9: ledger.Transaction }) : tx;
}
const txDigest = (tx: any) => createHash('sha256').update(tx.serialize()).digest('hex');

// ---- wallet-sdk facade ------------------------------------------------------------

const V9_RANGE = ProtocolVersion.makeRange(ProtocolVersion.V9NativeForkVersion, ProtocolVersion.MaxSupportedVersion);
function unwrapV9<T>(handle: any): T {
  const res: any = WalletTransaction.unwrapWithin<T>(handle, V9_RANGE);
  if (res._tag === 'Left') throw res.left;
  return res.right as T;
}

export async function facadeWallet(config: NetworkConfig, seed: string): Promise<ChainWallet> {
  // MIP-0008: the node must be the registered instance of this network before the wallet signs or submits anything.
  const instance = await requireChainInstance(config);
  // Preprod rule: a script must set a hard transaction limit (tx-limit.ts) before it may open a wallet there.
  if (config.name !== 'local' && !txLimitSet()) throw new Error(`no transaction limit set for ${config.name}: call setTxLimit() before opening a wallet`);
  const d = deriveAddresses(seed, config.networkId);
  // Saved wallet state (wallet-state.ts): resume from the last snapshot of this wallet on this chain instance.
  const stateDir = walletStateDir(config.name);
  const stateFile = stateDir ? walletStateFile(stateDir, config.networkId, instance.genesis, seed) : undefined;
  const saved = stateFile ? loadWalletState(stateFile) : undefined;
  // Mutable on purpose: the DUST wallet reads costParameters.additionalFeeOverhead
  // from this object on every balance (dust-wallet Transacting.calculateFee).
  const costParameters = { additionalFeeOverhead: 0n, feeBlocksMargin: FEE_BLOCKS_MARGIN };
  const init = (from: WalletSnapshot | undefined) => WalletFacade.init({
    configuration: {
      networkId: config.networkId,
      indexerClientConnection: { indexerHttpUrl: config.indexerHttp, indexerWsUrl: config.indexerWs },
      provingServerUrl: new URL(config.proofServers.walletDust),
      relayURL: new URL(config.nodeRpc),
      txHistoryStorage: new InMemoryTransactionHistoryStorage(WalletEntrySchema, mergeWalletEntries),
      costParameters,
    } as any,
    shielded: (c: any) => (from ? ShieldedWallet(c).restore(from.shielded) : ShieldedWallet(c).startWithSeed(d.seeds.shielded)),
    unshielded: (c: any) => (from ? UnshieldedWallet(c).restore(from.unshielded) : UnshieldedWallet(c).startWithPublicKey(PublicKey.fromKeyStore(d.keystore))),
    dust: (c: any) => (from ? DustWallet(c).restore(from.dust) : DustWallet(c).startWithSeed(d.seeds.dust)),
  } as any);
  let wallet: WalletFacade;
  try {
    wallet = await init(saved);
    await wallet.start(d.seeds);
  } catch (e) {
    if (!saved) throw e;
    console.warn(`wallet state ${path.basename(stateFile!)} could not be restored (${(e as Error).message}); syncing from scratch`);
    wallet = await init(undefined);
    await wallet.start(d.seeds);
  }
  /** Writes this wallet's snapshot (when saved state is on); the file name, or undefined. */
  const saveState = async (): Promise<string | undefined> => {
    if (!stateFile) return undefined;
    const [shielded, unshielded, dust] = await Promise.all([wallet.shielded.serializeState(), wallet.unshielded.serializeState(), wallet.dust.serializeState()]);
    saveWalletState(stateFile, { shielded: String(shielded), unshielded: String(unshielded), dust: String(dust) });
    return path.basename(stateFile);
  };
  const autosave = stateFile ? setInterval(() => { saveState().catch((e) => console.warn(`wallet state not saved: ${(e as Error).message}`)); }, Number(process.env.MN_WALLET_STATE_SAVE_MS ?? 300_000)) : undefined;
  autosave?.unref();

  const live = new LiveParams(config.indexerHttp);
  const feeLog: FeeRecord[] = [];
  let lock: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>) => { const p = lock.then(f, f); lock = p.catch(() => undefined); return p; };

  // The wallet seals transactions with the protocol version it is acting at (wallet-sdk 2.0: WalletTransaction.adopt).
  const adopt = async <S extends 'Unbound' | 'Finalized'>(stage: S, tx: any) =>
    WalletTransaction.adopt(stage, asLedgerTx(tx), (await firstState(wallet)).activeProtocolVersion);
  const balance = (unbound: any, overheadSpeck: bigint, ttl?: Date) => serial(async () => {
    costParameters.additionalFeeOverhead = overheadSpeck;
    const handle = await adopt('Unbound', unbound);
    const recipe = await wallet.balanceUnboundTransaction(handle, { ttl: ttl ?? new Date(Date.now() + 3_600_000) });
    // signRecipe signs unshielded inputs added by balancing (needed for
    // receiveUnshielded); with none it leaves the recipe unchanged.
    const signed = await wallet.signRecipe(recipe, d.keystore.signDataAsync);
    return unwrapV9<any>(await wallet.finalizeRecipe(signed));
  });
  const submit = async (finalized: any) => { countSubmission('a transaction'); return String(await wallet.submitTransaction(await adopt('Finalized', finalized))); };
  const revert = async (finalized: any) => { await wallet.revert(await adopt('Finalized', finalized), 'refused or replaced'); };
  const { walletProvider, midnightProvider } = retryingProviders(d, live, feeLog, balance, submit, revert);
  const transferMany = (kind: 'unshielded' | 'shielded', color: string, outputs: ReadonlyArray<{ readonly amount: bigint; readonly to: TransferTarget }>) => serial(async () => {
    if (!outputs.length) throw new Error('transferMany: no outputs');
    const receiver = (to: TransferTarget) => kind === 'unshielded'
      ? new UnshieldedAddress(Buffer.from(to.unshieldedAddress!))
      : new ShieldedAddress(ShieldedCoinPublicKey.fromHexString(to.coinPublicKey!), ShieldedEncryptionPublicKey.fromHexString(to.encryptionPublicKey!));
    costParameters.additionalFeeOverhead = FEE_FLOOR_SPECK;
    const recipe = await wallet.transferTransaction([{ type: kind, outputs: outputs.map((o) => ({ type: color, receiverAddress: receiver(o.to), amount: o.amount })) }] as any, { ttl: new Date(Date.now() + 3_600_000), payFees: true });
    const signed = await wallet.signRecipe(recipe, d.keystore.signDataAsync);
    const finalized = await wallet.finalizeRecipe(signed);
    countSubmission('a transfer');
    return String(await wallet.submitTransaction(finalized));
  });
  const balanceOnly = (tx: any, form: 'unbound' | 'finalized', kinds: Array<'shielded' | 'unshielded' | 'dust'>, ttl?: Date) => serial(async () => {
    if (kinds.includes('dust')) costParameters.additionalFeeOverhead = (await estimateOverhead(asLedgerTx(tx), live)).overheadSpeck;
    const opts = { ttl: ttl ?? new Date(Date.now() + 3_600_000), tokenKindsToBalance: kinds };
    const recipe = form === 'unbound'
      ? await wallet.balanceUnboundTransaction(await adopt('Unbound', tx), opts)
      : await wallet.balanceFinalizedTransaction(await adopt('Finalized', tx), opts);
    return unwrapV9<any>(await wallet.finalizeRecipe(await wallet.signRecipe(recipe, d.keystore.signDataAsync)));
  });

  return {
    config, backend: 'facade', feeLog, walletProvider, midnightProvider, balanceOnly,
    coinPublicKey: d.coinPublicKey, encryptionPublicKey: d.encryptionPublicKey, unshieldedAddress: d.unshieldedAddress,
    ready: async (timeoutMs = Number(process.env.MN_READY_TIMEOUT_MS ?? 600_000)) => { await waitForDust(wallet, timeoutMs); await saveState(); },
    synced: async (timeoutMs = 600_000) => {
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([wallet.waitForSyncedState(), new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`wallet not synced within ${timeoutMs / 1000}s`)), timeoutMs); })]);
      } finally { clearTimeout(timer); }
      await saveState();
    },
    saveState,
    resumedFromSnapshot: !!saved,
    unshieldedBalances: async () => {
      const st: any = await firstState(wallet);
      return Object.fromEntries(Object.entries(st?.unshielded?.balances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    shieldedBalances: async () => {
      const st: any = await firstState(wallet);
      return Object.fromEntries(Object.entries(st?.shielded?.balances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    transfer: (kind, color, amount, to) => transferMany(kind, color, [{ amount, to }]),
    transferMany: (kind, color, outputs) => transferMany(kind, color, outputs),
    dustStatus: async () => {
      const st: any = await firstState(wallet);
      return {
        nightUtxos: ((st?.unshielded?.availableCoins ?? []) as any[]).filter((c) => String(c?.utxo?.type) === NIGHT_TOKEN)
          .map((c) => ({ value: BigInt(c.utxo.value), registered: !!c?.meta?.registeredForDustGeneration, ctime: c?.meta?.ctime ? new Date(c.meta.ctime).toISOString() : undefined })),
        pendingNight: ((st?.unshielded?.pendingCoins ?? []) as any[]).filter((c) => String(c?.utxo?.type) === NIGHT_TOKEN).length,
        dustCoins: (st?.dust?.availableCoins ?? []).length,
        dustCoinDetail: ((st?.dust?.availableCoins ?? []) as any[]).map((c) => ({ speck: BigInt(c?.generatedNow ?? 0n), decaying: !!c?.dtime })),
        dustBalanceSpeck: BigInt(st?.dust?.balance?.(new Date()) ?? 0n),
      };
    },
    tokenUtxos: async (kind, color) => {
      const st: any = await firstState(wallet);
      const coins = (kind === 'unshielded' ? st?.unshielded?.availableCoins : st?.shielded?.availableCoins) ?? [];
      return (coins as any[]).map((c) => (kind === 'unshielded' ? { type: c?.utxo?.type, value: c?.utxo?.value } : { type: c?.type ?? c?.coin?.type, value: c?.value ?? c?.coin?.value }))
        .filter((c) => String(c.type) === color).map((c) => BigInt(c.value));
    },
    registerNightForDust: (timeoutMs = 300_000) => serial(async () => {
      const st: any = await firstState(wallet);
      const utxos = ((st?.unshielded?.availableCoins ?? []) as any[]).filter((c) => String(c?.utxo?.type) === NIGHT_TOKEN && !c?.meta?.registeredForDustGeneration);
      if (!utxos.length) return undefined;
      // A wallet with no DUST yet pays the registration fee from the DUST these UTXOs generate.
      const { fee } = await wallet.estimateRegistration(utxos);
      await wallet.waitForGeneratedDust(utxos, fee, { timeoutMs });
      const recipe = await wallet.registerNightUtxosForDustGeneration(utxos, d.keystore.getPublicKey(), (data: Uint8Array) => d.keystore.signDataAsync(data));
      countSubmission('a DUST registration');
      return String(await wallet.submitTransaction(await wallet.finalizeRecipe(recipe)));
    }),
    stop: async () => {
      if (autosave) clearInterval(autosave);
      await saveState().catch((e) => console.warn(`wallet state not saved: ${(e as Error).message}`));
      await wallet.stop();
    },
  };
}

function firstState(wallet: WalletFacade): Promise<any> {
  return new Promise((resolve) => {
    const sub = wallet.state().subscribe((st: any) => { resolve(st); try { (sub as any).unsubscribe?.(); } catch { /* ignore */ } });
  });
}

/** DUST fully applied and at least one DUST coin available (isSynced flags flip early on this SDK line). */
function waitForDust(wallet: WalletFacade, timeoutMs: number): Promise<void> {
  let last = 'no dust progress yet';
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (ok: boolean, msg?: string) => {
      if (done) return; done = true; clearTimeout(timer);
      try { (sub as any).unsubscribe?.(); } catch { /* ignore */ }
      ok ? resolve() : reject(new Error(msg));
    };
    const timer = setTimeout(() => finish(false, `wallet not ready within ${timeoutMs / 1000}s: ${last}`), timeoutMs);
    const sub = wallet.state().subscribe((st: any) => {
      const dp = st?.dust?.progress; if (!dp) return;
      const applied = BigInt(dp.appliedIndex ?? 0), relevant = BigInt(dp.highestRelevantWalletIndex ?? 0);
      const coins = (st?.dust?.availableCoins ?? []).length;
      last = `dust applied=${applied} relevant=${relevant} coins=${coins} connected=${dp.isConnected}`;
      if (applied > 0n && dp.isConnected && applied === relevant && coins > 0) finish(true);
    });
  });
}

/** The wallet for a network. */
export async function openWallet(network: NetworkName, seed = seedFromEnv(network), overrides: Partial<NetworkConfig> = {}): Promise<ChainWallet> {
  return facadeWallet({ ...networkConfig(network), ...overrides }, seed);
}
