/**
 * Wallet backends behind one interface, so bench, tests and (from M2) services
 * use the same code on the local devnet and on Stagenet.
 *
 *   FacadeWallet      wallet-sdk 2.0.0-rc.0 in process (local devnet).
 *   ShimWallet        TEMPORARY Stagenet backend: balancing, signing and
 *                     submission are delegated to shims/stagenet-beta2
 *                     (wallet-sdk 2.0.0-beta.2) over a localhost API, because
 *                     rc.0 cannot sync unshielded balances against the Stagenet
 *                     indexer. Draft upstream issue:
 *                     docs/upstream/wallet-sdk-rc0-unshielded-sync.md
 *
 * Both apply the fee policy in fees.ts: a live-parameter overhead estimate per
 * transaction, and a rebalance-and-resubmit on 138 BalanceCheckOverspend.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as ledger from '@midnightntwrk/ledger-v9';
import {
  WalletFacade, WalletSeeds, ShieldedWallet, UnshieldedWallet, DustWallet, PublicKey,
  createKeystore, InMemoryTransactionHistoryStorage, WalletEntrySchema, WalletTransaction, ProtocolVersion,
  ShieldedAddress, ShieldedCoinPublicKey, ShieldedEncryptionPublicKey, UnshieldedAddress,
} from '@midnight-ntwrk/wallet-sdk';
import {
  createWalletProvider, createMidnightProvider, type WalletProvider, type MidnightProvider,
} from '@midnight-ntwrk/midnight-js-types';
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
  /** beta2-shim only: the shim's loaded pins and its count of byte-identical rc round trips. */
  shimStatus?(): Promise<{ pins: Record<string, string>; roundTripsIdentical: number }>;
  /**
   * Balances `tx` for the given token kinds alone and finalizes it (a sponsor pays DUST for a transaction another wallet
   * balanced; see sponsoredProviders). Facade in process; the Stagenet shim over its /balance route.
   */
  balanceOnly?(tx: any, form: 'unbound' | 'finalized', kinds: Array<'shielded' | 'unshielded' | 'dust'>, ttl?: Date): Promise<any>;
  /** Resolves when the wallet can pay fees (DUST synced and available). */
  ready(timeoutMs?: number): Promise<void>;
  /** Unshielded balances by token color (hex). */
  unshieldedBalances(): Promise<Record<string, bigint>>;
  /** Shielded balances by token color (hex), from the wallet's own synced state. */
  shieldedBalances(): Promise<Record<string, bigint>>;
  /**
   * A plain wallet-to-wallet token transfer (no contract), fees paid in DUST: the M3
   * "1,000 direct transfers" baseline. Returns the transaction id.
   */
  transfer(kind: 'unshielded' | 'shielded', color: string, amount: bigint, to: TransferTarget): Promise<string>;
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
}

export interface DustStatus {
  readonly nightUtxos: ReadonlyArray<{ readonly value: bigint; readonly registered: boolean }>;
  readonly dustCoins: number;
  readonly dustBalanceSpeck: bigint;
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
  const release = (tx: any, why: string) => (revert ? revert(tx) : Promise.reject(new Error('no revert'))).then(() => { feeLog.push({ attempt: 0, overheadSpeck: 0n, provenFeeSpeck: 0n, erasedFeeSpeck: 0n, outcome: 'reverted', note: why }); }, () => undefined);
  const origin = new WeakMap<object, { unbound: any; ttl?: Date; overheadSpeck: bigint; est: any; attempt: number }>();
  const walletProvider = createWalletProvider({
    getCoinPublicKey: () => keys.coinPublicKey as any,
    getEncryptionPublicKey: () => keys.encryptionPublicKey as any,
    balanceTx: async (unbound: any, ttl?: Date) => {
      const est = await estimateOverhead(unbound, live);
      const finalized = await balance(unbound, est.overheadSpeck, ttl);
      origin.set(finalized, { unbound, ttl, overheadSpeck: est.overheadSpeck, est, attempt: 1 });
      return finalized;
    },
  });
  const midnightProvider = createMidnightProvider(async (finalized: any) => {
    let current = finalized;
    let info = origin.get(finalized);
    for (;;) {
      try {
        const txId = await submit(current);
        if (info) feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'submitted', txId });
        return txId as any;
      } catch (e) {
        const code = nodeErrorCode(e);
        if (!info || code !== BALANCE_CHECK_OVERSPEND || info.attempt >= MAX_ATTEMPTS) {
          if (info) feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'failed' });
          if (definiteRejection(e)) await release(current, `refused: ${String((e as any)?.message ?? e).slice(0, 80)}`);
          throw e;
        }
        feeLog.push({ attempt: info.attempt, overheadSpeck: info.overheadSpeck, provenFeeSpeck: info.est.provenFeeSpeck, erasedFeeSpeck: info.est.erasedFeeSpeck, outcome: 'retry-138' });
        await release(current, 'replaced after 138');
        const overheadSpeck = nextOverhead(info.overheadSpeck);
        current = await balance(info.unbound, overheadSpeck, info.ttl);
        info = { ...info, overheadSpeck, attempt: info.attempt + 1 };
      }
    }
  });
  return { walletProvider, midnightProvider };
}

// ---- rc.0 facade ------------------------------------------------------------

const V9_RANGE = ProtocolVersion.makeRange(ProtocolVersion.V9NativeForkVersion, ProtocolVersion.MaxSupportedVersion);
function unwrapV9<T>(handle: any): T {
  const res: any = WalletTransaction.unwrapWithin<T>(handle, V9_RANGE);
  if (res._tag === 'Left') throw res.left;
  return res.right as T;
}

export async function facadeWallet(config: NetworkConfig, seed: string): Promise<ChainWallet> {
  const d = deriveAddresses(seed, config.networkId);
  // Mutable on purpose: the DUST wallet reads costParameters.additionalFeeOverhead
  // from this object on every balance (dust-wallet Transacting.calculateFee).
  const costParameters = { additionalFeeOverhead: 0n, feeBlocksMargin: FEE_BLOCKS_MARGIN };
  const wallet = await WalletFacade.init({
    configuration: {
      networkId: config.networkId,
      indexerClientConnection: { indexerHttpUrl: config.indexerHttp, indexerWsUrl: config.indexerWs },
      provingServerUrl: new URL(config.proofServers.walletDust),
      relayURL: new URL(config.nodeRpc),
      txHistoryStorage: new InMemoryTransactionHistoryStorage(WalletEntrySchema),
      costParameters,
    } as any,
    shielded: (c: any) => ShieldedWallet(c).startWithSeed(d.seeds.shielded),
    unshielded: (c: any) => UnshieldedWallet(c).startWithPublicKey(PublicKey.fromKeyStore(d.keystore)),
    dust: (c: any) => DustWallet(c).startWithSeed(d.seeds.dust),
  } as any);
  await wallet.start(d.seeds);

  const live = new LiveParams(config.indexerHttp);
  const feeLog: FeeRecord[] = [];
  let lock: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>) => { const p = lock.then(f, f); lock = p.catch(() => undefined); return p; };

  const balance = (unbound: any, overheadSpeck: bigint, ttl?: Date) => serial(async () => {
    costParameters.additionalFeeOverhead = overheadSpeck;
    const handle = wallet.adoptTransaction(unbound.serialize(), 'Unbound');
    const recipe = await wallet.balanceUnboundTransaction(handle, { ttl: ttl ?? new Date(Date.now() + 3_600_000) });
    // signRecipe signs unshielded inputs added by balancing (needed for
    // receiveUnshielded); with none it leaves the recipe unchanged.
    const signed = await wallet.signRecipe(recipe, d.keystore.signDataAsync);
    return unwrapV9<any>(await wallet.finalizeRecipe(signed));
  });
  const submit = async (finalized: any) => String(await wallet.submitTransaction(wallet.adoptTransaction(finalized.serialize(), 'Finalized')));
  const revert = async (finalized: any) => { await wallet.revert(wallet.adoptTransaction(finalized.serialize(), 'Finalized'), 'refused or replaced'); };
  const { walletProvider, midnightProvider } = retryingProviders(d, live, feeLog, balance, submit, revert);
  const balanceOnly = (tx: any, form: 'unbound' | 'finalized', kinds: Array<'shielded' | 'unshielded' | 'dust'>, ttl?: Date) => serial(async () => {
    if (kinds.includes('dust')) costParameters.additionalFeeOverhead = (await estimateOverhead(tx, live)).overheadSpeck;
    const opts = { ttl: ttl ?? new Date(Date.now() + 3_600_000), tokenKindsToBalance: kinds };
    const recipe = form === 'unbound'
      ? await wallet.balanceUnboundTransaction(wallet.adoptTransaction(tx.serialize(), 'Unbound'), opts)
      : await wallet.balanceFinalizedTransaction(wallet.adoptTransaction(tx.serialize(), 'Finalized'), opts);
    return unwrapV9<any>(await wallet.finalizeRecipe(await wallet.signRecipe(recipe, d.keystore.signDataAsync)));
  });

  return {
    config, backend: 'facade', feeLog, walletProvider, midnightProvider, balanceOnly,
    coinPublicKey: d.coinPublicKey, encryptionPublicKey: d.encryptionPublicKey, unshieldedAddress: d.unshieldedAddress,
    ready: (timeoutMs = 600_000) => waitForDust(wallet, timeoutMs),
    unshieldedBalances: async () => {
      const st: any = await firstState(wallet);
      return Object.fromEntries(Object.entries(st?.unshielded?.balances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    shieldedBalances: async () => {
      const st: any = await firstState(wallet);
      return Object.fromEntries(Object.entries(st?.shielded?.balances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    transfer: (kind, color, amount, to) => serial(async () => {
      const receiverAddress = kind === 'unshielded'
        ? new UnshieldedAddress(Buffer.from(to.unshieldedAddress!))
        : new ShieldedAddress(ShieldedCoinPublicKey.fromHexString(to.coinPublicKey!), ShieldedEncryptionPublicKey.fromHexString(to.encryptionPublicKey!));
      costParameters.additionalFeeOverhead = FEE_FLOOR_SPECK;
      const recipe = await wallet.transferTransaction([{ type: kind, outputs: [{ type: color, receiverAddress, amount }] }] as any, { ttl: new Date(Date.now() + 3_600_000), payFees: true });
      const signed = await wallet.signRecipe(recipe, d.keystore.signDataAsync);
      return String(await wallet.submitTransaction(await wallet.finalizeRecipe(signed)));
    }),
    dustStatus: async () => {
      const st: any = await firstState(wallet);
      return {
        nightUtxos: ((st?.unshielded?.availableCoins ?? []) as any[]).filter((c) => String(c?.utxo?.type) === NIGHT_TOKEN)
          .map((c) => ({ value: BigInt(c.utxo.value), registered: !!c?.meta?.registeredForDustGeneration })),
        dustCoins: (st?.dust?.availableCoins ?? []).length,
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
      return String(await wallet.submitTransaction(await wallet.finalizeRecipe(recipe)));
    }),
    stop: async () => { await wallet.stop(); },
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

// ---- TEMPORARY Stagenet shim --------------------------------------------------

const here = path.dirname(fileURLToPath(import.meta.url));
const SHIM_DIR = path.resolve(here, '../../../shims/stagenet-beta2');

export async function shimWallet(config: NetworkConfig, seed: string): Promise<ChainWallet> {
  const d = deriveAddresses(seed, config.networkId);
  const url = config.shimUrl;
  let child: ChildProcess | undefined;

  const get = async (p: string) => { const r = await fetch(url + p); const j: any = await r.json(); if (!r.ok) throw new Error(j.error ?? r.statusText); return j; };
  const postOnce = async (p: string, body: unknown) => {
    const r = await fetch(url + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)) });
    const j: any = await r.json(); if (!r.ok) throw new Error(j.error ?? r.statusText); return j;
  };

  // Start the shim if nothing answers at shimUrl. The seed reaches it through
  // the environment only; it is never logged.
  const spawnShim = () => {
    // Own process group, so stop() ends the shim itself and not only the npx wrapper.
    child = spawn('npx', ['tsx', 'src/server.ts'], {
      cwd: SHIM_DIR, stdio: ['ignore', 'ignore', 'inherit'], detached: true,
      env: { ...process.env, MN_STAGENET_SEED: seed, MN_PROOF_SERVER: config.proofServers.walletDust,
             MN_SHIM_PORT: new URL(url).port, NODE_OPTIONS: '--max-old-space-size=8192' },
    });
    // Never leave a shim behind, however this process ends (crash, process.exit).
    const pid = child.pid;
    if (pid) process.on('exit', () => { try { process.kill(-pid, 'SIGTERM'); } catch { /* already gone */ } });
  };
  const reachable = await get('/state').then(() => true, () => false);
  if (!reachable) spawnShim();

  /**
   * Watchdog for a shim this process started: on Stagenet the shim's wallet sync can break after the
   * indexer or node closes its websockets (typically after a long idle), and /balance then hangs until
   * the fetch timeout. On a transport failure, restart the shim, wait for it to re-sync and retry once.
   * Both calls are safe to repeat: /balance only builds; a re-submitted transaction is refused as a duplicate.
   */
  const post = async (p: string, body: unknown) => {
    try { return await postOnce(p, body); }
    catch (e) {
      const msg = `${(e as any)?.message ?? e} ${(e as any)?.cause?.code ?? ''}`;
      if (!child || !/fetch failed|ECONNREFUSED|ECONNRESET|UND_ERR|socket hang up|other side closed/i.test(msg)) throw e;
      console.error(JSON.stringify({ event: 'shim-restart', port: new URL(url).port, path: p, reason: msg.slice(0, 160) }));
      const old = child.pid;
      if (old) { try { process.kill(-old, 'SIGTERM'); } catch { /* gone */ } }
      for (let i = 0; i < 30 && (await get('/state').then(() => true, () => false)); i++) await new Promise((r) => setTimeout(r, 1_000));
      spawnShim();
      await waitFor(async () => { const st = await get('/state'); if (!st.synced) throw new Error('shim not synced'); return st; }, 900_000);
      return postOnce(p, body);
    }
  };

  const st0 = await waitFor(() => get('/state'), 180_000);
  if (Buffer.from(hexBytes(st0.unshieldedAddressHex)).compare(Buffer.from(d.unshieldedAddress)) !== 0) {
    throw new Error('shim wallet address does not match this seed (another seed is running at shimUrl)');
  }

  const live = new LiveParams(config.indexerHttp);
  const feeLog: FeeRecord[] = [];
  const balance = async (unbound: any, overheadSpeck: bigint, ttl?: Date) => {
    const r = await post('/balance', {
      txHex: Buffer.from(unbound.serialize()).toString('hex'), overheadSpeck,
      ttlMs: ttl ? Math.max(60_000, ttl.getTime() - Date.now()) : 3_600_000,
    });
    return ledger.Transaction.deserialize('signature', 'proof', 'binding', hexBytes(r.txHex));
  };
  const submit = async (finalized: any) => (await post('/submit', { txHex: Buffer.from(finalized.serialize()).toString('hex') })).txId as string;
  const revert = async (finalized: any) => { await post('/revert', { txHex: Buffer.from(finalized.serialize()).toString('hex') }); };
  const { walletProvider, midnightProvider } = retryingProviders(d, live, feeLog, balance, submit, revert);
  const balanceOnly = async (tx: any, form: 'unbound' | 'finalized', kinds: Array<'shielded' | 'unshielded' | 'dust'>, ttl?: Date) => {
    const overheadSpeck = kinds.includes('dust') ? (await estimateOverhead(tx, live)).overheadSpeck : 0n;
    const r = await post('/balance', { txHex: Buffer.from(tx.serialize()).toString('hex'), overheadSpeck, kinds, form, ttlMs: ttl ? Math.max(60_000, ttl.getTime() - Date.now()) : 3_600_000 });
    return ledger.Transaction.deserialize('signature', 'proof', 'binding', hexBytes(r.txHex));
  };

  return {
    config, backend: 'beta2-shim', feeLog, walletProvider, midnightProvider, balanceOnly,
    coinPublicKey: d.coinPublicKey, encryptionPublicKey: d.encryptionPublicKey, unshieldedAddress: d.unshieldedAddress,
    ready: async (timeoutMs = 900_000) => {
      await waitFor(async () => { const s = await get('/state'); if (!s.synced) throw new Error('shim not synced'); return s; }, timeoutMs);
    },
    unshieldedBalances: async () => {
      const s = await get('/state');
      return Object.fromEntries(Object.entries(s.unshieldedBalances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    shieldedBalances: async () => {
      const s = await get('/state');
      return Object.fromEntries(Object.entries(s.shieldedBalances ?? {}).map(([k, v]) => [k, BigInt(v as any)]));
    },
    transfer: async (kind, color, amount, to) => (await post('/transfer', {
      kind, color, amount, unshieldedAddressHex: to.unshieldedAddress ? Buffer.from(to.unshieldedAddress).toString('hex') : undefined,
      coinPublicKey: to.coinPublicKey, encryptionPublicKey: to.encryptionPublicKey,
    })).txId as string,
    shimStatus: async () => { const s = await get('/state'); return { pins: s.pins ?? {}, roundTripsIdentical: Number(s.roundTripsIdentical ?? 0) }; },
    tokenUtxos: async (kind, color) => {
      const s = await get('/state');
      return ((s.tokenUtxos?.[kind]?.[color] ?? []) as string[]).map((v) => BigInt(v));
    },
    dustStatus: async () => {
      const s = await get('/state');
      return {
        nightUtxos: ((s.nightUtxos ?? []) as any[]).map((u) => ({ value: BigInt(u.value), registered: !!u.registered })),
        dustCoins: Number(s.dustCoins ?? 0), dustBalanceSpeck: BigInt(s.dustBalanceSpeck ?? 0),
      };
    },
    stop: async () => { if (child?.pid) { try { process.kill(-child.pid, 'SIGTERM'); } catch { child.kill('SIGTERM'); } } },
  };
}

async function waitFor<T>(f: () => Promise<T>, timeoutMs: number, everyMs = 3_000): Promise<T> {
  const until = Date.now() + timeoutMs;
  let last: unknown;
  while (Date.now() < until) {
    try { return await f(); } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, everyMs));
  }
  throw new Error(`timed out after ${timeoutMs / 1000}s: ${String((last as any)?.message ?? last)}`);
}

/** The wallet for a network, with the backend its config names. */
export async function openWallet(network: NetworkName, seed = seedFromEnv(network), overrides: Partial<NetworkConfig> = {}): Promise<ChainWallet> {
  // overrides: e.g. a second party's own shim port on Stagenet ({ shimUrl: 'http://127.0.0.1:7341' }).
  const config = { ...networkConfig(network), ...overrides };
  return config.wallet === 'beta2-shim' ? shimWallet(config, seed) : facadeWallet(config, seed);
}

/**
 * Providers for a transaction whose tokens come from `spender` and whose DUST fee comes from `sponsor`: the spender
 * balances shielded and unshielded value only, the sponsor then balances DUST only and submits. For coins a service
 * holds at keys with no DUST of their own, such as a closed line's refund key (docs/passport, Feature 1).
 */
export function sponsoredProviders(spender: ChainWallet, sponsor: ChainWallet) {
  if (!spender.balanceOnly || !sponsor.balanceOnly) throw new Error('this wallet backend cannot balance a sponsored transaction');
  const walletProvider = createWalletProvider({
    getCoinPublicKey: () => spender.coinPublicKey as any,
    getEncryptionPublicKey: () => spender.encryptionPublicKey as any,
    balanceTx: async (unbound: any, ttl?: Date) => {
      const tokens = await spender.balanceOnly!(unbound, 'unbound', ['shielded', 'unshielded'], ttl);
      return sponsor.balanceOnly!(tokens, 'finalized', ['dust'], ttl);
    },
  });
  return { walletProvider, midnightProvider: sponsor.midnightProvider };
}
