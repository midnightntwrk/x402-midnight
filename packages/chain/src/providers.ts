/**
 * midnight-js providers for one compiled contract on one network, built from a
 * ChainWallet. Contract circuits are proved on config.proofServers.contract;
 * the wallet's own DUST proofs use config.proofServers.walletDust (inside the
 * wallet backend).
 */
import { randomBytes } from 'node:crypto';
import { validatePassword } from '@midnight-ntwrk/midnight-js-utils';
import path from 'node:path';
import { setNetworkId } from '@midnight-ntwrk/midnight-js-network-id';
import { indexerPublicDataProvider } from '@midnight-ntwrk/midnight-js-indexer-public-data-provider';
import { httpClientProofProvider } from '@midnight-ntwrk/midnight-js-http-client-proof-provider';
import { NodeZkConfigProvider } from '@midnight-ntwrk/midnight-js-node-zk-config-provider';
import { levelPrivateStateProvider } from '@midnight-ntwrk/midnight-js-level-private-state-provider';
import { CompiledContract } from '@midnight-ntwrk/midnight-js-protocol/compact-js';
import type { ChainWallet } from './wallet.js';

export interface ContractProviders {
  readonly providers: any;
  readonly compiledContract: any;
  /** Milliseconds spent in proveTx, per call, in order (contract circuits only). */
  readonly proveMs: number[];
}

export async function contractProviders(opts: {
  wallet: ChainWallet;
  managedDir: string;
  name: string;
  witnesses?: Record<string, unknown>;
  stateDir: string;
}): Promise<ContractProviders> {
  const { wallet, managedDir, name, witnesses, stateDir } = opts;
  setNetworkId(wallet.config.networkId as any);
  const mod = await import(path.join(managedDir, 'contract/index.js'));
  // compact-js's combinators are typed per contract; this helper is generic, so
  // they are applied through an untyped alias.
  const CC: any = CompiledContract;
  const base = CC.make(name, mod.Contract);
  const compiledContract = witnesses
    ? base.pipe(CC.withWitnesses(witnesses), CC.withCompiledFileAssets(managedDir))
    : base.pipe(CC.withVacantWitnesses, CC.withCompiledFileAssets(managedDir));

  // Load each circuit's prover key, verifier key and ZKIR once per process, not on every
  // proof (SPEC "Facilitator": the P-256 prover key is ~224 MiB). midnight-js still sends
  // them to the proof server with each request; the proof server runs on the same host.
  const zkConfigProvider = memoizeZk(new NodeZkConfigProvider<any>(managedDir));
  const proveMs: number[] = [];
  const prover = httpClientProofProvider(wallet.config.proofServers.contract, zkConfigProvider as any);
  const proofProvider = new Proxy(prover as any, {
    get(t, p, r) {
      if (p !== 'proveTx') return Reflect.get(t, p, r);
      return async (...a: any[]) => { const s = performance.now(); const x = await t.proveTx(...a); proveMs.push(performance.now() - s); return x; };
    },
  });
  const providers = {
    privateStateProvider: levelPrivateStateProvider({
      midnightDbName: stateDir,
      privateStateStoreName: `${name}-private-store`,
      signingKeyStoreName: `${name}-signing-keys`,
      accountId: `${name}-${wallet.config.name}`,
      // SR-09: private state (party secrets, channel openings) is encrypted at rest with this password.
      privateStoragePasswordProvider: () => privateStatePassword(wallet.config.name),
    }),
    publicDataProvider: indexerPublicDataProvider(wallet.config.indexerHttp, wallet.config.indexerWs),
    zkConfigProvider,
    proofProvider,
    walletProvider: wallet.walletProvider,
    midnightProvider: wallet.midnightProvider,
  };
  return { providers, compiledContract, proveMs };
}

const ZK_METHODS = new Set(['get', 'getZKIR', 'getProverKey', 'getVerifierKey', 'getVerifierKeys']);

/** Caches the ZK config provider's per-circuit reads (promise memo keyed by method and args). */
function memoizeZk<T extends object>(p: T): T {
  const cache = new Map<string, Promise<unknown>>();
  return new Proxy(p, {
    get(t, prop, r) {
      const v = Reflect.get(t, prop, r);
      if (typeof v !== 'function' || !ZK_METHODS.has(String(prop))) return v;
      return (...args: unknown[]) => {
        const key = `${String(prop)}:${JSON.stringify(args)}`;
        const cached = cache.get(key);
        if (cached) return cached;
        const fresh: Promise<unknown> = (v as Function).apply(t, args);
        cache.set(key, fresh);
        fresh.catch(() => cache.delete(key));
        return fresh;
      };
    },
  });
}

let processPassword: string | undefined;
/**
 * The private-state store password (SR-09). MN_PRIVATE_STATE_PASSWORD when set (needed to reopen a
 * store later); otherwise, on the local devnet only, a random per-process password (throwaway state
 * that no other process can read). Never a constant in source.
 */
export function privateStatePassword(network: string): string {
  const env = process.env.MN_PRIVATE_STATE_PASSWORD;
  if (env) return env;
  if (network !== 'local') throw new Error('MN_PRIVATE_STATE_PASSWORD is required off the local devnet (private-state stores are encrypted with it)');
  // midnight-js rejects passwords with sequential or repeated runs ("abcd", "1234", "aaa"): draw until one passes.
  for (let i = 0; !processPassword && i < 100; i++) {
    const p = `Aa1!${randomBytes(24).toString('base64url')}`;
    try { validatePassword(p); processPassword = p; } catch { /* draw again */ }
  }
  if (!processPassword) throw new Error('could not draw a private-state password midnight-js accepts');
  return processPassword;
}
