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
 * midnight-js providers for one compiled contract on one network, built from a
 * ChainWallet. Contract circuits are proved on config.proofServers.contract;
 * the wallet's own DUST proofs use config.proofServers.walletDust (inside the
 * wallet backend).
 */
import { randomBytes } from 'node:crypto';
import { validatePassword } from '@midnightntwrk/midnight-js-utils';
import path from 'node:path';
import { indexerPublicDataProvider } from '@midnightntwrk/midnight-js-indexer-public-data-provider';
import { httpClientProofProvider } from '@midnightntwrk/midnight-js-http-client-proof-provider';
import { NodeZkConfigProvider } from '@midnightntwrk/midnight-js-node-zk-config-provider';
import { levelPrivateStateProvider } from '@midnightntwrk/midnight-js-level-private-state-provider';
import { CompiledContract } from '@midnightntwrk/midnight-js-protocol/v9/compact-js';
import { ContractState } from '@midnight-ntwrk/compact-runtime';
import type { ChainWallet } from './wallet.js';
import { TTL_SECONDS } from './config.js';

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
  const prover = httpClientProofProvider({ url: wallet.config.proofServers.contract, zkConfigProvider: zkConfigProvider as any });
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
    // midnight-js 5: the network id and transaction lifetime travel with the provider set (no global network id).
    config: { networkId: wallet.config.networkId, ttlSeconds: TTL_SECONDS },
  };
  return { providers, compiledContract, proveMs };
}

/**
 * A contract's current state, decoded with this process's runtime. midnight-js 5 returns on-chain state as serialized,
 * era-tagged records; this is the one place that decodes them (ledger 9 only).
 */
export async function readContractState(publicDataProvider: any, contractAddress: string): Promise<ContractState | null> {
  const read = await publicDataProvider.queryContractState(contractAddress);
  return read ? read.contractState.deserialize({ v9: ContractState }) : null;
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
