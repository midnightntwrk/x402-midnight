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
 * Deployment with a choice of maintenance authority (security-critical; docs/audit-scope.md).
 *
 *   'one-key' (default)  Midnight.js 6's deployContract: one signature key at threshold 1, stored in the deployer's
 *                        private-state store. Its holder can replace every circuit of the contract (ledger 9
 *                        maintenance updates; docs/audit/threat-model-and-coverage.md, *Trust assumption: the deployer*).
 *   'frozen'             An empty committee at threshold 1. No maintenance update can ever reach the threshold
 *                        (the ledger refuses it as Malformed(KeyNotInCommittee)), so no one, the deployer included, can
 *                        change a circuit or the authority. Midnight.js 6 cannot build this: its deploy-transaction
 *                        builder makes the contract state, which is decoded as a ledger ContractState, given the empty
 *                        authority, and deployed through a ContractDeploy built here; the providers prove, balance and
 *                        submit it as usual.
 *
 * Selected by `MN_DEPLOY_AUTHORITY` (`one-key` | `frozen`) unless the caller names one. Both return the deployed
 * address and transaction id in the shape the harnesses read (`deployTxData.public`), and the authority read back from
 * the chain. A frozen deployment refuses a constructor that creates coins (none of this repository's contracts does).
 */
import * as ledger from '@midnightntwrk/ledger-v9';
import { LedgerTransaction } from '@midnightntwrk/midnight-js-types';
import { createUnprovenDeployTx, deployContract } from '@midnightntwrk/midnight-js-contracts';
import { sampleSigningKey } from '@midnightntwrk/midnight-js-protocol/v9/compact-runtime';
import { deploymentOf } from './chain-state.js';
import type { DeployedContract } from '@mn-x402/contracts/verifier-keys';

export type DeployAuthority = 'one-key' | 'frozen';

/** The authority to deploy with: `MN_DEPLOY_AUTHORITY`, default 'one-key'. */
export function deployAuthorityFromEnv(env: NodeJS.ProcessEnv = process.env): DeployAuthority {
  const v = (env.MN_DEPLOY_AUTHORITY ?? 'one-key').trim();
  if (v !== 'one-key' && v !== 'frozen') throw new Error(`MN_DEPLOY_AUTHORITY must be 'one-key' or 'frozen', got '${v}'`);
  return v;
}

/** The ledger state a frozen deployment carries: the constructor's state with an authority no one can sign for. */
export function frozenContractState(serializedState: Uint8Array): any {
  const state: any = ledger.ContractState.deserialize(serializedState);
  state.maintenanceAuthority = new ledger.ContractMaintenanceAuthority([], 1, 0n);
  return state;
}

export interface DeployedWithAuthority {
  readonly deployTxData: { readonly public: { readonly contractAddress: string; readonly txId: string } };
  readonly authority: DeployAuthority;
  /** The deployment as the chain reports it (verifier keys and authority), read back after it landed. */
  readonly onChain: DeployedContract;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Reads a deployment back from the indexer until it appears (the indexer trails the node). */
async function readBack(providers: any, address: string, timeoutMs = 300_000): Promise<DeployedContract> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const read = await providers.publicDataProvider.queryContractState(address).catch(() => null);
    if (read) return deploymentOf(read.contractState.deserialize({ v9: ledger.ContractState }));
    if (Date.now() > end) throw new Error(`deployment ${address} not visible within ${timeoutMs / 1000} s`);
    await sleep(2_000);
  }
}

/**
 * Deploys a compiled contract with the given (or configured) maintenance authority. `options` are deployContract's
 * (compiledContract, args, privateStateId and initialPrivateState when the contract has private state); a frozen
 * deployment ignores `signingKey`.
 */
export async function deployContractWith(providers: any, options: any, authority: DeployAuthority = deployAuthorityFromEnv()): Promise<DeployedWithAuthority> {
  if (authority === 'one-key') {
    const d: any = await deployContract(providers, options);
    const address = String(d.deployTxData.public.contractAddress);
    return { deployTxData: { public: { contractAddress: address, txId: String(d.deployTxData.public.txId) } }, authority, onChain: await readBack(providers, address) };
  }
  // The signing key only feeds Midnight.js's builder; the authority built from it is replaced before anything is sent.
  const unproven: any = await createUnprovenDeployTx(providers, { ...options, signingKey: sampleSigningKey() });
  if ((unproven.private?.newCoins ?? []).length) throw new Error('frozen deployment: the constructor creates coins, which this builder does not carry');
  const state = frozenContractState(unproven.public.initialContractState.serialize());
  const deploy = new ledger.ContractDeploy(state);
  const ttl = new Date(Date.now() + 1000 * Number(providers.config?.ttlSeconds ?? 3600));
  const tx = ledger.Transaction.fromParts(providers.config.networkId, undefined, undefined, ledger.Intent.new(ttl).addDeploy(deploy));
  const proven = await providers.proofProvider.proveTx(LedgerTransaction.seal('v9', 'Unproven', tx as any));
  const balanced = await providers.walletProvider.balanceTx(proven);
  const txId = String(await providers.midnightProvider.submitTx(balanced));
  const address = String(deploy.address);
  // As deployContract does: the deployer's initial private state, under the new address.
  if (options.privateStateId !== undefined) await providers.privateStateProvider.forContract(address).set(options.privateStateId, options.initialPrivateState);
  const onChain = await readBack(providers, address);
  if (!(onChain.authority.committee === 0 && onChain.authority.threshold === 1)) {
    throw new Error(`frozen deployment ${address}: the chain reports committee ${onChain.authority.committee}, threshold ${onChain.authority.threshold}`);
  }
  return { deployTxData: { public: { contractAddress: address, txId } }, authority, onChain };
}
