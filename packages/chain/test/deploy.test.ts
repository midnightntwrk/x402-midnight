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
 * The frozen deployment's authority against the ledger's own rules (ledger-v9 WASM, in process): a contract deployed
 * with an empty committee at threshold 1 accepts no maintenance update, signed or not; a one-key contract accepts its
 * key's signature; threshold 0 accepts an unsigned update. The devnet run of the same is in
 * docs/evidence/devnet-2026-12-16 (item 7, Malformed(KeyNotInCommittee)).
 */
import { describe, it, expect } from 'vitest';
import * as L from '@midnightntwrk/ledger-v9';
import { deployAuthorityFromEnv, frozenContractState } from '../src/deploy.js';
import { deploymentOf } from '../src/chain-state.js';

const NET = 'undeployed';
const now = new Date(1_800_000_000_000);
const ttl = new Date(now.getTime() + 600_000);
const strict = () => { const s = new L.WellFormedStrictness(); s.enforceBalancing = false; s.verifyContractProofs = false; s.verifyNativeProofs = false; return s; };
const context = (st: L.LedgerState) => new L.TransactionContext(st, { secondsSinceEpoch: BigInt(now.getTime() / 1000), secondsSinceEpochErr: 30, parentBlockHash: '00'.repeat(32), lastBlockTime: BigInt(now.getTime() / 1000) } as any);

function deploy(state: L.ContractState) {
  const st0 = L.LedgerState.blank(NET);
  const dep = new L.ContractDeploy(state);
  const tx = L.Transaction.fromParts(NET, undefined, undefined, L.Intent.new(ttl).addDeploy(dep)).eraseProofs();
  const [st, res] = st0.apply(tx.wellFormed(st0, strict(), now), context(st0));
  return { st, res, address: dep.address };
}
/** A maintenance update removing `claim`'s key, signed by `sk` as committee member `idx` (or unsigned). */
function maintenanceWellFormed(st: L.LedgerState, address: string, sk?: L.SigningKey, idx = 0n) {
  let up = new L.MaintenanceUpdate(address, [new L.VerifierKeyRemove('claim', new L.ContractOperationVersion('v3'))], 0n);
  if (sk) up = up.addSignature(idx, L.signData(sk, up.dataToSign));
  const tx = L.Transaction.fromParts(NET, undefined, undefined, L.Intent.new(ttl).addMaintenanceUpdate(up)).eraseProofs();
  return () => tx.wellFormed(st, strict(), now);
}

describe('frozen deployment (empty maintenance committee, threshold 1)', () => {
  it('frozenContractState keeps the contract state and sets an authority no one can sign for', () => {
    const base = new L.ContractState();
    const frozen = frozenContractState(base.serialize());
    expect(frozen.maintenanceAuthority.committee).toEqual([]);
    expect(frozen.maintenanceAuthority.threshold).toBe(1);
    expect(deploymentOf(frozen).authority).toEqual({ committee: 0, threshold: 1, counter: 0n });
  });

  it('deploys, and the ledger refuses every maintenance update: Malformed(KeyNotInCommittee) signed, threshold missed unsigned', () => {
    const { st, res, address } = deploy(frozenContractState(new L.ContractState().serialize()));
    expect(res.type).toBe('success');
    expect(st.index(address)!.maintenanceAuthority.threshold).toBe(1);
    expect(st.index(address)!.maintenanceAuthority.committee).toEqual([]);
    const deployerKey = L.sampleSigningKey();
    // KeyNotInCommittee (the node's Malformed(KeyNotInCommittee), code 134), as the ledger words it:
    expect(maintenanceWellFormed(st, address, deployerKey)).toThrow(/key id 0 does not correspond to a committee member/);
    expect(maintenanceWellFormed(st, address)).toThrow(/does not meet required threshold \(0\/1 signatures\)/); // ThresholdMissed
  });

  it('controls: a one-key contract accepts its key (and refuses another); threshold 0 accepts an unsigned update', () => {
    const key = L.sampleSigningKey();
    const oneKey = new L.ContractState();
    oneKey.maintenanceAuthority = new L.ContractMaintenanceAuthority([L.signatureVerifyingKey(key)], 1, 0n);
    const a = deploy(oneKey);
    expect(maintenanceWellFormed(a.st, a.address, key)).not.toThrow();
    expect(maintenanceWellFormed(a.st, a.address, L.sampleSigningKey())).toThrow(/signature for key id 0 invalid/); // InvalidCommitteeSignature
    const open = new L.ContractState();
    open.maintenanceAuthority = new L.ContractMaintenanceAuthority([], 0, 0n);
    const b = deploy(open);
    expect(maintenanceWellFormed(b.st, b.address)).not.toThrow();
  });

  it('the deployment authority comes from MN_DEPLOY_AUTHORITY: one-key by default, frozen on request, anything else refused', () => {
    expect(deployAuthorityFromEnv({})).toBe('one-key');
    expect(deployAuthorityFromEnv({ MN_DEPLOY_AUTHORITY: 'frozen' })).toBe('frozen');
    expect(() => deployAuthorityFromEnv({ MN_DEPLOY_AUTHORITY: 'none' })).toThrow(/one-key' or 'frozen/);
  });
});
