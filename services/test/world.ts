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
 * Test world: one channel deployment in the contract simulator (SimChain), the
 * funder / payee / anyone parties, chain state from its events, a policy
 * signer, a payee gate and a facilitator. Everything off-chain is real code.
 */
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { SimChain, unshieldedChainState, type ChainState, type ChannelOps } from '@mn-x402/chain';
import { jubjubScheme, p256Scheme, payeeAuthOf, type BuildName, type VoucherScheme } from '@mn-x402/contracts/channel';
import { LocalP256Kms } from '@mn-x402/contracts/signers';
import { requestHash, type VoucherPayload } from '@mn-x402/sdk';
import { PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, type AgentPolicy } from '../src/index.js';
import { setRevisionWarningSink } from '@mn-x402/contracts/verifier-keys';
// The simulated deployments report Midnight.js 6's one-key authority; its warning is tested in revision-check.test.ts.
setRevisionWarningSink(() => undefined);

export const secret = (n: number) => new Uint8Array(32).fill(n);
export const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
export const PAYEE_ADDR = new Uint8Array(32).fill(0xaa);
export const REFUND_ADDR = new Uint8Array(32).fill(0xbb);
export const PRICE = 10n;
export const WINDOW = 900n;
export const tmp = (p: string) => mkdtempSync(path.join(os.tmpdir(), `mnx402-${p}-`));

/** Fixed test keys so a restarted signer keeps its key (never real keys). */
export const schemeFor = (build: BuildName): VoucherScheme =>
  build === 'jubjub' ? jubjubScheme(123456789n) : p256Scheme(new LocalP256Kms(new Uint8Array(32).fill(7)));

export interface World {
  build: BuildName;
  chain: SimChain;
  state: ChainState;
  funder: ChannelOps;
  payee: ChannelOps;
  anyone: ChannelOps;
  scheme: VoucherScheme;
  channelId: bigint;
  policy: AgentPolicy;
  signerDir: string;
  payeeDir: string;
  signer: PolicySigner;
  gate: PayeeGate;
  facilitator: Facilitator;
  newSigner(over?: Partial<AgentPolicy>): PolicySigner;
  newGate(): Promise<PayeeGate>;
  open(nonce: bigint, amount: bigint): Promise<bigint>;
  /** Signer -> payload for GET `path`, as the payer SDK builds it. */
  voucherFor(path?: string, signer?: PolicySigner, channelId?: bigint): Promise<{ payload: VoucherPayload; req: { method: string; path: string } }>;
  deadline(): bigint;
}

export async function makeWorld(build: BuildName, opts: { deposit?: bigint; perCallMax?: bigint; periodBudget?: bigint; concurrency?: number; price?: bigint } = {}): Promise<World> {
  const chain = await SimChain.deploy(build);
  const price = opts.price ?? PRICE;
  const funder = chain.ops({ funderSecret: secret(1) });
  const payee = chain.ops({ payeeSecret: secret(2) });
  const anyone = chain.ops({});
  const scheme = schemeFor(build);
  const open = async (nonce: bigint, amount: bigint) => (await funder.open({
    nonce, voucherKey: await scheme.voucherKey(), payeeAuth: payeeAuthOf(secret(2)), payeeAddress: PAYEE_ADDR,
    funderRefund: REFUND_ADDR, amount, disputeWindow: WINDOW,
  })).channelId;
  const channelId = await open(1n, opts.deposit ?? 1_000n);
  const state = unshieldedChainState(chain.contractAddress, chain.eventSource());
  await state.ready();
  const signerDir = tmp('signer');
  const payeeDir = tmp('payee');
  const policy: AgentPolicy = {
    agentId: 'agent-1', contractAddress: chain.contractAddress, channelId, payee: hex(PAYEE_ADDR),
    perCallMax: opts.perCallMax ?? 1_000n, periodBudget: opts.periodBudget ?? 1_000_000n, periodMs: 3_600_000,
  };
  const newSigner = (over: Partial<AgentPolicy> = {}) => new PolicySigner({
    scheme, policies: [{ ...policy, ...over }], chain: { [chain.contractAddress]: state }, dataDir: signerDir,
  });
  const newGate = async () => {
    const g = new PayeeGate({
      build, network: 'midnight:undeployed', contractAddress: chain.contractAddress, asset: chain.sim.colorHex, payTo: hex(PAYEE_ADDR),
      payeeAuth: hex(payeeAuthOf(secret(2))), price, withdrawDelay: WINDOW, dataDir: payeeDir,
    }, state, chain.registry());
    await g.register(channelId);
    return g;
  };
  const signer = newSigner();
  const gate = await newGate();
  const facilitator = new Facilitator(state, new UnshieldedSettlement(anyone, payee), new ProvingQueue(opts.concurrency ?? 1), undefined, undefined, chain.revision);
  let n = 0;
  const w: World = {
    build, chain, state, funder, payee, anyone, scheme, channelId, policy, signerDir, payeeDir, signer, gate, facilitator,
    newSigner, newGate, open,
    async voucherFor(p = `/data/${n++}`, s = w.signer, id = channelId) {
      const nonce = RT.sampleContractAddress().slice(0, 32);
      const rh = requestHash({ method: 'GET', url: p, nonce });
      const r = await s.sign({ agentId: 'agent-1', contractAddress: chain.contractAddress, channelId: id.toString(), payee: hex(PAYEE_ADDR), requestHash: rh.toString(), charge: price.toString() });
      const { decodePayload, encodePayload } = await import('@mn-x402/sdk');
      // Round-trip through the wire format, exactly as the payer SDK sends it.
      const payload = decodePayload(build, encodePayload({ channelId: id, cumulative: BigInt(r.cumulative), receiptHead: BigInt(r.receiptHead), requestHash: rh, requestNonce: nonce, charge: price, sig: r.sig as any }));
      return { payload, req: { method: 'GET', path: p } };
    },
    deadline: () => BigInt(chain.now) + 600n + WINDOW,
  };
  return w;
}
