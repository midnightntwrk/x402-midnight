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
 * Shared-channel test world: one deployment (unshielded, either build, or shielded Jubjub) in the contract
 * simulator, one funder, N vendors and M agents. The funder's channels come from FunderChannels (one fresh
 * voucher key per channel, routed by slot); each vendor runs its own payee gate, facilitator and watcher, and
 * serves HTTP through the payee middleware. Agents pay over HTTP with the payer SDK (requestHash v2).
 * Everything off chain is the real code.
 */
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import {
  SimChain, SimShieldedChain, unshieldedChainState, shieldedChainState, shieldedRegistry,
  type ChainState, type ChannelRegistry, type CoinKey, type ShieldedChainState,
} from '@mn-x402/chain';
import { payeeAuthOf, type BuildName } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import { PayerClient, NETWORK_IDS } from '@mn-x402/sdk';
import {
  PolicySigner, PayeeGate, Facilitator, ProvingQueue, UnshieldedSettlement, ShieldedPayeeSettlement, ChannelManager, FunderChannels,
  unshieldedFunderBackend, shieldedFunderBackend, planSlots, policySignerServer, listen,
  type FunderSettings, type VendorRef, type FunderBackend, type AgentPolicy, type PlannedSlot, type PayeeConfig,
} from '../src/index.js';
import { tmp, secret, hex } from './world.js';
import { setRevisionWarningSink } from '@mn-x402/contracts/verifier-keys';
// The simulated deployments report Midnight.js 6's one-key authority; its warning is tested in revision-check.test.ts.
setRevisionWarningSink(() => undefined);

export type Custody = 'unshielded' | 'shielded';
export const PRICE = 10n;
export const WINDOW = 900n;
const COLOR_U = new Uint8Array(32).fill(0xc0), COLOR_S = new Uint8Array(32).fill(0xc5);

export interface Vendor {
  readonly index: number;
  readonly payee: string;
  readonly ref: VendorRef;
  readonly gate: PayeeGate;
  readonly state: ChainState;
  readonly facilitator: Facilitator;
  readonly manager: ChannelManager;
  readonly url: string;
}

export interface SharedWorld {
  custody: Custody;
  build: BuildName;
  contractAddress: string;
  chain: SimChain | SimShieldedChain;
  funderState: ChainState;
  backend: FunderBackend;
  signer: PolicySigner;
  signerDir: string;
  signerUrl: string;
  funder: FunderChannels;
  vendors: Vendor[];
  agents: string[];
  policies: AgentPolicy[];
  plan: PlannedSlot[];
  payer(agentId: string, o?: { parallel?: boolean; signRetry?: { attempts: number; delayMs: number } }): PayerClient;
  /** Blocks of simulated time (exit deadlines, dispute windows). */
  advance(seconds: number): void;
  now(): number;
  close(): Promise<void>;
}

const randomAgentId = () => randomBytes(16).toString('hex');

export async function sharedWorld(o: {
  custody?: Custody; build?: BuildName; vendors?: number; agents?: number; settings?: FunderSettings;
  deposit?: bigint; perCallMax?: bigint; budgets?: bigint[]; payee?: Partial<PayeeConfig>; signerOpts?: Partial<ConstructorParameters<typeof PolicySigner>[0]>;
} = {}): Promise<SharedWorld> {
  const custody = o.custody ?? 'unshielded', build: BuildName = custody === 'shielded' ? 'jubjub' : (o.build ?? 'jubjub');
  const nVendors = o.vendors ?? 1, nAgents = o.agents ?? 2;
  const servers: http.Server[] = [];
  const up = (s: http.Server) => { servers.push(s); return listen(s); };
  const agents = Array.from({ length: nAgents }, () => randomAgentId());

  let chain: SimChain | SimShieldedChain, funderState: ChainState, backend: FunderBackend;
  const vendorParts: Array<{ ref: VendorRef; state: ChainState; registry: ChannelRegistry; settle: (st: ChainState) => Facilitator }> = [];
  if (custody === 'unshielded') {
    const c = await SimChain.deploy(build, COLOR_U);
    chain = c;
    funderState = unshieldedChainState(c.contractAddress, c.eventSource());
    await funderState.ready();
    backend = unshieldedFunderBackend(c.ops({ funderSecret: secret(1) }), funderState, { funderRefund: new Uint8Array(32).fill(0xbb), revision: c.revision });
    for (let i = 0; i < nVendors; i++) {
      const payeeAddress = new Uint8Array(32).fill(0xa0 + i), payeeSecret = secret(20 + i);
      const state = unshieldedChainState(c.contractAddress, c.eventSource());
      await state.ready();
      vendorParts.push({
        ref: { payee: hex(payeeAddress), payeeAuth: payeeAuthOf(payeeSecret), payeeAddress }, state, registry: c.registry(),
        settle: (st) => new Facilitator(st, new UnshieldedSettlement(c.ops({}), c.ops({ payeeSecret })), new ProvingQueue(1)),
      });
    }
  } else {
    const auditor = encKeypair(), funderEnc = encKeypair();
    const c = await SimShieldedChain.deploy(COLOR_S, auditor.pk);
    chain = c;
    funderState = shieldedChainState(c.contractAddress, c.eventSource(), c.access(), { recipient: 1, recordKey: () => funderEnc.sk });
    await funderState.ready();
    let refundN = 0;
    backend = shieldedFunderBackend(c.ops({ funderSecret: secret(1) }), funderState as ShieldedChainState, {
      funderEnc: funderEnc.pk, coin: (value) => ({ nonce: canonicalNonce(), color: COLOR_S, value }), channelSecret: randomField,
      refundKey: () => ({ key: { bytes: new Uint8Array(32).fill(0xbb).map((b, j) => (j < 4 ? (++refundN >> (8 * j)) & 0xff : b)) } }),
      revision: c.revision,
    });
    for (let i = 0; i < nVendors; i++) {
      const payoutKey: CoinKey = { bytes: new Uint8Array(32).fill(0xa0 + i) }, payeeEnc = encKeypair(), payeeSecret = secret(20 + i);
      // The vendor's record key opens every channel opened to it (several funders' or shards' channels).
      const bound = new Map<bigint, bigint>();
      const state = shieldedChainState(c.contractAddress, c.eventSource(), c.access(), { recipient: 2, recordKey: (id) => bound.get(id), candidateKeys: () => [payeeEnc.sk], bind: (id, k) => bound.set(id, k) });
      await state.ready();
      vendorParts.push({
        ref: { payee: hex(payoutKey.bytes), payeeAuth: payeeAuthOf(payeeSecret), payoutKey, payeeEnc: payeeEnc.pk }, state,
        registry: shieldedRegistry(c.access(), state as ShieldedChainState, payoutKey),
        settle: (st) => new Facilitator(st, new ShieldedPayeeSettlement(c.ops({ payeeSecret }), st as ShieldedChainState, payoutKey), new ProvingQueue(1)),
      });
    }
  }
  const contractAddress = chain.contractAddress;
  const now = () => chain.now * 1000;

  const vendorPayees = vendorParts.map((v) => v.ref.payee);
  const policies: AgentPolicy[] = agents.map((agentId, i) => ({
    agentId, perCallMax: o.perCallMax ?? 1_000n, periodBudget: o.budgets?.[i] ?? 10n ** 12n, periodMs: 30 * 86_400_000, vendors: vendorPayees,
  }));
  const signerDir = tmp('shared-signer');
  const signer = new PolicySigner({ build, policies, settings: o.settings, chain: { [contractAddress]: funderState }, dataDir: signerDir, ...(o.signerOpts ?? {}) });
  const signerUrl = await up(policySignerServer(signer));

  const vendors: Vendor[] = [];
  for (const [i, v] of vendorParts.entries()) {
    const gate = new PayeeGate({
      build, network: NETWORK_IDS.local, contractAddress, asset: hex(custody === 'shielded' ? COLOR_S : COLOR_U), payTo: v.ref.payee, payeeAuth: hex(v.ref.payeeAuth),
      price: PRICE, withdrawDelay: WINDOW, dataDir: tmp(`shared-payee-${i}`), custody, reorderWaitMs: 1_000, depositLagMs: 1_000,
      ...(o.payee ?? {}),
    }, v.state, v.registry);
    const facilitator = v.settle(v.state);
    const manager = new ChannelManager({
      chain: v.state, gate, facilitator, settleThreshold: 10n ** 15n, settleIntervalMs: 0, idleCloseMs: 0,
      disputeWindow: () => WINDOW, creditCapFraction: 0, now,
    });
    const url = await up(http.createServer(gate.middleware((_q, r) => { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"ok":true}'); })));
    vendors.push({ index: i, payee: v.ref.payee, ref: v.ref, gate, state: v.state, facilitator, manager, url });
  }

  const plan = planSlots(o.settings, contractAddress, agents, () => vendorPayees);
  const funder = new FunderChannels({
    signer, backends: { [contractAddress]: backend }, vendors: Object.fromEntries(vendorParts.map((v) => [v.ref.payee, v.ref])), settings: o.settings,
    disputeWindow: WINDOW, deposit: () => o.deposit ?? 100_000n, exitDeadline: () => BigInt(chain.now) + 600n + WINDOW,
    onOpened: async (c) => {
      const v = vendors.find((x) => x.payee === c.payee)!;
      await v.state.waitFor(c.channelId, (x) => x?.status === 'Open', 5_000);
      await v.gate.register(c.channelId, { attribution: c.attribution });
    },
  });
  await funder.ensure(plan, 1); // sequential: the simulator is one state

  return {
    custody, build, contractAddress, chain, funderState, backend, signer, signerDir, signerUrl, funder, vendors, agents, policies, plan,
    payer: (agentId, p = {}) => new PayerClient({ agentId, signerUrl, network: NETWORK_IDS.local, channels: { [contractAddress]: { build } }, requestHashVersion: 2, ...p }),
    advance: (s) => { chain.now += s; },
    now,
    close: async () => { for (const v of vendors) v.manager.stop(); await Promise.all(servers.map((s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r(undefined)); }))); },
  };
}
