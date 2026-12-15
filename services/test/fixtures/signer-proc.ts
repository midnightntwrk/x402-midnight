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
 * A policy-signer instance in its own process, for the multi-process sequencer test: opens the shared store,
 * signs N requests concurrently on the channel the parent world opened, prints a count and exits.
 */
import { randomBytes } from 'node:crypto';
import { bodyHash } from '@mn-x402/sdk';
import { PolicySigner } from '../../src/index.js';

const e = process.env;
const contract = e.CONTRACT!, agents = e.AGENTS!.split(','), payee = e.PAYEE!, n = Number(e.N ?? 100);
const view = { channelId: BigInt(e.CHANNEL!), deposited: 10n ** 30n, claimed: 0n, receiptHead: 0n, status: 'Open' as const };
const chain: any = { contractAddress: contract, channel: () => view };
const signer = new PolicySigner({
  build: 'jubjub', dataDir: e.SIGNER_DIR!, instanceId: e.INSTANCE, chain: { [contract]: chain },
  policies: agents.map((agentId) => ({ agentId, perCallMax: 1_000n, periodBudget: 10n ** 18n, periodMs: 86_400_000, vendors: [payee] })),
});
const res = await Promise.all(Array.from({ length: n }, (_, i) => signer.sign({
  agentId: agents[i % agents.length], contractAddress: contract, payee, charge: '10',
  request: { method: 'GET', path: `/proc/${e.INSTANCE}/${i}`, bodyHash: bodyHash(''), nonce: randomBytes(16).toString('hex') },
})));
console.log(JSON.stringify({ instance: e.INSTANCE, signed: res.length, leaseWaits: signer.leaseWaits, staleCommits: signer.staleCommits }));
