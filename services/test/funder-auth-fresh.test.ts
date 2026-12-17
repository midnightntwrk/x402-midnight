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

// Spec v0.5, Privacy Considerations: in shielded mode a funder MUST use a fresh funder secret for every channel, since
// `funderAuth` is public channel state. The treasury holds one master secret; each channel's funder secret is derived
// from it and the channel's own secret (channelFunderSecret), so two channels of one treasury never share a funderAuth.
import { describe, it, expect } from 'vitest';
import { SimShieldedChain, shieldedChainState, channelFunderSecret, type CoinKey } from '@mn-x402/chain';
import { payeeAuthOf, funderAuthOf } from '@mn-x402/contracts/channel';
import { encKeypair, canonicalNonce, randomField } from '@mn-x402/contracts/shielded';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { shieldedFunderBackend } from '../src/index.js';
import { secret, hex } from './world.js';

const COLOR = new Uint8Array(32).fill(0xc5);
const PAYOUT: CoinKey = { bytes: new Uint8Array(32).fill(0xaa) };

describe('shielded treasury: a fresh funderAuth per channel', () => {
  it('two channels opened by one treasury have different onchain funderAuth, neither the master\'s', async () => {
    const auditor = encKeypair(), funderEnc = encKeypair(), payeeEnc = encKeypair();
    const chain = await SimShieldedChain.deploy(COLOR, auditor.pk);
    const master = secret(1);
    const state = shieldedChainState(chain.contractAddress, chain.eventSource(), chain.access(), { recipient: 1, recordKey: () => funderEnc.sk });
    await state.ready();
    let refundN = 0;
    const secrets: bigint[] = [];
    const backend = shieldedFunderBackend(chain.ops({ funderSecret: master }), state, {
      funderEnc: funderEnc.pk, coin: (value) => ({ nonce: canonicalNonce(), color: COLOR, value }),
      refundKey: () => ({ key: { bytes: new Uint8Array(32).fill(0xbb).map((b, i) => (i === 0 ? ++refundN : b)) } }),
      channelSecret: () => { const s = randomField(); secrets.push(s); return s; },
      funderAuth: (s) => hex(funderAuthOf(channelFunderSecret(master, s))),
      revision: chain.revision,
    });
    const vendor = { payee: hex(PAYOUT.bytes), payeeAuth: payeeAuthOf(secret(2)), payoutKey: PAYOUT, payeeEnc: payeeEnc.pk };
    const a = await backend.open({ vendor, voucherKey: RT.jubjubSchnorrVerifyingKey(5n), amount: 100n, disputeWindow: 900n });
    const b = await backend.open({ vendor, voucherKey: RT.jubjubSchnorrVerifyingKey(6n), amount: 100n, disputeWindow: 900n });

    const ledger = await chain.access().ledger();
    const onchain = (id: bigint) => hex(ledger.channels.lookup(id).funderAuth);
    expect(onchain(a.channelId)).not.toBe(onchain(b.channelId));
    expect([onchain(a.channelId), onchain(b.channelId)]).not.toContain(hex(funderAuthOf(master)));
    // The x402 facts the treasury reports (channelConfig.payer) are the onchain values.
    expect(a.facts?.payer).toBe(onchain(a.channelId));
    expect(b.facts?.payer).toBe(onchain(b.channelId));
    expect(secrets).toHaveLength(2);
  });
});
