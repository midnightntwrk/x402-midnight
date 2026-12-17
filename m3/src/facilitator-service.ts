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
 * The shared facilitator (a third party with its own funded wallet, never the funder's or
 * the payee's). Serves the stock x402 facilitator wire (GET /supported, POST /verify,
 * POST /settle) over `x402Facilitator`, for both custody modes:
 *   - unshielded: `claim` is permissionless, so it needs nothing from the payee;
 *   - shielded: only channels a payee delegated to it (FR-23). The payee posts a claim
 *     grant (that channel's record key, payout coin key and payout encryption key) to
 *     POST /delegations, and optionally a close grant (that channel's payee secret) to
 *     POST /delegations/close. Out of band, on localhost; never a spending key.
 * It pays DUST and proving for every settlement from its own wallet.
 */
import http from 'node:http';
import { x402Facilitator } from '@x402/core/facilitator';
import {
  shieldedChainState, indexerEventSource, RecordKeyring, type ChainState, type ChannelOps, type CoinKey, type ShieldedLedgerAccess, type ShieldedOps,
} from '@mn-x402/chain';
import { Facilitator, ProvingQueue, UnshieldedSettlement, ShieldedDelegatedSettlement } from '@mn-x402/services';
import { MidnightBatchFacilitatorScheme, facilitatorServer } from '@mn-x402/x402-midnight';
import type { RevisionSource } from '@mn-x402/contracts/verifier-keys';

export interface SharedFacilitatorOptions {
  readonly network: `${string}:${string}`;
  readonly signer: string;
  readonly unshielded: { contractAddress: string; state: ChainState; ops: ChannelOps; revision: RevisionSource };
  readonly shielded: { contractAddress: string; pdp: unknown; access: ShieldedLedgerAccess; ops: ShieldedOps; revision: RevisionSource };
  /** Proving slots (one DUST-generating NIGHT UTXO per slot, SPEC rule 11). */
  readonly concurrency: number;
  readonly onEvent?: (e: Record<string, unknown>) => void;
}

export function sharedFacilitator(o: SharedFacilitatorOptions) {
  const queue = new ProvingQueue(o.concurrency);
  const unshielded = new Facilitator(o.unshielded.state, new UnshieldedSettlement(o.unshielded.ops), queue, undefined, undefined, o.unshielded.revision);
  const delegated = new Map<bigint, { f: Facilitator; settlement: ShieldedDelegatedSettlement; stop: () => void }>();
  const scheme = new MidnightBatchFacilitatorScheme({
    [o.unshielded.contractAddress]: unshielded,
    [o.shielded.contractAddress]: (id) => delegated.get(id)?.f,
  }, [o.signer], {}, { revisions: { [o.shielded.contractAddress]: o.shielded.revision } });
  const fac = new x402Facilitator().register(o.network, scheme);
  const wire = facilitatorServer(fac);

  const delegate = async (g: { channelId: bigint; recordKey: bigint; payoutKey: CoinKey; payoutEncKey: string }) => {
    // Follow the delegated channel with its record key only (what the payee sees, for this channel).
    const st = shieldedChainState(o.shielded.contractAddress, indexerEventSource(o.shielded.pdp, o.shielded.contractAddress), o.shielded.access,
      new RecordKeyring(2).set(g.channelId, g.recordKey).reader());
    await st.ready();
    const settlement = new ShieldedDelegatedSettlement(o.shielded.ops, st);
    const { warning } = settlement.delegate(g); // SR-12: claim-only cannot settle an exit
    delegated.set(g.channelId, { f: new Facilitator(st, settlement, queue, undefined, undefined, o.shielded.revision), settlement, stop: () => st.stop() });
    o.onEvent?.({ event: 'delegated', grant: 'claim', channelId: g.channelId, ...(warning ? { warning } : {}) });
    return { warning };
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://local');
    if (req.method === 'POST' && url.pathname.startsWith('/delegations')) {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      try {
        const b = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const channelId = BigInt(b.channelId);
        let warning: string | undefined;
        if (url.pathname === '/delegations') {
          ({ warning } = await delegate({ channelId, recordKey: BigInt(b.recordKey), payoutKey: { bytes: Buffer.from(b.payoutKey, 'hex') }, payoutEncKey: String(b.payoutEncKey) }));
        } else if (url.pathname === '/delegations/close') {
          const d = delegated.get(channelId);
          if (!d) throw new Error(`channel ${channelId}: a close grant needs a claim grant first`);
          d.settlement.grantClose({ channelId, payeeSecret: Buffer.from(b.payeeSecret, 'hex') });
          o.onEvent?.({ event: 'delegated', grant: 'close', channelId });
        } else throw new Error('not found');
        res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true, ...(warning ? { warning } : {}) }));
      } catch (e) {
        res.writeHead(400, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: String((e as Error)?.message ?? e) }));
      }
      return;
    }
    wire.emit('request', req, res);
  });
  /** Startup: the revision check of both contracts (ContractRevisionError on a mismatch); run before serving. */
  const verifyRevisions = () => scheme.verifyRevisions();
  return { server, queue, verifyRevisions, stop: () => { for (const d of delegated.values()) d.stop(); } };
}
