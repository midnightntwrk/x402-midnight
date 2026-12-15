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
 * The indexer event source keeps delivering when the live stream goes quiet without an error (Stagenet, 2026-10-20:
 * a channel open landed but the stream never delivered it, so the opener timed out).
 */
import { describe, it, expect } from 'vitest';

process.env.MN_EVENT_POLL_MS = '50';
const { indexerEventSource } = await import('../src/chain-state.js');

const ev = (id: number) => ({ id, transactionId: id * 10, name: 'n', payload: 'p' });

/** A fake indexer: `events` is what HTTP queries see; the stream delivers only what `emit` pushes. */
function fakeIndexer(events: ReturnType<typeof ev>[]) {
  let next: ((e: unknown) => void) | undefined;
  return {
    events,
    emit: (e: unknown) => next?.(e),
    async queryContractEvents(_f: unknown, { limit, offset }: { limit: number; offset: number }) { return events.slice(offset, offset + limit); },
    contractEventsObservable() {
      return { subscribe: (o: { next: (e: unknown) => void }) => { next = o.next; return { unsubscribe: () => { next = undefined; } }; } };
    },
  };
}
const until = async (f: () => boolean) => { for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 20)); };

describe('indexerEventSource', () => {
  it('delivers history, then an event the silent stream never sends (by polling)', async () => {
    const idx = fakeIndexer([ev(1), ev(2)]);
    const got: number[] = [];
    const h = await indexerEventSource(idx, 'c').start((e) => got.push(e.id), () => { throw new Error('no error expected'); });
    expect(h.lastExistingId).toBe(2);
    idx.events.push(ev(7)); // landed on chain; the stream stays quiet
    await until(() => got.includes(7));
    h.stop();
    expect(got).toEqual([1, 2, 7]);
  });

  it('passes on events from both sources; the projection deduplicates by id', async () => {
    const idx = fakeIndexer([ev(1)]);
    const got: number[] = [];
    const h = await indexerEventSource(idx, 'c').start((e) => got.push(e.id), () => undefined);
    idx.events.push(ev(3));
    idx.emit(ev(3)); // the stream delivers it too
    await until(() => got.filter((x) => x === 3).length >= 2);
    idx.events.push(ev(4), ev(5));
    await until(() => got.includes(5));
    h.stop();
    expect(new Set(got)).toEqual(new Set([1, 3, 4, 5]));
    expect(got.indexOf(4)).toBeLessThan(got.indexOf(5));
  });

  it('stops polling on stop()', async () => {
    const idx = fakeIndexer([]);
    const got: number[] = [];
    const h = await indexerEventSource(idx, 'c').start((e) => got.push(e.id), () => undefined);
    h.stop();
    idx.events.push(ev(9));
    await new Promise((r) => setTimeout(r, 200));
    expect(got).toEqual([]);
  });
});
