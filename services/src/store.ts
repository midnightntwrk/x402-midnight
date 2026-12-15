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
 * Durable local storage for services: an atomically replaced JSON state file and
 * an append-only JSONL log, both fsynced before the call returns (the policy
 * signer persists `last` and `receiptHead` before answering; the payee writes the
 * receipt before serving).
 */
import { mkdirSync, openSync, writeSync, fsyncSync, closeSync, renameSync, readFileSync, existsSync } from 'node:fs';
import { open, type FileHandle } from 'node:fs/promises';
import path from 'node:path';

export const jsonReplacer = (_k: string, v: unknown) => (typeof v === 'bigint' ? `${v}n` : v);
export const jsonReviver = (_k: string, v: unknown) => (typeof v === 'string' && /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v);

export class DurableState<T> {
  constructor(private readonly file: string, private readonly initial: T) { mkdirSync(path.dirname(file), { recursive: true }); }

  load(): T {
    return existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8'), jsonReviver) : structuredClone(this.initial);
  }

  save(value: T) {
    const tmp = `${this.file}.tmp`;
    const fd = openSync(tmp, 'w', 0o600);
    try { writeSync(fd, JSON.stringify(value, jsonReplacer)); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, this.file);
    const dir = openSync(path.dirname(this.file), 'r');
    try { fsyncSync(dir); } finally { closeSync(dir); }
  }
}

export class AppendLog<T> {
  constructor(private readonly file: string) { mkdirSync(path.dirname(file), { recursive: true }); }

  append(rec: T) {
    const fd = openSync(this.file, 'a', 0o600);
    try { writeSync(fd, JSON.stringify(rec, jsonReplacer) + '\n'); fsyncSync(fd); } finally { closeSync(fd); }
  }

  readAll(): T[] {
    if (!existsSync(this.file)) return [];
    return readFileSync(this.file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l, jsonReviver));
  }
}

/**
 * Append-only JSONL log with group commit: records are queued in call order and flushed
 * by one write + one fsync per batch, off the event loop; each caller's promise resolves
 * only once its own record is on disk. A failed flush rejects every waiter in that batch.
 */
export class GroupCommitLog<T> {
  private readonly pending: string[] = [];
  private readonly waiters: Array<{ resolve: () => void; reject: (e: unknown) => void }> = [];
  private flushing?: Promise<void>;
  private fh?: FileHandle;
  private idle?: NodeJS.Timeout;
  /** Records per flush, for metrics. */
  readonly batchSizes: number[] = [];

  constructor(private readonly file: string) { mkdirSync(path.dirname(file), { recursive: true }); }

  /** Queues `rec` (order = call order) and resolves when it is durable. */
  append(rec: T): Promise<void> {
    this.pending.push(JSON.stringify(rec, jsonReplacer) + '\n');
    const done = new Promise<void>((resolve, reject) => this.waiters.push({ resolve, reject }));
    this.kick();
    return done;
  }

  private kick() {
    if (this.flushing) return;
    this.flushing = this.flush().finally(() => { this.flushing = undefined; if (this.pending.length) this.kick(); });
  }

  private async flush() {
    const lines = this.pending.splice(0), waiters = this.waiters.splice(0);
    try {
      this.fh ??= await open(this.file, 'a', 0o600);
      await this.fh.write(lines.join(''));
      await this.fh.sync();
      this.batchSizes.push(lines.length);
      for (const w of waiters) w.resolve();
    } catch (e) {
      for (const w of waiters) w.reject(e);
    }
    this.closeWhenIdle();
  }

  /**
   * The handle stays open while records keep coming, and is closed after a second without any. Node 26 refuses to
   * close a FileHandle during garbage collection (ERR_INVALID_STATE), so a log that is dropped must not hold one. The
   * pending timer keeps the log reachable until it has closed the handle; it does not keep the process alive.
   */
  private closeWhenIdle() {
    clearTimeout(this.idle);
    this.idle = setTimeout(() => {
      if (this.flushing || this.pending.length || !this.fh) return;
      const fh = this.fh;
      this.fh = undefined;
      fh.close().catch(() => undefined);
    }, 1_000);
    this.idle.unref();
  }

  readAll(): T[] {
    if (!existsSync(this.file)) return [];
    return readFileSync(this.file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l, jsonReviver));
  }
}

/** Serializes async sections (one at a time, FIFO). */
export class Mutex {
  private tail: Promise<unknown> = Promise.resolve();
  run<T>(fn: () => Promise<T> | T): Promise<T> {
    const r = this.tail.then(fn);
    this.tail = r.catch(() => undefined);
    return r;
  }
}
