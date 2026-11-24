/**
 * Which transaction a settlement sent, as soon as it is sent. The wallet facade returns the transaction id only once
 * the transaction is final, so a caller that must answer before finality (x402 `settlement_pending`, spec "POST
 * /settle") listens here: `onSubmitted(cb, fn)` runs `fn`, and every transaction submitted inside it reports its id to
 * `cb` just before it goes to the node (again, with the new id, if the fee policy replaces it after a 138).
 */
import { AsyncLocalStorage } from 'node:async_hooks';

const listener = new AsyncLocalStorage<(txId: string) => void>();

export const onSubmitted = <T>(cb: (txId: string) => void, fn: () => Promise<T>): Promise<T> => listener.run(cb, fn);

/** Called by the submit path (and by test doubles) with the id of the transaction being sent. */
export function reportSubmitted(txId: string | undefined) {
  if (!txId) return;
  try { listener.getStore()?.(txId); } catch { /* a listener never breaks a submission */ }
}

/** The id the node and the indexer know a ledger transaction by (the last of its identifiers), when it has one. */
export function txIdentifier(tx: any): string | undefined {
  try { const ids = tx?.identifiers?.(); return ids?.length ? String(ids[ids.length - 1]) : undefined; } catch { return undefined; }
}
