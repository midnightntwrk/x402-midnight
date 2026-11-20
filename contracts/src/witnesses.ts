/**
 * Private state and witnesses for the channel contract (both builds).
 *
 * The funder (treasury) holds funderSecret; the payee holds payeeSecret. Each
 * party runs the contract with only its own secret. The contract stores the
 * domain-separated persistentHash of each secret (funderAuth / payeeAuth) and
 * checks it on funder- and payee-only circuits (SPEC rule 4). claim and
 * finalizeExit need neither secret.
 */
import type { WitnessContext } from '@midnight-ntwrk/compact-runtime';

export interface ChannelPrivateState {
  readonly funderSecret?: Uint8Array;
  readonly payeeSecret?: Uint8Array;
}

const need = (v: Uint8Array | undefined, what: string): Uint8Array => {
  if (!v || v.length !== 32) throw new Error(`${what} is not available in this party's private state`);
  return v;
};

export const witnesses = {
  funderSecret: ({ privateState }: WitnessContext<any, ChannelPrivateState>): [ChannelPrivateState, Uint8Array] =>
    [privateState, need(privateState.funderSecret, 'funderSecret')],
  payeeSecret: ({ privateState }: WitnessContext<any, ChannelPrivateState>): [ChannelPrivateState, Uint8Array] =>
    [privateState, need(privateState.payeeSecret, 'payeeSecret')],
};
