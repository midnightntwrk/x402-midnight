/** SR-09: the devnet's per-process private-state password always passes midnight-js's validator. */
import { describe, it, expect } from 'vitest';
import { validatePassword } from '@midnight-ntwrk/midnight-js-utils';
import { privateStatePassword } from '../src/providers.js';

describe('private-state password', () => {
  it('devnet: a random per-process password that midnight-js accepts, stable within the process; off the devnet it is required', () => {
    delete process.env.MN_PRIVATE_STATE_PASSWORD;
    const p = privateStatePassword('local');
    expect(() => validatePassword(p)).not.toThrow();
    expect(privateStatePassword('local')).toBe(p);
    expect(() => privateStatePassword('stagenet')).toThrow(/MN_PRIVATE_STATE_PASSWORD is required/);
  });
});
