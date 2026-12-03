/**
 * Voucher signers for the M0 spike (tests and bench).
 *
 * DigestSigner is the shape a cloud KMS / HSM exposes for ECDSA P-256: it holds
 * the private key, publishes the public key, and signs a 32-byte SHA-256 digest
 * it is handed (AWS KMS MessageType=DIGEST, GCP asymmetricSign with a digest).
 * LocalP256Kms simulates one in process so a real KMS can be swapped in behind
 * the same interface later (SPEC: "P-256 build may simulate a KMS locally").
 */
import { p256 } from '@noble/curves/nist.js';
import type { Secp256r1Point } from '@midnight-ntwrk/compact-runtime';

export interface P256Signature { r: bigint; s: bigint }

export interface DigestSigner {
  publicKey(): Promise<Secp256r1Point>;
  signDigest(digest: Uint8Array): Promise<P256Signature>;
}

export class LocalP256Kms implements DigestSigner {
  readonly #sk: Uint8Array;
  constructor(sk: Uint8Array = p256.utils.randomSecretKey()) { this.#sk = sk; }

  async publicKey(): Promise<Secp256r1Point> {
    const { x, y } = p256.Point.fromBytes(p256.getPublicKey(this.#sk, false)).toAffine();
    return { x, y, identity: false };
  }

  async signDigest(digest: Uint8Array): Promise<P256Signature> {
    if (digest.length !== 32) throw new Error('digest must be 32 bytes');
    // prehash: false -- the digest is already SHA-256; sign it as-is, like a KMS DIGEST call.
    const { r, s } = p256.Signature.fromBytes(p256.sign(digest, this.#sk, { prehash: false }));
    return { r, s };
  }
}
