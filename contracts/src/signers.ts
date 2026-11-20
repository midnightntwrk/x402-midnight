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
import { ed25519 } from '@noble/curves/ed25519.js';
import type { Curve25519Point, Secp256r1Point } from '@midnight-ntwrk/compact-runtime';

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

/** Compact's Ed25519Signature: commitment point r and response scalar s. */
export interface Ed25519Sig { r: Curve25519Point; s: bigint }

export interface MessageSigner {
  publicKey(): Promise<Curve25519Point>;
  signMessage(msg: Uint8Array): Promise<Ed25519Sig>;
}

const leBytesToBigint = (b: Uint8Array) => b.reduceRight((acc, byte) => (acc << 8n) | BigInt(byte), 0n);

/**
 * Plain RFC 8032 Ed25519, in process. A standard 64-byte signature is R (32-byte
 * point encoding) || S (32-byte little-endian scalar); Compact takes R decoded
 * to an affine Curve25519Point and S as a Curve25519Scalar (exports.md v0.35.0).
 */
export class LocalEd25519Signer implements MessageSigner {
  readonly #sk: Uint8Array;
  constructor(sk: Uint8Array = ed25519.utils.randomSecretKey()) { this.#sk = sk; }

  async publicKey(): Promise<Curve25519Point> {
    const { x, y } = ed25519.Point.fromBytes(ed25519.getPublicKey(this.#sk)).toAffine();
    return { x, y };
  }

  async signMessage(msg: Uint8Array): Promise<Ed25519Sig> {
    const sig = ed25519.sign(msg, this.#sk);
    const { x, y } = ed25519.Point.fromBytes(sig.slice(0, 32)).toAffine();
    return { r: { x, y }, s: leBytesToBigint(sig.slice(32, 64)) };
  }
}
