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
