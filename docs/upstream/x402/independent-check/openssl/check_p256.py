#!/usr/bin/env python3
# This file is part of x402-midnight.
# Copyright (C) Midnight Foundation
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#	https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Checks the P-256 section of the x402 Midnight test vectors with the `openssl` command-line tool.

    python3 -I docs/upstream/x402/independent-check/openssl/check_p256.py <vectors.json>

For each voucher (and each invalid case) it writes the voucher key as a PEM public key, the signature as a DER
ECDSA-Sig-Value and the 32-byte digest, then runs `openssl pkeyutl -verify` on the digest as given (no prehash, as the
contract's `secp256r1EcdsaVerify` has none). It also checks SHA-256(digestPreimage) == digest. Valid vouchers must
verify; invalid cases must not. Standard library only; it uses no code of the reference implementation.
"""
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# SubjectPublicKeyInfo DER prefix for an uncompressed P-256 point (id-ecPublicKey, prime256v1).
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def der_int(x: bytes) -> bytes:
    x = x.lstrip(b"\x00") or b"\x00"
    if x[0] & 0x80:
        x = b"\x00" + x
    return b"\x02" + bytes([len(x)]) + x


def der_sig(wire_hex: str) -> bytes:
    raw = bytes.fromhex(wire_hex)
    body = der_int(raw[:32]) + der_int(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def pem_key(sec1_hex: str) -> bytes:
    der = SPKI_PREFIX + bytes.fromhex(sec1_hex)
    b64 = base64.encodebytes(der).decode().replace("\n", "")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n").encode()


def openssl_verify(tmp: Path, key_pem: bytes, digest_hex: str, sig_hex: str) -> bool:
    (tmp / "pk.pem").write_bytes(key_pem)
    (tmp / "digest.bin").write_bytes(bytes.fromhex(digest_hex))
    (tmp / "sig.der").write_bytes(der_sig(sig_hex))
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(tmp / "pk.pem"),
                        "-in", str(tmp / "digest.bin"), "-sigfile", str(tmp / "sig.der")],
                       capture_output=True, text=True)
    return r.returncode == 0


def main() -> int:
    v = json.loads(Path(sys.argv[1]).read_text())["p256"]
    key = pem_key(v["voucherKey"]["wire"])
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    passed = failed = 0

    def check(ok: bool, what: str) -> None:
        nonlocal passed, failed
        print(("PASS  " if ok else "FAIL  ") + what)
        passed, failed = passed + ok, failed + (not ok)

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        for i, x in enumerate(v["vouchers"], 1):
            check(hashlib.sha256(bytes.fromhex(x["digestPreimage"])).hexdigest() == x["digest"],
                  f"voucher {i}: SHA-256(digestPreimage) == digest")
            check(openssl_verify(tmp, key, x["digest"], x["signature"]["wire"]),
                  f"voucher {i}: openssl pkeyutl -verify accepts the signature")
        for i, x in enumerate(v["invalid"], 1):
            check(not openssl_verify(tmp, key, x["digest"], x["signature"]["wire"]),
                  f"invalid {i}: openssl pkeyutl -verify refuses the signature (expected invalid)")
    print(f"== {passed} passed, {failed} failed ({version})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
