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

"""
Independent verifier for the x402 Midnight batch-settlement test vectors
(Jubjub Schnorr build; plus the records section and the P-256 build's preimages).

Pure Python 3.11 standard library. It uses NO project code and NO Midnight
JS/WASM runtime. Every primitive is re-implemented from Midnight's published
Rust sources (the midnightntwrk/midnight-ledger and midnightntwrk/midnight-zk
repositories):

  BLS12-381 scalar field Fr (Jubjub base field)
      midnight-zk/curves/src/bls12_381/fq.rs:1-3   (modulus q)
      midnight-zk/curves/src/bls12_381/fq.rs:649   (from_raw = canonical LE u64 limbs)

  transient_hash(&[Fr]) -> Fr
      midnight-ledger/transient-crypto/src/hash.rs:76-81
          = <PoseidonChip<outer::Scalar> as HashCPU>::hash
      midnight-zk/circuits/src/hash/poseidon/mod.rs:131-137   HashCPU::hash = init(Some(len)); absorb; squeeze
      midnight-zk/circuits/src/hash/poseidon/poseidon_cpu.rs:131-183  sponge (capacity cell = len, rate 2, no padding)
      midnight-zk/circuits/src/hash/poseidon/poseidon_cpu.rs:51-124   permutation (full / partial rounds)
      midnight-zk/circuits/src/hash/poseidon/poseidon_cpu.rs:317-330  reference permutation without round skips
      midnight-zk/circuits/src/hash/poseidon/constants/mod.rs:17-26   WIDTH=3, RATE=2, R_F=8, R_P=60
      midnight-zk/circuits/src/hash/poseidon/constants/blstrs.rs:14-21 constants = Grain LFSR,
          `generate_parameters_grain.sage 1 0 255 3 8 60 <q>` (daira/pasta-hadeshash).
      The round constants and MDS are regenerated here from the Grain LFSR. If the
      Rust constants file is present it is also parsed and compared.

  Jubjub (embedded curve)
      midnight-zk/curves/src/jubjub/curve.rs:382-389   EDWARDS_D = -(10240/10241)
      midnight-zk/circuits/src/ecc/curves.rs:134-147   a = -1 (q - 1), d
      midnight-zk/curves/src/jubjub/fr.rs:1-3          subgroup order r
      midnight-zk/curves/src/jubjub/curve.rs:1373-1393 JubjubAffine::generator() = (u0, 11)
      midnight-zk/curves/src/jubjub/curve.rs:1319-1321 JubjubSubgroup::generator() = clear_cofactor(gen)
      midnight-zk/curves/src/jubjub/curve.rs:707-709   mul_by_cofactor = double^3  (x8)
      midnight-ledger/transient-crypto/src/curve.rs:63-73,505-508  EmbeddedGroupAffine::generator()
          = embedded::Affine (JubjubSubgroup)::generator()
      midnight-zk/circuits/src/ecc/curves.rs:104-106   coordinates() = (u, v)  => JubjubPoint x=u, y=v
      midnight-ledger/transient-crypto/src/fab.rs:114-121,129-145 Value of a point = [x, y]

  Scalar reduction, ZKIR v3 (default here; compactc 0.35.0 --feature-zkir-v3 emits ZKIR 3.1 with an
  explicit `jubjub_scalar_from_native` op before ec_mul / ec_mul_generator, see compile_probe/out_v3):
      ~/.cargo/git/checkouts/midnight-zkir-d3b0dbbf065d6ece/39bebaa/zkir/src/ir.rs:1165-1174 (doc: reduce mod r)
      .../zkir/src/ir_vm.rs:642-646 (off-circuit), :1346-1353 (in-circuit biguint div_rem)
      .../zkir/src/ir_instructions/encode.rs:253-274 ; midnight-zk/curves/src/jubjub/fr.rs:294-307
  Scalar reduction for ec_mul / ec_mul_generator (ZKIR v2, which compactc 0.35.0 emits by default; --zkir v2)
      midnight-ledger/zkir/src/ir_vm.rs:460-465   EmbeddedGroupAffine * Fr (off-circuit)
      midnight-ledger/transient-crypto/src/curve.rs:411-424  Mul<Fr>: reduce Fr mod r by subtraction
      midnight-ledger/zkir/src/ir_vm.rs:740-756 + midnight-zk/circuits/src/ecc/native/edwards_chip.rs:1059-1067
          in-circuit: full LE bit decomposition of the Fr, MSM => same as (value mod r)

  Field representation of a 32-byte array (for the domain tag)
      midnight-ledger/transient-crypto/src/repr.rs:165-201   [u8; N] FieldRepr
      midnight-ledger/transient-crypto/src/fab.rs:500-511    Bytes{length} value atom FieldRepr
      midnight-ledger/transient-crypto/src/curve.rs:192-196  FR_BYTES_STORED = 31

  Schnorr verification (Compact stdlib jubjubSchnorrVerify<5>, as compiled by compactc 0.35.0;
  see compile_probe/ next to this file):
      assert pk != identity(0,1);
      c = transient_hash([R.x, R.y, pk.x, pk.y, msg_0..msg_4])
      valid iff ec_mul_generator(response) == ec_add(R, ec_mul(pk, c))

  Field representation of ContractAddress (struct { bytes: Bytes<32> })
      midnight-ledger/coin-structure/src/contract.rs:39,49  derive(FieldRepr) over HashOutput
      midnight-ledger/transient-crypto/src/hash.rs:28-35     HashOutput -> [u8; 32] FieldRepr

What it checks (x402 scheme definitions are spec text supplied with the task, not Midnight sources;
every hash is computed with the Poseidon above). domainOf(t) = transient_hash(field_repr(pad32(t))).
  --tags v0.2 (default): x402:midnight:batch:{voucher,contract-tag,channel-id,receipt}
  --tags v0.1          : mn-x402:{voucher,contract-tag,channel-id}:v1, untagged receipt step
  * jubjub: voucherKey on curve/subgroup, signingKey*G == voucherKey; domainTag; contractTag =
    H([domainOf(contract-tag), ContractAddress]); channelId = H([domainOf(channel-id), funderAuth,
    payeeAuth, nonce]); per voucher requestHash v1 = SHA-256(METHOD\nurl\nbodyHash\nnonce)[:31] BE,
    receipt chain head' = H([domainOf(receipt)?, head, requestHash, charge]) from 0, cumulative,
    digest = [domainTag, contractTag, channelId, cumulative, receiptHead]; Schnorr over the recomputed
    digest under ZKIR v3 and v2 semantics; invalid cases (incl. their contractTag) must not verify.
  * receiptChain.domain == domainOf(receipt tag).
  * requestHashV2.cases: bodySha256, v1 hash and v2 hash
    SHA-256(TAG\nMETHOD\npath\nbodyHash\nnonce\nagentId)[:31] BE.
  * requestHashServerId (v0.3): tag == x402:midnight:batch:request:rid; per case requestId is 32-64
    lowercase hex and requestHash = SHA-256(TAG\nrequestId\nnonce[\nagentId])[:31] BE; the receipt
    step from its previous head with the tagged receipt chain.
  * records (midnight-batch-settlement/v1): publicKey == secret*G per recipient; R == r*G;
    recordBase = H([domainOf(record-base), channelId, seq]); slot = H([domainOf(record-slot),
    recordBase, who]) (auditor 0, funder 1, payee 2); K = H([domainOf(record), (secret*R).x,
    (secret*R).y]); plaintext[i] = ciphertext[i] - H([domainOf(keystream), K, i]) mod q, i = 0..9,
    equals the vector's plaintext, plaintext[0] == actionCode.
  * p256: tags/channelId recomputed; SHA-256(digestPreimage) == digest; preimage = 32-byte LE
    domainTag || contractTag || channelId || 16-byte LE cumulative || 32-byte LE receiptHead;
    textbook ECDSA P-256 (FIPS 186-4 curve constants, e = digest big-endian) verify/refuse.
Field values may be decimal strings or 0x-prefixed big-endian hex (both accepted).

Usage:  python3 verify_jubjub_vectors.py <vectors.json> [--tags v0.1|v0.2] [--zkir v3|v2]
                                         [--rust-constants <blstrs.rs>] [--no-p256]
Exit status 0 iff every check passes.
"""

import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Fields
# ---------------------------------------------------------------------------

# BLS12-381 scalar field (midnight-zk/curves/src/bls12_381/fq.rs:2-3)
Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
# Jubjub prime-order subgroup order (midnight-zk/curves/src/jubjub/fr.rs:2-3)
R_ORDER = 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7


def fadd(a, b):
    return (a + b) % Q


def fmul(a, b):
    return (a * b) % Q


def finv(a):
    if a % Q == 0:
        raise ZeroDivisionError("inverse of zero in Fr")
    return pow(a, Q - 2, Q)


def from_raw(limbs):
    """midnight_curves from_raw: little-endian u64 limbs of the canonical integer."""
    return sum(l << (64 * i) for i, l in enumerate(limbs)) % Q


# ---------------------------------------------------------------------------
# Poseidon parameters (constants/mod.rs:17-26)
# ---------------------------------------------------------------------------

WIDTH = 3
RATE = 2
NB_FULL_ROUNDS = 8
NB_PARTIAL_ROUNDS = 60
ALPHA = 5  # x.square().square() * x  (poseidon_cpu.rs:64, :99)


def _grain_stream(field=1, sbox=0, n=255, t=WIDTH, rf=NB_FULL_ROUNDS, rp=NB_PARTIAL_ROUNDS):
    """Grain LFSR exactly as in the Poseidon reference generate_parameters_grain.sage."""
    init = (bin(field)[2:].zfill(2) + bin(sbox)[2:].zfill(4) + bin(n)[2:].zfill(12)
            + bin(t)[2:].zfill(12) + bin(rf)[2:].zfill(10) + bin(rp)[2:].zfill(10))
    bits = [int(c) for c in init] + [1] * 30
    assert len(bits) == 80

    def clock():
        nb = bits[62] ^ bits[51] ^ bits[38] ^ bits[23] ^ bits[13] ^ bits[0]
        bits.pop(0)
        bits.append(nb)
        return nb

    for _ in range(160):
        clock()
    while True:
        b = clock()
        while b == 0:
            clock()
            b = clock()
        yield clock()


def _grain_bits(gen, nbits):
    v = 0
    for _ in range(nbits):
        v = (v << 1) | next(gen)
    return v


def generate_poseidon_constants():
    """Round constants (rejection sampled < q), then Cauchy MDS 1/(x_i + y_j)
    from the same LFSR stream, as `sage generate_parameters_grain.sage 1 0 255 3 8 60 q`."""
    g = _grain_stream()
    rc = []
    for _ in range((NB_FULL_ROUNDS + NB_PARTIAL_ROUNDS) * WIDTH):
        v = _grain_bits(g, 255)
        while v >= Q:
            v = _grain_bits(g, 255)
        rc.append(v)
    rand = [_grain_bits(g, 255) % Q for _ in range(2 * WIDTH)]
    assert len(set(rand)) == len(rand)
    xs, ys = rand[:WIDTH], rand[WIDTH:]
    mds = [[finv((xs[i] + ys[j]) % Q) for j in range(WIDTH)] for i in range(WIDTH)]
    rounds = [rc[i * WIDTH:(i + 1) * WIDTH] for i in range(NB_FULL_ROUNDS + NB_PARTIAL_ROUNDS)]
    return rounds, mds


def parse_rust_constants(path):
    """Parse constants/blstrs.rs (from_raw limbs). Returns (rounds, mds) or None."""
    txt = open(path).read()
    pat = re.compile(r"from_raw\(\[\s*(0x[0-9a-fA-F_]+),\s*(0x[0-9a-fA-F_]+),\s*"
                     r"(0x[0-9a-fA-F_]+),\s*(0x[0-9a-fA-F_]+),?\s*\]\)")
    mds_pos = txt.index("const MDS")
    vals_rc = [from_raw([int(x.replace("_", ""), 16) for x in m.groups()])
               for m in pat.finditer(txt[:mds_pos])]
    vals_mds = [from_raw([int(x.replace("_", ""), 16) for x in m.groups()])
                for m in pat.finditer(txt[mds_pos:])]
    rounds = [vals_rc[i * WIDTH:(i + 1) * WIDTH] for i in range(len(vals_rc) // WIDTH)]
    mds = [vals_mds[i * WIDTH:(i + 1) * WIDTH] for i in range(WIDTH)]
    return rounds, mds


ROUND_CONSTANTS, MDS = generate_poseidon_constants()


def _linear_layer(state, constants):
    # poseidon_cpu.rs:51-59 : new[i] = constants[i] + sum_j MDS[i][j] * state[j]
    return [(constants[i] + sum(MDS[i][j] * state[j] for j in range(WIDTH))) % Q
            for i in range(WIDTH)]


def poseidon_permutation(state):
    """Reference permutation without round skips (poseidon_cpu.rs:317-330, 63-71, 98-102)."""
    state = [(x + k) % Q for x, k in zip(state, ROUND_CONSTANTS[0])]
    last = NB_FULL_ROUNDS + NB_PARTIAL_ROUNDS - 1

    def full_round(ri, s):
        s = [pow(x, ALPHA, Q) for x in s]
        nxt = [0] * WIDTH if ri == last else ROUND_CONSTANTS[ri + 1]
        return _linear_layer(s, nxt)

    def partial_round(ri, s):
        s = list(s)
        s[WIDTH - 1] = pow(s[WIDTH - 1], ALPHA, Q)  # S-box on the LAST cell
        return _linear_layer(s, ROUND_CONSTANTS[ri + 1])

    for ri in range(NB_FULL_ROUNDS // 2):
        state = full_round(ri, state)
    for ri in range(NB_FULL_ROUNDS // 2, NB_FULL_ROUNDS // 2 + NB_PARTIAL_ROUNDS):
        state = partial_round(ri, state)
    for ri in range(NB_FULL_ROUNDS // 2 + NB_PARTIAL_ROUNDS, NB_FULL_ROUNDS + NB_PARTIAL_ROUNDS):
        state = full_round(ri, state)
    return state


def transient_hash(elems):
    """transient_hash = PoseidonChip::hash (mod.rs:131-137, poseidon_cpu.rs:131-183).
    Fixed-length sponge: register = [0, 0, len]; absorb in chunks of RATE=2 by
    addition into cells 0..1, permute after each chunk; output register[0]."""
    elems = [e % Q for e in elems]
    reg = [0] * WIDTH
    reg[RATE] = len(elems)
    for i in range(0, len(elems), RATE):
        for k, v in enumerate(elems[i:i + RATE]):
            reg[k] = (reg[k] + v) % Q
        reg = poseidon_permutation(reg)
    return reg[0]


# ---------------------------------------------------------------------------
# FieldRepr of byte arrays (repr.rs:165-201; fab.rs:500-511)
# ---------------------------------------------------------------------------

FR_BYTES_STORED = 31


def field_repr_bytes(data: bytes):
    """[u8] FieldRepr: peel the stray (len % 31) tail first, then 31-byte chunks
    from the end; each chunk is a little-endian integer."""
    out = []
    s = data
    while s:
        n = len(s)
        stray = n % FR_BYTES_STORED
        if stray:
            out.append(int.from_bytes(s[n - stray:], "little"))
            s = s[:n - stray]
        else:
            start = n - min(FR_BYTES_STORED, n)
            out.append(int.from_bytes(s[start:], "little"))
            s = s[:start]
    return out


def field_repr_bytes_atom(data: bytes, length: int):
    """fab.rs:500-511 (Compact Bytes<length> value): value atom is normalized
    (trailing zeros stripped), chunked by 31 from the start, reversed, and
    zero-prepended to ceil(length/31) elements."""
    atom = data.rstrip(b"\x00")
    chunks = [int.from_bytes(atom[i:i + FR_BYTES_STORED], "little")
              for i in range(0, len(atom), FR_BYTES_STORED)]
    prepend = -(-length // FR_BYTES_STORED) - (-(-len(atom) // FR_BYTES_STORED))
    return [0] * prepend + list(reversed(chunks))


def pad32(s: str) -> bytes:
    b = s.encode("utf-8")
    assert len(b) <= 32
    return b + b"\x00" * (32 - len(b))


# ---------------------------------------------------------------------------
# Jubjub twisted Edwards curve: a*u^2 + v^2 = 1 + d*u^2*v^2, a = -1
# ---------------------------------------------------------------------------

EDWARDS_A = from_raw([0xFFFFFFFF00000000, 0x53BDA402FFFE5BFE,
                      0x3339D80809A1D805, 0x73EDA753299D7D48])  # ecc/curves.rs:135-140
EDWARDS_D = from_raw([0x01065FD6D6343EB1, 0x292D7F6D37579D26,
                      0xF5FD9207E6BD7FD4, 0x2A9318E74BFA2B48])  # jubjub/curve.rs:384-389
IDENTITY = (0, 1)

# JubjubAffine::generator() (jubjub/curve.rs:1373-1393)
GEN_FULL = (from_raw([0xE4B3D35DF1A7ADFE, 0xCAF55D1B29BF81AF,
                      0x8B0F03DDD60A8187, 0x62EDCBB8BF3787C8]),
            from_raw([0xB, 0, 0, 0]))


def on_curve(p):
    u, v = p
    u2, v2 = u * u % Q, v * v % Q
    return (EDWARDS_A * u2 + v2) % Q == (1 + EDWARDS_D * u2 % Q * v2) % Q


def ec_add(p1, p2):
    (u1, v1), (u2, v2) = p1, p2
    t = EDWARDS_D * u1 % Q * u2 % Q * v1 % Q * v2 % Q
    u3 = (u1 * v2 + v1 * u2) % Q * finv((1 + t) % Q) % Q
    v3 = (v1 * v2 - EDWARDS_A * u1 * u2) % Q * finv((1 - t) % Q) % Q
    return (u3, v3)


def ec_mul(p, k):
    acc = IDENTITY
    add = p
    while k > 0:
        if k & 1:
            acc = ec_add(acc, add)
        add = ec_add(add, add)
        k >>= 1
    return acc


def in_subgroup(p):
    return ec_mul(p, R_ORDER) == IDENTITY


# JubjubSubgroup::generator() = clear_cofactor = double().double().double()
G = ec_add(ec_add(ec_add(GEN_FULL, GEN_FULL), ec_add(GEN_FULL, GEN_FULL)),
           ec_add(ec_add(GEN_FULL, GEN_FULL), ec_add(GEN_FULL, GEN_FULL)))


def scalar_from_field_v2(f):
    """ZKIR v2 (default compactc output): ec_mul / ec_mul_generator take the Fr
    directly; EmbeddedGroupAffine * Fr reduces it mod r by repeated subtraction
    (midnight-ledger/transient-crypto/src/curve.rs:411-424, zkir/src/ir_vm.rs:460-465)."""
    rhs = f % Q
    while rhs >= R_ORDER:
        rhs -= R_ORDER
    return rhs


def scalar_from_field_v3(f):
    """ZKIR v3 (--feature-zkir-v3, ZKIR 3.1): the compiler emits an explicit
    `jubjub_scalar_from_native` instruction (JubjubScalarFromNative), which is
    native_to_jubjub_scalar = JubjubFr::from_bytes_wide(le32(f) || 0^32), i.e.
    the 512-bit little-endian integer reduced mod r; in-circuit: biguint div_rem by r.
    (midnight-zkir 39bebaa zkir/src/ir.rs:1165-1174, ir_vm.rs:642-646, 1346-1353,
    ir_instructions/encode.rs:253-274; midnight-zk curves/src/jubjub/fr.rs:294-307)"""
    wide = (f % Q).to_bytes(32, "little") + b"\x00" * 32
    return int.from_bytes(wide, "little") % R_ORDER


SCALAR_FROM_FIELD = {"v2": scalar_from_field_v2, "v3": scalar_from_field_v3}
scalar_from_field = scalar_from_field_v3


def schnorr_verify(msg, ann, resp, pk, zkir="v3"):
    """Compact stdlib jubjubSchnorrVerify<N> (as emitted to ZKIR by compactc 0.35.0)."""
    conv = SCALAR_FROM_FIELD[zkir]
    if pk == IDENTITY:
        return False, "pk is identity (stdlib asserts)"
    c = transient_hash([ann[0], ann[1], pk[0], pk[1]] + list(msg))
    lhs = ec_mul(G, conv(resp))
    rhs = ec_add(ann, ec_mul(pk, conv(c)))
    return lhs == rhs, "c=%d%s" % (c, " (c >= r, reduced)" if c >= R_ORDER else "")


# ---------------------------------------------------------------------------
# x402 batch-settlement derivations (Compact definitions supplied by the scheme)
# ---------------------------------------------------------------------------

TAG_SETS = {
    "v0.1": {"voucher": "mn-x402:voucher:v1",
             "contract": "mn-x402:contract-tag:v1",
             "channel": "mn-x402:channel-id:v1",
             "receipt": None},
    "v0.2": {"voucher": "x402:midnight:batch:voucher",
             "contract": "x402:midnight:batch:contract-tag",
             "channel": "x402:midnight:batch:channel-id",
             "receipt": "x402:midnight:batch:receipt"},
}


def bytes32_repr(b: bytes):
    """Field repr of a Compact Bytes<32> (and of ContractAddress { bytes: Bytes<32> },
    whose Rust counterpart derives FieldRepr over HashOutput([u8; 32]):
    coin-structure/src/contract.rs:39,49; transient-crypto/src/hash.rs:28-35)."""
    assert len(b) == 32
    a = field_repr_bytes(b)
    assert a == field_repr_bytes_atom(b, 32)
    return a


def domain_of(tag: str) -> int:
    return transient_hash(bytes32_repr(pad32(tag)))


def contract_tag_of(tags, contract_address: bytes) -> int:
    # transientHash<[Field, ContractAddress]>([domainOf(contract-tag), contractAddress])
    return transient_hash([domain_of(tags["contract"])] + bytes32_repr(contract_address))


def channel_id_of(tags, funder_auth: bytes, payee_auth: bytes, nonce: int) -> int:
    # transientHash<[Field, Bytes<32>, Bytes<32>, Field]>([domainOf(channel-id), funderAuth, payeeAuth, nonce])
    return transient_hash([domain_of(tags["channel"])] + bytes32_repr(funder_auth)
                          + bytes32_repr(payee_auth) + [nonce % Q])


def receipt_step(tags, head: int, request_hash: int, charge: int) -> int:
    if tags["receipt"] is None:
        return transient_hash([head, request_hash, charge])
    return transient_hash([domain_of(tags["receipt"]), head, request_hash, charge])


def sha256(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


def request_hash_v1(method, url, body_sha256_hex, nonce) -> int:
    pre = "%s\n%s\n%s\n%s" % (method.upper(), url, body_sha256_hex, nonce)
    return int.from_bytes(sha256(pre.encode("utf-8"))[:31], "big")


def request_hash_v2(tag, method, path, body_sha256_hex, nonce, agent_id) -> int:
    pre = "%s\n%s\n%s\n%s\n%s\n%s" % (tag, method.upper(), path, body_sha256_hex, nonce, agent_id)
    return int.from_bytes(sha256(pre.encode("utf-8"))[:31], "big")


RID_TAG = "x402:midnight:batch:request:rid"


def request_hash_server_id(request_id, nonce, agent_id=None) -> int:
    parts = [RID_TAG, request_id, nonce] + ([agent_id] if agent_id is not None else [])
    return int.from_bytes(sha256("\n".join(parts).encode("utf-8"))[:31], "big")


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

class Report:
    def __init__(self):
        self.fails = 0
        self.passes = 0

    def check(self, name, ok, detail=""):
        if ok:
            self.passes += 1
        else:
            self.fails += 1
        print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if detail else ""))
        return ok


def point_of(obj):
    return (_int(obj["x"]) % Q, _int(obj["y"]) % Q)


def _opt(args, name, default):
    if name in args:
        i = args.index(name)
        val = args[i + 1]
        del args[i:i + 2]
        return val
    return default


def _hexbytes(s):
    s = s[2:] if s.startswith("0x") else s
    return bytes.fromhex(s)


def _int(x):
    if isinstance(x, str) and x.lower().startswith("0x"):
        return int(x, 16)
    return int(x)


def check_request_hash_v2(rep, section):
    """Optional `requestHashV2` section. Accepted shapes: {"tag": T, <list key>: [entries]}
    where the list key is one of cases/vectors/entries/requests, or a single entry inline.
    Entry fields: method, path (or url), body or bodySha256/bodyHash, nonce, agentId
    (optionally nested under "request"); expected hash under
    requestHashV2/requestHash/expected/hash (decimal or 0x-hex)."""
    tag = section.get("tag")
    entries = None
    for k in ("cases", "vectors", "entries", "requests"):
        if isinstance(section.get(k), list):
            entries = section[k]
            break
    if entries is None:
        entries = [section]
    for n, e in enumerate(entries, 1):
        t = e.get("tag", tag)
        req = e.get("request", e)
        path = req.get("path", req.get("url"))
        if "bodySha256" in req or "bodyHash" in req:
            bh = req.get("bodySha256", req.get("bodyHash")).lower()
        else:
            bh = sha256(req.get("body", "").encode("utf-8")).hex()
        expected = next((e[k] for k in ("requestHashV2", "requestHash", "expected", "hash") if k in e), None)
        agent = req.get("agentId", e.get("agentId"))
        if t is None or expected is None or path is None or agent is None:
            rep.check("requestHashV2 entry %d: has tag, path, agentId and expected hash" % n, False,
                      "unrecognized shape: keys %s" % sorted(e))
            continue
        if "body" in req and ("bodySha256" in req or "bodyHash" in req):
            rep.check("requestHashV2 case %d: bodySha256 == SHA-256(body)" % n,
                      bh == sha256(req["body"].encode("utf-8")).hex())
        got = request_hash_v2(t, req["method"], path, bh, req["nonce"], agent)
        rep.check("requestHashV2 case %d: v2 hash recomputed (tag %r, %s %s)" % (n, t, req["method"], path),
                  got == _int(expected), "computed 0x%064x" % got)
        if "requestHashV1" in e:
            got1 = request_hash_v1(req["method"], path, bh, req["nonce"])
            rep.check("requestHashV2 case %d: v1 hash recomputed" % n, got1 == _int(e["requestHashV1"]),
                      "computed 0x%064x" % got1)


def check_request_hash_server_id(rep, section, tags):
    """Optional `requestHashServerId` section (binding v0.3): a request hash bound to the resource
    server's request id, for clients that cannot see the HTTP request."""
    import re
    rep.check("requestHashServerId: tag == %r" % RID_TAG, section.get("tag") == RID_TAG, repr(section.get("tag")))
    for n, c in enumerate(section.get("cases", []), 1):
        rep.check("requestHashServerId case %d: requestId is 32-64 lowercase hex, nonce 16-64" % n,
                  bool(re.fullmatch(r"[0-9a-f]{32,64}", c["requestId"])) and bool(re.fullmatch(r"[0-9a-f]{16,64}", c["nonce"])))
        got = request_hash_server_id(c["requestId"], c["nonce"], c.get("agentId"))
        rep.check("requestHashServerId case %d: hash recomputed (%s agent)" % (n, "with" if "agentId" in c else "no"),
                  got == _int(c["requestHash"]), "computed 0x%064x" % got)
    st = section.get("receiptStep")
    if st is not None:
        rh = _int(st["requestHash"])
        rep.check("requestHashServerId receipt step: its requestHash is case 1's", rh == _int(section["cases"][0]["requestHash"]))
        head = receipt_step(tags, _int(st["previousReceiptHead"]), rh, _int(st["charge"]))
        rep.check("requestHashServerId receipt step: receiptHead == H([domainOf(receipt), prev, requestHash, charge])",
                  head == _int(st["receiptHead"]), "computed 0x%064x" % head)


RECIPIENTS = ("auditor", "funder", "payee")  # who = 0, 1, 2
RECORD_LEN = 10


def check_records(rep, rec, channel_id_expected):
    """`records` section (format midnight-batch-settlement/v1). Formulas as given by the
    scheme's Compact contract (spec text supplied to this checker):
      R = r*G; recordBase = H([domainOf(record-base), channelId, seq]);
      slot = H([domainOf(record-slot), recordBase, who]); shared = secret*R;
      K = H([domainOf(record), shared.x, shared.y]);
      plaintext[i] = ciphertext[i] - H([domainOf(keystream), K, i]) mod q, i = 0..9."""
    print("== records (%s)" % rec.get("format"))
    t = rec.get("tags", {})
    tag = {"record": t.get("record", "x402:midnight:batch:record"),
           "recordBase": t.get("recordBase", "x402:midnight:batch:record-base"),
           "recordSlot": t.get("recordSlot", "x402:midnight:batch:record-slot"),
           "keystream": t.get("keystream", "x402:midnight:batch:keystream")}
    expected_tags = {"record": "x402:midnight:batch:record", "recordBase": "x402:midnight:batch:record-base",
                     "recordSlot": "x402:midnight:batch:record-slot", "keystream": "x402:midnight:batch:keystream"}
    rep.check("records: tag strings are the specified ones", tag == expected_tags, str(tag))
    d_rec, d_base, d_slot, d_ks = (domain_of(expected_tags[k]) for k in ("record", "recordBase", "recordSlot", "keystream"))

    secrets = {}
    for who in RECIPIENTS:
        k = rec["keys"][who]
        s = _int(k["secret"])
        secrets[who] = s
        pub = point_of(k["publicKey"])
        rep.check("records: keys.%s.publicKey == secret*G" % who, ec_mul(G, s % R_ORDER) == pub)
        if "wire" in k["publicKey"]:
            w = bytes.fromhex(k["publicKey"]["wire"])
            rep.check("records: keys.%s.publicKey.wire == x||y (32-byte LE)  [vector-internal]" % who,
                      len(w) == 64 and int.from_bytes(w[:32], "little") == pub[0]
                      and int.from_bytes(w[32:], "little") == pub[1])

    channel_id = _int(rec["channel"]["channelId"])
    if channel_id_expected is not None:
        rep.check("records: channel.channelId == jubjub channelId", channel_id == channel_id_expected)

    # Contract revision v0.4.0 (review L-1): the circuit derives the ephemeral scalar
    #   r = transientHash(domain, secret, channelId, seq, entropy) as JubjubScalar
    # with secret = the funder secret (Bytes<32>, tag eph-funder) in open, topUp and startExit, the channel secret
    # in claim and closeByPayee, and the refund salt in finalizeExit (both Fields, tag ephemeral). The secret for
    # each circuit is taken from the spec, not from the vector's own ephemeralSecret label (which is checked against it).
    secret_of_circuit = {"open": "funderSecret", "topUp": "funderSecret", "startExit": "funderSecret",
                         "claim": "channelSecret", "closeByPayee": "channelSecret", "finalizeExit": "refundSalt"}
    ch = rec["channel"]
    d_eph, d_eph_f = domain_of("x402:midnight:batch:ephemeral"), domain_of("x402:midnight:batch:eph-funder")
    rep.check("records: tags.ephemeral and tags.ephemeralFunder are the specified ones",
              t.get("ephemeral") == "x402:midnight:batch:ephemeral" and t.get("ephemeralFunder") == "x402:midnight:batch:eph-funder")

    for st in rec["steps"]:
        sn = "records step %s (%s, seq %s)" % (st.get("step"), st.get("action"), st.get("seq"))
        seq = _int(st["seq"])
        src = secret_of_circuit[st["circuit"]]
        rep.check("%s: ephemeralSecret is the %s's specified secret (%s)" % (sn, st["circuit"], src), st.get("ephemeralSecret") == src)
        entropy = _int(st["ephemeralEntropy"])
        if src == "funderSecret":
            pre = [d_eph_f] + bytes32_repr(_hexbytes(ch["funderSecret"])) + [channel_id, seq, entropy % Q]
        else:
            pre = [d_eph, _int(ch[src]) % Q, channel_id, seq, entropy % Q]
        r = scalar_from_field(transient_hash(pre))
        rep.check("%s: ephemeralScalar == H([domainOf(%s), %s, channelId, seq, entropy]) mod r" % (sn, "eph-funder" if src == "funderSecret" else "ephemeral", src),
                  _int(st["ephemeralScalar"]) == r, "computed 0x%064x" % r)
        R = point_of(st["ephemeralPoint"])
        rep.check("%s: ephemeralPoint == r*G for the derived r" % sn, ec_mul(G, r) == R)
        base = transient_hash([d_base, channel_id, seq])
        rep.check("%s: recordBase == H([domainOf(record-base), channelId, seq])" % sn,
                  _int(st["recordBase"]) == base, "computed 0x%064x" % base)
        recs = st["records"]
        if isinstance(recs, list):
            recs = {RECIPIENTS[i]: x for i, x in enumerate(recs)}
        for who_i, who in enumerate(RECIPIENTS):
            e = recs.get(who)
            if e is None:
                print("INFO  %s: no record for %s" % (sn, who))
                continue
            slot = transient_hash([d_slot, base, who_i])
            rep.check("%s: %s slot == H([domainOf(record-slot), recordBase, %d])" % (sn, who, who_i),
                      _int(e["slot"]) == slot)
            shared = ec_mul(R, secrets[who] % R_ORDER)
            K = transient_hash([d_rec, shared[0], shared[1]])
            ct = [_int(x) for x in e["ciphertext"]]
            pt = [(ct[i] - transient_hash([d_ks, K, i])) % Q for i in range(len(ct))]
            rep.check("%s: %s decrypts (10 Fields) to the vector's plaintext" % (sn, who),
                      len(ct) == RECORD_LEN and pt == [_int(x) for x in e["plaintext"]])
            rep.check("%s: %s plaintext[0] == actionCode (%s)" % (sn, who, st.get("actionCode")),
                      pt[0] == _int(st["actionCode"]))
            dec = e.get("decoded")
            if dec:
                # Informational: the plaintext layout is not specified to this checker beyond
                # word 0; report which decoded amounts appear verbatim among the words.
                amounts = {k: _int(v) for k, v in dec.items() if k in ("amount", "deposited", "claimed", "cumulative", "receiptHead")}
                seen = {k: (v in pt[1:]) for k, v in amounts.items() if v != 0}
                if seen and not all(seen.values()):
                    print("INFO  %s: %s decoded values not found verbatim in plaintext: %s"
                          % (sn, who, [k for k, ok in seen.items() if not ok]))


# --- P-256 (secp256r1) ----------------------------------------------------------
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
          0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return (x3, (lam * (x1 - x3) - y1) % P256_P)


def _p256_mul(p, k):
    acc = None
    while k:
        if k & 1:
            acc = _p256_add(acc, p)
        p = _p256_add(p, p)
        k >>= 1
    return acc


def p256_verify(pub, digest32: bytes, r, s):
    """Textbook ECDSA (FIPS 186-4): e = digest as big-endian integer."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    e = int.from_bytes(digest32, "big")
    w = pow(s, -1, P256_N)
    pt = _p256_add(_p256_mul(P256_G, e * w % P256_N), _p256_mul(pub, r * w % P256_N))
    return pt is not None and pt[0] % P256_N == r


def check_p256(rep, p, tags):
    print("== p256 section (preimage layout; ECDSA checked textbook-style)")
    dom = domain_of(tags["voucher"])
    ct = contract_tag_of(tags, _hexbytes(p["contractAddress"]))
    ch = p["channel"]
    cid = channel_id_of(tags, _hexbytes(ch["funderAuth"]), _hexbytes(ch["payeeAuth"]), _int(ch["nonce"]))
    rep.check("p256: domainTag/contractTag/channelId fields == recomputed",
              _int(p["domainTag"]) == dom and _int(p["contractTag"]) == ct and _int(ch["channelId"]) == cid)
    pub = (_int(p["voucherKey"]["x"]), _int(p["voucherKey"]["y"]))
    rep.check("p256: voucherKey on P-256", (pub[1] ** 2 - pub[0] ** 3 - P256_A * pub[0] - P256_B) % P256_P == 0)
    if "voucherSigningKey" in p:
        rep.check("p256: voucherSigningKey*G == voucherKey", _p256_mul(P256_G, _int("0x" + p["voucherSigningKey"].removeprefix("0x"))) == pub)
    for kind, lst in (("voucher", p.get("vouchers", [])), ("invalid", p.get("invalid", []))):
        for n, v in enumerate(lst, 1):
            name = "p256 %s %d" % (kind, n)
            digest = bytes.fromhex(v["digest"])
            if "digestPreimage" in v:
                pre = bytes.fromhex(v["digestPreimage"])
                rep.check("%s: SHA-256(digestPreimage) == digest" % name, sha256(pre) == digest)
                words = [int.from_bytes(pre[i:i + 32], "little") for i in (0, 32, 64)]
                rep.check("%s: preimage words 0..2 (32-byte LE) == domainTag, contractTag, channelId" % name,
                          words == [dom, ct, cid])
                if len(pre) == 144:
                    rep.check("%s: preimage[96:112] == cumulative (16-byte LE), [112:144] == receiptHead (32-byte LE)" % name,
                              int.from_bytes(pre[96:112], "little") == _int(v["cumulative"])
                              and int.from_bytes(pre[112:144], "little") == _int(v["receiptHead"]))
            else:
                ctag = contract_tag_of(tags, _hexbytes(v["contractAddress"])) if "contractAddress" in v else ct
                if "contractTag" in v:
                    rep.check("%s: contractTag == recomputed for its contractAddress" % name, _int(v["contractTag"]) == ctag)
                pre = (dom.to_bytes(32, "little") + ctag.to_bytes(32, "little")
                       + _int(v.get("channelId", cid)).to_bytes(32, "little")
                       + _int(v["cumulative"]).to_bytes(16, "little") + _int(v["receiptHead"]).to_bytes(32, "little"))
                rep.check("%s: SHA-256(reconstructed preimage) == digest" % name, sha256(pre) == digest)
            sig = v["signature"]
            ok = p256_verify(pub, digest, _int(sig["r"]), _int(sig["s"]))
            expect = v.get("valid", kind == "voucher")
            rep.check("%s: ECDSA P-256 %s (expected %s)" % (name, "verifies" if ok else "does NOT verify",
                                                          "valid" if expect else "invalid"), ok == expect)


def main(argv):
    args = [a for a in argv[1:]]
    # Optional: midnight-zk's circuits/src/hash/poseidon/constants/blstrs.rs, from a local checkout.
    rust_path = _opt(args, "--rust-constants", None)
    tag_ver = _opt(args, "--tags", "v0.2")
    zkir = _opt(args, "--zkir", "v3")
    no_p256 = "--no-p256" in args
    if no_p256:
        args.remove("--no-p256")
    if tag_ver not in TAG_SETS or zkir not in SCALAR_FROM_FIELD or len(args) != 1:
        print("usage: verify_jubjub_vectors.py <vectors.json> [--tags v0.1|v0.2] [--zkir v3|v2] "
              "[--rust-constants <blstrs.rs>] [--no-p256]")
        return 2
    tags = TAG_SETS[tag_ver]
    rep = Report()

    # --- self-checks of the primitives -------------------------------------
    print("== primitive self-checks")
    rep.check("Fr modulus is 255 bits", Q.bit_length() == 255)
    rep.check("a == -1 mod q", EDWARDS_A == Q - 1)
    rep.check("d == -(10240/10241) mod q", EDWARDS_D == (-10240 * finv(10241)) % Q)
    rep.check("full generator (u0, 11) on curve", on_curve(GEN_FULL))
    rep.check("subgroup generator G = 8*(u0,11) on curve, order r, not identity",
              on_curve(G) and G != IDENTITY and in_subgroup(G),
              "G.x=%d G.y=%d" % G)
    probe = [0, 1, R_ORDER - 1, R_ORDER, Q - 1, 2 * R_ORDER + 5]
    rep.check("ZKIR v2 and v3 Field->JubjubScalar conversions agree (both = value mod r)",
              all(scalar_from_field_v2(x) == scalar_from_field_v3(x) == x % R_ORDER for x in probe))
    if rust_path and os.path.exists(rust_path):
        rr, rm = parse_rust_constants(rust_path)
        rep.check("Grain-regenerated round constants == %s" % os.path.basename(rust_path),
                  rr == ROUND_CONSTANTS, "%d rounds x %d" % (len(rr), WIDTH))
        rep.check("Grain-regenerated MDS == %s" % os.path.basename(rust_path), rm == MDS)
    else:
        print("INFO  Rust constants file %s; using Grain-generated constants only"
              % ("not given (--rust-constants)" if not rust_path else "not found (%s)" % rust_path))

    # --- vectors ------------------------------------------------------------
    data = json.load(open(args[0]))
    j = data["jubjub"]
    print("== vectors: %s   (tags %s, zkir %s)" % (args[0], tag_ver, zkir))
    for k, t in tags.items():
        print("INFO  %-8s tag %r" % (k, t))

    pk = point_of(j["voucherKey"])
    rep.check("voucherKey on curve", on_curve(pk))
    rep.check("voucherKey in prime-order subgroup and not identity",
              pk != IDENTITY and in_subgroup(pk))
    if "voucherSigningKey" in j:
        sk = _int(j["voucherSigningKey"])
        rep.check("voucherSigningKey * G == voucherKey", ec_mul(G, sk % R_ORDER) == pk)
    if "wire" in j["voucherKey"]:
        w = bytes.fromhex(j["voucherKey"]["wire"])
        rep.check("voucherKey.wire == x||y (32-byte LE each)  [vector-internal]",
                  len(w) == 64 and int.from_bytes(w[:32], "little") == pk[0]
                  and int.from_bytes(w[32:], "little") == pk[1])

    # --- derived constants ---------------------------------------------------
    domain_tag = domain_of(tags["voucher"])
    rep.check("domainTag == domainOf(%r)" % tags["voucher"],
              "domainTag" in j and _int(j["domainTag"]) == domain_tag, "computed %d" % domain_tag)

    contract_addr = _hexbytes(j["contractAddress"])
    contract_tag = contract_tag_of(tags, contract_addr)
    rep.check("contractTag == transientHash([domainOf(%r), ContractAddress])" % tags["contract"],
              "contractTag" in j and _int(j["contractTag"]) == contract_tag, "computed %d" % contract_tag)

    ch = j["channel"]
    channel_id = channel_id_of(tags, _hexbytes(ch["funderAuth"]), _hexbytes(ch["payeeAuth"]), _int(ch["nonce"]))
    rep.check("channelId == transientHash([domainOf(%r), funderAuth, payeeAuth, nonce])" % tags["channel"],
              _int(ch["channelId"]) == channel_id, "computed %d" % channel_id)

    rc = data.get("receiptChain")
    if rc is not None:
        if tags["receipt"] is None:
            print("INFO  receiptChain section present but --tags %s has an untagged receipt step" % tag_ver)
        else:
            rd = domain_of(tags["receipt"])
            rep.check("receiptChain.tag == %r" % tags["receipt"], rc.get("tag") == tags["receipt"])
            rep.check("receiptChain.domain == domainOf(%r)" % tags["receipt"], _int(rc["domain"]) == rd,
                      "computed 0x%064x" % rd)

    # --- vouchers: request hash, receipt chain, digest, signature ------------
    head = 0
    cumulative = 0
    other = "v2" if zkir == "v3" else "v3"
    for idx, v in enumerate(j["vouchers"], 1):
        name = "voucher %d" % idx
        req = v["request"]
        body_hex = sha256(req.get("body", "").encode("utf-8")).hex()
        if "bodySha256" in req:
            rep.check("%s: request.bodySha256 == SHA-256(body)" % name, req["bodySha256"].lower() == body_hex)
        rh = request_hash_v1(req["method"], req["url"], body_hex, req["nonce"])
        rep.check("%s: requestHash v1 == SHA-256(METHOD\\nurl\\nbodyHash\\nnonce)[:31] BE" % name,
                  _int(v["requestHash"]) == rh, "computed %d" % rh)
        charge = _int(v["charge"])
        rep.check("%s: previousReceiptHead == previous head (genesis 0)" % name,
                  _int(v["previousReceiptHead"]) == head)
        head = receipt_step(tags, head, rh, charge)
        rep.check("%s: receiptHead == step(prev, requestHash, charge) [%s]"
                  % (name, "untagged" if tags["receipt"] is None else "tagged"),
                  _int(v["receiptHead"]) == head, "computed %d" % head)
        cumulative += charge
        rep.check("%s: cumulative == running sum of charges" % name, _int(v["cumulative"]) == cumulative)

        expected_digest = [domain_tag, contract_tag, channel_id, cumulative, head]
        msg = [_int(x) for x in v["digest"]]
        rep.check("%s: digest == recomputed [domainTag, contractTag, channelId, cumulative, receiptHead]" % name,
                  msg == expected_digest)

        sig = v["signature"]
        ann = point_of(sig["announcement"])
        resp = _int(sig["response"])
        rep.check("%s: announcement R on curve and in subgroup" % name, on_curve(ann) and in_subgroup(ann))
        expect = v.get("valid", True)
        ok, det = schnorr_verify(expected_digest, ann, resp, pk, zkir)
        rep.check("%s: Schnorr signature over recomputed digest %s (expected %s)"
                  % (name, "verifies" if ok else "does NOT verify", "valid" if expect else "invalid"),
                  ok == expect, det)
        ok_other, _ = schnorr_verify(expected_digest, ann, resp, pk, other)
        rep.check("%s: same verdict under ZKIR %s semantics" % (name, other), ok_other == ok)
        if "wire" in sig:
            w = bytes.fromhex(sig["wire"])
            rep.check("%s: signature.wire == R.x||R.y||response (32-byte LE)  [vector-internal]" % name,
                      len(w) == 96 and int.from_bytes(w[:32], "little") == ann[0]
                      and int.from_bytes(w[32:64], "little") == ann[1]
                      and int.from_bytes(w[64:], "little") == resp)

    if "checkedInCircuit" in j:
        cic = j["checkedInCircuit"]
        if "finalClaimed" in cic:
            rep.check("checkedInCircuit.finalClaimed == final cumulative", _int(cic["finalClaimed"]) == cumulative)
        if "finalReceiptHead" in cic:
            rep.check("checkedInCircuit.finalReceiptHead == final receipt head", _int(cic["finalReceiptHead"]) == head)

    # --- invalid cases --------------------------------------------------------
    for idx, v in enumerate(j.get("invalid", []), 1):
        name = "invalid %d" % idx
        print("INFO  %s: %s" % (name, v.get("description", "")))
        msg = [_int(x) for x in v["digest"]]
        ct = contract_tag_of(tags, _hexbytes(v["contractAddress"])) if "contractAddress" in v else contract_tag
        if "contractTag" in v:
            rep.check("%s: contractTag == recomputed contract tag for its contractAddress" % name,
                      _int(v["contractTag"]) == ct, "computed 0x%064x" % ct)
        exp = [domain_tag, ct,
               _int(v["channelId"]) if "channelId" in v else channel_id,
               _int(v["cumulative"]) if "cumulative" in v else msg[3],
               _int(v["receiptHead"]) if "receiptHead" in v else msg[4]]
        rep.check("%s: digest == recomputed [domainTag, contractTag(its address), channelId, cumulative, receiptHead]"
                  % name, msg == exp)
        sig = v["signature"]
        ann = point_of(sig["announcement"])
        resp = _int(sig["response"])
        ok, det = schnorr_verify(msg, ann, resp, pk, zkir)
        rep.check("%s: signature does NOT verify over its digest" % name, not ok, det)
        ok_other, _ = schnorr_verify(msg, ann, resp, pk, other)
        rep.check("%s: same verdict under ZKIR %s semantics" % (name, other), ok_other == ok)

    # --- optional requestHashV2 ------------------------------------------------
    rh2 = j.get("requestHashV2", data.get("requestHashV2"))
    if rh2 is not None:
        check_request_hash_v2(rep, rh2)
    else:
        print("INFO  no requestHashV2 section in this file; skipped")

    # --- optional requestHashServerId (v0.3) ---------------------------------------
    if "requestHashServerId" in data:
        check_request_hash_server_id(rep, data["requestHashServerId"], tags)
    else:
        print("INFO  no requestHashServerId section in this file; skipped")

    # --- optional records ----------------------------------------------------------
    if "records" in data:
        check_records(rep, data["records"], channel_id)
    else:
        print("INFO  no records section in this file; skipped")

    # --- optional P-256 build ------------------------------------------------------
    if "p256" in data and not no_p256:
        check_p256(rep, data["p256"], tags)

    print("== %d passed, %d failed" % (rep.passes, rep.fails))
    return 1 if rep.fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
