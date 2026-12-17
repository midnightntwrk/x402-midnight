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

//! Independent check of the x402 Midnight batch-settlement test vectors (binding v0.2)
//! using Midnight's OWN Rust implementation (midnight-ledger crates).
//!
//! Every Poseidon hash, every field element and every Jubjub operation below is
//! performed by midnight-ledger code; this program only parses JSON, wires the
//! inputs together as the x402 binding specifies, and compares.
//!
//!   transient_hash ............ midnight_transient_crypto::hash::transient_hash
//!                               (= PoseidonChip::<Fq>::hash from midnight-circuits)
//!   Compact value encoding .... midnight_base_crypto::fab::AlignedValue +
//!                               midnight_transient_crypto::fab::ValueReprAlignedValue::field_vec
//!                               -- the exact code path of the Compact JS runtime's
//!                               `transientHash(alignment, value)`
//!                               (onchain-runtime-wasm/src/primitives.rs: transient_hash)
//!   Rust-native FieldRepr ..... [u8; 32] / ContractAddress (coin-structure) FieldRepr,
//!                               cross-checked against the runtime encoding
//!   Jubjub .................... EmbeddedGroupAffine / EmbeddedFr / Fr (transient-crypto curve.rs)
//!   Field -> Jubjub scalar .... EmbeddedFr::from_le_bytes_wide  (= runtime `jubjubScalarFromNative`,
//!                               ZKIR 3.1 `jubjub_scalar_from_native`)  and
//!                               `EmbeddedGroupAffine * Fr` (ZKIR v2 off-circuit ec_mul semantics)
//!   Schnorr ................... midnight_transient_crypto::schnorr::verify (library verifier) AND the
//!                               compiled-stdlib form of jubjubSchnorrVerify<5> rebuilt from crate ops
//!   SHA-256 (requestHash) ..... sha2 crate (not a Midnight primitive)
//!
//! Usage: cargo run --release -- <scheme_batch_settlement_midnight.vectors.json>
//! Exit status 0 iff every check passes.

use std::process::ExitCode;

use midnight_base_crypto::fab::AlignedValue;
use midnight_coin_structure::contract::ContractAddress;
use midnight_transient_crypto::curve::{EmbeddedFr, EmbeddedGroupAffine, Fr, embedded};
use midnight_transient_crypto::fab::ValueReprAlignedValue;
use midnight_transient_crypto::hash::{HashOutput, transient_hash};
use midnight_transient_crypto::repr::FieldRepr;
use midnight_transient_crypto::schnorr::{self, SchnorrSignature};
use serde_json::Value as J;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Report {
    pass: usize,
    fail: usize,
}

impl Report {
    fn check(&mut self, name: impl AsRef<str>, ok: bool, detail: impl AsRef<str>) -> bool {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
        }
        let d = detail.as_ref();
        if d.is_empty() {
            println!("{}  {}", if ok { "PASS" } else { "FAIL" }, name.as_ref());
        } else {
            println!("{}  {}  [{}]", if ok { "PASS" } else { "FAIL" }, name.as_ref(), d);
        }
        ok
    }
}

// ---------------------------------------------------------------------------
// Parsing helpers (JSON -> Midnight types). No arithmetic happens here.
// ---------------------------------------------------------------------------

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert!(s.len() % 2 == 0, "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A Field from the vector: "0x" big-endian hex, decimal string, or JSON number.
/// Uses Fr::from_le_bytes, which rejects non-canonical values (>= q).
fn fr(v: &J) -> Fr {
    match v {
        J::String(s) if s.starts_with("0x") || s.starts_with("0X") => {
            let mut be = hex_to_bytes(s);
            assert!(be.len() <= 32, "field hex longer than 32 bytes: {s}");
            be.reverse();
            Fr::from_le_bytes(&be).unwrap_or_else(|| panic!("not a canonical Fr (>= q): {s}"))
        }
        J::String(s) => Fr::from(s.parse::<u128>().unwrap_or_else(|_| panic!("bad decimal: {s}"))),
        J::Number(n) => Fr::from(n.as_u64().expect("non-u64 number")),
        _ => panic!("not a field value: {v}"),
    }
}

/// Big-endian 0x hex of an Fr (for messages), from Midnight's own LE encoding.
fn fr_hex(x: Fr) -> String {
    let mut b = x.as_le_bytes();
    b.reverse();
    format!("0x{}", to_hex(&b))
}

fn bytes32(v: &J) -> [u8; 32] {
    let b = hex_to_bytes(v.as_str().expect("hex string"));
    b.try_into().expect("expected 32 bytes")
}

fn s<'a>(v: &'a J, k: &str) -> &'a J {
    v.get(k).unwrap_or_else(|| panic!("missing key {k}"))
}

/// A Jubjub point from {x, y}: EmbeddedGroupAffine::new checks the point is on the curve.
fn point(v: &J) -> Option<EmbeddedGroupAffine> {
    let (x, y) = (fr(s(v, "x")), fr(s(v, "y")));
    let p = EmbeddedGroupAffine::new(x, y)?;
    // Round-trip the coordinates through Midnight's accessors.
    if p.x() != Some(x) || p.y() != Some(y) {
        return None;
    }
    Some(p)
}

/// Prime-order subgroup membership, by midnight-curves' JubjubExtended::is_torsion_free.
fn in_subgroup(p: &EmbeddedGroupAffine) -> bool {
    let ext: embedded::AffineExtended = p.0.into();
    bool::from(ext.is_torsion_free())
}

// ---------------------------------------------------------------------------
// Compact transientHash, exactly as the Compact runtime computes it
// ---------------------------------------------------------------------------

/// Compact `Field`.
fn af(x: Fr) -> AlignedValue {
    AlignedValue::from(x)
}
/// Compact `Bytes<32>` (and `ContractAddress { bytes: Bytes<32> }`, whose alignment is the same).
fn ab(x: [u8; 32]) -> AlignedValue {
    AlignedValue::from(x)
}

/// transientHash<T>(value) for a T that is a tuple/vector of the given parts:
/// AlignedValue -> ValueReprAlignedValue::field_vec -> transient_hash.
/// This is onchain-runtime-wasm `transientHash(alignment, value)` without the JS wrapper.
fn th(parts: &[AlignedValue]) -> Fr {
    let av = AlignedValue::concat(parts.iter());
    transient_hash(&ValueReprAlignedValue(av).field_vec())
}

fn pad32(tag: &str) -> [u8; 32] {
    let b = tag.as_bytes();
    assert!(b.len() <= 32, "tag longer than 32 bytes: {tag}");
    let mut out = [0u8; 32];
    out[..b.len()].copy_from_slice(b);
    out
}

/// domainOf(tag) = transientHash<Bytes<32>>(pad(32, tag)).
fn domain_of(tag: &str) -> Fr {
    th(&[ab(pad32(tag))])
}

// ---------------------------------------------------------------------------
// Jubjub Schnorr (Compact stdlib jubjubSchnorrVerify<5>)
// ---------------------------------------------------------------------------

/// Field -> Jubjub scalar as the Compact runtime (`jubjubScalarFromNative`) and
/// ZKIR 3.1 (`jubjub_scalar_from_native`) do it: wide reduction mod r.
fn scalar_v3(x: Fr) -> EmbeddedFr {
    EmbeddedFr::from_le_bytes_wide(&x.as_le_bytes()).expect("32 bytes")
}

/// (a) Midnight's library verifier, transient_crypto::schnorr::verify.
fn schnorr_lib(pk: EmbeddedGroupAffine, msg: &[Fr], ann: EmbeddedGroupAffine, resp: Fr) -> bool {
    let sig = SchnorrSignature { announcement: ann, response: scalar_v3(resp) };
    schnorr::verify(pk, msg, &sig)
}

/// (b) The stdlib circuit as compactc 0.35.0 compiles it, rebuilt from crate ops:
///   assert pk != identity; c = transient_hash([R.x, R.y, pk.x, pk.y, msg..]);
///   valid iff G * resp == R + pk * c
/// with the Field -> scalar conversion of ZKIR v3 (`v3 = true`, EmbeddedFr wide
/// reduction) or of ZKIR v2 (`v3 = false`, `EmbeddedGroupAffine * Fr`, which reduces
/// the Fr mod r by subtraction: transient-crypto curve.rs `impl Mul<Fr>`).
fn schnorr_stdlib(pk: EmbeddedGroupAffine, msg: &[Fr], ann: EmbeddedGroupAffine, resp: Fr, v3: bool) -> bool {
    if pk.is_identity() {
        return false;
    }
    let (rx, ry) = (ann.x().unwrap(), ann.y().unwrap());
    let (px, py) = (pk.x().unwrap(), pk.y().unwrap());
    let mut pre = vec![rx, ry, px, py];
    pre.extend_from_slice(msg);
    let c = transient_hash(&pre);
    let g = EmbeddedGroupAffine::generator();
    if v3 {
        g * scalar_v3(resp) == ann + pk * scalar_v3(c)
    } else {
        g * resp == ann + pk * c
    }
}

/// Runs all three Schnorr verifiers; returns (verdict, all three agree).
fn schnorr_all(pk: EmbeddedGroupAffine, msg: &[Fr], ann: EmbeddedGroupAffine, resp: Fr) -> (bool, bool, String) {
    let a = schnorr_lib(pk, msg, ann, resp);
    let b = schnorr_stdlib(pk, msg, ann, resp, true);
    let c = schnorr_stdlib(pk, msg, ann, resp, false);
    (a, a == b && b == c, format!("library={a} stdlib-zkir-v3={b} stdlib-zkir-v2={c}"))
}

// ---------------------------------------------------------------------------
// x402 binding v0.2 derivations
// ---------------------------------------------------------------------------

const TAG_VOUCHER: &str = "x402:midnight:batch:voucher";
const TAG_CONTRACT: &str = "x402:midnight:batch:contract-tag";
const TAG_CHANNEL: &str = "x402:midnight:batch:channel-id";
const TAG_RECEIPT: &str = "x402:midnight:batch:receipt";
const TAG_REQUEST_RID: &str = "x402:midnight:batch:request:rid";
const TAG_RECORD: &str = "x402:midnight:batch:record";
const TAG_RECORD_BASE: &str = "x402:midnight:batch:record-base";
const TAG_RECORD_SLOT: &str = "x402:midnight:batch:record-slot";
const TAG_KEYSTREAM: &str = "x402:midnight:batch:keystream";

/// contractTag = transientHash<[Field, ContractAddress]>([domainOf(contract-tag), address])
fn contract_tag(addr: [u8; 32]) -> Fr {
    th(&[af(domain_of(TAG_CONTRACT)), ab(addr)])
}

/// channelId = transientHash<[Field, Bytes<32>, Bytes<32>, Field]>([domainOf(channel-id), funderAuth, payeeAuth, nonce])
fn channel_id(funder_auth: [u8; 32], payee_auth: [u8; 32], nonce: Fr) -> Fr {
    th(&[af(domain_of(TAG_CHANNEL)), ab(funder_auth), ab(payee_auth), af(nonce)])
}

/// receiptHead' = transientHash<Vector<4, Field>>([domainOf(receipt), head, requestHash, charge])
fn receipt_step(head: Fr, request_hash: Fr, charge: Fr) -> Fr {
    th(&[af(domain_of(TAG_RECEIPT)), af(head), af(request_hash), af(charge)])
}

/// requestHash v1 = first 31 bytes of SHA-256(METHOD \n url \n hex(SHA-256(body)) \n nonce), big-endian.
fn request_hash_v1(method: &str, url: &str, body_sha_hex: &str, nonce: &str) -> Fr {
    let pre = format!("{}\n{}\n{}\n{}", method.to_uppercase(), url, body_sha_hex, nonce);
    let d = Sha256::digest(pre.as_bytes());
    let mut le: Vec<u8> = d[..31].to_vec();
    le.reverse();
    Fr::from_le_bytes(&le).expect("31 bytes always fit")
}

/// requestHash bound to a server-issued request id (binding v0.3): first 31 bytes of
/// SHA-256(TAG \n requestId \n nonce [\n agentId]), big-endian.
fn request_hash_server_id(request_id: &str, nonce: &str, agent_id: Option<&str>) -> Fr {
    let mut pre = format!("{TAG_REQUEST_RID}\n{request_id}\n{nonce}");
    if let Some(a) = agent_id {
        pre.push('\n');
        pre.push_str(a);
    }
    let d = Sha256::digest(pre.as_bytes());
    let mut le: Vec<u8> = d[..31].to_vec();
    le.reverse();
    Fr::from_le_bytes(&le).expect("31 bytes always fit")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: {} <scheme_batch_settlement_midnight.vectors.json>", args[0]);
        return ExitCode::from(2);
    }
    let data: J = serde_json::from_str(&std::fs::read_to_string(&args[1]).expect("read vectors"))
        .expect("parse JSON");
    let mut rep = Report::default();

    // --- self-checks: the two Midnight encodings of Bytes<32> agree ------------
    println!("== self-checks (Midnight crate encodings)");
    let probe = pad32(TAG_VOUCHER);
    rep.check(
        "Bytes<32> FieldRepr: runtime AlignedValue encoding == Rust [u8; 32]::field_vec",
        ValueReprAlignedValue(ab(probe)).field_vec() == probe.field_vec(),
        "",
    );
    let j = s(&data, "jubjub");
    let caddr = bytes32(s(j, "contractAddress"));
    rep.check(
        "ContractAddress FieldRepr: runtime Bytes<32> encoding == coin-structure ContractAddress::field_vec",
        ValueReprAlignedValue(ab(caddr)).field_vec() == ContractAddress(HashOutput(caddr)).field_vec(),
        "",
    );
    rep.check(
        "Field FieldRepr: runtime encoding of [Field; 3] == raw elements",
        {
            let v = [Fr::from(1u64), Fr::from(0u64) - Fr::from(1u64), Fr::from(12345u64)];
            ValueReprAlignedValue(AlignedValue::concat([af(v[0]), af(v[1]), af(v[2])].iter())).field_vec() == v.to_vec()
        },
        "",
    );
    let g = EmbeddedGroupAffine::generator();
    rep.check("Jubjub generator is in the prime-order subgroup and not identity", in_subgroup(&g) && !g.is_identity(), format!("G.x={} G.y={}", fr_hex(g.x().unwrap()), fr_hex(g.y().unwrap())));

    // --- jubjub section --------------------------------------------------------
    println!("== jubjub section");
    let pk = point(s(j, "voucherKey"));
    rep.check("voucherKey is on the Jubjub curve (EmbeddedGroupAffine::new)", pk.is_some(), "");
    let pk = pk.expect("voucherKey");
    rep.check("voucherKey in prime-order subgroup and not identity", in_subgroup(&pk) && !pk.is_identity(), "");
    if let Some(sk) = j.get("voucherSigningKey") {
        rep.check("voucherSigningKey * G == voucherKey", g * scalar_v3(fr(sk)) == pk, "");
        rep.check("schnorr::vk(voucherSigningKey) == voucherKey (library)", schnorr::vk(scalar_v3(fr(sk))) == pk, "");
    }

    let domain_tag = domain_of(TAG_VOUCHER);
    rep.check(
        format!("domainTag == domainOf({TAG_VOUCHER:?})"),
        fr(s(j, "domainTag")) == domain_tag,
        format!("computed {}", fr_hex(domain_tag)),
    );
    let ctag = contract_tag(caddr);
    rep.check(
        format!("contractTag == transientHash([domainOf({TAG_CONTRACT:?}), ContractAddress])"),
        fr(s(j, "contractTag")) == ctag,
        format!("computed {}", fr_hex(ctag)),
    );
    let ch = s(j, "channel");
    let cid = channel_id(bytes32(s(ch, "funderAuth")), bytes32(s(ch, "payeeAuth")), fr(s(ch, "nonce")));
    rep.check(
        format!("channelId == transientHash([domainOf({TAG_CHANNEL:?}), funderAuth, payeeAuth, nonce])"),
        fr(s(ch, "channelId")) == cid,
        format!("computed {}", fr_hex(cid)),
    );
    if let Some(rc) = data.get("receiptChain") {
        let rd = domain_of(TAG_RECEIPT);
        rep.check(format!("receiptChain.tag == {TAG_RECEIPT:?}"), s(rc, "tag").as_str() == Some(TAG_RECEIPT), "");
        rep.check(format!("receiptChain.domain == domainOf({TAG_RECEIPT:?})"), fr(s(rc, "domain")) == rd, format!("computed {}", fr_hex(rd)));
    }

    let mut head = Fr::from(0u64);
    let mut cumulative = Fr::from(0u64);
    for (i, v) in s(j, "vouchers").as_array().expect("vouchers").iter().enumerate() {
        let n = format!("voucher {}", i + 1);
        let req = s(v, "request");
        let body = req.get("body").and_then(J::as_str).unwrap_or("");
        let body_sha = to_hex(&Sha256::digest(body.as_bytes()));
        if let Some(b) = req.get("bodySha256") {
            rep.check(format!("{n}: request.bodySha256 == SHA-256(body)"), b.as_str().map(str::to_lowercase) == Some(body_sha.clone()), "");
        }
        let rh = request_hash_v1(
            s(req, "method").as_str().unwrap(),
            s(req, "url").as_str().unwrap(),
            &body_sha,
            s(req, "nonce").as_str().unwrap(),
        );
        rep.check(format!("{n}: requestHash == SHA-256(METHOD\\nurl\\nbodyHash\\nnonce)[:31] BE"), fr(s(v, "requestHash")) == rh, fr_hex(rh));
        let charge = fr(s(v, "charge"));
        rep.check(format!("{n}: previousReceiptHead == previous head (genesis 0)"), fr(s(v, "previousReceiptHead")) == head, "");
        head = receipt_step(head, rh, charge);
        rep.check(
            format!("{n}: receiptHead == transientHash([domainOf(receipt), prev, requestHash, charge])"),
            fr(s(v, "receiptHead")) == head,
            format!("computed {}", fr_hex(head)),
        );
        cumulative = cumulative + charge;
        rep.check(format!("{n}: cumulative == running sum of charges"), fr(s(v, "cumulative")) == cumulative, "");

        let expected = [domain_tag, ctag, cid, cumulative, head];
        let msg: Vec<Fr> = s(v, "digest").as_array().unwrap().iter().map(fr).collect();
        rep.check(format!("{n}: digest == [domainTag, contractTag, channelId, cumulative, receiptHead]"), msg == expected, "");

        let sig = s(v, "signature");
        let ann = point(s(sig, "announcement"));
        rep.check(format!("{n}: announcement R on curve and in subgroup"), ann.map(|a| in_subgroup(&a)).unwrap_or(false), "");
        let Some(ann) = ann else { continue };
        let resp = fr(s(sig, "response"));
        let want = v.get("valid").and_then(J::as_bool).unwrap_or(true);
        let (ok, agree, det) = schnorr_all(pk, &expected, ann, resp);
        rep.check(
            format!("{n}: Schnorr over recomputed digest {} (expected {})", if ok { "verifies" } else { "does NOT verify" }, if want { "valid" } else { "invalid" }),
            ok == want && agree,
            det,
        );
    }
    if let Some(cic) = j.get("checkedInCircuit") {
        if let Some(x) = cic.get("finalClaimed") {
            rep.check("checkedInCircuit.finalClaimed == final cumulative", fr(x) == cumulative, "");
        }
        if let Some(x) = cic.get("finalReceiptHead") {
            rep.check("checkedInCircuit.finalReceiptHead == final receipt head", fr(x) == head, "");
        }
    }

    for (i, v) in j.get("invalid").and_then(J::as_array).cloned().unwrap_or_default().iter().enumerate() {
        let n = format!("invalid {}", i + 1);
        println!("INFO  {n}: {}", v.get("description").and_then(J::as_str).unwrap_or(""));
        let msg: Vec<Fr> = s(v, "digest").as_array().unwrap().iter().map(fr).collect();
        let ct = v.get("contractAddress").map(|a| contract_tag(bytes32(a))).unwrap_or(ctag);
        if let Some(x) = v.get("contractTag") {
            rep.check(format!("{n}: contractTag == recomputed for its contractAddress"), fr(x) == ct, format!("computed {}", fr_hex(ct)));
        }
        let exp = [
            domain_tag,
            ct,
            v.get("channelId").map(fr).unwrap_or(cid),
            v.get("cumulative").map(fr).unwrap_or(msg[3]),
            v.get("receiptHead").map(fr).unwrap_or(msg[4]),
        ];
        rep.check(format!("{n}: digest == recomputed [domainTag, contractTag(its address), channelId, cumulative, receiptHead]"), msg == exp, "");
        let sig = s(v, "signature");
        let Some(ann) = point(s(sig, "announcement")) else {
            rep.check(format!("{n}: announcement is a curve point"), false, "");
            continue;
        };
        let (ok, agree, det) = schnorr_all(pk, &msg, ann, fr(s(sig, "response")));
        rep.check(format!("{n}: signature does NOT verify over its digest (all three verifiers)"), !ok && agree, det);
    }

    // --- requestHashServerId (binding v0.3): the hash, then the receipt step with Midnight's Poseidon ---
    if let Some(rid) = data.get("requestHashServerId") {
        println!("== requestHashServerId");
        rep.check(format!("requestHashServerId.tag == {TAG_REQUEST_RID:?}"), s(rid, "tag").as_str() == Some(TAG_REQUEST_RID), "");
        for (i, c) in s(rid, "cases").as_array().unwrap().iter().enumerate() {
            let agent = c.get("agentId").and_then(J::as_str);
            let h = request_hash_server_id(s(c, "requestId").as_str().unwrap(), s(c, "nonce").as_str().unwrap(), agent);
            rep.check(
                format!("requestHashServerId case {}: requestHash == SHA-256(TAG\\nrequestId\\nnonce{})[:31] BE", i + 1, if agent.is_some() { "\\nagentId" } else { "" }),
                fr(s(c, "requestHash")) == h,
                fr_hex(h),
            );
        }
        if let Some(st) = rid.get("receiptStep") {
            let head = receipt_step(fr(s(st, "previousReceiptHead")), fr(s(st, "requestHash")), fr(s(st, "charge")));
            rep.check(
                "requestHashServerId receipt step: receiptHead == transientHash([domainOf(receipt), prev, requestHash, charge])",
                fr(s(st, "receiptHead")) == head,
                fr_hex(head),
            );
        }
    }

    // --- records section ------------------------------------------------------
    if let Some(rec) = data.get("records") {
        println!("== records ({})", rec.get("format").and_then(J::as_str).unwrap_or("?"));
        let t = s(rec, "tags");
        rep.check(
            "records: tag strings are the specified ones",
            t.get("record").and_then(J::as_str) == Some(TAG_RECORD)
                && t.get("recordBase").and_then(J::as_str) == Some(TAG_RECORD_BASE)
                && t.get("recordSlot").and_then(J::as_str) == Some(TAG_RECORD_SLOT)
                && t.get("keystream").and_then(J::as_str) == Some(TAG_KEYSTREAM),
            "",
        );
        let (d_rec, d_base, d_slot, d_ks) = (domain_of(TAG_RECORD), domain_of(TAG_RECORD_BASE), domain_of(TAG_RECORD_SLOT), domain_of(TAG_KEYSTREAM));
        const WHO: [&str; 3] = ["auditor", "funder", "payee"]; // who = 0, 1, 2
        let mut secrets = Vec::new();
        for who in WHO {
            let k = s(s(rec, "keys"), who);
            let sec = fr(s(k, "secret"));
            secrets.push(sec);
            let pubk = point(s(k, "publicKey"));
            rep.check(format!("records: keys.{who}.publicKey == secret*G"), pubk == Some(g * scalar_v3(sec)), "");
        }
        let rcid = fr(s(s(rec, "channel"), "channelId"));
        rep.check("records: channel.channelId == jubjub channelId", rcid == cid, "");
        // Contract revision v0.4.0 (review L-1): r = transientHash(domain, secret, channelId, seq, entropy) as JubjubScalar,
        // secret = the funder secret (Bytes<32>, tag eph-funder) in open, topUp and startExit, the channel secret in
        // claim and closeByPayee, the refund salt in finalizeExit (Fields, tag ephemeral). The secret per circuit comes
        // from the spec; the vector's own ephemeralSecret label is checked against it.
        rep.check(
            "records: tags.ephemeral and tags.ephemeralFunder are the specified ones",
            t.get("ephemeral").and_then(J::as_str) == Some("x402:midnight:batch:ephemeral")
                && t.get("ephemeralFunder").and_then(J::as_str) == Some("x402:midnight:batch:eph-funder"),
            "",
        );
        let rch = s(rec, "channel");
        let (d_eph, d_eph_f) = (domain_of("x402:midnight:batch:ephemeral"), domain_of("x402:midnight:batch:eph-funder"));

        for st in s(rec, "steps").as_array().unwrap() {
            let sn = format!("records step {} ({}, seq {})", s(st, "step"), s(st, "action").as_str().unwrap_or("?"), s(st, "seq"));
            let seq = fr(s(st, "seq"));
            let circuit = s(st, "circuit").as_str().unwrap_or("?");
            let src = match circuit {
                "open" | "topUp" | "startExit" => "funderSecret",
                "claim" | "closeByPayee" => "channelSecret",
                "finalizeExit" => "refundSalt",
                _ => "?",
            };
            rep.check(format!("{sn}: ephemeralSecret is the {circuit}'s specified secret ({src})"), st.get("ephemeralSecret").and_then(J::as_str) == Some(src), "");
            let entropy = fr(s(st, "ephemeralEntropy"));
            let h = if src == "funderSecret" {
                th(&[af(d_eph_f), ab(bytes32(s(rch, "funderSecret"))), af(rcid), af(seq), af(entropy)])
            } else {
                th(&[af(d_eph), af(fr(s(rch, src))), af(rcid), af(seq), af(entropy)])
            };
            let r = scalar_v3(h);
            rep.check(format!("{sn}: ephemeralScalar == H([domainOf(...), {src}, channelId, seq, entropy]) mod r"), scalar_v3(fr(s(st, "ephemeralScalar"))) == r, format!("computed from {}", fr_hex(h)));
            let rp = point(s(st, "ephemeralPoint"));
            rep.check(format!("{sn}: ephemeralPoint == r*G for the derived r"), rp == Some(g * r), "");
            let Some(rp) = rp else { continue };
            let base = th(&[af(d_base), af(rcid), af(seq)]);
            rep.check(format!("{sn}: recordBase == H([domainOf(record-base), channelId, seq])"), fr(s(st, "recordBase")) == base, format!("computed {}", fr_hex(base)));
            let recs = s(st, "records");
            for (wi, who) in WHO.iter().enumerate() {
                let e = match recs {
                    J::Array(a) => a.get(wi),
                    _ => recs.get(*who),
                };
                // A recipient with no record in this step is `null` (e.g. exitStarted: auditor only).
                let Some(e) = e.filter(|e| !e.is_null()) else {
                    println!("INFO  {sn}: no record for {who}");
                    continue;
                };
                let slot = th(&[af(d_slot), af(base), af(Fr::from(wi as u64))]);
                rep.check(format!("{sn}: {who} slot == H([domainOf(record-slot), recordBase, {wi}])"), fr(s(e, "slot")) == slot, "");
                // Recipient side: shared = secret * R, K = H([domainOf(record), shared.x, shared.y]).
                let shared = rp * scalar_v3(secrets[wi]);
                let k = th(&[af(d_rec), af(shared.x().unwrap()), af(shared.y().unwrap())]);
                let ct: Vec<Fr> = s(e, "ciphertext").as_array().unwrap().iter().map(fr).collect();
                let pt: Vec<Fr> = ct
                    .iter()
                    .enumerate()
                    .map(|(i, c)| *c - th(&[af(d_ks), af(k), af(Fr::from(i as u64))]))
                    .collect();
                let want: Vec<Fr> = s(e, "plaintext").as_array().unwrap().iter().map(fr).collect();
                rep.check(format!("{sn}: {who} decrypts ({} Fields) to the vector's plaintext", ct.len()), ct.len() == 10 && pt == want, "");
                rep.check(format!("{sn}: {who} plaintext[0] == actionCode ({})", s(st, "actionCode")), pt.first() == Some(&fr(s(st, "actionCode"))), "");
            }
        }
    } else {
        println!("INFO  no records section; skipped");
    }

    // --- p256 section: only its Poseidon-derived fields --------------------------
    if let Some(p) = data.get("p256") {
        println!("== p256 section (Poseidon-derived fields and preimage layout only; ECDSA not checked here)");
        let pct = contract_tag(bytes32(s(p, "contractAddress")));
        let pch = s(p, "channel");
        let pcid = channel_id(bytes32(s(pch, "funderAuth")), bytes32(s(pch, "payeeAuth")), fr(s(pch, "nonce")));
        rep.check(
            "p256: domainTag / contractTag / channelId == recomputed",
            fr(s(p, "domainTag")) == domain_tag && fr(s(p, "contractTag")) == pct && fr(s(pch, "channelId")) == pcid,
            "",
        );
        for (i, v) in s(p, "vouchers").as_array().unwrap().iter().enumerate() {
            if let Some(pre) = v.get("digestPreimage").and_then(J::as_str) {
                let pre = hex_to_bytes(pre);
                let le = |a: usize, b: usize| Fr::from_le_bytes(&pre[a..b]);
                rep.check(
                    format!("p256 voucher {}: preimage = domainTag || contractTag || channelId || cumulative(16 LE) || receiptHead (LE)", i + 1),
                    pre.len() == 144
                        && le(0, 32) == Some(domain_tag)
                        && le(32, 64) == Some(pct)
                        && le(64, 96) == Some(pcid)
                        && le(96, 112) == Some(fr(s(v, "cumulative")))
                        && le(112, 144) == Some(fr(s(v, "receiptHead"))),
                    "",
                );
                rep.check(
                    format!("p256 voucher {}: SHA-256(digestPreimage) == digest", i + 1),
                    to_hex(&Sha256::digest(&pre)) == s(v, "digest").as_str().unwrap().to_lowercase(),
                    "",
                );
            }
        }
    }

    println!("== {} passed, {} failed", rep.pass, rep.fail);
    if rep.fail == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
