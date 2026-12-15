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
 * Test vectors for the x402 Midnight batch-settlement binding, v0.2 (docs/upstream/x402/specs/...).
 *
 *   npx tsx bench/src/x402-vectors.ts [out.json]
 *   npx tsx bench/src/x402-vectors.ts --merge <vectors.json>   (adds or replaces only the requestHashServerId section)
 *
 * Every value comes from the real code: requestHash (v1 and v2) and the tagged receipt chain from the SDK
 * (packages/sdk/src/receipts.ts), the digest from each build's compiled, exported pure voucherDigest circuit, the
 * signatures from the same signers the services use, the x402 wire payload from the SDK's codec
 * (packages/sdk/src/wire.ts), and the encrypted records from the shielded contract in the compact-runtime simulator.
 * Each valid voucher is then claimed, in order, by the build's real `claim` circuit, and each invalid case must be
 * refused there with "bad voucher signature". Each record is read back from the simulated ledger and decrypted with
 * its recipient's key.
 *
 * Encoding (spec v0.2): Field values as "0x" + 64 hex digits, big-endian; amounts as decimal strings; byte strings
 * as lowercase hex without a prefix.
 *
 * Keys and secrets are fixed test values derived from labels (never use them for anything else). Jubjub Schnorr
 * signing samples a fresh nonce, so a re-run produces different, equally valid Jubjub signatures; P-256 signing is
 * deterministic (RFC 6979), so its signatures reproduce. The record ciphertexts are reproducible: each step's ephemeral
 * entropy is fixed, and the circuit derives the ephemeral scalar from it (contract revision v0.4.0, review L-1).
 *
 *   npx tsx bench/src/x402-vectors.ts --records <vectors.json>
 * regenerates only the records section of the file and leaves every other value as it is (a full run would draw new
 * Jubjub signatures).
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import * as RT from '@midnight-ntwrk/compact-runtime';
import { p256 } from '@noble/curves/nist.js';
import { contractModule, funderAuthOf, payeeAuthOf, type BuildName } from '../../contracts/src/channel.js';
import { ChannelSimulator } from '../../contracts/src/simulator.js';
import { ShieldedChannelSimulator } from '../../contracts/src/shielded-simulator.js';
import {
  shieldedModule as SJ, encKeypair, recordBase, recordKeyOf, decryptRecord, decodeAuditRecord, decodePartyRecord, ACTIONS,
  ephemeralScalarOf, ephemeralScalarOfFunder, type ChannelState, type CoinKey,
} from '../../contracts/src/shielded.js';
import {
  requestHash, requestHashV2, requestHashServerId, bodyHash, nextReceiptHead, voucherVerifier, RECEIPT_DOMAIN, REQUEST_HASH_V2_TAG, REQUEST_HASH_RID_TAG,
  fieldToWire, voucherPayloadToWire, payToWire, keyToWireHex, voucherSchemeOf,
} from '../../packages/sdk/src/index.js';

const sha = (s: string | Uint8Array) => createHash('sha256').update(s).digest();
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const be32 = (x: bigint) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
const F = (x: bigint) => fieldToWire(x);
const label = 'x402 midnight batch-settlement test vector';

// ---- fixed inputs ---------------------------------------------------------------------
const NETWORK = 'midnight:preprod';         // the payTo encoding below names it; nothing else depends on the network
const CONTRACT = hex(sha(`${label}: contract address`));
const OTHER_CONTRACT = hex(sha(`${label}: another deployment`));
const COLOR = sha(`${label}: token color`);
const FUNDER_SECRET = sha(`${label}: funder secret`);
const PAYEE_SECRET = sha(`${label}: payee secret`);
const NONCE = BigInt('0x' + hex(sha(`${label}: channel nonce`).subarray(0, 31)));
const PAYEE_ADDR = sha(`${label}: payee address`);
const REFUND_ADDR = sha(`${label}: refund address`);
const DEPOSIT = 141_370_000_000n;       // 141.37 at 9 decimals
const CHARGE = 43_700_000n;             // 0.0437 at 9 decimals
const WINDOW = 900n;                    // dispute window = withdrawDelay, seconds (the conformant 900)
const NOW = 1_800_000_000;              // simulator block time
const JUBJUB_SK = BigInt('0x' + hex(sha(`${label}: jubjub voucher key`))) % RT.JUBJUB_SCALAR_MODULUS;
const P256_SK = sha(`${label}: p256 voucher key`);
const AGENT_ID = hex(sha(`${label}: agent id`).subarray(0, 16));

const REQUESTS = [
  { method: 'GET', url: '/v1/data?p=price&e=ACME', body: '', nonce: hex(sha(`${label}: request 1`).subarray(0, 16)) },
  { method: 'GET', url: '/v1/data?p=fundamentals&e=ACME', body: '', nonce: hex(sha(`${label}: request 2`).subarray(0, 16)) },
  { method: 'POST', url: '/v1/data?p=signals', body: '{"entities":["ACME","GLOBEX"]}', nonce: hex(sha(`${label}: request 3`).subarray(0, 16)) },
];

const MSG5 = new RT.CompactTypeVector(5, RT.CompactTypeField);

/**
 *   npx tsx bench/src/x402-vectors.ts --check <vectors.json>
 * regenerates every value from the current build and the current runtime, reusing the file's Jubjub signatures (each
 * one only for the digest it was committed with), claims each voucher in the real `claim` circuit, and exits 1 unless
 * the output equals the file byte for byte.
 */
const CHECK_FILE = process.argv[2] === '--check' ? process.argv[3] : undefined;
const COMMITTED: any = CHECK_FILE ? JSON.parse(readFileSync(CHECK_FILE, 'utf8')) : undefined;
function committedJubjubSig(d: bigint[]) {
  const want = JSON.stringify(d.map(F));
  const v = [...COMMITTED.jubjub.vouchers, ...COMMITTED.jubjub.invalid].find((x: any) => JSON.stringify(x.digest) === want);
  if (!v) throw new Error(`--check: no committed Jubjub signature for digest ${want}; the digest changed`);
  const s = v.signature;
  return { announcement: { x: BigInt(s.announcement.x), y: BigInt(s.announcement.y) }, response: BigInt(s.response) };
}
const le = (x: bigint, n: number) => { const o = Buffer.alloc(n); for (let i = 0; i < n; i++) { o[i] = Number(x & 0xffn); x >>= 8n; } return o; };
const addrArg = (h: string) => ({ bytes: RT.encodeContractAddress(h) });
const digestOf = (build: BuildName, addr: string, id: bigint, cum: bigint, head: bigint) =>
  contractModule(build).pureCircuits.voucherDigest(addrArg(addr), id, cum, head);

function keyAndSigner(build: BuildName) {
  if (build === 'jubjub') {
    const pk = RT.jubjubSchnorrVerifyingKey(JUBJUB_SK);
    return {
      voucherKey: pk,
      // wire: x || y, each 32 bytes little-endian
      keyWire: { x: F(pk.x), y: F(pk.y), wire: keyToWireHex('jubjub', pk) },
      secret: F(JUBJUB_SK),
      // --check mode: reuse the committed signature for exactly this digest (Jubjub signing is randomized, so only
      // reusing it lets the output reproduce the committed file byte for byte); a digest the file lacks is an error.
      sign: (d: bigint[]) => (COMMITTED ? committedJubjubSig(d) : RT.jubjubSchnorrSign(MSG5, d, JUBJUB_SK)),
      // wire: R.x || R.y || response, each 32 bytes little-endian
      sigWire: (s: any) => ({ announcement: { x: F(s.announcement.x), y: F(s.announcement.y) }, response: F(s.response),
        wire: hex(Buffer.concat([le(s.announcement.x, 32), le(s.announcement.y, 32), le(s.response, 32)])) }),
    };
  }
  const { x, y } = p256.Point.fromBytes(p256.getPublicKey(P256_SK, false)).toAffine();
  return {
    voucherKey: { x, y, identity: false },
    // wire: SEC1 uncompressed point
    keyWire: { x: '0x' + be32(x).toString('hex'), y: '0x' + be32(y).toString('hex'), wire: hex(p256.getPublicKey(P256_SK, false)) },
    secret: hex(P256_SK),
    sign: (d: Uint8Array) => { const s = p256.Signature.fromBytes(p256.sign(d, P256_SK, { prehash: false })); return { r: s.r, s: s.s }; },
    // wire: r || s, each 32 bytes big-endian
    sigWire: (s: any) => ({ r: '0x' + be32(s.r).toString('hex'), s: '0x' + be32(s.s).toString('hex'), wire: hex(Buffer.concat([be32(s.r), be32(s.s)])) }),
  };
}

const digestWire = (build: BuildName, d: any) => (build === 'jubjub' ? (d as bigint[]).map(F) : hex(d as Uint8Array));

/** The P-256 build's persistentHash<Voucher> preimage: each field little-endian, Field 32 bytes, Uint<128> 16 bytes. */
const p256Preimage = (domain: bigint, tag: bigint, id: bigint, cum: bigint, head: bigint) =>
  Buffer.concat([le(domain, 32), le(tag, 32), le(id, 32), le(cum, 16), le(head, 32)]);

async function build(b: BuildName) {
  const k = keyAndSigner(b);
  const funderAuth = funderAuthOf(FUNDER_SECRET);
  const payeeAuth = payeeAuthOf(PAYEE_SECRET);

  // Deploy at the fixed address and open the channel with the real `open` circuit.
  const sim = await ChannelSimulator.deploy(b, COLOR);
  (sim as any).address = CONTRACT;
  const opened = await sim.call('open', { funderSecret: FUNDER_SECRET }, [NONCE, k.voucherKey, payeeAuth, { bytes: PAYEE_ADDR }, { bytes: REFUND_ADDR }, DEPOSIT, WINDOW], NOW);
  const channelId: bigint = opened.result;
  const verify = voucherVerifier(b, CONTRACT, k.voucherKey);

  // The domain tag and contract tag are elements 0 and 1 of the Jubjub message; both builds share them (channel-core).
  const tags = contractModule('jubjub').pureCircuits.voucherDigest(addrArg(CONTRACT), channelId, 0n, 0n) as bigint[];
  const otherTag = (contractModule('jubjub').pureCircuits.voucherDigest(addrArg(OTHER_CONTRACT), channelId, 0n, 0n) as bigint[])[1];

  // The x402 channel config every voucher payload carries.
  const channelConfig = {
    payer: hex(funderAuth), payerAuthorizer: keyToWireHex(b, k.voucherKey), receiver: payToWire('unshielded', NETWORK, hex(PAYEE_ADDR)),
    receiverAuthorizer: hex(payeeAuth), token: hex(COLOR), withdrawDelay: Number(WINDOW), salt: F(NONCE),
  };

  const vouchers: any[] = [];
  let head = 0n, cum = 0n;
  const signed: { cum: bigint; head: bigint; sig: any }[] = [];
  for (const r of REQUESTS) {
    const rh = requestHash({ method: r.method, url: r.url, body: r.body, nonce: r.nonce });
    const prev = head;
    head = nextReceiptHead(prev, rh, CHARGE);
    cum += CHARGE;
    const d = digestOf(b, CONTRACT, channelId, cum, head);
    const pre = b === 'p256' ? p256Preimage(tags[0], tags[1], channelId, cum, head) : undefined;
    if (pre && createHash('sha256').update(pre).digest('hex') !== hex(d as Uint8Array)) throw new Error('P-256 preimage encoding does not match voucherDigest');
    const sig = k.sign(d as any);
    if (!verify({ channelId, cumulative: cum, receiptHead: head, sig })) throw new Error(`${b}: SDK verifier refused a fresh signature`);
    signed.push({ cum, head, sig });
    vouchers.push({
      request: { method: r.method, url: r.url, body: r.body, bodySha256: hex(sha(r.body)), nonce: r.nonce },
      requestHash: F(rh), charge: CHARGE.toString(), previousReceiptHead: F(prev), receiptHead: F(head),
      cumulative: cum.toString(), ...(pre ? { digestPreimage: hex(pre) } : {}), digest: digestWire(b, d), signature: k.sigWire(sig),
      wirePayload: voucherPayloadToWire(b, { channelId, cumulative: cum, receiptHead: head, sig, requestHash: rh, requestNonce: r.nonce, charge: CHARGE }, channelConfig),
      valid: true,
    });
  }

  // Corrective-402 recovery: voucher 3's request, carrying voucher 2 (signed, never delivered) as a resent entry with
  // its original receipt and request facts; the server records voucher 2 as paid, not served, then checks voucher 3.
  const r2 = REQUESTS[1], v2r = vouchers[1], s2 = signed[1], s3 = signed[2], r3 = REQUESTS[2];
  const resendExample = {
    description: 'Voucher 3, after a corrective 402 at count 1: voucher 2 rides along as `resend`, then voucher 3 itself',
    serverCountBefore: vouchers[0].cumulative,
    payload: voucherPayloadToWire(b, {
      channelId, cumulative: s3.cum, receiptHead: s3.head, sig: s3.sig, requestHash: BigInt(vouchers[2].requestHash), requestNonce: r3.nonce, charge: CHARGE,
      resend: [{ channelId, cumulative: s2.cum, receiptHead: s2.head, sig: s2.sig, requestHash: BigInt(v2r.requestHash), charge: CHARGE, requestNonce: r2.nonce,
        request: { method: r2.method, path: r2.url, bodyHash: hex(sha(r2.body)) } }],
    }, channelConfig),
  };

  // Invalid cases: (a) voucher 3 with cumulative raised by one; (b) voucher 3 presented to another deployment.
  const v3 = signed[2];
  const invalid = [
    { description: 'Voucher 3 with cumulative raised by one unit: the signature no longer covers the message', contractAddress: CONTRACT,
      channelId: F(channelId), cumulative: (v3.cum + 1n).toString(), receiptHead: F(v3.head), signature: k.sigWire(v3.sig),
      digest: digestWire(b, digestOf(b, CONTRACT, channelId, v3.cum + 1n, v3.head)), expect: 'bad voucher signature' },
    { description: 'Voucher 3 presented to another deployment with the same channelId: the contract tag differs', contractAddress: OTHER_CONTRACT,
      contractTag: F(otherTag),
      channelId: F(channelId), cumulative: v3.cum.toString(), receiptHead: F(v3.head), signature: k.sigWire(v3.sig),
      digest: digestWire(b, digestOf(b, OTHER_CONTRACT, channelId, v3.cum, v3.head)), expect: 'bad voucher signature' },
  ];

  // In-circuit: claim 1 and 2, refuse invalid (a), claim 3; refuse invalid (b) at another deployment.
  const claimed: string[] = [];
  for (const [i, s] of signed.entries()) {
    if (i === 2) {
      await sim.call('claim', {}, [channelId, v3.cum + 1n, v3.head, v3.sig], NOW + 10).then(
        () => { throw new Error(`${b}: invalid (a) was accepted`); },
        (e) => { if (!/bad voucher signature/.test(String(e?.message ?? e))) throw e; claimed.push('invalid (a) refused: bad voucher signature'); });
      if (verify({ channelId, cumulative: v3.cum + 1n, receiptHead: v3.head, sig: v3.sig })) throw new Error(`${b}: SDK accepted invalid (a)`);
    }
    const out = await sim.call('claim', {}, [channelId, s.cum, s.head, s.sig], NOW + 10 + i);
    claimed.push(`voucher ${i + 1} claimed: paid ${out.payouts.map((p) => p.amount).join(',')}`);
  }
  const other = await ChannelSimulator.deploy(b, COLOR);
  (other as any).address = OTHER_CONTRACT;
  const id2 = (await other.call('open', { funderSecret: FUNDER_SECRET }, [NONCE, k.voucherKey, payeeAuth, { bytes: PAYEE_ADDR }, { bytes: REFUND_ADDR }, DEPOSIT, WINDOW], NOW)).result;
  if (id2 !== channelId) throw new Error('channelId unexpectedly depends on the deployment');
  await other.call('claim', {}, [channelId, v3.cum, v3.head, v3.sig], NOW + 20).then(
    () => { throw new Error(`${b}: invalid (b) was accepted`); },
    (e) => { if (!/bad voucher signature/.test(String(e?.message ?? e))) throw e; claimed.push('invalid (b) refused at the other deployment: bad voucher signature'); });

  const ch = sim.channel(channelId);
  return {
    voucherScheme: voucherSchemeOf(b),
    build: b,
    contractAddress: CONTRACT,
    tokenColor: hex(COLOR),
    channel: {
      funderSecret: hex(FUNDER_SECRET), payeeSecret: hex(PAYEE_SECRET), nonce: F(NONCE),
      funderAuth: hex(funderAuth), payeeAuth: hex(payeeAuth), channelId: F(channelId), deposited: DEPOSIT.toString(),
      payeeAddress: hex(PAYEE_ADDR), refundAddress: hex(REFUND_ADDR), withdrawDelay: Number(WINDOW),
    },
    channelConfig,
    domainTag: F(tags[0]),
    contractTag: F(tags[1]),
    voucherKey: k.keyWire,
    voucherSigningKey: k.secret,
    vouchers,
    resendExample,
    invalid,
    checkedInCircuit: { steps: claimed, finalClaimed: ch.claimed.toString(), finalReceiptHead: F(ch.receiptHead) },
  };
}

// ---- requestHash v2 ----------------------------------------------------------------------
function requestHashV2Vectors() {
  const cases = [
    // The original encoding example.
    { method: 'POST', path: '/v1/quotes?sym=NWC', body: '{"q":1}', nonce: '00112233445566778899aabbccddeeff', agentId: '0123456789abcdef0123456789abcdef' },
    ...REQUESTS.map((r) => ({ method: r.method, path: r.url, body: r.body, nonce: r.nonce, agentId: AGENT_ID })),
  ];
  return {
    tag: REQUEST_HASH_V2_TAG,
    preimage: 'TAG "\\n" METHOD "\\n" path "\\n" hex(SHA-256(body)) "\\n" nonce "\\n" agentId; requestHash = first 31 bytes, big-endian, of its SHA-256',
    cases: cases.map((c) => {
      const bh = bodyHash(c.body);
      const v1 = requestHash({ method: c.method, url: c.path, body: c.body, nonce: c.nonce });
      const v2 = requestHashV2({ method: c.method, path: c.path, bodyHash: bh, nonce: c.nonce, agentId: c.agentId });
      return { ...c, bodySha256: bh, requestHashV1: F(v1), requestHash: F(v2) };
    }),
  };
}

// ---- requestHash bound to a server-issued request id (fallback, spec v0.3) -------------------
function requestHashServerIdVectors() {
  // Request ids are the resource server's: random, 32-64 lowercase hex characters (fixed test values here).
  const rid = (s: string, n: number) => hex(sha(`${label}: request id ${s}`)).slice(0, n);
  const cases = [
    { requestId: rid('1', 32), nonce: REQUESTS[0].nonce },
    { requestId: rid('1', 32), nonce: REQUESTS[0].nonce, agentId: AGENT_ID },
    { requestId: rid('3', 64), nonce: REQUESTS[2].nonce },
  ];
  const out = cases.map((c) => ({ ...c, requestHash: F(requestHashServerId(c)) }));
  // The first case paid as the first voucher of a channel: one receipt step from genesis (the chain is unchanged).
  const step = { requestHash: out[0].requestHash, charge: CHARGE.toString(), previousReceiptHead: F(0n), receiptHead: F(nextReceiptHead(0n, BigInt(out[0].requestHash), CHARGE)) };
  return {
    tag: REQUEST_HASH_RID_TAG,
    preimage: 'TAG "\\n" requestId "\\n" nonce [ "\\n" agentId ]; requestHash = first 31 bytes, big-endian, of its SHA-256',
    binds: 'the resource server\'s request id, not the request content',
    cases: out,
    receiptStep: step,
  };
}

// ---- encrypted records (shielded): midnight-batch-settlement/v1 -------------------------------
async function records() {
  const scalar = (s: string) => BigInt('0x' + hex(sha(`${label}: ${s}`))) % RT.JUBJUB_SCALAR_MODULUS;
  const field = (s: string) => BigInt('0x' + hex(sha(`${label}: ${s}`).subarray(0, 31)));
  const auditor = encKeypair(scalar('auditor record key')), funderEnc = encKeypair(scalar('funder record key')), payeeEnc = encKeypair(scalar('payee record key'));
  const PAYOUT: CoinKey = { bytes: sha(`${label}: payout coin key`) }, REFUND: CoinKey = { bytes: sha(`${label}: refund coin key`) };
  const SCOLOR = sha(`${label}: shielded token color`);
  const coinNonce = (s: string) => RT.upgradeFromTransient(field(s));
  const chSecret = field('channel secret'), refundSalt = field('refund salt');
  const voucherSk = scalar('shielded voucher key');
  const sim = await ShieldedChannelSimulator.deploy(SCOLOR, auditor.pk);
  (sim as any).address = hex(sha(`${label}: shielded contract address`));
  const st0: ChannelState = { deposited: DEPOSIT, claimed: 0n, receiptHead: 0n, coinNonce: coinNonce('deposit coin') };
  const entry = (state: ChannelState) => ({ secret: chSecret, state, payoutKey: PAYOUT, refundKey: REFUND, refundSalt, coinIndex: 0n });
  const entropy = (step: number) => field(`ephemeral entropy ${step}`);
  // Which checked secret each step's ephemeral scalar is bound to (channel-shielded-jubjub.compact, ephemeralOf*).
  const ephemeralSecret = ['funderSecret', 'funderSecret', 'channelSecret', 'funderSecret', 'channelSecret', 'refundSalt'] as const;
  const rOf = (step: number, seq: bigint, channelId: bigint) => {
    const src = ephemeralSecret[step - 1];
    return src === 'funderSecret' ? ephemeralScalarOfFunder(FUNDER_SECRET, channelId, seq, entropy(step))
      : ephemeralScalarOf(src === 'channelSecret' ? chSecret : refundSalt, channelId, seq, entropy(step));
  };
  const sign = (id: bigint, cum: bigint, head: bigint) =>
    RT.jubjubSchnorrSign(MSG5, SJ.pureCircuits.voucherDigest({ bytes: RT.encodeContractAddress(sim.address) }, id, cum, head), voucherSk);

  const open = await sim.call('open', { funderSecret: FUNDER_SECRET, channels: { pending: entry(st0) }, fixedEntropy: entropy(1) } as any,
    [NONCE, RT.jubjubSchnorrVerifyingKey(voucherSk), payeeAuthOf(PAYEE_SECRET), funderEnc.pk, payeeEnc.pk, { nonce: st0.coinNonce, color: SCOLOR, value: DEPOSIT }, WINDOW], NOW);
  const id: bigint = open.result;
  /** The channel state as the payee's latest record has it (what each party rebuilds from the chain). */
  const state = (): ChannelState => {
    for (let seq = BigInt(sim.channel(id).seq); seq >= 0n; seq--) {
      try { const p = decodePartyRecord(sim.read(id, seq, 2, payeeEnc.sk)); if (p.channelSecret === chSecret) return { deposited: p.deposited, claimed: p.claimed, receiptHead: p.receiptHead, coinNonce: p.coinNonce }; } catch { /* no party record at this seq */ }
    }
    throw new Error('no party record');
  };
  const funder = (step: number) => ({ funderSecret: FUNDER_SECRET, channels: { [id.toString()]: entry(state()) }, fixedEntropy: entropy(step) }) as any;
  const payee = (step: number) => ({ payeeSecret: PAYEE_SECRET, channels: { [id.toString()]: { ...entry(state()), refundSalt: undefined } }, fixedEntropy: entropy(step) }) as any;

  const h1 = nextReceiptHead(0n, requestHash(REQUESTS[0] as any), CHARGE), h2 = nextReceiptHead(h1, requestHash(REQUESTS[1] as any), CHARGE);
  const steps: Array<{ circuit: string; run: () => Promise<unknown> }> = [
    { circuit: 'open', run: async () => open },
    { circuit: 'topUp', run: () => sim.call('topUp', funder(2), [id, { nonce: coinNonce('top-up coin'), color: SCOLOR, value: 50_000_000n }], NOW + 1) },
    { circuit: 'claim', run: () => sim.call('claim', payee(3), [id, CHARGE, h1, sign(id, CHARGE, h1)], NOW + 2) },
    { circuit: 'startExit', run: () => sim.call('startExit', funder(4), [id, BigInt(NOW) + 600n + WINDOW], NOW + 3) },
    { circuit: 'closeByPayee', run: () => sim.call('closeByPayee', payee(5), [id, 2n * CHARGE, h2, sign(id, 2n * CHARGE, h2)], NOW + 4) },
    { circuit: 'finalizeExit', run: () => sim.call('finalizeExit', funder(6), [id], NOW + 5) },
  ];
  const out: any[] = [];
  const who = [['auditor', 0, auditor.sk], ['funder', 1, funderEnc.sk], ['payee', 2, payeeEnc.sk]] as const;
  for (const [i, s] of steps.entries()) {
    await s.run();
    const seq = BigInt(sim.channel(id).seq);
    if (seq !== BigInt(i)) throw new Error(`step ${s.circuit}: seq ${seq}, expected ${i}`);
    const R = sim.ephemeral(id, seq);
    const r = rOf(i + 1, seq, id);
    if (R.x !== RT.ecMulGenerator(r).x || R.y !== RT.ecMulGenerator(r).y) throw new Error(`step ${s.circuit}: the ephemeral point is not r·G for the derived r`);
    const recs: Record<string, unknown> = {};
    for (const [name, w, sk] of who) {
      const slot = recordKeyOf(id, seq, w);
      if (!sim.ledger().records.member(slot)) { recs[name] = null; continue; }
      const cipher = sim.record(id, seq, w);
      const plain = decryptRecord(cipher, R, sk);
      const decoded = w === 0 ? decodeAuditRecord(plain) : decodePartyRecord(plain);
      recs[name] = {
        slot: F(slot), ciphertext: cipher.map(F), plaintext: plain.map(F),
        decoded: JSON.parse(JSON.stringify(decoded, (_k, v) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? hex(v) : v))),
      };
    }
    const action = (recs.auditor as any)?.decoded?.action;
    out.push({ step: i + 1, circuit: s.circuit, action, actionCode: Number(Object.entries(ACTIONS).find(([, a]) => a === action)?.[0]), seq: Number(seq),
      ephemeralSecret: ephemeralSecret[i], ephemeralEntropy: F(entropy(i + 1)), ephemeralScalar: F(r), ephemeralPoint: { x: F(R.x), y: F(R.y) }, recordBase: F(recordBase(id, seq)), records: recs });
  }
  return {
    format: 'midnight-batch-settlement/v1',
    tags: {
      record: 'x402:midnight:batch:record', recordBase: 'x402:midnight:batch:record-base', recordSlot: 'x402:midnight:batch:record-slot',
      keystream: 'x402:midnight:batch:keystream', keyDigest: 'x402:midnight:batch:key-digest',
      ephemeral: 'x402:midnight:batch:ephemeral', ephemeralFunder: 'x402:midnight:batch:eph-funder',
    },
    ephemeralScalar: "r = transientHash(domain, secret, channelId, seq, entropy) mod the Jubjub subgroup order: <ephemeralFunder> with [Field, Bytes<32>, Field, Field, Field] for secret = funderSecret (open, topUp, startExit); <ephemeral> with Vector<5, Field> for secret = channelSecret (claim, closeByPayee) or refundSalt (finalizeExit)",
    keys: {
      auditor: { secret: F(auditor.sk), publicKey: { x: F(auditor.pk.x), y: F(auditor.pk.y), wire: keyToWireHex('jubjub', auditor.pk) } },
      funder: { secret: F(funderEnc.sk), publicKey: { x: F(funderEnc.pk.x), y: F(funderEnc.pk.y) } },
      payee: { secret: F(payeeEnc.sk), publicKey: { x: F(payeeEnc.pk.x), y: F(payeeEnc.pk.y) } },
    },
    contractAddress: sim.address,
    channel: {
      channelId: F(id), nonce: F(NONCE), funderSecret: hex(FUNDER_SECRET), channelSecret: F(chSecret), refundSalt: F(refundSalt), deposited: DEPOSIT.toString(),
      payoutKey: hex(PAYOUT.bytes), refundKey: hex(REFUND.bytes), tokenColor: hex(SCOLOR), voucherKey: keyToWireHex('jubjub', RT.jubjubSchnorrVerifyingKey(voucherSk)),
    },
    steps: out,
  };
}

if (process.argv[2] === '--records') {
  // Regenerates the records section from the current shielded build (contract revision v0.4.0: the ephemeral scalar
  // is derived in-circuit) and leaves every other value as it is.
  const file = process.argv[3];
  const cur = JSON.parse(readFileSync(file, 'utf8'));
  cur.records = await records();
  cur.version = '0.4';
  cur.description = String(cur.description).replace('binding v0.3', 'binding v0.4') +
    ' Version 0.4: the records section was regenerated from contract revision v0.4.0 (compactc 0.36.1), whose circuits derive the ephemeral scalar from a checked secret, the channel id, the sequence number and per-step entropy; every other section is unchanged.';
  writeFileSync(file, JSON.stringify(cur, null, 2) + '\n');
  console.error(`[vectors] ${file}: records regenerated (${cur.records.steps.length} steps); version 0.4`);
  process.exit(0);
}

if (process.argv[2] === '--merge') {
  // Adds the server-id section to the published file and leaves every other value as it is (a full run would draw
  // new Jubjub signatures).
  const file = process.argv[3];
  const cur = JSON.parse(readFileSync(file, 'utf8'));
  const next: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cur)) { if (k === 'requestHashServerId') continue; next[k] = v; if (k === 'requestHashV2') next.requestHashServerId = requestHashServerIdVectors(); }
  next.version = '0.3';
  next.description = String(cur.description).replace('binding v0.2', 'binding v0.3');
  writeFileSync(file, JSON.stringify(next, null, 2) + '\n');
  console.error(`[vectors] ${file}: requestHashServerId (${(next.requestHashServerId as any).cases.length} cases and a receipt step) merged; version 0.3`);
  process.exit(0);
}

const out = {
  description: 'Test vectors for batch-settlement on Midnight, binding v0.3 (neutral x402:midnight:batch:* domain tags, tagged receipt step). Generated by bench/src/x402-vectors.ts from the compiled contracts (compactc 0.35.0, compact-runtime 0.20.0): every valid voucher was claimed by the real claim circuit and every invalid case refused; every record was read from the simulated ledger and decrypted with its recipient key. Field values are 0x-prefixed big-endian hex; amounts are decimal strings. The Jubjub section and the records are also checked independently of this code: in Python from Midnight\'s sources, and in Rust with Midnight\'s own midnight-ledger crates (docs/upstream/x402/independent-check/).',
  version: '0.4',
  generatedAt: new Date().toISOString(),
  receiptChain: { tag: 'x402:midnight:batch:receipt', domain: F(RECEIPT_DOMAIN), step: "receiptHead' = transientHash<Vector<4, Field>>([domain, receiptHead, requestHash, charge]), genesis 0" },
  jubjub: await build('jubjub'),
  p256: await build('p256'),
  requestHashV2: requestHashV2Vectors(),
  requestHashServerId: requestHashServerIdVectors(),
  records: await records(),
};
const text = JSON.stringify(out, null, 2) + '\n';
if (CHECK_FILE) {
  // Everything but the generation time, the free-text description (which names the toolchain) and the record of
  // later re-checks must be identical.
  const diffs: string[] = [];
  const walk = (a: any, b: any, path: string) => {
    if (a !== null && b !== null && typeof a === 'object' && typeof b === 'object') {
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) walk(a[k], b[k], `${path}.${k}`);
    } else if (a !== b) diffs.push(`${path}: committed ${JSON.stringify(a)?.slice(0, 80)} / now ${JSON.stringify(b)?.slice(0, 80)}`);
  };
  const strip = ({ generatedAt: _g, description: _d, rechecked: _r, ...rest }: any) => rest;
  walk(strip(COMMITTED), strip(JSON.parse(text)), '$');
  for (const b of ['jubjub', 'p256'] as const) console.error(`[vectors --check] ${b}: ${out[b].checkedInCircuit.steps.join('; ')}`);
  console.error(diffs.length ? `[vectors --check] ${diffs.length} values differ:\n${diffs.join('\n')}` : '[vectors --check] every value identical to the committed file (generatedAt, description and rechecked excepted)');
  process.exit(diffs.length ? 1 : 0);
}
if (process.argv[2]) writeFileSync(process.argv[2], text);
else process.stdout.write(text);
for (const b of ['jubjub', 'p256'] as const) console.error(`[vectors] ${b}: ${out[b].checkedInCircuit.steps.join('; ')}`);
console.error(`[vectors] records: ${out.records.steps.map((s: any) => `${s.circuit}=${s.action}`).join(', ')}`);
