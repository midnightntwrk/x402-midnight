# Extension: `enforced-audit`

## Summary

The `enforced-audit` extension lets a resource server declare that a payment option settles on a **confidential** binding whose settlement layer itself writes an audit record for a designated auditor. The record is written inside every state change, so it cannot be skipped, and it holds exactly the values that state change enforced. The auditor decrypts the records with its own key: no party hands over a viewing key, a spending key or an export it chose.

**A settlement-enforced encrypted record, not a delivery receipt.** The record says what the settlement layer enforced: amounts, balances, recipients and the per-payment anchors. It does not attest what was delivered, and nothing in it is signed by the resource server about its response. Delivery receipts, signed by the server or a third party outside settlement, answer a different question; the two can be combined (*Relation to Other Extensions*).

The extension does not move funds or change a scheme. It does three things:

- It states a set of requirements a binding must meet to claim the extension.
- It declares, in the 402 response, which auditor can read the records of each payment option, before the client pays.
- It defines conformance tests a binding publishes as evidence.

**Why it is needed.** Confidential settlement today gives an auditor one of three things:

- **Nothing.** The chain shows no amounts or parties.
- **A viewing-key handover.** A Zcash full viewing key does show incoming and outgoing payments, but the grant is voluntary, covers the holder's entire history, and cannot be taken back.
- **A confidential-token auditor key.** Solana's Token-2022 confidential transfers prove in every transfer that the auditor's ciphertext of the amount is valid, and Stellar's confidential tokens follow the same model. But the parties stay public, the record covers amounts only, and on Solana the mint authority can rotate or clear the auditor.

None of these gives an auditor a record that the settlement layer guarantees, that also covers hidden parties, and that follows each payment commitment, such as a payment channel, through its whole life. That narrower gap is what this extension fills.

The first binding to implement it is [`batch-settlement` on Midnight](../schemes/batch-settlement/scheme_batch_settlement_midnight.md), in its `shielded` custody mode.

---

## Requirements for a Conforming Binding

A binding, or a custody mode of a binding, MAY claim `enforced-audit` only if it meets every MUST below. The binding's specification states how it meets each one.

| # | Requirement | Level |
|---|---|---|
| R1 | **Completeness.** Every state change of a payment commitment (open, top-up, redemption, close, exit, refund) writes an auditor record. The settlement layer writes it in the same transaction, and a transaction without one is invalid | MUST |
| R2 | **Integrity.** A record holds the values the settlement layer enforced in that transaction: the amount moved, the balances after it, the cumulative amount redeemed and the per-payment anchor. Any input the submitter chooses, such as encryption randomness, can change who is able to read the record but not what it says | MUST |
| R3 | **Ordering.** Records carry a per-commitment sequence number that is also public, so a missing record is detectable by the auditor and by anyone counting transactions | MUST |
| R4 | **Non-custodial audit.** The auditor decrypts every record with its own key alone. It needs no key, secret or cooperation from the client, the resource server or the facilitator, and holds no key that moves funds | MUST |
| R5 | **Anchored per-payment evidence.** Each redemption stores a commitment to the ordered sequence of individual payments it covers (for example a hash-chain head). A party's export of those payments verifies against the stored commitments, so a removed, added or reordered payment fails | MUST |
| R6 | **Declared, bound auditor.** The auditor's public key is declared in the 402 response (*`PaymentRequired`*), and it equals the key fixed in the settlement deployment, which a client can read from the chain | MUST |
| R7 | **Key validity.** The deployment refuses an auditor key that would make records publicly readable, such as an identity or small-order point | MUST |
| R8 | **Multiple auditors and key rotation:** out of scope in version 1 | — |

A binding that meets R1–R7 for only some of its payment options declares the extension for those options only.

---

## `PaymentRequired`

The server declares the auditor for each payment option the extension covers. An entry matches an `accepts[]` entry when `scheme`, `network`, `asset` and `payTo` are equal, and when every member of `extra` it lists is equal too.

```json
{
  "extensions": {
    "enforced-audit": {
      "info": {
        "version": "1",
        "auditors": [
          {
            "match": {
              "scheme": "batch-settlement",
              "network": "midnight:preprod",
              "asset": "4f8e…token type",
              "payTo": "mn_shield-cpk_preprod1…payout coin public key, Bech32m",
              "extra": { "contractAddress": "b2a1…shielded deployment" }
            },
            "keyType": "jubjub",
            "publicKey": "e2d8…64 bytes, x || y little-endian",
            "recordFormat": "midnight-batch-settlement/v1"
          }
        ]
      },
      "schema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
          "version": { "const": "1" },
          "auditors": {
            "type": "array",
            "minItems": 1,
            "items": {
              "type": "object",
              "properties": {
                "match": {
                  "type": "object",
                  "properties": {
                    "scheme": { "type": "string" },
                    "network": { "type": "string" },
                    "asset": { "type": "string" },
                    "payTo": { "type": "string" },
                    "extra": { "type": "object" }
                  },
                  "required": ["scheme", "network", "asset", "payTo"]
                },
                "keyType": { "type": "string" },
                "publicKey": { "type": "string", "pattern": "^[0-9a-f]+$" },
                "recordFormat": { "type": "string" }
              },
              "required": ["match", "keyType", "publicKey", "recordFormat"]
            }
          }
        },
        "required": ["version", "auditors"]
      }
    }
  }
}
```

---

## Fields

### `match`

Selects the payment options the auditor covers.

- Use `extra` members to tell apart deployments that share `payTo` and `asset`, for example Midnight's `contractAddress`.
- An `accepts[]` entry that no auditor entry matches is not covered by the extension.

### `keyType` and `publicKey`

The auditor's public key, in the binding's wire encoding.

| Binding | `keyType` | Encoding |
|---|---|---|
| Midnight `batch-settlement`, shielded | `jubjub` | 64 bytes hex: `x ‖ y`, each 32 bytes little-endian |

### `recordFormat`

Names the record layout and encryption the binding defines, so an auditor knows how to decrypt.

**`midnight-batch-settlement/v1`**, defined by the Midnight binding. In outline:

- **Ephemeral key.** Each transaction publishes an ephemeral point `R = r·G`.
- **Record key.** A recipient with secret `s` and public key `P = s·G` derives `K = Poseidon(domain, (s·R).x, (s·R).y)`.
- **Encryption.** Each record is 10 Field elements, `c_i = m_i + Poseidon(keystream-domain, K, i)`.
- **Where records live.** Records are stored in the contract under a slot derived from the channel id, the sequence number and the recipient.
- **What the auditor's record holds:**
  - the action;
  - the amount moved;
  - the deposited and claimed totals after the change;
  - the cumulative amount;
  - the receipt-chain head;
  - the full payout and refund keys at open, and afterwards a digest of the key the transaction paid.

---

## `PaymentPayload`

Clients do not echo this extension.

---

## Client Behavior

- A client that requires enforced audit MUST NOT pay an option the extension does not cover.
- **Before its first payment on an option** (for a channel binding, before opening the channel), the client SHOULD check that `publicKey` equals the auditor key bound in the deployment (R6). It MUST NOT pay if they differ.
  - For the Midnight binding, the bound key is the shielded contract's sealed `auditorKey` ledger field.
- A client that is not concerned with audit MAY ignore the extension. Declaring it changes nothing in the payment flow.

---

## Auditor Behavior

An auditor holding the secret key for `publicKey`:

1. Enumerates the deployment's commitments (channels) and their public sequence numbers from public chain data.
2. Decrypts every record with its own key.
3. Checks that each commitment's records run from sequence 0 to the latest public sequence number with no gap (R3).
4. Rebuilds each commitment's history: deposits, redemptions, refunds, and the final balance.
5. Reconciles the history with public state:
   - the sum of the amounts redeemed equals the final claimed total;
   - the refund equals what was deposited minus what was claimed.
6. Verifies any party's per-payment export against the anchors in the redemption records (R5).

It reports every discrepancy. It never writes to the chain.

---

## Conformance Tests

A binding claiming `enforced-audit` publishes tests, with results, that show:

| # | Test | Requirement |
|---|---|---|
| C1 | Every state-changing operation writes an auditor record, and each record decrypts with the auditor key to the operation's ground truth | R1, R2 |
| C2 | No operation can change state without writing the record (a structural argument over the settlement code, plus adversarial-input tests on every operation) | R1 |
| C3 | Adversarial submitter-chosen inputs, including encryption randomness, cannot make a record decrypt to values other than the enforced ones | R2 |
| C4 | A gap in the sequence of records is reported | R3 |
| C5 | The auditor key reads every record; no party key reads the auditor's records; the auditor needs no party key | R4 |
| C6 | An export with a removed, added or reordered payment fails verification against the anchors | R5 |
| C7 | The auditor rebuilds every commitment from public data and its key, matching ground truth with zero discrepancies | R1–R5 |
| C8 | A deployment refuses an invalid auditor key, and an auditor refuses a deployment bound to a key other than its own | R6, R7 |
| C9 | Public data contains none of the amounts, running totals or party keys of the confidential option (a positive control on a transparent option shows the scan finds them) | Confidentiality that this extension presumes |

---

## Relation to Other Extensions

| Work | Relation |
|---|---|
| `offer-and-receipt`; proposed delivery-receipt (#3783), AIR (#2922) and `authority` (#3220) | Those produce signed artifacts outside settlement. This extension makes settlement itself the source of the audit trail, and can carry their per-payment evidence in its anchors |
| Signed delivery receipts for the `/verify`–`/settle` gap (RFC #4116); delivery-receipt negative vectors (#4298, stacked on #3783) | They attest delivery: what the server returned, signed outside settlement, for buyers and third-party catalogs. This extension attests settlement, not delivery. Where they speak of auditors, they mean readers of signed delivery claims, not a key that settlement writes records to. A delivery receipt's hash can be one of the per-payment values a receipt chain anchors |
| PrivateX402 (Nethermind, ethresear.ch, February 2026) | Privacy-preserving payment channels for agents, with cumulative receipts, aggregated claims and a TEE settlement proof. It has no auditor record. It is the closest prior art for confidential batched payments; this extension adds what settlement enforces for a designated auditor |
| Confidential-token auditor keys (Solana Token-2022 confidential transfers; Stellar confidential tokens) | This extension builds on their pattern of an auditor ciphertext proven valid in every transfer. It adds hidden parties, per-commitment records with a public sequence number, and per-payment anchors. The auditor key is bound to the deployment, so it cannot be rotated or cleared after deployment (R6) |
| OpenZeppelin's confidential-token auditor registry for Stellar (OpenZeppelin/stellar-contracts#983, open) | It reports that rotating the key under an existing auditor id makes the new key holder the auditor of every account already bound to that id, and that a key built from public data lets a third party read the records. It proposes binding each id to the auditor's own address and adding a proof of possession. That supports this extension's choice to bind the auditor key at deployment (R6), with no rotation in version 1 (R8): no later change can hand existing commitments to another auditor |
| Viewing-key audit, as in the proposed Zcash `exact` binding (#1634) | There, disclosure is voluntary, covers the holder's whole history and cannot be revoked. Here the auditor's access is fixed at deployment, cannot be withheld, and covers only the payment options that declare it |
| The withdrawn `privacy_class` taxonomy (#2326) | Payments covered by this extension correspond to its `attested-private` class |

---

## Security Considerations

- **Auditor key compromise** exposes every record encrypted to that key, permanently: records stay onchain.
  - The auditor key belongs in a hardware module or an isolated audit service, and never in a browser.
  - Version 1 has no rotation (R8).
- **Key binding.** R6 binds a key to the deployment, not to an identity. A client that requires a particular auditor obtains that auditor's public key from the auditor, out of band. Proof of possession at deployment is future work (OpenZeppelin/stellar-contracts#983).
- **Permanence and post-quantum.** Records are stored indefinitely, encrypted under elliptic-curve keys that are not post-quantum secure.
- **Submitter-chosen randomness** (for example `r = 0`) can make one transaction's records readable to others. R2 keeps their contents correct. They contain only what the submitter already knew about that commitment.
- **Scope.** The extension covers what the settlement layer enforces: amounts, balances, recipients and the per-payment anchors. It says nothing about what was bought.
  - Per-payment detail, such as request hashes and charges, reaches the auditor only through party exports, verified against the anchors.

---

## Responsibilities

- **Resource server:** declares the extension only for options whose deployment meets R1–R7, with the deployment's bound auditor key. It keeps the per-payment receipts that exports are built from.
- **Facilitator:** none beyond its binding. Records are written by the settlement transactions it submits.
- **Client:** may require the extension, and checks the declared key against the deployment before paying.
- **Auditor:** keeps its secret key isolated and audits as in *Auditor Behavior*.
