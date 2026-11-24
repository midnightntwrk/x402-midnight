> Imported from `mn-x402-channels` (`docs/upstream/x402-request-context-for-scheme-clients.md` at `d66ed00`), unchanged: an issue draft, not filed. Versions, paths and line numbers are as of its writing.

# DRAFT — not filed

Last verified: 2026-10-06 against `@x402/core`, `@x402/fetch`, `@x402/express` 2.28.0 (npm,
2026-09-29).

Target repo: `coinbase/x402` (TypeScript SDK, `typescript/packages/core` and
`typescript/packages/http/fetch`).

---

## Scheme clients cannot bind a payment to the HTTP request: `createPaymentPayload` never sees the request

### Summary

`SchemeNetworkClient.createPaymentPayload(x402Version, paymentRequirements, context?)`
receives the selected requirements and `{ extensions, maxAmountPerPayment }`, but nothing
about the request being paid for: no method, URL, or body. `wrapFetchWithPayment` has the
`Request` in hand when it calls `client.createPaymentPayload(paymentRequired)`, but it
doesn't pass it on. `PaymentRequired.resource.url` carries the URL, but only into client
hooks, and never the method or body.

A scheme whose payload commits to the request can't be built on the stock client without
side channels. For example, a per-request receipt hash `H(method, path?query,
sha256(body), nonce)` signed inside a batch-settlement voucher, so the payee can prove which
request each payment paid for. The resource-server side already has this:
`VerifyContext.transportContext` and `SettleContext.transportContext` carry the HTTP request
(`HTTPTransportContext.request.adapter`).

### Versions

| Package | Version |
|---|---|
| `@x402/core` | 2.28.0 |
| `@x402/fetch` | 2.28.0 |
| `@x402/express` | 2.28.0 |
| Node.js | 22.22.0 |

### Steps to reproduce

1. Register a `SchemeNetworkClient` whose `createPaymentPayload` needs the request's method
   and body.
2. Call `wrapFetchWithPayment(fetch, client)('https://api.example/v1/data', { method: 'POST', body })`.
3. Inside `createPaymentPayload`, the only inputs are `paymentRequirements` and
   `{ extensions, maxAmountPerPayment }`.

### Expected

The scheme client can read the method, URL and body of the request it is paying for, as
the server-side hooks can (`transportContext`).

### Actual

There is no request information. `wrapFetchWithPayment` (`@x402/fetch/src/index.ts`) builds
`request` and `clonedRequest`, then calls `client.createPaymentPayload(paymentRequired)`
without them. `x402Client.createPaymentPayload` builds the scheme context from extensions and
spend controls only.

### Workaround in mn-x402-channels

`withRequestBinding(paidFetch)` (`packages/x402-midnight/src/client.ts`) wraps the stock paid
fetch. It puts `{ method, path?query, body bytes }` in an `AsyncLocalStorage` for the duration
of the call, and the Midnight scheme client reads it in `createPaymentPayload`. The same
wrapper serializes calls per agent, because cumulative vouchers must reach the payee in
signing order. The wrapper lives outside the SDK and is about 20 lines. Without it, the
scheme client fails loudly (`test/stock-sdk.test.ts`).

### Suggested fix

Add an optional, transport-neutral request descriptor to the client-side context and fill
it in the HTTP transports:

```ts
interface PaymentPayloadContext {
  extensions?: Record<string, unknown>;
  maxAmountPerPayment?: string;
  /** The request being paid for, when the transport knows it (HTTP: method, URL, body bytes). */
  transportContext?: { request?: { method: string; url: string; body?: Uint8Array } };
}
```

`x402Client.createPaymentPayload(paymentRequired, transportContext?)` would forward it, and
`wrapFetchWithPayment` / `wrapAxiosWithPayment` would pass
`{ request: { method, url, body } }` from the request they already hold. The change is
additive, and existing schemes ignore the field.

A related small point: the resource server puts only `VerifyResponse.invalidReason` into the
402's `error` and drops `invalidMessage`. Scheme-specific refusals therefore need
self-describing reason codes (we use `deposit_not_accepted_channels_open_out_of_band`).
Carrying `invalidMessage` into the 402 body would help clients.
