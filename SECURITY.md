# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue, pull request or discussion.

Use GitHub's private vulnerability reporting: on this repository's **Security** tab, choose **Report a
vulnerability**. The report is visible only to the maintainer, [`mbs-midnight`](https://github.com/mbs-midnight),
until a fix is published. If that form is unavailable, contact `mbs-midnight` on GitHub and ask for a private channel,
without including any details of the issue.

Please include:

- the affected part: a contract circuit, the binding spec or its vectors, a service or package, and the commit or
  release (`binding-v0.4`);
- what an attacker can do, and under which assumptions;
- steps to reproduce, ideally on the local devnet (`npm run devnet:up`).

The maintainer aims to acknowledge reports within 5 working days. Please give a reasonable time to fix the issue before
disclosing it publicly; we will agree a date with you.

## Scope

In scope: the Compact contracts in `contracts/`, the binding specification and the `enforced-audit` extension in
`docs/upstream/x402/specs/`, their test vectors, and the code in `packages/`, `services/` and `bench/`.

Out of scope: Midnight's own node, ledger, proof server, wallet SDK and Midnight.js (report those to Midnight), and
x402 itself (report to the x402 Foundation), unless this repository uses them in an unsafe way.

## Status

This code is **unaudited** and is a proof of concept for test networks only. It has had an internal review by an AI
security-review agent ([docs/audit/review-findings.md](docs/audit/review-findings.md)), and no human or external
security audit. Do not deploy it on Mainnet with real value. There are no supported releases and no bounty.
