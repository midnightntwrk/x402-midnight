# Preprod evidence: plan

Written 2026-11-23, before the runs. What ran, and the results, are in
[evidence-v0.3.0-preprod.md](evidence-v0.3.0-preprod.md).

## Scope

On Preprod, contract revision `v0.3.0`:

- the M2s lifecycles (shielded custody, `bench/src/m2s-lifecycle.ts` a, b, c, d, e, x, w) and the M2 lifecycles
  (unshielded custody, `bench/src/m2-lifecycle.ts` a–d, both voucher schemes);
- M3, 1,000 paid calls per custody mode through the stock x402 client (`m3/src/run.ts 1000`);
- the leak scans with their positive controls, the SR-09 secret scan, and the audit reconciliation (all inside the
  runs above).

Not on Preprod: the scale months and the SR-06 exit drills (`m4-liveness.ts`). They stay local.

## Wallets

Three wallets, generated with `scripts/preprod-wallets.ts` straight into `.env.preprod-wallets.sealed` (git-ignored,
mode 600, sealed with the login Keychain passphrase `mn-x402-secrets`). The seeds were never printed or written in
plaintext. Print the addresses again with
`npx tsx scripts/preprod-wallets.ts addresses .env.preprod-wallets`.

| Role | Variable | Unshielded address (faucet target) |
|---|---|---|
| Treasury (funder; pays deploys, opens, top-ups, exits) | `MN_SEED` | `mn_addr_preprod15722nuwf6y5wme4ng8xlx55j5e2nf9c6me3k2gsru0hlardpwqnsgnem4r` |
| Payee (resource server; pays its own claims and closes) | `MN_PAYEE_SEED` | `mn_addr_preprod1s38uxzf4432ms8yvkp4qzp4l490svt6w5deh2amqvhy4jcad5skqqj9mga` |
| Facilitator (shared, third party; pays delegated claims) | `MN_FACILITATOR_SEED` | `mn_addr_preprod1t2868et4s865u9cqd7dk56urykrp726supn0hz9ywdejyqaj4j9q8z8zql` |

The sealed file can be opened only with the Keychain passphrase of the machine that sealed it. Losing it loses only test tNIGHT.

## Funding

- **Faucet:** <https://midnight-tmnight-preprod.nethermind.dev/> (linked from the Midnight docs). Paste an
  unshielded `mn_addr_preprod1…` address; each request sends **5,000 tNIGHT**. The faucet is rate limited
  (`Reached maximum number of requests`: wait a few hours).
- **Request one faucet drop per address** (15,000 tNIGHT in all). If the rate limit allows only one, fund the
  treasury; setup then moves 1,000 tNIGHT to each of the other two (one Preprod transfer each).

## DUST on Preprod

From the Midnight docs (*Funding a wallet*, *Managing DUST*), read 2026-11-23:

- **Registration is required.** Holding tNIGHT generates nothing until it is registered for DUST generation
  (`registerNightUtxosForDustGeneration`). Preprod's ledger 9 upgrade cleared every registration not backed by
  cNIGHT, so the faucet's tNIGHT arrives unregistered.
- **The first registration needs no DUST.** It pays its own fee from the DUST the NIGHT would have generated since
  it arrived, so it waits (minutes) until that amount has accrued. NIGHT that arrives later at a registered address
  generates DUST with no further call.
- **Rate.** Linear, to a cap of 5 DUST per NIGHT, reached in about a week. 5,000 tNIGHT: cap 25,000 DUST, about
  **149 DUST per hour**. Generation is credited from when the NIGHT UTXO was created, so waiting before registering
  loses nothing.
- **First sync is slow.** A new wallet's first Preprod sync replays pre-ledger-9 DUST events: about 3.5 hours to a
  first DUST balance in the docs' test (midnight servicedesk issue 319).
- **One DUST coin per NIGHT UTXO.** A wallet with one NIGHT UTXO has one DUST coin and runs one transaction at a
  time. The treasury runs several at once in the lifecycles, so it is split into 6 UTXOs (below). Spending a
  registered UTXO makes its DUST decay (still spendable while it decays); the new UTXOs start from zero.

**What the runs need,** from the local `v0.3.0` runs (Preprod fees may be somewhat higher; ledger 9 has a fee
floor): one M2s pass about 26 DUST from the treasury and payee and 1 from the facilitator; one M3 pass about 3 DUST
(unshielded) and 6 (shielded). A full Preprod pass is under 100 DUST. With 5,000 tNIGHT each, two hours after
registration covers it with a wide margin.

## The Blockfrost project id

The id never goes into a command line, a log or a commit. The operator creates the file by hand, in the repository root:

```bash
umask 077 && printf 'MN_BLOCKFROST_PROJECT_ID=%s\n' 'preprodXXXXXXXX' > .env.preprod-blockfrost   # the project's id, in an editor or here
npx tsx scripts/sealed-env.ts seal .env.preprod-blockfrost     # writes .env.preprod-blockfrost.sealed (mode 600)
rm .env.preprod-blockfrost                                     # optional: keep only the sealed copy
npx tsx scripts/sealed-env.ts check .env.preprod-blockfrost.sealed   # prints the variable name only
```

Both `.env.*` and `*.sealed` are git-ignored.

## The private-state password

The harnesses encrypt their private contract state (channel secrets, voucher keys) with `MN_PRIVATE_STATE_PASSWORD`;
off the local devnet they refuse to start without it. It was generated straight into
`.env.preprod-private-state.sealed` (git-ignored, mode 600, same Keychain passphrase) and never printed:

```bash
npx tsx scripts/gen-private-state-password.ts .env.preprod-private-state.sealed   # refuses to overwrite
```

Keep it: the stores of a run that stopped partway can only be reopened with the same password, and closing or
recovering their channels may need them.

## The harness master seed

Every secret a run needs to end a channel (funder and payee secrets, channel secrets, record keys, refund keys, and
the wallet seeds behind the addresses it pays to) is derived from `MN_HARNESS_MASTER`, the run label and the channel's
nonce (`packages/chain/src/channel-keys.ts`). Each open is journaled in the run's `channels.jsonl` before it is
submitted (scope and index only; no nonce, no secret). Off the local devnet the harnesses refuse to start without the
master. It is generated straight into `.env.preprod-harness.sealed` (git-ignored, mode 600, same Keychain
passphrase) and never printed:

```bash
npx tsx scripts/gen-harness-master.ts .env.preprod-harness.sealed   # refuses to overwrite
```

Keep it as long as any run's channel may still be open. With it, a fresh process ends every channel a stopped or
crashed run left open: `npx tsx src/close-out.ts <run out dir>` (bench; two transactions per open channel at most).
Locally, `npx tsx src/recovery-test.ts` kills each harness after its opens and closes its channels that way.

Why: the 2026-11-24 M2s run stopped at lifecycle d with two channels open, and their payee secrets and refund-key
randomness had been held only in memory, so neither channel could be closed or refunded (evidence file, setup
incidents).

## Steps

Every command runs with the four sealed files:
`npx tsx scripts/sealed-env.ts run .env.preprod-wallets.sealed .env.preprod-blockfrost.sealed .env.preprod-private-state.sealed .env.preprod-harness.sealed -- env MN_NETWORK=preprod …`.
Every Preprod command first checks MIP-0008's instance: the node must report `Midnight Preprod` and genesis
`0xdf831b09…361b`, or it stops. The local proof server (`npm run devnet:up`, port 16300) proves everything.

1. `npx tsx scripts/preprod-setup.ts status` — read-only: sync the three wallets (hours the first time), show tNIGHT
   and DUST.
2. `npx tsx scripts/preprod-setup.ts register` — one registration transaction per wallet.
3. `npx tsx scripts/preprod-setup.ts split 6` — one treasury self-transfer with 5 equal outputs (the change is the sixth
   UTXO), checked once afterwards. The first version looped; see the setup incident in
   [evidence-v0.3.0-preprod.md](evidence-v0.3.0-preprod.md).
4. Wait about two hours for DUST; `status` again.
5. The runs: M2s, then M2, then M3. They resume each wallet from its saved state, so `MN_READY_TIMEOUT_MS` needs to
   cover only the catch-up since the last save.

## Rule for scripts that submit on Preprod

Added 2026-11-24, after the split incident:

- **A hard transaction limit per process** (`packages/chain/src/tx-limit.ts`). Every submission counts, each 138
  retry attempt included; past the limit the submission is refused before it reaches the node. The wallet refuses
  to open on Preprod until the script has set a limit: `preprod-setup.ts` status and utxos 0, register 3, split 1;
  M2s 110, M2 90, M3 48 (about 2.5 times the local submissions: 44, 36, 19); read-only tools 0. `MN_TX_LIMIT` overrides, for one run.
- **Retries are bounded, and only for named conditions:** 138 BalanceCheckOverspend (3 attempts), DUST contention
  or a dropped submit connection (8 attempts, 15 s apart). Waits are bounded in time.
- **Stop and report on anything unexpected, never retry.** Off the local devnet the first failed check or failed
  lifecycle stops the run: no further lifecycles or builds start; cleanup (closing what the run opened) and the
  read-only audit and scans still run, and the run exits 1.
- **Logs are redacted line by line** (`sed -l -E 's/project_id=[^ :"&]+/project_id=<redacted>/g'`): node disconnect
  messages print the Blockfrost URL with its project id.

## Open before the runs

- **Saved wallet state.** Each wallet saves its synced state, sealed, in `.wallet-state/` (git-ignored; one file per
  wallet and chain instance, keyed by the genesis the MIP-0008 check read), on sync, on stop and every 5 minutes, so
  only step 1 pays the first sync and every later run resumes. `npx tsx scripts/wallet-state.ts discard` deletes it
  all (the next run then syncs from scratch); `MN_WALLET_STATE=off` turns it off for one run.
- **`scripts/preprod-setup.ts`** ran on Preprod from 2026-11-24 (the evidence file's *Setup*); its instance check
  was first tested against the local devnet (refuses `preprod` and `mainnet` there).
