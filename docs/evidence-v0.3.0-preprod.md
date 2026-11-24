# Evidence, contract revision v0.3.0, on Preprod

In progress, 2026-11-24. Scope as in [preprod-plan.md](preprod-plan.md): the M2s lifecycles, the M2 lifecycles (both
voucher schemes), and M3 (1,000 paid calls per custody mode), with the leak scans and their positive controls, the
SR-09 secret scan and the audit reconciliation. No scale months and no exit drills on Preprod.

Every command checked MIP-0008's instance first: the node reported `Midnight Preprod` and genesis
`0xdf831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b`. Proving used the local proof server.
Fees are the indexer's `fee` per transaction, in DUST. Transaction ids are the ledger identifiers (`identifiers`, last).

## Wallets

| Role | Unshielded address |
|---|---|
| Treasury (`MN_SEED`) | `mn_addr_preprod15722nuwf6y5wme4ng8xlx55j5e2nf9c6me3k2gsru0hlardpwqnsgnem4r` |
| Payee (`MN_PAYEE_SEED`) | `mn_addr_preprod1s38uxzf4432ms8yvkp4qzp4l490svt6w5deh2amqvhy4jcad5skqqj9mga` |
| Facilitator (`MN_FACILITATOR_SEED`) | `mn_addr_preprod1t2868et4s865u9cqd7dk56urykrp726supn0hz9ywdejyqaj4j9q8z8zql` |

Each was funded with 5,000 tNIGHT from the faucet.

## Setup

| Step (UTC) | Result |
|---|---|
| `status`, 05:03–10:47 | First sync 20,373–20,594 s per wallet (about 5.7 h). Each wallet: 5,000 tNIGHT in one UTXO, unregistered, 0 DUST. The synced state was saved (sealed); every later command resumed from it in 5–11 s |
| `register`, 10:47–10:48 | One registration per wallet, each paying its fee from the DUST its NIGHT had generated since it arrived. Treasury `0049079ed8976e73dfc454c131d7afeb0a0d9d0e087b404ae7ab85f6b34aa01870` (0.289 DUST), payee `00ead3fba99c88383d908c8f7078352383177ab847aef5ad49089b492054a5e6f3`, facilitator `0073c20babd46bc16e5d2ca314a872b30c9d79ae2b9a947ada50ff9c88166a6d90`. DUST right after: 865.6, 865.1, 846.5 |
| `split 6`, first version, 10:49–14:25 | **Setup incident** (below): 23 transactions, 8.554 DUST, ended with 2 UTXOs instead of 6 |
| `split 6`, fixed, 14:56 | One transaction, `00cbd6c83852c7c34342767f8d28a60fd7b1307b5545dc1e1094b7ea5ffd6e4e5c`, 5 outputs of 833.333333 tNIGHT; the planner predicted 6 UTXOs and the wallet showed 6, all registered, none pending |

### Setup incident: the first split looped (23 transactions)

The first `split 6` sent one self-transfer of total/6 (833.333333 tNIGHT) at a time, until the treasury held 6 NIGHT
UTXOs, waiting up to 10 minutes after each for the count to grow, with no limit on attempts. The wallet SDK's
default coin selection spends the smallest coin first (`wallet-sdk-capabilities` `chooseCoin`). After the first
transfer the treasury held 833.333333 and 4,166.666667; every later transfer spent the 833.333333 coin with no change
and created an identical one, so the count stayed at 2 and the loop sent a transfer every 10 minutes and 18 seconds
until it was stopped at about 14:27.

The run log showed 17 transfers: it was written through `sed` to a file, which buffers, and stopping the task lost
the last lines. The indexer (`bench/src/address-txs.ts`, the treasury's unshielded transactions) shows 23, the last
at 14:25:48; none was pending afterwards. All 23 sent NIGHT back to the treasury, so no tNIGHT was lost. The cost
was DUST: 8.554 in all (0.548 for the first, useful one; 8.007 for the other 22).

| # | Time (UTC) | Transaction id | Fee (DUST) | Spent (tNIGHT) | Created (tNIGHT) |
|---|---|---|---|---|---|
| 1 | 10:49:12 | `00a74202222643beab2b96c0171df0b530fec5b3764ff2e106232c62bb40684855` | 0.548 | 5,000 | 833.333333, 4,166.666667 |
| 2 | 10:49:30 | `006c4f44ee59033997f5d8d90e7428156aecd04cbee1e52bcc3bb6b6c723b5a4b7` | 0.364 | 833.333333 | 833.333333 |
| 3 | 10:59:48 | `0096500c512cde465e86e6c7f84d5d837c5b0455543f17c309f897ef6569d80aec` | 0.364 | 833.333333 | 833.333333 |
| 4 | 11:10:06 | `00f1b30e73881398ad34421a401fbaf795df59b46f3986066b755f3c015c28c021` | 0.364 | 833.333333 | 833.333333 |
| 5 | 11:20:24 | `00b774d38d2992abf0f33e3a0e700fdea6b746bd0e462772947e409939276dd972` | 0.364 | 833.333333 | 833.333333 |
| 6 | 11:30:42 | `00dcf37ebcf907a54d0ef06c95aa8e5cec6d7733b76b08dc64b5297dd3dbdb75b5` | 0.364 | 833.333333 | 833.333333 |
| 7 | 11:41:00 | `00568cc87213fdede851fcfa3dd8cf437819abf32840c27ed971cac5d29760bb0b` | 0.364 | 833.333333 | 833.333333 |
| 8 | 11:51:18 | `009301ef7bee80e318a8ce36db00b5532559a0f7cf3fe610167c87252f9f4175ea` | 0.364 | 833.333333 | 833.333333 |
| 9 | 12:01:36 | `00b4ee6e96990fd990e2e65207283cf89228c933fe52577cc6f33a3f35b3fa35b5` | 0.364 | 833.333333 | 833.333333 |
| 10 | 12:11:54 | `004bf1883c7b6f2acdfc41ef4741d616d6dbe811a6613c40169894976beed513dc` | 0.364 | 833.333333 | 833.333333 |
| 11 | 12:22:12 | `00a21749d710d7f4ca6d3ce2484d9527cbfa2a876a8c789c05797d2c92574afedf` | 0.364 | 833.333333 | 833.333333 |
| 12 | 12:32:30 | `00ea94cdb7cf40d05f1b2cb95086b618c9bfc10ae380f1b01e92a98854124ff709` | 0.364 | 833.333333 | 833.333333 |
| 13 | 12:42:48 | `00801440635f12cb2fdd101c686a33133f932f61e7df35c3c8cf51adefea6191ee` | 0.364 | 833.333333 | 833.333333 |
| 14 | 12:53:06 | `00461317752efd5b8b3274af96a5abc4c87286ed4f98ac970374ae944a6d26715c` | 0.364 | 833.333333 | 833.333333 |
| 15 | 13:03:24 | `00d43b7bc5ea541b68bf366aeba727ccf8cd539a4eb683e2144977673cdf188c8b` | 0.364 | 833.333333 | 833.333333 |
| 16 | 13:13:42 | `006e612479c2179d2f0fdca017d92cb21166397b8132ea1aede2f46fa3af3897b7` | 0.364 | 833.333333 | 833.333333 |
| 17 | 13:24:00 | `00e9e24bf9d569615e580b1d084db141b77ce9107937590ff78c314c091185b115` | 0.364 | 833.333333 | 833.333333 |
| 18 | 13:34:18 | `00bb858f84af66eaa4259173c7d5a19504e4e23fa12f82eb3509fd65218e57d051` | 0.364 | 833.333333 | 833.333333 |
| 19 | 13:44:36 | `00b0e6932c1daf5e4246aa64530f3aefcd425c271b0572c71fd71acc64ac9bb35c` | 0.364 | 833.333333 | 833.333333 |
| 20 | 13:54:54 | `00f57283bf5995e04fe95b69094a2a3696bdde4a929bdd1ec13e28e6a27499beda` | 0.364 | 833.333333 | 833.333333 |
| 21 | 14:05:12 | `0091568a781b9ca7f881b643aa07ee7eb8730c66147b4760fbcb6c163b27b81d2a` | 0.364 | 833.333333 | 833.333333 |
| 22 | 14:15:30 | `00eb111d77c12d75d90757b701503aa232f111e6f2331ed7baf5a1084ad8a19fcb` | 0.364 | 833.333333 | 833.333333 |
| 23 | 14:25:48 | `00e50e8dd66e60b9b55fbd556c9b42b20b065c0f396c3ea4be4c787e70f404461c` | 0.364 | 833.333333 | 833.333333 |

**What changed:**

- `split` sends one transaction with n−1 equal outputs (the change is the n-th UTXO). It submits only if the
  planner (`packages/chain/src/split-plan.ts`, which models smallest-first selection and is tested against the SDK's
  `chooseCoin`) predicts exactly n, then checks the count once; anything else stops it with exit 1, no retry.
- Every script that submits on Preprod has a hard transaction limit per process (`packages/chain/src/tx-limit.ts`);
  the wallet refuses to open on Preprod until the script sets one. Limits: `preprod-setup.ts` status 0, register 3,
  split 1; M2s 110, M2 90, M3 48 (about 2.5 times the submissions of each local run: 44, 36, 19); `MN_TX_LIMIT` overrides.
- Retries are bounded and only for named conditions: the 138 fee retry (3 attempts) and DUST contention or a dropped
  submit connection (8 attempts, 15 s apart). Off the local devnet, the first failed check or failed lifecycle stops
  the run: no further lifecycles start; cleanup and the read-only audit and scans still run.
- Run logs are redacted line by line (`sed -l`), so a stopped run loses nothing.

## DUST before the runs

Pending.

## Runs

Pending: M2s, then M2, then M3.

## Close-out

Pending: every channel closed, leftover funds returned to the treasury.
