# Release checklist

Steps to finish before this repository is made public. Record each result here, with the date and the commit it
was checked at.

## Before the repository goes public

### 1. Secret scan of the full git history

Scan every commit on every branch and tag, not only the working tree, for:

- Blockfrost project ids (`project_id=` values, and the bare id in any form);
- wallet seeds (`MN_SEED`, `MN_PAYEE_SEED`, `MN_FACILITATOR_SEED` values, 64-hex seeds, BIP-39 mnemonics);
- the contents of any sealed file (`.env.*.sealed`, `.wallet-state/*.sealed`), and any such file committed by mistake;
- `wss://` and `http(s)://` URLs that carry `project_id=`.
- the private-state password (`MN_PRIVATE_STATE_PASSWORD` values);
- the harness master seed (`MN_HARNESS_MASTER` values).

One way to run it (run `gitleaks` as well, if available):

```sh
git rev-list --all | while read c; do git grep -nIE 'project_id=[A-Za-z0-9]|(wss|https?)://[^ ]*project_id=|MN_(PAYEE_|FACILITATOR_)?SEED=[^<$ ]|MN_PRIVATE_STATE_PASSWORD=[^<$ ]|MN_HARNESS_MASTER=[^<$ ]' "$c"; done
git log --all --name-only --format= | grep -E '\.sealed$|\.env\.|\.wallet-state/' | sort -u
```

Each hit must be either cleared as a false positive (record why) or removed from history before publication.

**Why this step exists:** on 2026-11-24, during the Preprod setup, a Preprod run printed the Blockfrost project id
in a node disconnect message (a `wss://` URL). The id was redacted from the run logs, which are git-ignored, and
the Blockfrost project is to be deleted once the Preprod evidence is complete. This scan confirms that no
committed file holds it, or any other secret.

| Date | Commit | Tool | Result |
|---|---|---|---|
| 2026-11-30 | x402-midnight: every ref (`main` ac730dc, `spec-v0.4` ec5c7fa, tag `v0.3.0` 6b3e040, and their `origin/` copies), 47 commits. mn-x402-channels: every ref (33, `main` cc91348), 200 commits | `git log --all` pickaxe (`-G`, `--text`, so binary files too) and `--grep` over commit messages; the id was read from the sealed file into the scan's environment and never printed. `gitleaks` is not installed | **Clean, after the Blockfrost project was deleted (2026-11-30).** The old project id, matched case-insensitively: in no diff of any commit and in no commit message, in either repository. `project_id=` followed by a value: none. URLs carrying `project_id=`: one commit, x402-midnight 93a2b07 (`docs/upstream/namespaces/midnight/caip2.md`, two lines), where the value is the placeholder `<project_id>`; cleared as a false positive. No sealed or `.env` file was ever committed. Positive control: the same search found a known value (a contract address, upper-cased) in 2 commits. Scope: the id and `project_id=` URLs only; the seed, password and master-seed patterns are in the next row |
| 2026-11-30 | x402-midnight, every ref (`main` f78df6c, `spec-v0.4` 54fac8e, tag `v0.3.0` 6b3e040, and their `origin/` copies): 49 commits, 3 of them merges | Values: each loaded only from its sealed file into the scan's environment, never printed, and searched as `git log --all -S` (as is, lower case, upper case, without `0x`; and its first and last 16 characters, case-insensitive), as `--grep` over commit messages, and as `git grep` over the full tree of every one of the 49 commits (which covers the merges, whose resolutions `git log -S` and `gitleaks` do not diff). Patterns: the command above, over every commit. `gitleaks` 8.30.1, `gitleaks git --log-opts="--all" --redact` | **Clean. True positives: none.** The six values held in sealed files (`MN_SEED`, `MN_PAYEE_SEED`, `MN_FACILITATOR_SEED`, `MN_PRIVATE_STATE_PASSWORD`, `MN_HARNESS_MASTER`, `MN_BLOCKFROST_PROJECT_ID`; no plaintext `.env` file exists): 0 in any diff, 0 in any commit message, 0 in any commit's tree. Positive control: a known value was found in 2 diffs and 4 trees. No sealed, `.env` or `.wallet-state` file was ever committed. **False positives.** Patterns: 3 lines: the two commands in this checklist (their own regex) and `docs/upstream/namespaces/midnight/caip2.md` (lines 87 and 107, the placeholder `project_id=<project_id>`). `gitleaks`: 34 findings, all rule `generic-api-key`, all introduced in b8bbbf5 (the import from mn-x402-channels): 32 in `scheme_batch_settlement_midnight.vectors.json` and 1 in the binding spec, which are the published test vectors (fixed test values derived from labels by `bench/src/x402-vectors.ts`: funder, payee and channel secrets, voucher signing keys, auth hashes, payout and refund keys, token colors), and 1 in `contracts/src/verify-p256.compact` (the type name `VoucherKey`). The local devnet's well-known values (its genesis seed, `LOCAL_HARNESS_MASTER`) are committed by design; the harness refuses `LOCAL_HARNESS_MASTER` off the local devnet |

### 2. Release `binding-v0.4`

The release that the binding spec's links are pinned to (`https://github.com/midnightntwrk/x402-midnight/blob/binding-v0.4/…`).
The `v*` tags are contract revisions; `binding-v*` tags are releases of the binding spec with its evidence.

- [x] `spec-v0.4` merged into `main` (signed merge a5e737f, 2026-12-01); the branch deleted locally and on the remote.
- [x] `RELEASE-TAG` replaced by `binding-v0.4` in all 9 URLs of the binding spec; every linked file exists at the
      release commit. The spec's status line names the repository at the tag. `PR-DATE` is 2026-12-15, the day the PR opened.
- [x] README for an outside developer (status, tests, vector checkers, evidence scripts, links), and SECURITY.md
      (private vulnerability reporting).
- [x] CI's `compact update` step retries (4 attempts, 20/40/80 s apart) besides passing `GITHUB_TOKEN`: compact's docs
      do not say it reads the token, and a local test could not show it.
- [x] Sweep of every tracked file for internal-only material (the private repositories, demos, internal tools and
      links, internal names); 10 findings reported, removals done 2026-12-01: `docs/import-check.md`
      deleted; SOURCE.md, the chain package description, two code comments, the notes' import headers, the local
      evidence, the Preprod plan, the CAIP-2 drafts' author, and the verifier-key reproduction (now this repository's
      `contracts/`, whose eight sources are byte-identical to `v0.2.0`'s; the organization's license headers were
      added later and are comment-only, so the compiled `.zkir` is unchanged) edited. The Keychain label stays.
- [x] Binding spec made compliant with x402's spec-authoring rules (no SDK names or versions, measurements or test
      results in the spec): moved to `docs/reference-implementation.md`; the upstream branch's copy is byte-identical.
- [x] CI green on Node 22 and 24: ae4ad35 (run 46756036054), the last code change; the release commit adds only these
      ticks, and its own run is checked before the tag.
- [x] Every link resolves (2026-12-01, every tracked Markdown file): 42 relative links, 8 links to this repository
      pinned at `binding-v0.4` (each target exists at the release commit), 5 external links (HTTP 200).
- [x] Signed tag `binding-v0.4` on the release commit on `main`: a release-day commit that sets the repository links to
      the organization path and fills PR-DATE. Before it: `main`'s spec and the upstream PR's copy are byte-identical
      apart from the repository path and the date, and every pinned link target exists on `main`. The tag is on the
      release commit `83be74b` (tag object `86cd316`), pushed 2026-12-15; the release commit reaches `main` through
      PR #8 with a merge commit.
- [x] When the repository is made public (2026-12-15, at midnightntwrk/x402-midnight): private vulnerability
      reporting enabled, which SECURITY.md relies on; the tag pushed; logged out, the repository, every pinned
      spec link and the README links open.
- [x] GitHub Release `binding-v0.4` published as a pre-release (unaudited, not for Mainnet value), linking the spec
      and the evidence.
- [x] Upstream spec PR opened: x402-foundation/x402 PR 4751, from `mbs-midnight:midnight-batch-settlement`, rebased
      on upstream `main` (signed, with Signed-off-by); its spec and vectors are byte-identical to `binding-v0.4`'s.
- [x] Comment on x402-foundation/x402 issue 4041 linking PR 4751 (text in `release/out/issue-4041-comment.md`,
      local), posted 2026-12-15.
- [x] Rust checker rerun on PR #9's `Cargo.lock` (2026-12-16): 115 passed on `main`, the same as the recorded
      `run-rust-v0.3-2026-11-20.txt`; on `contract-v0.4.0`, which has the same `Cargo.lock`, 128 passed, the same as
      the recorded `run-rust-v0.4-2026-12-03.txt`.

## Audit freeze `audit-freeze-v0.4.0` and the upstream spec v0.5 update

The freeze steps of [audit/plan.md](audit/plan.md), *3. Audit freeze*, done 2026-12-17.

- [x] `contract-v0.4.0` merged into `main` (PR #1, merge commit `a45237e`). CI green on Node 22 and 24 for it.
- [x] On `a45237e`:
      - a full-key compile with Compact 0.37.0 matches `contracts/verifier-keys.json` (`verifier-manifest.mjs --check`);
      - no `.compact` source, compiled artifact or verifier key differs from `b41f882`, the Preprod reference run's
        commit;
      - tests, typecheck, lint and the size check pass;
      - the vectors are identical in the `claim` circuit; Python 170, OpenSSL 8 and Rust 128 pass.
- [x] Signed annotated tag `audit-freeze-v0.4.0` on `a45237e` (tag object `c64e242`), verified locally and pushed.
      The tag message gives the SHA-256 of `contracts/verifier-keys.json`, which holds every circuit's verifier-key
      hash: `6f7ec38006de9841d883a03d9c9c6929c757402684fa63d5cb8098bef5b17492`.
- [x] `release/release-day.sh freeze-links` passes: the spec's 8 links match its 8 placeholders, and every linked
      path resolves at the tag. The placeholders stay in this repository's spec.
- [x] GitHub Release `audit-freeze-v0.4.0` published as a pre-release, with:
      - the audit scope;
      - the reference evidence;
      - the known limitations and deviations;
      - "unaudited: don't use on Mainnet with real value".
- [x] Upstream PR 4751 updated to spec v0.5 (fork head `7c264f23`, rebased on upstream `main`, signed, with
      Signed-off-by). It still touches only the spec and its vectors. The two files match the tag's, except that the
      placeholders are stripped and `REVISION-DATE` is set to 2026-12-17.
- [x] PR 4751's body replaced, and a comment posted on its thread, both linking the tag (texts in
      `release/out/pr-4751-v0.5-update.md`, local).
