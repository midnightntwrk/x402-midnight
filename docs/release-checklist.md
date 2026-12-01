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
| 2026-11-30 | x402-midnight: every ref (`main` ac730dc, `spec-v0.4` ec5c7fa, tag `v0.3.0` 6b3e040, and their `origin/` copies), 47 commits. mn-x402-channels: every ref (33, `main` cc91348), 200 commits | `git log --all` pickaxe (`-G`, `--text`, so binary files too) and `--grep` over commit messages; the id was read from the sealed file into the scan's environment and never printed. `gitleaks` is not installed | **Clean, after the Blockfrost project was deleted (2026-11-30).** The old project id, matched case-insensitively: in no diff of any commit and in no commit message, in either repository. `project_id=` followed by a value: none. URLs carrying `project_id=`: one commit, x402-midnight 93a2b07 (`docs/upstream/namespaces/midnight/caip2.md`, two lines), where the value is the placeholder `<project_id>`; cleared as a false positive. No sealed or `.env` file was ever committed. Positive control: the same search found a known value (a contract address, upper-cased) in 2 commits. Scope: the id and `project_id=` URLs only; the seed, password and master-seed patterns above are still to be run before publication |
