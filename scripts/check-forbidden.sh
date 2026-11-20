#!/usr/bin/env bash
# Build rule 6 (SPEC.md): never authorize with ownPublicKey() or kernel.caller().
# Fails if either identifier appears in contract or service source.
# SPEC.md, README.md and this script are excluded because they name the rule.
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
dirs=()
for d in contracts packages services demo bench integrations; do
  [[ -d "$root/$d" ]] && dirs+=("$root/$d")
done
if [[ ${#dirs[@]} -gt 0 ]] && grep -rnE 'ownPublicKey|kernel\.caller' "${dirs[@]}" \
    --include='*.compact' --include='*.ts' --include='*.tsx' \
    --include='*.js' --include='*.mjs' --include='*.cjs' \
    --exclude-dir=node_modules --exclude-dir=managed --exclude-dir=dist; then
  echo "check-forbidden: FAIL (ownPublicKey / kernel.caller found; see SPEC.md build rule 6)" >&2
  exit 1
fi
# Hard rule (README): the proof server never runs with --verbose (it logs proof
# preimages, including witness secrets). Scan compose files, scripts and sources.
if grep -rnE 'midnight-proof-server[^#]*--verbose' "$root" \
    --include='*.yml' --include='*.yaml' --include='*.sh' --include='*.ts' --include='*.js' \
    --include='*.mjs' --include='*.json' --include='Dockerfile*' \
    --exclude-dir=node_modules --exclude-dir=managed --exclude-dir=dist --exclude-dir=.git; then
  echo "check-forbidden: FAIL (proof server started with --verbose; see README Hard rules)" >&2
  exit 1
fi
# SPEC build rule 13: services and the SDK read channel state only through the
# chain-state interface (packages/chain). They never decode events or read ledger
# fields themselves.
svc=()
for d in services/src packages/sdk/src packages/x402-midnight/src; do [[ -d "$root/$d" ]] && svc+=("$root/$d"); done
if [[ ${#svc[@]} -gt 0 ]] && grep -rnE 'decode(Indexer|Channel|Simulator)Event|contractEventsObservable|queryContractState|queryContractEvents|\.ledger\(' "${svc[@]}" --include='*.ts'; then
  echo "check-forbidden: FAIL (service code reads events or ledger directly; use packages/chain ChainState / ChannelRegistry)" >&2
  exit 1
fi
echo "check-forbidden: OK"
