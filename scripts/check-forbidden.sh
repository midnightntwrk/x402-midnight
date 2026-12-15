#!/usr/bin/env bash
# This file is part of x402-midnight.
# Copyright (C) Midnight Foundation
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#	https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Rule (README, "Rules"): never authorize with ownPublicKey() or kernel.caller().
# Fails if either identifier appears in contract or service source.
# README.md and this script are excluded because they name the rule.
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
dirs=()
for d in contracts packages services bench m3; do
  [[ -d "$root/$d" ]] && dirs+=("$root/$d")
done
if [[ ${#dirs[@]} -gt 0 ]] && grep -rnE 'ownPublicKey|kernel\.caller' "${dirs[@]}" \
    --include='*.compact' --include='*.ts' --include='*.tsx' \
    --include='*.js' --include='*.mjs' --include='*.cjs' \
    --exclude-dir=node_modules --exclude-dir=managed --exclude-dir=dist; then
  echo "check-forbidden: FAIL (ownPublicKey / kernel.caller found; see the README, Rules)" >&2
  exit 1
fi
# Hard rule (README): the proof server never runs with --verbose (it logs proof
# preimages, including witness secrets). Scan compose files, scripts and sources.
if grep -rnE 'midnight-proof-server[^#]*--verbose' "$root" \
    --include='*.yml' --include='*.yaml' --include='*.sh' --include='*.ts' --include='*.js' \
    --include='*.mjs' --include='*.json' --include='Dockerfile*' \
    --exclude-dir=node_modules --exclude-dir=managed --exclude-dir=dist --exclude-dir=.git; then
  echo "check-forbidden: FAIL (proof server started with --verbose; see the README, Rules)" >&2
  exit 1
fi
# Rule 13 (README, Rules): services and the SDK read channel state only through the
# chain-state interface (packages/chain). They never decode events or read ledger
# fields themselves.
svc=()
for d in services/src packages/sdk/src packages/x402-midnight/src; do [[ -d "$root/$d" ]] && svc+=("$root/$d"); done
if [[ ${#svc[@]} -gt 0 ]] && grep -rnE 'decode(Indexer|Channel|Simulator)Event|contractEventsObservable|queryContractState|queryContractEvents|\.ledger\(' "${svc[@]}" --include='*.ts'; then
  echo "check-forbidden: FAIL (service code reads events or ledger directly; use packages/chain ChainState / ChannelRegistry)" >&2
  exit 1
fi
echo "check-forbidden: OK"
