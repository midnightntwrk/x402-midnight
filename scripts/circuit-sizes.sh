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

# Prints k, rows, fill and key sizes for every compiled circuit, using the zkir-v3
# binary that ships with the pinned toolchain (COMPACT_TOOLCHAIN, default 0.37.0; compactc does not print them).
# Fails (SPEC build rule 9) if any circuit is within 15% of its k ceiling, i.e.
# rows > 0.85 * 2^k, unless scripts/size-waivers.txt caps it for this toolchain; a waived
# circuit fails if it exceeds its capped row count. A waiver recorded for another toolchain
# does not apply (it must be re-checked on every bump). Also fails if no circuits are compiled.
# Gated: every deployable contract under contracts/src/managed/. Reads the text ZKIR (.zkir), which
# every compile emits, `compact compile --skip-zk` included (CI uses that); mock-compile gives the same
# k and rows as for the .bzkir. Waivers name the .bzkir path.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tc="${COMPACT_TOOLCHAIN:-0.37.0}"
zkir="$HOME/.compact/versions/$tc/$(ls "$HOME/.compact/versions/$tc" | head -1)/zkir-v3"
waivers="$root/scripts/size-waivers.txt"
fail=0 n=0
ext=zkir
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT   # mock-compile writes a .bzkir beside its input: keep it out of managed/
size() { [[ -f "$1" ]] && wc -c < "$1" | tr -d ' ' || echo -; }
while read -r f; do
  rel="${f#"$root/contracts/src/"}"; rel="${rel%.$ext}.bzkir"
  cp "$f" "$tmp/c.zkir"
  kr=$("$zkir" mock-compile "$tmp/c.zkir" 2>&1 | grep -oE 'k=[0-9]+, rows=[0-9]+' || true)
  if [[ -z "$kr" ]]; then echo "sizes: FAIL $rel: zkir-v3 printed no k/rows" >&2; fail=1; continue; fi
  k="${kr#k=}"; k="${k%%,*}"; rows="${kr##*rows=}"
  ceiling=$((1 << k)); pct=$((rows * 1000 / ceiling))
  vk="${f%/zkir/*}/keys/$(basename "${f%.$ext}").verifier"
  pk="${f%/zkir/*}/keys/$(basename "${f%.$ext}").prover"
  cap=$(awk -v p="$rel" -v t="$tc" '$1 == p && $3 == t { print $2 }' "$waivers" 2>/dev/null || true)
  other=$(awk -v p="$rel" -v t="$tc" '$1 == p && $3 != t { print $3 }' "$waivers" 2>/dev/null || true)
  status=ok
  if [[ "$rel" != managed/* ]]; then status="fixture(not gated)"
  elif (( rows * 100 > ceiling * 85 )); then
    if [[ -n "$cap" ]] && (( rows <= cap )); then status="waived(cap=$cap)"
    elif [[ -n "$other" ]]; then status="FAIL(waiver is for toolchain $other: re-check)"; fail=1
    else status=FAIL; fail=1; fi
  elif [[ -n "$cap" ]]; then status="ok(waiver unused)"
  fi
  printf '%-52s k=%-2s rows=%-7s fill=%3d.%d%%  vk=%sB pk=%sB  %s\n' "$rel" "$k" "$rows" $((pct / 10)) $((pct % 10)) \
    "$(size "$vk")" "$(size "$pk")" "$status"
  n=$((n + 1))
done < <(find "$root/contracts/src" -path "*/managed/*/zkir/*.$ext" | sort)
(( n > 0 )) && [[ -d "$root/contracts/src/managed" ]] || { echo "sizes: FAIL no compiled contracts under contracts/src/managed (run npm run compact)" >&2; exit 1; }
if (( fail )); then echo "sizes: FAIL (rule 9: a circuit is within 15% of its k ceiling)" >&2; exit 1; fi
waived=$(grep -cvE '^[[:space:]]*(#|$)' "$waivers" || true)
echo "sizes: OK ($n circuits; waivers listed in scripts/size-waivers.txt: $waived)"
