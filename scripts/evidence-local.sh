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

# Every onchain evidence run on the local devnet, one after another (they share the devnet's wallets):
#   1. M2s lifecycles a, b, c, d, e, x, w, with the audit viewer, the leak scan and its control, SR-09
#   1b. M2 (unshielded) lifecycles a-d on both voucher schemes, with the audit reconciliation
#   2. SR-06 exit liveness A-D and the key-compromise drill E (conformant 900 s window)
#   3. M3: 1,000 paid calls per custody mode through the stock x402 client
#   4. M3 again with request binding by server id
#   5. The shared-channel scale run on the devnet, shared and per-agent
# Each step logs to bench/out/evidence-<step>.log; a failing step does not stop the others. The summary line
# per step is appended to bench/out/evidence-summary.txt with its exit code and duration.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/bench/out"; mkdir -p "$out"
summary="$out/evidence-summary.txt"
echo "== evidence run $(date -u +%FT%TZ) at $(git -C "$root" rev-parse --short HEAD)" >> "$summary"
step() {
  local name="$1" dir="$2"; shift 2
  local t0=$SECONDS
  (cd "$root/$dir" && env MN_NETWORK=local "$@") > "$out/evidence-$name.log" 2>&1
  local rc=$?
  echo "$name exit=$rc seconds=$((SECONDS - t0)) log=bench/out/evidence-$name.log" >> "$summary"
}
step m2s       bench npx tsx src/m2s-lifecycle.ts b,e,a,c,d,x,w
step m2        bench npx tsx src/m2-lifecycle.ts a,b,c,d jubjub,p256
step m4        bench npx tsx src/m4-liveness.ts A,B,C,D,E
step m3        m3    npx tsx src/run.ts 1000
step m3-rid    m3    env MN_REQUEST_BINDING=server-id npx tsx src/run.ts 1000
step scale-shared    bench npx tsx src/scale-month.ts --chain devnet --mode shared
step scale-per-agent bench npx tsx src/scale-month.ts --chain devnet --mode per-agent
echo "== done $(date -u +%FT%TZ)" >> "$summary"
