// This file is part of x402-midnight.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * Generates the harness master seed (MN_HARNESS_MASTER, 32 random bytes) straight into a sealed env file, never
 * printing it. Every secret a Preprod run needs to end its channels is derived from it (packages/chain/src/
 * channel-keys.ts), so it must outlive the runs: refuses to overwrite.
 *
 *   npx tsx scripts/gen-harness-master.ts .env.preprod-harness.sealed
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { writeSealedEnv } from '../packages/chain/src/sealed.js';

const file = process.argv[2];
if (!file?.endsWith('.sealed')) { console.error('usage: gen-harness-master.ts <file.sealed>'); process.exit(2); }
if (existsSync(file)) { console.error(`${file} exists; left as is`); process.exit(1); }
const out = writeSealedEnv(file, { MN_HARNESS_MASTER: randomBytes(32).toString('hex') });
console.log(`wrote ${out} (mode 600, sealed); the seed was not printed`);
