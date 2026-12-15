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
 * The `enforced-audit` extension (docs/upstream/x402/specs/extensions/enforced-audit.md) for the Midnight binding:
 * the resource server declares, per shielded option, the auditor key sealed in the deployment; a client that cares
 * checks the declared key against the deployment's own `auditorKey` before paying, and refuses on a mismatch (R6).
 */
import type { PaymentRequirements } from '@x402/core/types';
import { keyToWireHex } from '@mn-x402/sdk';

export const ENFORCED_AUDIT = 'enforced-audit';
export const RECORD_FORMAT = 'midnight-batch-settlement/v1';

export interface AuditorEntry {
  readonly match: { scheme: string; network: string; asset: string; payTo: string; extra: { contractAddress: string } };
  readonly keyType: 'jubjub';
  readonly publicKey: string;
  readonly recordFormat: string;
}

const SCHEMA = {
  $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object',
  properties: {
    version: { const: '1' },
    auditors: {
      type: 'array', minItems: 1,
      items: {
        type: 'object',
        properties: {
          match: { type: 'object', properties: { scheme: { type: 'string' }, network: { type: 'string' }, asset: { type: 'string' }, payTo: { type: 'string' }, extra: { type: 'object' } }, required: ['scheme', 'network', 'asset', 'payTo'] },
          keyType: { type: 'string' }, publicKey: { type: 'string', pattern: '^[0-9a-f]+$' }, recordFormat: { type: 'string' },
        },
        required: ['match', 'keyType', 'publicKey', 'recordFormat'],
      },
    },
  },
  required: ['version', 'auditors'],
};

/** The route-level `extensions` entry declaring each shielded option's auditor key (a Jubjub point { x, y }). */
export function enforcedAuditDeclaration(options: ReadonlyArray<{ requirements: { scheme: string; network: string; asset: string; payTo: string; extra: Record<string, unknown> }; auditorKey: { x: bigint; y: bigint } }>) {
  return {
    [ENFORCED_AUDIT]: {
      info: {
        version: '1',
        auditors: options.map((o): AuditorEntry => ({
          match: { scheme: o.requirements.scheme, network: o.requirements.network, asset: o.requirements.asset, payTo: o.requirements.payTo, extra: { contractAddress: String(o.requirements.extra.contractAddress) } },
          keyType: 'jubjub', publicKey: keyToWireHex('jubjub', o.auditorKey), recordFormat: RECORD_FORMAT,
        })),
      },
      schema: SCHEMA,
    },
  };
}

/** The declaration entry that covers an option (every listed member equal), if any. */
export function auditorFor(extensions: Record<string, unknown> | undefined, req: PaymentRequirements): AuditorEntry | undefined {
  const decl = extensions?.[ENFORCED_AUDIT] as { info?: { version?: string; auditors?: AuditorEntry[] } } | undefined;
  if (decl?.info?.version !== '1') return undefined;
  return (decl.info.auditors ?? []).find((a) => a.match.scheme === req.scheme && a.match.network === req.network && a.match.asset === req.asset && a.match.payTo === req.payTo
    && Object.entries(a.match.extra ?? {}).every(([k, v]) => (req.extra as Record<string, unknown>)[k] === v));
}

export class AuditCheckFailed extends Error {}

/**
 * Client rule (R6, C8): for a shielded option, the declared key must equal the deployment's sealed `auditorKey`.
 * `require`: refuse an option the extension does not cover.
 */
export async function checkEnforcedAudit(
  extensions: Record<string, unknown> | undefined, req: PaymentRequirements,
  sealedAuditorKey: (contractAddress: string) => Promise<{ x: bigint; y: bigint } | undefined>, require: boolean,
) {
  const entry = auditorFor(extensions, req);
  if (!entry) { if (require) throw new AuditCheckFailed(`no enforced-audit declaration covers ${String(req.extra.contractAddress)}`); return; }
  if (entry.keyType !== 'jubjub' || entry.recordFormat !== RECORD_FORMAT) throw new AuditCheckFailed(`unsupported auditor key type or record format: ${entry.keyType} / ${entry.recordFormat}`);
  const sealed = await sealedAuditorKey(String(req.extra.contractAddress));
  if (!sealed) throw new AuditCheckFailed(`deployment ${String(req.extra.contractAddress)} has no sealed auditor key`);
  if (keyToWireHex('jubjub', sealed) !== entry.publicKey) throw new AuditCheckFailed('the declared auditor key is not the key sealed in the deployment');
}
