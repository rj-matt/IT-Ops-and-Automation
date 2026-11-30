// Operational approvals (docs/operations/approvals.yml) for the Automation Hub build.
//
// Approval is its own dimension: it never follows from validation or from release membership.
// An approval applies only to the exact script it names (path, version and SHA-256), on one
// platform, in the listed execution contexts. Anything that does not match the current script is
// reported as outdated and does not apply. A revoked entry overrides pilot and production entries
// for the same script, platform and context.
//
// The file is checked against docs/operations/approvals.schema.json, then against the catalog
// (rules a schema cannot express). Problems that would let an approval be misread are errors.

import Ajv from 'ajv';
import type { ApprovalGrant, ApprovalState, Platform, ToolApproval } from '../src/types/catalog';

export interface ApprovalEntry {
  tool: string;
  script: string;
  version: string;
  sha256: string;
  platform: Platform;
  contexts: string[];
  state: ApprovalState;
  approvedBy: string;
  approvedOn: string;
  organizationalApproval?: { reference: string; approvedBy: string; date: string };
  conditions?: string;
  revocation?: { date: string; by: string; reason: string };
}

export interface ApprovalsFile {
  schemaVersion: 1;
  maintainers: { id: string; name: string }[];
  approvals: ApprovalEntry[];
}

/** The parts of a catalog tool the approval checks need. */
export interface ApprovalTool {
  id: string;
  variants: { path: string; version?: string; sha256: string; platforms: Platform[]; supportsRmm: boolean }[];
}

export const BASE_CONTEXTS = ['interactive-user', 'interactive-admin', 'system'] as const;

const RANK: Record<ApprovalState | 'none', number> = { production: 3, pilot: 2, revoked: 1, none: 0 };

/** Schema check. Returns the typed file, or errors. */
export function parseApprovals(data: unknown, schema: object): { file?: ApprovalsFile; errors: string[] } {
  const ajv = new Ajv({ allErrors: true, strict: true, strictRequired: false });
  const validate = ajv.compile(schema);
  if (!validate(data)) {
    const errors = (validate.errors ?? []).map((e) => `approvals.yml${e.instancePath || ''}: ${e.message}${e.params && 'allowedValues' in e.params ? ` (${(e.params.allowedValues as string[]).join(', ')})` : ''}`);
    return { errors };
  }
  return { file: data as ApprovalsFile, errors: [] };
}

/** Rules beyond the schema. today = YYYY-MM-DD (approvals cannot be dated in the future). */
export function checkApprovals(file: ApprovalsFile, tools: ApprovalTool[], rmmIds: string[], today: string): { errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const maintainers = new Set(file.maintainers.map((m) => m.id.toLowerCase()));
  if (maintainers.size !== file.maintainers.length) errors.push('approvals.yml: a maintainer is listed twice');
  const byId = new Map(tools.map((t) => [t.id, t]));
  const seen = new Set<string>();

  file.approvals.forEach((a, i) => {
    const at = `approvals.yml approvals[${i}] (${a.tool} ${a.platform} ${a.version})`;
    const tool = byId.get(a.tool);
    if (!tool) { errors.push(`${at}: unknown tool ID "${a.tool}"`); return; }
    const variant = tool.variants.find((v) => v.platforms.includes(a.platform));
    if (!variant) { errors.push(`${at}: ${a.tool} has no ${a.platform} script`); return; }
    if (variant.path !== a.script) errors.push(`${at}: the ${a.platform} script of ${a.tool} is ${variant.path}, not ${a.script}`);
    if (!maintainers.has(a.approvedBy.toLowerCase())) errors.push(`${at}: approvedBy "${a.approvedBy}" is not a listed maintainer`);
    for (const d of [a.approvedOn, a.organizationalApproval?.date, a.revocation?.date].filter(Boolean) as string[]) {
      if (Number.isNaN(Date.parse(d))) errors.push(`${at}: ${d} is not a date`);
      else if (d > today) errors.push(`${at}: ${d} is in the future`);
    }
    if (a.revocation && a.state !== 'revoked') errors.push(`${at}: revocation given but state is ${a.state}`);
    if (a.state === 'revoked' && a.revocation && a.revocation.date < a.approvedOn) errors.push(`${at}: revoked before it was approved`);
    for (const c of a.contexts) {
      if (c.startsWith('rmm:')) {
        const id = c.slice(4);
        if (!rmmIds.includes(id)) errors.push(`${at}: unknown RMM platform "${id}" (known: ${rmmIds.join(', ') || 'none'})`);
        if (!variant.supportsRmm) errors.push(`${at}: ${c} for a script without RMM mode`);
      }
      const key = [a.tool, a.platform, a.version, a.sha256, c, a.state].join('|');
      if (seen.has(key)) errors.push(`${at}: ${c} is approved twice with the same state`);
      seen.add(key);
    }
    if (a.script === variant.path && a.version === variant.version && a.sha256 !== variant.sha256) {
      warnings.push(`${at}: version ${a.version} is approved but the file has changed since (SHA-256 differs); the approval does not apply`);
    }
  });
  return { errors, warnings };
}

/** The approval of one tool, from the entries that name it. */
export function resolveApproval(file: ApprovalsFile, tool: ApprovalTool): ToolApproval {
  const effective = new Map<string, ApprovalGrant>();
  const outdated: ToolApproval['outdated'] = [];
  for (const a of file.approvals.filter((x) => x.tool === tool.id)) {
    const v = tool.variants.find((x) => x.platforms.includes(a.platform));
    const current = !!v && v.path === a.script && v.version === a.version && v.sha256 === a.sha256;
    if (!current) {
      const reason = !v ? 'no script for this platform'
        : v.path !== a.script ? `approved script was ${a.script}`
          : v.version !== a.version ? `approved version ${a.version}; current version ${v.version ?? 'unknown'}`
            : 'the file changed after approval (SHA-256 differs)';
      outdated.push({ platform: a.platform, version: a.version, state: a.state, reason });
      continue;
    }
    for (const context of a.contexts) {
      const key = `${a.platform}|${context}`;
      const prev = effective.get(key);
      const grant: ApprovalGrant = {
        platform: a.platform, context, state: a.state, version: a.version, sha256: a.sha256, script: a.script,
        approvedBy: a.approvedBy, approvedOn: a.approvedOn, organizationalApproval: a.organizationalApproval,
        conditions: a.conditions, revocation: a.revocation,
      };
      // revoked beats everything; otherwise the stronger state stands
      if (!prev || a.state === 'revoked' || (prev.state !== 'revoked' && RANK[a.state] > RANK[prev.state])) effective.set(key, grant);
    }
  }
  const grants = [...effective.values()].sort((x, y) => x.platform.localeCompare(y.platform) || x.context.localeCompare(y.context));
  const summary = grants.reduce<ApprovalState | 'none'>((best, g) => (RANK[g.state] > RANK[best] ? g.state : best), 'none');
  return { summary, grants, outdated };
}
