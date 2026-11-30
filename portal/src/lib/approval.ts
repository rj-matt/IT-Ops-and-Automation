// Operational approval in the UI. Approval comes only from docs/operations/approvals.yml (via
// the catalog); it is never derived from validation results or from release membership.

import type { ApprovalGrant, ApprovalState, Platform, RmmPlatform, Tool } from '../types/catalog';
import type { ContextId } from './command';

export const BASE_CONTEXT_LABELS: Record<string, string> = {
  'interactive-user': 'Interactive, standard user',
  'interactive-admin': 'Interactive, administrator',
  system: 'SYSTEM / root (non-interactive)',
};

export function contextLabel(context: string, rmm: RmmPlatform[]): string {
  if (context.startsWith('rmm:')) {
    const id = context.slice(4);
    return `RMM: ${rmm.find((r) => r.id === id)?.name ?? id}`;
  }
  return BASE_CONTEXT_LABELS[context] ?? context;
}

/** Approval contexts that a builder execution context corresponds to. */
export function approvalContextsFor(context: ContextId, rmm: RmmPlatform[]): string[] {
  if (context === 'rmm-windows' || context === 'rmm-unix') return rmm.filter((r) => r.status !== 'retired').map((r) => `rmm:${r.id}`);
  return ['interactive-user', 'interactive-admin'];
}

export const STATE_LABEL: Record<ApprovalState | 'none', string> = {
  production: 'Production approved',
  pilot: 'Pilot only',
  revoked: 'Approval revoked',
  none: 'Not approved for production',
};

export const STATE_TEXT: Record<ApprovalState | 'none', string> = {
  production: 'Approved for production customer environments, for the version, platform and contexts listed.',
  pilot: 'Approved for the limited internal pilot only. Not for production customer environments.',
  revoked: 'Approval withdrawn for this version. Do not use it in customer environments.',
  none: 'No operational approval for the current version. Tested or released does not mean approved for customer environments.',
};

export interface ContextApproval {
  context: string;
  state: ApprovalState | 'none';
  grant?: ApprovalGrant;
}

/** The approval of each listed context on one platform (none where there is no grant). */
export function approvalsOn(tool: Tool, platform: Platform, contexts: string[]): ContextApproval[] {
  return contexts.map((context) => {
    const grant = tool.approval.grants.find((g) => g.platform === platform && g.context === context);
    return { context, state: grant?.state ?? 'none', grant };
  });
}

/** Strongest state on one platform (any context). */
export function platformState(tool: Tool, platform: Platform): ApprovalState | 'none' {
  const states = tool.approval.grants.filter((g) => g.platform === platform).map((g) => g.state);
  if (states.includes('production')) return 'production';
  if (states.includes('pilot')) return 'pilot';
  if (states.includes('revoked')) return 'revoked';
  return 'none';
}
