import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { checkApprovals, parseApprovals, resolveApproval, type ApprovalEntry, type ApprovalsFile, type ApprovalTool } from '../scripts/approvals';
import { dryRunFlag, dryRunFor } from '../scripts/dryrun';
import { matchesFilters, EMPTY_FILTERS } from '../src/lib/filters';
import { approvalContextsFor } from '../src/lib/approval';
import { catalog } from './catalog-data';

const repo = join(__dirname, '..', '..');
const schema = JSON.parse(readFileSync(join(repo, 'docs/operations/approvals.schema.json'), 'utf8'));

// Synthetic tool and digests: not real approvals.
const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);
const T: ApprovalTool = {
  id: 'X1',
  variants: [
    { path: 'endpoint-systems/x/Get-X.ps1', version: '1.2.0', sha256: SHA_A, platforms: ['Windows'], supportsRmm: true },
    { path: 'endpoint-systems/x/get-x.sh', version: '1.0.0', sha256: SHA_B, platforms: ['macOS', 'Linux'], supportsRmm: false },
  ],
};
const entry = (over: Partial<ApprovalEntry> = {}): ApprovalEntry => ({
  tool: 'X1', script: 'endpoint-systems/x/Get-X.ps1', version: '1.2.0', sha256: SHA_A, platform: 'Windows',
  contexts: ['interactive-admin'], state: 'pilot', approvedBy: 'maint', approvedOn: '2026-11-01', ...over,
});
const file = (approvals: ApprovalEntry[]): ApprovalsFile => ({ schemaVersion: 1, maintainers: [{ id: 'maint', name: 'A maintainer' }], approvals });
const RMM = ['rmm-a', 'rmm-b'];
const TODAY = '2026-11-30';

describe('approvals.yml schema', () => {
  it('accepts the repository file (no approvals yet)', () => {
    const r = parseApprovals(parseYaml(readFileSync(join(repo, 'docs/operations/approvals.yml'), 'utf8')), schema);
    expect(r.errors).toEqual([]);
    expect(r.file!.approvals).toEqual([]);
  });

  it('requires organizational approval for production and a revocation for revoked', () => {
    expect(parseApprovals(file([entry({ state: 'production' })]), schema).errors.join(' ')).toMatch(/organizationalApproval/);
    expect(parseApprovals(file([entry({ state: 'revoked' })]), schema).errors.join(' ')).toMatch(/revocation/);
    expect(parseApprovals(file([entry({ state: 'production', organizationalApproval: { reference: 'CHG-1', approvedBy: 'Ops lead', date: '2026-11-02' } })]), schema).errors).toEqual([]);
  });

  it('rejects unknown fields, states, contexts and malformed digests', () => {
    expect(parseApprovals(file([{ ...entry(), extra: 1 } as unknown as ApprovalEntry]), schema).errors.length).toBeGreaterThan(0);
    expect(parseApprovals(file([entry({ state: 'approved' as never })]), schema).errors.length).toBeGreaterThan(0);
    expect(parseApprovals(file([entry({ contexts: ['anywhere'] })]), schema).errors.length).toBeGreaterThan(0);
    expect(parseApprovals(file([entry({ sha256: 'ABC' })]), schema).errors.length).toBeGreaterThan(0);
    expect(parseApprovals(file([entry({ contexts: [] })]), schema).errors.length).toBeGreaterThan(0);
    expect(parseApprovals({ schemaVersion: 2, maintainers: [], approvals: [] }, schema).errors.length).toBeGreaterThan(0);
  });
});

describe('approval rules beyond the schema', () => {
  const errs = (a: ApprovalEntry[]) => checkApprovals(file(a), [T], RMM, TODAY).errors.join('\n');

  it('accepts a well-formed pilot approval', () => {
    expect(checkApprovals(file([entry()]), [T], RMM, TODAY)).toEqual({ errors: [], warnings: [] });
  });

  it('rejects unknown tools, wrong scripts, missing platforms and non-maintainers', () => {
    expect(errs([entry({ tool: 'NOPE' })])).toMatch(/unknown tool ID/);
    expect(errs([entry({ script: 'endpoint-systems/x/Other.ps1' })])).toMatch(/not endpoint-systems\/x\/Other\.ps1/);
    expect(errs([entry({ platform: 'macOS', script: 'endpoint-systems/x/get-x.sh', version: '1.0.0', sha256: SHA_B, approvedBy: 'someone' })])).toMatch(/not a listed maintainer/);
  });

  it('rejects future dates and unknown or impossible RMM contexts', () => {
    expect(errs([entry({ approvedOn: '2027-01-01' })])).toMatch(/in the future/);
    expect(errs([entry({ contexts: ['rmm:other-rmm'] })])).toMatch(/unknown RMM platform/);
    expect(errs([entry({ platform: 'Linux', script: 'endpoint-systems/x/get-x.sh', version: '1.0.0', sha256: SHA_B, contexts: ['rmm:rmm-b'] })])).toMatch(/without RMM mode/);
  });

  it('rejects duplicates and a revocation dated before its approval', () => {
    expect(errs([entry(), entry()])).toMatch(/approved twice/);
    expect(errs([entry({ state: 'revoked', revocation: { date: '2026-10-01', by: 'maint', reason: 'x' } })])).toMatch(/revoked before/);
  });

  it('warns when the approved version no longer matches the file', () => {
    const r = checkApprovals(file([entry({ sha256: 'c'.repeat(64) })]), [T], RMM, TODAY);
    expect(r.errors).toEqual([]);
    expect(r.warnings.join(' ')).toMatch(/file has changed since/);
  });
});

describe('resolving approvals', () => {
  it('applies only to the exact version and digest', () => {
    const ok = resolveApproval(file([entry()]), T);
    expect(ok.summary).toBe('pilot');
    expect(ok.grants).toHaveLength(1);
    const oldVersion = resolveApproval(file([entry({ version: '1.1.0' })]), T);
    expect(oldVersion.summary).toBe('none');
    expect(oldVersion.outdated[0].reason).toMatch(/approved version 1\.1\.0; current version 1\.2\.0/);
    const changed = resolveApproval(file([entry({ sha256: 'c'.repeat(64) })]), T);
    expect(changed.summary).toBe('none');
    expect(changed.outdated[0].reason).toMatch(/SHA-256 differs/);
  });

  it('is specific to platform and context', () => {
    const r = resolveApproval(file([entry({ contexts: ['interactive-admin', 'rmm:rmm-b'] })]), T);
    expect(r.grants.map((g) => `${g.platform}/${g.context}`)).toEqual(['Windows/interactive-admin', 'Windows/rmm:rmm-b']);
    expect(r.grants.some((g) => g.platform === 'macOS')).toBe(false);
  });

  it('lets a revocation override production for the same version and context', () => {
    const org = { reference: 'CHG-1', approvedBy: 'Ops lead', date: '2026-11-02' };
    const r = resolveApproval(file([
      entry({ state: 'production', organizationalApproval: org, contexts: ['interactive-admin', 'system'] }),
      entry({ state: 'revoked', contexts: ['system'], revocation: { date: '2026-11-20', by: 'maint', reason: 'Fails under SYSTEM' } }),
    ]), T);
    expect(r.grants.find((g) => g.context === 'system')!.state).toBe('revoked');
    expect(r.grants.find((g) => g.context === 'interactive-admin')!.state).toBe('production');
    expect(r.summary).toBe('production');
    // order in the file does not matter
    const r2 = resolveApproval(file([
      entry({ state: 'revoked', contexts: ['system'], revocation: { date: '2026-11-20', by: 'maint', reason: 'x' } }),
      entry({ state: 'production', organizationalApproval: org, contexts: ['system'] }),
    ]), T);
    expect(r2.grants[0].state).toBe('revoked');
    expect(r2.summary).toBe('revoked');
  });
});

describe('approval in the real catalog', () => {
  it('shows every tool as not approved while approvals.yml is empty', () => {
    expect(catalog.approvalsSource).toEqual({ file: 'docs/operations/approvals.yml', maintainers: 0, entries: 0 });
    for (const t of catalog.tools) expect(t.approval).toEqual({ summary: 'none', grants: [], outdated: [] });
  });

  it('filters by approval state', () => {
    const none = catalog.tools.filter((t) => matchesFilters(t, { ...EMPTY_FILTERS, approval: ['none'] }));
    const prod = catalog.tools.filter((t) => matchesFilters(t, { ...EMPTY_FILTERS, approval: ['production'] }));
    expect(none).toHaveLength(catalog.tools.length);
    expect(prod).toHaveLength(0);
  });

  it('names no RMM or endpoint security product (public build), and maps builder contexts to the generic RMM', () => {
    expect(catalog.rmmPlatforms.map((r) => [r.id, r.status, r.findings.length])).toEqual([['rmm', 'unconfirmed', 0]]);
    expect(catalog.endpointSecurity.map((r) => r.id)).toEqual(['endpoint-security']);
    expect([...catalog.rmmPlatforms, ...catalog.endpointSecurity].map((r) => r.name)).toEqual(['RMM agent', 'Endpoint security (as deployed)']);
    expect(approvalContextsFor('rmm-windows', catalog.rmmPlatforms)).toEqual(['rmm:rmm']);
    expect(approvalContextsFor('powershell-file', catalog.rmmPlatforms)).toEqual(['interactive-user', 'interactive-admin']);
  });
});

describe('dry-run evidence', () => {
  it('finds the flag from the code', () => {
    expect(dryRunFlag('powershell', true, [])).toBe('-WhatIf');
    expect(dryRunFlag('powershell', false, ['Force'])).toBeNull();
    expect(dryRunFlag('bash', false, ['what-if', 'force'])).toBe('--what-if');
    expect(dryRunFlag('bash', false, ['force'])).toBeNull();
  });

  it('is verified only by a passing record that used the flag', () => {
    const cell = (text: string, outcome: 'passed' | 'simulated' | 'untested') => ({ level: 'ci' as const, outcome, text });
    expect(dryRunFor('-WhatIf', cell('CI only (-WhatIf and refusal)', 'passed'), 's').verified).toBe(true);
    expect(dryRunFor('-WhatIf', cell('CI only (refusal)', 'passed'), 's').verified).toBe(false);
    expect(dryRunFor('-WhatIf', cell('mocked (-WhatIf)', 'simulated'), 's').verified).toBe(false);
    expect(dryRunFor('-WhatIf', undefined, 's').verified).toBe(false);
  });
});
