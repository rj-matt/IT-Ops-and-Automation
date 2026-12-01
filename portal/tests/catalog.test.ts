import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { catalog, tool } from './catalog-data';
import { validateCatalog } from '../scripts/build-catalog';

describe('generated catalog (the real repository)', () => {
  it('passes the structural checks', () => {
    expect(validateCatalog(catalog)).toEqual([]);
  });

  it('has all 30 catalog IDs and 54 scripts', () => {
    expect(catalog.tools).toHaveLength(30);
    expect(catalog.tools.reduce((n, t) => n + t.variants.length, 0)).toBe(54);
  });

  it('matches the README platform counts (Windows 30, macOS 24, Linux 25)', () => {
    const n = (p: string) => catalog.tools.filter((t) => t.platforms.includes(p as never)).length;
    expect([n('Windows'), n('macOS'), n('Linux')]).toEqual([30, 24, 25]);
  });

  it('keeps the repository taxonomy', () => {
    expect(catalog.domains.map((d) => d.label)).toEqual(['Endpoint Systems', 'Core Infrastructure', 'Cloud Services', 'Security Operations']);
    expect(catalog.domains.map((d) => d.count)).toEqual([13, 5, 4, 8]);
  });

  it('never includes archived, test, tool or portal files', () => {
    for (const t of catalog.tools) for (const v of t.variants) expect(v.path).not.toMatch(/^(_archive|tests|tools|portal|docs)\//);
  });

  it('publishes byte-exact copies with the recorded SHA-256', () => {
    for (const t of catalog.tools) for (const v of t.variants) {
      const file = join(__dirname, '..', 'public', v.downloadPath);
      expect(existsSync(file)).toBe(true);
      expect(createHash('sha256').update(readFileSync(file)).digest('hex')).toBe(v.sha256);
    }
  });

  it('reads risk levels from the scripts (25 read-only, 2 safe, 3 elevated)', () => {
    const count = (r: string) => catalog.tools.filter((t) => t.riskLevel === r).length;
    expect([count('Read-Only'), count('Safe'), count('Elevated')]).toEqual([25, 2, 3]);
    expect(catalog.tools.filter((t) => t.changesSystem).map((t) => t.id).sort()).toEqual(['B4', 'D1', 'D2', 'D3', 'IdleLock']);
  });

  it('takes validation levels from final-summary.md and never invents them', () => {
    expect(tool('A7').validation.Windows?.level).toBe('not-run');
    expect(tool('C5').validation.Windows?.level).toBe('mocked');
    expect(tool('A1').validation.macOS?.level).toBe('run');
    for (const t of catalog.tools) for (const cell of Object.values(t.validation)) expect(cell!.text.length).toBeGreaterThan(0);
  });

  it('reads parameters from the PowerShell AST, including sets and ranges', () => {
    const c2 = tool('C2').variants[0];
    expect(c2.parameterSets.sort()).toEqual(['All', 'Users']);
    expect(c2.parameters.find((p) => p.name === 'UserPrincipalName')?.mandatoryIn).toEqual(['Users']);
    const b5 = tool('B5').variants.find((v) => v.language === 'powershell')!;
    expect(b5.parameters.find((p) => p.name === 'ScanSeconds')?.range).toEqual({ min: 10, max: 600 });
    expect(tool('B4').variants[0].parameters.find((p) => p.name === 'Services')?.validateSet).toContain('Spooler');
  });

  it('reads bash options from the header, marked as help text', () => {
    const a2 = tool('A2').variants.find((v) => v.language === 'bash')!;
    const passive = a2.parameters.find((p) => p.name === 'passive')!;
    expect(passive.source).toBe('help-text');
    expect(passive.excludes).toContain('skip-ping');
  });

  it('has no script whose help Get-Help cannot read (D1 and D3 fixed)', () => {
    expect(catalog.warnings.filter((w) => /Get-Help shows no help/.test(w.message))).toEqual([]);
  });

  it('separates outcomes: passed, skipped, untested, simulated; nothing invented as failed', () => {
    expect(tool('B5').validation.Windows).toMatchObject({ outcome: 'passed', level: 'ci' });
    expect(tool('A1').validation.macOS).toMatchObject({ outcome: 'passed', level: 'run' });
    expect(tool('A7').validation.Windows).toMatchObject({ outcome: 'skipped', qualifier: 'active network' });
    expect(tool('C1').validation.Linux).toMatchObject({ outcome: 'untested' });
    expect(tool('C5').validation.Windows).toMatchObject({ outcome: 'simulated', level: 'mocked' });
    expect(tool('B4').validation.Windows?.qualifier).toMatch(/WhatIf and refusal/);
    expect(catalog.tools.flatMap((t) => Object.values(t.validation)).filter((c) => c!.outcome === 'failed')).toEqual([]);
  });

  it('keeps release approval separate: membership read from the git tags', () => {
    const a1 = tool('A1').variants.find((v) => v.platforms.includes('Windows'))!;
    expect(a1.releases.map((r) => r.tag)).toContain('v0.9.0');
    expect(tool('B5').variants.every((v) => v.releases.length === 0)).toBe(true);
    expect(tool('C5').variants[0].releases).toEqual([]);
  });

  it('lists archived scripts without publishing them', () => {
    expect(catalog.archived.length).toBe(8);
    for (const a of catalog.archived) expect(catalog.tools.some((t) => t.variants.some((v) => v.path === a.file))).toBe(false);
  });

  it('exposes no author names or e-mail addresses in recent changes', () => {
    const text = JSON.stringify(catalog.recentChanges);
    expect(text).not.toMatch(/@[a-z0-9-]+\.[a-z]{2,}/i);
  });

  it('workflows come from docs/workflows; drafts only when the build asked for them', () => {
    const p = catalog.workflowPolicy;
    expect(p.total).toBeGreaterThan(0);
    expect(catalog.symptoms.length + p.draftsExcluded).toBe(p.total);
    if (!p.draftsIncluded) expect(catalog.symptoms.every((w) => w.reviewed)).toBe(true);
    for (const w of catalog.symptoms) {
      expect(w.source).toBe(`docs/workflows/${w.id}.md`);
      if (w.reviewed) { expect(w.reviewedBy).toBeTruthy(); expect(w.reviewedOn).toMatch(/^\d{4}-\d{2}-\d{2}$/); }
      for (const st of w.steps) expect(catalog.tools.some((t) => t.id === st.tool)).toBe(true);
    }
  });

  it('script version history comes from git and ends at the current version', () => {
    for (const t of catalog.tools) for (const v of t.variants) {
      expect(v.versionHistory.length, v.path).toBeGreaterThan(0);
      expect(v.versionHistory.at(-1)!.version, v.path).toBe(v.version);
      for (const e of v.versionHistory) expect(e.commit).toMatch(/^[0-9a-f]{40}$/);
    }
    // B5 was added in November 2026; its history must not borrow an older script's versions
    const b5 = catalog.tools.find((t) => t.id === 'B5')!.variants.find((v) => v.language === 'powershell')!;
    expect(b5.versionHistory[0].version).toBe('1.0.0');
  });
});
