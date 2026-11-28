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

  it('flags the two scripts whose help Get-Help cannot read', () => {
    const files = catalog.warnings.filter((w) => /Get-Help shows no help/.test(w.message)).map((w) => w.file).sort();
    expect(files).toEqual(['cloud-services/m365/remediation/Reset-OutlookProfile.ps1', 'endpoint-systems/remediation/safe/clear-caches/Clear-WindowsUpdateCache.ps1']);
  });

  it('exposes no author names or e-mail addresses in recent changes', () => {
    const text = JSON.stringify(catalog.recentChanges);
    expect(text).not.toMatch(/@[a-z0-9-]+\.[a-z]{2,}/i);
  });
});
