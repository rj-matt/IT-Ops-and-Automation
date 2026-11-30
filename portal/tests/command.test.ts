import { describe, expect, it } from 'vitest';
import { catalog, tool } from './catalog-data';
import { buildCommand, contextsFor, DEFAULT_SETTINGS, initialValues, quote, unsafeValue, type ContextId, type Values } from '../src/lib/command';
import type { Platform } from '../src/types/catalog';

const build = (id: string, platform: Platform, context: ContextId, values: Values = {}, parameterSet?: string, settings = DEFAULT_SETTINGS) => {
  const t = tool(id);
  const v = t.variants.find((x) => x.platforms.includes(platform))!;
  return buildCommand({ tool: t, variant: v, platform, context, values, parameterSet, settings });
};

describe('quoting', () => {
  it('PowerShell: bare words stay bare, everything else single-quoted with doubled quotes', () => {
    expect(quote('B5', 'powershell')).toBe('B5');
    expect(quote('C:\\Temp\\Ticket123', 'powershell')).toBe('C:\\Temp\\Ticket123');
    expect(quote('Smith household', 'powershell')).toBe("'Smith household'");
    expect(quote("O'Brien", 'powershell')).toBe("'O''Brien'");
    expect(quote('$env:TEMP', 'powershell')).toBe("'$env:TEMP'");
    expect(quote('@splat', 'powershell')).toBe("'@splat'");
    expect(quote('a,b', 'powershell')).toBe("'a,b'");
  });
  it('sh: single quotes, embedded quote as \'\\\'\'', () => {
    expect(quote('/tmp/out', 'sh')).toBe('/tmp/out');
    expect(quote("it's here", 'sh')).toBe("'it'\\''s here'");
    expect(quote('$(rm -rf /)', 'sh')).toBe("'$(rm -rf /)'");
    expect(quote('a b', 'sh')).toBe("'a b'");
  });
  it('cmd (RMM step): double quotes, trailing backslash doubled', () => {
    expect(quote('C:\\My Folder\\', 'cmd')).toBe('"C:\\My Folder\\\\"');
  });
  it('rejects what a context cannot pass safely', () => {
    expect(unsafeValue('say "hi"', 'powershell')).toMatch(/Double quotes/);
    expect(unsafeValue('50%', 'cmd')).toMatch(/%/);
    expect(unsafeValue('line\nbreak', 'sh')).toMatch(/Line breaks/);
    expect(unsafeValue('-Force', 'sh')).toMatch(/start with a dash/);
    expect(unsafeValue('C:\\My Folder\\', 'powershell')).toMatch(/trailing backslash/);
    expect(unsafeValue('Smith household', 'powershell')).toBeNull();
  });
});

describe('commands for real scripts', () => {
  it('builds the README form for a PowerShell window', () => {
    const r = build('B5', 'Windows', 'powershell-file', { ScanSeconds: '300', OutputPath: 'C:\\Temp\\Ticket123' });
    expect(r.errors).toEqual([]);
    expect(r.command).toBe('powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\endpoint-systems\\diagnostics\\storage\\Get-DiskSpaceReport.ps1 -ScanSeconds 300 -OutputPath C:\\Temp\\Ticket123');
  });

  it('builds the bash form, with sudo when chosen', () => {
    const r = build('B5', 'macOS', 'bash', { 'scan-seconds': '120' }, undefined, { ...DEFAULT_SETTINGS, useSudo: true });
    expect(r.command).toBe('sudo bash endpoint-systems/diagnostics/storage/get-disk-space-report.sh --scan-seconds 120');
  });

  it('builds the README RMM forms and forces RMM mode', () => {
    expect(build('B5', 'Windows', 'rmm-windows').command).toBe('"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\MSP-Toolkit\\endpoint-systems\\diagnostics\\storage\\Get-DiskSpaceReport.ps1" -Rmm');
    expect(build('B5', 'macOS', 'rmm-unix').command).toBe('/bin/bash /opt/msp-toolkit/endpoint-systems/diagnostics/storage/get-disk-space-report.sh --rmm; echo "EXIT=$?"');
    expect(build('B5', 'Linux', 'rmm-unix').command).toBe('bash /opt/msp-toolkit/endpoint-systems/diagnostics/storage/get-disk-space-report.sh --rmm; echo "EXIT=$?"');
  });

  it('enforces ranges from the script', () => {
    const r = build('B5', 'Windows', 'powershell-file', { ScanSeconds: '601' });
    expect(r.command).toBeNull();
    expect(r.errors[0].message).toMatch(/between 10 and 600/);
  });

  it('enforces mandatory parameters per parameter set (C2)', () => {
    expect(build('C2', 'Windows', 'powershell-file', {}, 'Users').errors.map((e) => e.message)).toContain('-UserPrincipalName is required.');
    const all = build('C2', 'Windows', 'powershell-file', { All: true }, 'All');
    expect(all.errors).toEqual([]);
    expect(all.command).toMatch(/-All$/);
    expect(all.command).not.toMatch(/UserPrincipalName/);
  });

  it('joins a list for -File only where the script splits it (C2), as a PowerShell array in a session', () => {
    const file = build('C2', 'Windows', 'powershell-file', { UserPrincipalName: ['a@contoso.com', 'b@contoso.com'] }, 'Users');
    expect(file.command).toMatch(/-UserPrincipalName 'a@contoso.com,b@contoso.com'$/);
    const session = build('C2', 'Windows', 'powershell-session', { UserPrincipalName: ['a@contoso.com', 'b@contoso.com'] }, 'Users');
    expect(session.command).toMatch(/-UserPrincipalName 'a@contoso.com','b@contoso.com'$/);
  });

  it('restricts B4 -Services to one value through -File (not verified by hand)', () => {
    const r = build('B4', 'Windows', 'powershell-file', { Services: ['Spooler', 'BITS'], WhatIf: true });
    expect(r.command).toBeNull();
    expect(r.errors[0].message).toMatch(/only one value/);
    expect(build('B4', 'Windows', 'powershell-file', { Services: ['Spooler'], WhatIf: true }).command).toMatch(/-Services Spooler -WhatIf$/);
    expect(build('B4', 'Windows', 'powershell-session', { Services: ['Spooler', 'BITS'], WhatIf: true }).command).toMatch(/-Services Spooler,BITS -WhatIf$/);
  });

  it('rejects values outside a ValidateSet', () => {
    expect(build('B4', 'Windows', 'powershell-session', { Services: ['Telnet'] }).errors[0].message).toMatch(/must be one of/);
  });

  it('refuses documented exclusions (bundle -Passive with -ScanLan)', () => {
    const r = build('Bundle', 'Windows', 'powershell-file', { Passive: true, ScanLan: true });
    expect(r.command).toBeNull();
    expect(r.errors.map((e) => e.message).join(' ')).toMatch(/cannot be combined/);
    const sh = build('Bundle', 'macOS', 'bash', { passive: true, 'scan-lan': true });
    expect(sh.command).toBeNull();
  });

  it('requires RMM mode for RMM-only options', () => {
    expect(build('A2', 'Windows', 'powershell-file', { ActiveNetwork: true }).errors[0].message).toMatch(/only applies in RMM mode/);
    expect(build('A2', 'Windows', 'rmm-windows', { ActiveNetwork: true }).command).toMatch(/-ActiveNetwork -Rmm$/);
  });

  it('warns about network traffic and is quiet in passive mode', () => {
    expect(build('A2', 'macOS', 'bash').warnings.join(' ')).toMatch(/network traffic/);
    expect(build('A2', 'macOS', 'bash', { passive: true }).warnings.join(' ')).not.toMatch(/network traffic/);
    expect(build('A4', 'Windows', 'powershell-file', { ScanLan: true }).warnings.join(' ')).toMatch(/-ScanLan sends network traffic/);
  });

  it('starts change scripts in plan-only mode and warns without it', () => {
    const t = tool('D1');
    expect(initialValues(t, t.variants[0], 'Windows')).toEqual({ WhatIf: true });
    expect(build('D1', 'Windows', 'powershell-file', { WhatIf: true }).command).toMatch(/-WhatIf$/);
    expect(build('D1', 'Windows', 'powershell-file', {}).warnings.join(' ')).toMatch(/CHANGES/);
  });

  it('builds a valid default command for every script in every context, or says what is missing', () => {
    for (const t of catalog.tools) {
      for (const v of t.variants) {
        for (const p of v.platforms) {
          for (const ctx of contextsFor(v, p)) {
            const r = buildCommand({ tool: t, variant: v, platform: p, context: ctx.id, values: initialValues(t, v, p), settings: DEFAULT_SETTINGS });
            if (r.command === null) {
              // only missing required parameters may block a default command
              expect(r.errors.every((e) => /is required/.test(e.message)), `${t.id} ${v.path} ${ctx.id}: ${JSON.stringify(r.errors)}`).toBe(true);
            } else {
              expect(r.command).toContain(v.path.split('/').pop()!.replace(/\//g, '\\'));
              // never a flag the script does not declare
              const flags = r.command.match(/(?<=\s)--?[A-Za-z][A-Za-z0-9-]*/g) ?? [];
              const known = new Set([...v.parameters.map((x) => x.flag.toLowerCase()), '-whatif', '-noprofile', '-executionpolicy', '-file', '-noninteractive']);
              for (const f of flags) expect(known.has(f.toLowerCase()), `${t.id}: ${f}`).toBe(true);
            }
          }
        }
      }
    }
  });

  it('offers and defaults the dry-run switch only where it is verified', () => {
    const t = tool('D1');
    const v = t.variants[0];
    const unverified = { ...v, dryRun: { Windows: { flag: '-WhatIf', verified: false, evidence: 'final-summary.md: "not run"' } } };
    const t2 = { ...t, variants: [unverified] };
    expect(initialValues(t2, unverified, 'Windows')).toEqual({});
    const r = buildCommand({ tool: t2, variant: unverified, platform: 'Windows', context: 'powershell-file', values: { WhatIf: true }, settings: DEFAULT_SETTINGS });
    expect(r.command).toBeNull();
    expect(r.errors[0].message).toMatch(/-WhatIf is not verified on Windows/);
    const plain = buildCommand({ tool: t2, variant: unverified, platform: 'Windows', context: 'powershell-file', values: {}, settings: DEFAULT_SETTINGS });
    expect(plain.notes.join(' ')).toMatch(/No verified dry-run on Windows: this command makes changes/);
    // in the real catalog every change script's dry-run is backed by a passing record
    for (const x of catalog.tools.filter((y) => y.changesSystem)) {
      for (const xv of x.variants) for (const p of xv.platforms) expect(xv.dryRun[p]?.verified, `${x.id} ${p}`).toBe(true);
    }
  });
});

