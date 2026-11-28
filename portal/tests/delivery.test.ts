// Runs the self-extracting paste blocks for real, the way a technician pastes them:
//  - every bash block, under bash, with --help (prints usage; checks nothing on this computer);
//  - every Windows PowerShell block's write / checksum / run path under pwsh 7 (powershell.exe
//    swapped for pwsh, script help only: -?). Windows PowerShell 5.1 itself is a hand test.
// Also checks the per-tool packages.
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { unzipSync } from 'fflate';
import { catalog } from './catalog-data';
import { bashBlock, powershellBlock, type PasteFile } from '../src/lib/paste';
import type { ScriptVariant } from '../src/types/catalog';

const site = join(__dirname, '..', 'public');
const files = (v: ScriptVariant): PasteFile[] => {
  const all = [v.path, ...v.dataFiles];
  return all.map((p) => {
    const bytes = new Uint8Array(readFileSync(join(site, 'files', p)));
    const sha = p === v.path ? v.sha256 : require('node:crypto').createHash('sha256').update(bytes).digest('hex');
    return { name: p.split('/').pop()!, bytes, sha256: sha };
  });
};
const hasPwsh = spawnSync('pwsh', ['-v']).status === 0;
const env = () => ({ ...process.env, HOME: mkdtempSync(join(tmpdir(), 'ah-home-')), TMPDIR: mkdtempSync(join(tmpdir(), 'ah-tmp-')), POWERSHELL_TELEMETRY_OPTOUT: '1' });

const bashVariants = catalog.tools.flatMap((t) => t.variants.filter((v) => v.language === 'bash' && v.platforms.includes('Linux')
  && ['supported', 'conditional', 'pending'].includes(v.delivery.Linux?.find((d) => d.id === 'paste')?.status ?? '')).map((v) => ({ t, v })));
const psVariants = catalog.tools.flatMap((t) => t.variants.filter((v) => v.language === 'powershell'
  && ['supported', 'conditional', 'pending'].includes(v.delivery.Windows?.find((d) => d.id === 'paste')?.status ?? '')).map((v) => ({ t, v })));

describe('bash paste blocks (run under bash)', () => {
  it('covers the endpoint bash scripts', () => expect(bashVariants.length).toBeGreaterThanOrEqual(18));
  for (const { t, v } of bashVariants) {
    it(`${t.id} ${v.fileName}: writes, verifies, runs --help, cleans up`, () => {
      const e = env();
      const block = bashBlock(files(v), v.fileName, ['--help'], { toolId: t.id, version: v.version });
      const r = spawnSync('bash', ['-s'], { input: block, env: e, encoding: 'utf8', timeout: 60000 });
      expect(r.stdout + r.stderr).toMatch(/Usage:/);
      expect(r.stdout).toMatch(/EXIT=0\s*$/);
      expect(r.stderr).not.toMatch(/incomplete/);
      expect(spawnSync('bash', ['-c', `ls "${e.TMPDIR}" | grep -c msp-portal || true`], { encoding: 'utf8' }).stdout.trim()).toBe('0');
    });
  }
  it('stops before running anything when the paste is cut short', () => {
    const { t, v } = bashVariants[0];
    const block = bashBlock(files(v), v.fileName, ['--help'], { toolId: t.id });
    const cut = block.split('\n').filter((_, i) => i !== 40).join('\n');
    const r = spawnSync('bash', ['-s'], { input: cut, env: env(), encoding: 'utf8' });
    expect(r.stderr).toMatch(/incomplete/);
    expect(r.stdout + r.stderr).not.toMatch(/Usage:/);
  });
  it('a pasted exit cannot end the session', () => {
    const { t, v } = bashVariants[0];
    const r = spawnSync('bash', ['-s'], { input: bashBlock(files(v), v.fileName, ['--help'], { toolId: t.id }) + 'echo STILL-HERE\n', env: env(), encoding: 'utf8' });
    expect(r.stdout).toMatch(/STILL-HERE/);
  });
});

describe.runIf(hasPwsh)('PowerShell paste blocks (mechanics under pwsh 7)', () => {
  it('covers the Windows endpoint scripts', () => expect(psVariants.length).toBeGreaterThanOrEqual(20));
  for (const { t, v } of psVariants) {
    it(`${t.id} ${v.fileName}: Base64 round trip, SHA-256 check, runs as a file`, () => {
      const block = powershellBlock(files(v), v.fileName, ['-?'], { toolId: t.id, version: v.version }, 'pwsh');
      const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', '-'], { input: block + '\n\n"STILL-HERE"\n\n', env: { ...env(), TERM: 'dumb' }, encoding: 'utf8', timeout: 120000 });
      const out = (r.stdout + r.stderr).replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '');
      expect(out, out.slice(-800)).not.toMatch(/incomplete/);
      expect(out).toMatch(/Exit code: 0/);
      // Get-Help output for the script, run from the block's temporary folder
      expect(out).toMatch(/SYNOPSIS/);
      expect(out).toMatch(/MSP-Portal-[0-9a-f]{8}/);
      expect(out).toMatch(/STILL-HERE/);
    }, 120000);
  }
});

describe('packages', () => {
  it('each holds the script, its data files and a matching SHA256SUMS', () => {
    for (const t of catalog.tools) for (const v of t.variants) for (const p of v.platforms) {
      const pkg = v.packages[p]!;
      const z = unzipSync(new Uint8Array(readFileSync(join(site, pkg.path))));
      const names = Object.keys(z).map((n) => n.split('/').pop()!);
      expect(names).toContain(v.fileName);
      for (const d of v.dataFiles) expect(names).toContain(d.split('/').pop()!);
      const sums = new TextDecoder().decode(Object.entries(z).find(([n]) => n.endsWith('SHA256SUMS'))![1]);
      for (const [n, bytes] of Object.entries(z)) {
        if (n.endsWith('SHA256SUMS')) continue;
        const h = require('node:crypto').createHash('sha256').update(bytes).digest('hex');
        expect(sums).toContain(`${h}  ${n.split('/').pop()}`);
      }
    }
  });
  it('the bundles carry the scripts they run and the report builder', () => {
    const b = catalog.tools.find((t) => t.id === 'Bundle')!;
    const win = b.variants.find((v) => v.platforms.includes('Windows'))!.packages.Windows!.files;
    for (const f of ['Get-EndpointSecurityStatus.ps1', 'Get-HomeNetworkMap.ps1', 'Get-HomeDeviceInventory.ps1', 'approved-remote-tools.txt', 'Export-SecurityAuditReport.ps1']) expect(win).toContain(f);
    const mac = b.variants.find((v) => v.platforms.includes('macOS'))!.packages.macOS!.files;
    expect(mac).toContain('get-endpoint-security-status-macos.sh');
    expect(mac).not.toContain('get-endpoint-security-status-linux.sh');
  });
});
