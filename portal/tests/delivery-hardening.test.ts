// Hardening of the self-extracting blocks (ADR-20), run for real with small synthetic scripts:
// private temporary folder, cleanup on success / failure / interruption, exit code passed to the
// caller, refusal of an altered payload. bash blocks under bash; PowerShell blocks under pwsh 7
// (Windows PowerShell 5.1 and the Windows ACL are hand tests: docs/portal/technician-testing-guide.md).
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bashBlock, blockSize, powershellBlock, type PasteFile } from '../src/lib/paste';

const hasPwsh = spawnSync('pwsh', ['-v']).status === 0;
const file = (name: string, text: string): PasteFile => {
  const bytes = new TextEncoder().encode(text);
  return { name, bytes, sha256: createHash('sha256').update(bytes).digest('hex') };
};
const freshTmp = () => mkdtempSync(join(tmpdir(), 'ah-hard-'));
const leftovers = (dir: string) => readdirSync(dir).filter((n) => /msp-portal|MSP-Portal/.test(n));

describe('bash block hardening', () => {
  const runBlock = (script: string, extra = '', name = 't.sh') => {
    const tmp = freshTmp();
    const block = bashBlock([file(name, script)], name, [], { toolId: 'T1', release: 'test' });
    const r = spawnSync('bash', ['-c', `${block}\necho "CALLER=$?"\n${extra}`], { env: { ...process.env, TMPDIR: tmp }, encoding: 'utf8', timeout: 20000 });
    return { ...r, tmp };
  };

  it('runs in a folder only the running account can open, with private files', () => {
    const r = runBlock('#!/usr/bin/env bash\nd=$(dirname "$0"); echo "MODE=$(stat -c %a "$d" 2>/dev/null || stat -f %Lp "$d") FILE=$(stat -c %a "$0" 2>/dev/null || stat -f %Lp "$0")"\nexit 0\n');
    expect(r.stdout).toMatch(/MODE=700 FILE=600/);
    expect(leftovers(r.tmp)).toEqual([]);
  });

  it('passes the script exit code to the caller ($?) and still cleans up', () => {
    const r = runBlock('#!/usr/bin/env bash\nexit 7\n');
    expect(r.stdout).toMatch(/EXIT=7/);
    expect(r.stdout).toMatch(/CALLER=7/);
    expect(leftovers(r.tmp)).toEqual([]);
  });

  it('cleans up when interrupted (TERM to the block) and reports it', () => {
    // bash acts on the signal once the running script returns (Ctrl+C also stops the script itself)
    const r = runBlock('#!/usr/bin/env bash\nkill -TERM "$PPID"\nexit 0\n');
    expect(r.stdout).toMatch(/CALLER=143/);
    expect(r.stdout).not.toMatch(/EXIT=/);
    expect(leftovers(r.tmp)).toEqual([]);
  });

  it('refuses an altered payload, runs nothing and cleans up', () => {
    const tmp = freshTmp();
    const f = file('t.sh', '#!/usr/bin/env bash\necho RAN\n');
    const block = bashBlock([f], 't.sh', [], { toolId: 'T1' }).replace('echo RAN', 'echo RUN');
    const r = spawnSync('bash', ['-c', `${block}\necho "CALLER=$?"`], { env: { ...process.env, TMPDIR: tmp }, encoding: 'utf8' });
    expect(r.stderr).toMatch(/incomplete/);
    expect(r.stdout).not.toMatch(/RAN|RUN/);
    expect(r.stdout).toMatch(/CALLER=1/);
    expect(leftovers(tmp)).toEqual([]);
  });

  it('cleans up on Ctrl+C (INT to the whole process group)', () => {
    const tmp = freshTmp();
    const block = bashBlock([file('t.sh', '#!/usr/bin/env bash\nkill -INT 0\nsleep 5\necho SHOULD-NOT-PRINT\n')], 't.sh', [], { toolId: 'T1' });
    // its own process group, like a terminal's foreground job
    const r = spawnSync('setsid', ['bash', '-c', block], { env: { ...process.env, TMPDIR: tmp }, encoding: 'utf8', timeout: 20000 });
    expect(r.stdout).not.toMatch(/SHOULD-NOT-PRINT/);
    expect(leftovers(tmp)).toEqual([]);
  });

  it('leaves the caller\'s umask unchanged and the session open', () => {
    const r = runBlock('#!/usr/bin/env bash\nexit 0\n', 'echo "UMASK=$(umask)"; echo STILL-HERE');
    expect(r.stdout).toMatch(new RegExp(`UMASK=0*${spawnSync('bash', ['-c', 'umask'], { encoding: 'utf8' }).stdout.trim().replace(/^0+/, '')}`));
    expect(r.stdout).toMatch(/STILL-HERE/);
  });

  it('says what it is and labels the checksum as transfer integrity only', () => {
    const b = bashBlock([file('t.sh', 'exit 0\n')], 't.sh', [], { toolId: 'T1', version: '1.0.0', release: '2026.11.30-abc1234' });
    expect(b).toMatch(/T1 t\.sh v1\.0\.0 \(release 2026\.11\.30-abc1234\)/);
    expect(b).toMatch(/transfer integrity only/);
    expect(blockSize(b).chars).toBe(b.length);
  });
});

describe.runIf(hasPwsh)('PowerShell block hardening (pwsh 7)', () => {
  const run = (script: string, opts: { exe?: string; tamper?: boolean } = {}) => {
    const tmp = freshTmp();
    let block = powershellBlock([file('t.ps1', script)], 't.ps1', [], { toolId: 'T1', release: 'test' }, opts.exe ?? 'pwsh');
    if (opts.tamper) {
      // change one Base64 character of the payload
      const i = block.indexOf("@'\n") + 3;
      block = block.slice(0, i) + (block[i] === 'A' ? 'B' : 'A') + block.slice(i + 1);
    }
    const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', '-'], {
      input: `${block}\n"CALLER=$LASTEXITCODE"\n"STILL-HERE"\n`, env: { ...process.env, TMPDIR: tmp, TERM: 'dumb', POWERSHELL_TELEMETRY_OPTOUT: '1' }, encoding: 'utf8', timeout: 60000,
    });
    return { out: (r.stdout + r.stderr).replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, ''), tmp };
  };

  it('private folder, exit code in $LASTEXITCODE, cleanup, session stays open', () => {
    const r = run("$m = (Get-Item -LiteralPath $PSScriptRoot).UnixMode; \"MODE=$m\"; exit 7\n");
    expect(r.out).toMatch(/MODE=drwx------/);
    expect(r.out).toMatch(/Exit code: 7/);
    expect(r.out).toMatch(/CALLER=7/);
    expect(r.out).toMatch(/STILL-HERE/);
    expect(leftovers(r.tmp)).toEqual([]);
  }, 60000);

  it('cleans up in finally when running fails, and reports "not run"', () => {
    const r = run('exit 0\n', { exe: 'no-such-powershell-exe' });
    expect(r.out).toMatch(/Exit code: 1 \(not run\)/);
    expect(r.out).toMatch(/CALLER=1/);
    expect(leftovers(r.tmp)).toEqual([]);
  }, 60000);

  it('refuses an altered payload, runs nothing and cleans up', () => {
    const r = run('"RAN"\nexit 0\n', { tamper: true });
    expect(r.out).toMatch(/incomplete \(checksum mismatch\)/);
    expect(r.out).not.toMatch(/^RAN$/m);
    expect(r.out).toMatch(/CALLER=1/);
    expect(leftovers(r.tmp)).toEqual([]);
  }, 60000);
});
