// Quoting fuzz test: random values (seeded, reproducible) plus known-awkward ones. Every value the
// builder ACCEPTS for a shell must arrive at the script byte-for-byte; values it cannot pass are
// refused by unsafeValue(). Executed for real:
//   sh          bash: printf of the quoted word (bash, paste-unix and rmm-unix contexts)
//   powershell  pwsh, in-process parameter binding (the "existing session" form; PowerShell's
//               quoting rules are the same in 5.1 and 7)
//   powershell  pwsh 7 calling `pwsh -File` (native argument passing as in PowerShell 7; Windows
//               PowerShell 5.1's legacy passing is a hand test)
// The cmd form (RMM shell step on Windows) needs Windows and is a hand test.
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { quote, unsafeValue } from '../src/lib/command';
import { quotingCases } from '../scripts/quoting-cases';

const hasPwsh = spawnSync('pwsh', ['-v']).status === 0;
const VALUES = quotingCases();

function check(shell: 'sh' | 'powershell', results: string[], accepted: string[]) {
  const bad = accepted.map((v, i) => ({ v, got: results[i] })).filter((x) => x.got !== x.v);
  expect(bad.slice(0, 10).map((b) => `${JSON.stringify(b.v)} -> ${JSON.stringify(b.got)} (quoted ${quote(b.v, shell)})`)).toEqual([]);
}

describe('quoting fuzz', () => {
  it('sh: every accepted value reaches the program unchanged (bash)', () => {
    const accepted = VALUES.filter((v) => !unsafeValue(v, 'sh'));
    expect(accepted.length).toBeGreaterThan(250);
    const script = accepted.map((v) => `printf '%s' ${quote(v, 'sh')} | base64 -w0; echo`).join('\n');
    const r = spawnSync('bash', ['-c', script], { encoding: 'utf8' });
    const got = r.stdout.trim().split('\n').map((b) => Buffer.from(b, 'base64').toString('utf8'));
    check('sh', got, accepted);
  });

  it.runIf(hasPwsh)('powershell (session form): every accepted value binds unchanged', () => {
    const accepted = VALUES.filter((v) => !unsafeValue(v, 'powershell'));
    expect(accepted.length).toBeGreaterThan(150);
    const dir = mkdtempSync(join(tmpdir(), 'ah-fuzz-'));
    const s = join(dir, 'echo-param.ps1');
    writeFileSync(s, "param([string]$P)\n'R:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($P))\n");
    const lines = accepted.map((v) => `& '${s}' -P ${quote(v, 'powershell')}`);
    const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', '-'], { input: lines.join('\n') + '\n', encoding: 'utf8', env: { ...process.env, POWERSHELL_TELEMETRY_OPTOUT: '1' } });
    const got = [...r.stdout.matchAll(/R:([A-Za-z0-9+/=]*)/g)].map((m) => Buffer.from(m[1], 'base64').toString('utf8'));
    expect(got.length, r.stderr.slice(0, 500)).toBe(accepted.length);
    check('powershell', got, accepted);
  }, 60000);

  it.runIf(hasPwsh)('powershell (-File form, PowerShell 7 native passing): every accepted value arrives unchanged', () => {
    const accepted = VALUES.filter((v) => !unsafeValue(v, 'powershell')).slice(0, 120);
    const dir = mkdtempSync(join(tmpdir(), 'ah-fuzz-'));
    const s = join(dir, 'echo-param.ps1');
    writeFileSync(s, "param([string]$P)\n'R:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($P))\n");
    const lines = accepted.map((v) => `pwsh -NoProfile -NonInteractive -File '${s}' -P ${quote(v, 'powershell')}`);
    const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', '-'], { input: lines.join('\n') + '\n', encoding: 'utf8', timeout: 240000, env: { ...process.env, POWERSHELL_TELEMETRY_OPTOUT: '1' } });
    const got = [...r.stdout.matchAll(/R:([A-Za-z0-9+/=]*)/g)].map((m) => Buffer.from(m[1], 'base64').toString('utf8'));
    expect(got.length, r.stderr.slice(0, 500)).toBe(accepted.length);
    check('powershell', got, accepted);
  }, 240000);

  it('refuses rather than guesses: line breaks, leading dashes of any kind, control characters', () => {
    for (const shell of ['sh', 'powershell', 'cmd'] as const) {
      for (const v of ['a\nb', '-x', '\u2013x', '\u2014x', 'a\u0001b', ' lead', 'trail ']) expect(unsafeValue(v, shell), `${shell} ${JSON.stringify(v)}`).not.toBeNull();
    }
  });
});
