// The Results Analyzer and the toolkit's own validator must agree. tests/Test-MSPResultSchema.ps1
// (PowerShell 7) and src/lib/results.ts are run on the same synthetic fixtures; the verdict and
// the set of error messages must be identical for every file.
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeResult } from '../src/lib/results';

const dir = join(__dirname, 'fixtures', 'results');
const validator = join(__dirname, '..', '..', 'tests', 'Test-MSPResultSchema.ps1');
const hasPwsh = spawnSync('pwsh', ['-v']).status === 0;
const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();

function powershellVerdicts(): Map<string, { verdict: string; errors: string[] }> {
  const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', validator, '-Path', dir], { encoding: 'utf8', env: { ...process.env, TERM: 'dumb', POWERSHELL_TELEMETRY_OPTOUT: '1', NO_COLOR: '1' } });
  const out = r.stdout.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '');
  const map = new Map<string, { verdict: string; errors: string[] }>();
  let current: { verdict: string; errors: string[] } | null = null;
  for (const line of out.split('\n')) {
    const head = line.match(/^\[(PASS|FAIL|LEGACY)\] (.+)$/);
    if (head) { current = { verdict: head[1], errors: [] }; map.set(head[2].split(/[\\/]/).pop()!.trim(), current); continue; }
    const err = line.match(/^ {4}error: (.*)$/);
    if (err && current) current.errors.push(err[1].trimEnd());
  }
  return map;
}

describe.runIf(hasPwsh)('Results Analyzer parity with Test-MSPResultSchema.ps1', () => {
  const ps = powershellVerdicts();
  it('the validator read every fixture', () => expect([...ps.keys()].sort()).toEqual(files));
  for (const f of files) {
    it(`${f}: same verdict and errors`, () => {
      const text = readFileSync(join(dir, f), 'utf8');
      const ts = analyzeResult(f, text, statSync(join(dir, f)).size);
      const p = ps.get(f)!;
      // "Not valid JSON" carries each parser's own wording after the colon
      const norm = (e: string) => (e.startsWith('Not valid JSON:') ? 'Not valid JSON:' : e);
      expect(ts.verdict).toBe(p.verdict);
      expect(ts.errors.map(norm).sort()).toEqual(p.errors.map(norm).sort());
    });
  }
});
