import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeResult, LIMITS, ticketText } from '../src/lib/results';

const dir = join(__dirname, 'fixtures', 'results');
const load = (f: string) => analyzeResult(f, readFileSync(join(dir, f), 'utf8'));

describe('reading result files', () => {
  it('reads a valid file completely', () => {
    const r = load('b5-windows-valid.json');
    expect(r.verdict).toBe('PASS');
    expect(r.meta.host).toBe('WS-CONTOSO-014');
    expect(r.findings).toHaveLength(5);
    expect(r.tables.map((t) => t.name)).toEqual(['Volumes', 'LargestFolders']);
  });

  it('reports unknown fields without failing', () => {
    const r = load('a1-macos-unknown-fields.json');
    expect(r.verdict).toBe('PASS');
    expect(r.warnings).toContain('Unknown top-level field "Notes".');
    expect(r.findings[1].unknownFields).toEqual(['Extra']);
  });

  it('marks a partial run: checks that did not run', () => {
    const r = load('b3-linux-partial-run.json');
    expect(r.verdict).toBe('PASS');
    expect(r.notRun).toBe(2);
  });

  it('still shows the readable parts of an invalid file', () => {
    const r = load('b4-invalid-values.json');
    expect(r.verdict).toBe('FAIL');
    expect(r.unreadable).toBe(false);
    expect(r.findings.map((f) => f.status)).toEqual(['UNKNOWN', 'PASS']);
    expect(r.findings[1].detail).toBe('3');
  });

  it('handles malformed, non-object, unsupported and oversized input without throwing', () => {
    expect(load('e1-truncated.json')).toMatchObject({ verdict: 'FAIL', unreadable: true });
    expect(load('not-an-object.json').errors).toEqual(['Top level is not a JSON object.']);
    expect(load('b6-unsupported-schema-3.0.json').errors).toEqual(['SchemaVersion is "3.0", expected "2.0".']);
    expect(load('a2-legacy-1.0.json').verdict).toBe('LEGACY');
    expect(analyzeResult('x.json', '', LIMITS.fileBytes + 1)).toMatchObject({ unreadable: true });
    expect(analyzeResult('x.json', '﻿{}').errors[0]).toBe('Missing top-level field "SchemaVersion".');
    for (const junk of ['', 'null', '42', '"text"', '{"a":', '{"SchemaVersion":"2.0","Findings":{"Status":"PASS"}}']) expect(() => analyzeResult('j.json', junk)).not.toThrow();
  });

  it('keeps hostile text as plain strings (rendering is text-only)', () => {
    const r = load('b2-hostile-strings.json');
    expect(r.findings[0].check).toBe("<script>alert('x')</script>");
    expect(r.findings[1].detail).toHaveLength(5000);
  });

  it('writes a plain-text ticket summary of what needs attention', () => {
    const t = ticketText(readdirSync(dir).filter((f) => f.endsWith('.json')).map(load));
    expect(t).toMatch(/B1 Get-ClientHealthSnapshot on LT-CONTOSO-022 \(Windows\).*2 need attention/);
    expect(t).toMatch(/FAIL Pending restart \(LT-CONTOSO-022\): A restart has been pending/);
    expect(t).toMatch(/\[file did not pass schema validation\]/);
  });
});

describe('no way out for imported data', () => {
  it('the application source has no network APIs', () => {
    const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
    const src = walk(join(__dirname, '..', 'src')).filter((f) => /\.(ts|tsx)$/.test(f));
    const banned = /\bfetch\s*\(|XMLHttpRequest|sendBeacon|new\s+WebSocket|EventSource|new\s+Image\s*\(|\.submit\s*\(|window\.open\s*\(|location\.(href|assign|replace)\s*=?/;
    const code = (f: string) => readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    const hits = src.filter((f) => banned.test(code(f))).map((f) => f.split('/src/')[1]);
    expect(hits).toEqual([]);
  });
});
