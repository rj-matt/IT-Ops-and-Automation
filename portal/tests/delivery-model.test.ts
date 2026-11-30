import { describe, expect, it } from 'vitest';
import { catalog, tool } from './catalog-data';
import { contextsFor, heldContexts } from '../src/lib/command';
import { staleQuotes, normalizeQuote } from '../scripts/delivery';
import type { DeliveryMethodId, Platform } from '../src/types/catalog';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const status = (id: string, p: Platform, m: DeliveryMethodId, i = 0) =>
  tool(id).variants.filter((v) => v.platforms.includes(p))[i].delivery[p]!.find((d) => d.id === m)!.status;

describe('delivery model', () => {
  it('raw paste of a script is never supported (every script ends with exit)', () => {
    for (const t of catalog.tools) for (const v of t.variants) for (const p of v.platforms) {
      expect(v.delivery[p]!.find((d) => d.id === 'raw-paste')!.status).toBe('unsupported');
    }
  });
  it('the bundles need their package', () => {
    expect(status('Bundle', 'Windows', 'download')).toBe('unsupported');
    expect(status('Bundle', 'Windows', 'paste')).toBe('unsupported');
    expect(status('Bundle', 'Windows', 'package')).toBe('supported');
  });
  it('data files make a lone download conditional (A8, E2)', () => {
    expect(status('A8', 'Windows', 'download')).toBe('conditional');
    expect(status('E2', 'Linux', 'download')).toBe('conditional');
    expect(status('B5', 'Windows', 'download')).toBe('supported');
  });
  it('documented RMM limits come from the README', () => {
    expect(status('D2', 'Windows', 'rmm')).toBe('unsupported');
    expect(status('D2', 'Windows', 'paste')).toBe('unsupported');
    expect(status('D3', 'Windows', 'rmm')).toBe('unsupported');
    expect(status('A7', 'Windows', 'rmm')).toBe('conditional');
    expect(status('A9', 'Windows', 'rmm')).toBe('unsupported');
    expect(status('B4', 'Windows', 'rmm')).toBe('conditional');
    expect(status('B5', 'Windows', 'rmm')).toBe('supported');
  });
  it('Microsoft 365 tools run on the technician computer', () => {
    for (const id of ['C1', 'C2', 'C4', 'C5']) {
      expect(tool(id).runOn).toBe('technician');
      expect(status(id, 'Windows', 'rmm')).toBe('not-applicable');
      expect(status(id, 'Windows', 'paste')).toBe('not-applicable');
    }
  });
  it('paste blocks: held back on every platform until hardened and acceptance-tested (decision B3)', () => {
    expect(status('B5', 'Linux', 'paste')).toBe('pending');
    expect(status('B5', 'Windows', 'paste')).toBe('pending');
    expect(status('B5', 'macOS', 'paste')).toBe('pending');
    const b5w = tool('B5').variants.find((v) => v.platforms.includes('Windows'))!;
    expect(contextsFor(b5w, 'Windows').map((c) => c.id)).not.toContain('paste-windows');
    expect(heldContexts(b5w, 'Windows').map((h) => h.context.id)).toContain('paste-windows');
    const b5l = tool('B5').variants.find((v) => v.platforms.includes('Linux'))!;
    expect(contextsFor(b5l, 'Linux').map((c) => c.id)).not.toContain('paste-unix');
    expect(heldContexts(b5l, 'Linux').map((h) => h.context.id)).toContain('paste-unix');
    expect(contextsFor(b5l, 'macOS').map((c) => c.id)).not.toContain('paste-unix');
  });
  it('the builder does not offer RMM where the script refuses it', () => {
    const d2 = tool('D2').variants[0];
    expect(contextsFor(d2, 'Windows').map((c) => c.id)).not.toContain('rmm-windows');
    expect(heldContexts(d2, 'Windows').map((h) => h.context.id)).toContain('rmm-windows');
  });
  it('every README quote in supplement.yml is still in the README', () => {
    const readme = readFileSync(join(__dirname, '..', '..', 'README.md'), 'utf8');
    expect(staleQuotes({ technicianComputer: { tools: [], quote: "Run from the technician's computer" }, rmm: [{ tool: 'D2', status: 'unsupported', reason: '', quote: 'D2 (network stack reset) always refuses in RMM mode' }] }, readme)).toEqual([]);
    expect(staleQuotes({ rmm: [{ tool: 'X', status: 'unsupported', reason: '', quote: 'a sentence the README does not contain' }] }, readme)).toHaveLength(1);
    expect(normalizeQuote('**bold**\n  text')).toBe('bold text');
  });
});
