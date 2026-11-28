import { describe, expect, it } from 'vitest';
import { catalog } from './catalog-data';
import { createToolSearch } from '../src/lib/search';
import { EMPTY_FILTERS, filtersFromParams, filtersToParams, matchesFilters } from '../src/lib/filters';

const search = createToolSearch(catalog.tools);

describe('search', () => {
  it('puts an exact catalog ID first', () => {
    expect(search('b5')[0].id).toBe('B5');
    expect(search('RC4')[0].id).toBe('RC4');
  });
  it('finds tools by task words and file names', () => {
    expect(search('disk space').slice(0, 3).map((t) => t.id)).toContain('B5');
    expect(search('mailbox').slice(0, 3).map((t) => t.id)).toContain('C1');
    expect(search('get-performance-snapshot')[0].id).toBe('B6');
  });
  it('returns everything for an empty query', () => {
    expect(search('  ')).toHaveLength(catalog.tools.length);
  });
});

describe('filters', () => {
  const run = (f: Partial<typeof EMPTY_FILTERS>) => catalog.tools.filter((t) => matchesFilters(t, { ...EMPTY_FILTERS, ...f })).map((t) => t.id).sort();
  it('Windows-only tools are not macOS tools', () => {
    expect(run({ platform: ['macOS'] })).not.toContain('D1');
  });
  it('risk and function', () => {
    expect(run({ risk: ['Elevated'] })).toEqual(['D2', 'D3', 'IdleLock']);
    expect(run({ fn: ['remediation'] })).toEqual(['B4', 'D1', 'D2', 'D3']);
  });
  it('network traffic', () => {
    expect(run({ network: true })).toEqual(['A2', 'A4', 'A6', 'A7', 'B2', 'Bundle', 'C1', 'C2', 'C4', 'C5', 'D2']);
  });
  it('validation level per platform', () => {
    expect(run({ validation: ['not-run'], platform: ['Windows'] })).toEqual(['A7']);
  });
  it('round-trips through the URL', () => {
    const f = { ...EMPTY_FILTERS, platform: ['Linux' as const], rmm: true };
    expect(filtersFromParams(filtersToParams(f, 'disk'))).toEqual({ filters: f, q: 'disk' });
  });
});
