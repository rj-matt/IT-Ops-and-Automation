import { describe, expect, it } from 'vitest';
import { parseHelp } from '../src/lib/helptext';
import { catalog } from './catalog-data';

describe('help text layout', () => {
  it('turns aligned columns into terms without losing words', () => {
    const b5 = catalog.tools.find((t) => t.id === 'B5')!.variants[0];
    const blocks = parseHelp(b5.description);
    const terms = blocks.find((b) => b.kind === 'terms');
    expect(terms && terms.kind === 'terms' && terms.rows.map((r) => r.term)).toEqual(['Disk space', 'Largest folders', 'Reclaimable space', 'Disk health', 'What to do']);
    expect(blocks.some((b) => b.kind === 'heading' && b.text === 'Checks')).toBe(true);
  });

  it('keeps every word of every description', () => {
    const words = (s: string) => s.split(/\s+/).filter(Boolean).join(' ');
    for (const t of catalog.tools) for (const v of t.variants) {
      if (!v.description) continue;
      const out = parseHelp(v.description).map((b) =>
        b.kind === 'terms' ? b.rows.map((r) => `${r.term} ${r.text}`).join(' ')
          : b.kind === 'steps' ? b.items.map((x, i) => `${i + 1}. ${x}`).join(' ') : b.text).join(' ');
      const strip = (s: string) => words(s).replace(/\b\d+[.)]\s/g, '');
      expect(strip(out), `${v.path}`).toBe(strip(v.description));
    }
  });
});
