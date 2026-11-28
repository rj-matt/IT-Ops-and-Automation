// Turns script help text (comment-based help / bash header blocks) into simple blocks without
// changing a word: aligned "Term    definition" columns become a definition list, numbered
// steps become a list, short lines ending a paragraph stay headings, and the rest is reflowed.

export type HelpBlock =
  | { kind: 'heading'; text: string }
  | { kind: 'para'; text: string }
  | { kind: 'terms'; rows: { term: string; text: string }[] }
  | { kind: 'steps'; items: string[] };

const TERM = /^(\S(?:\S| (?! ))*?) {2,}(\S.*)$/;
const STEP = /^(\d+)[.)]\s+(.*)$/;

export function parseHelp(raw: string | undefined): HelpBlock[] {
  if (!raw) return [];
  const lines = raw.replace(/\r/g, '').split('\n');
  const indents = lines.filter((l) => l.trim()).map((l) => l.match(/^ */)![0].length);
  const base = indents.length ? Math.min(...indents) : 0;
  const paras: string[][] = [];
  let cur: string[] = [];
  for (const l of lines) {
    if (!l.trim()) { if (cur.length) paras.push(cur); cur = []; continue; }
    cur.push(l.slice(base).replace(/\s+$/, ''));
  }
  if (cur.length) paras.push(cur);

  const out: HelpBlock[] = [];
  for (const p of paras) {
    // A lone short line followed by an indented block reads as a heading ("Checks").
    let body = p;
    if (p.length > 1 && /^\S/.test(p[0]) && p[0].length <= 40 && !/[.:;,]$/.test(p[0]) && /^\s/.test(p[1])) {
      out.push({ kind: 'heading', text: p[0] });
      body = p.slice(1);
    }
    const ind = Math.min(...body.map((l) => l.match(/^ */)![0].length));
    const rel = body.map((l) => l.slice(ind));
    const starts = rel.filter((l) => /^\S/.test(l));
    if (starts.length >= 2 && starts.every((l) => TERM.test(l))) {
      const rows: { term: string; text: string }[] = [];
      for (const l of rel) {
        const m = /^\S/.test(l) ? l.match(TERM) : null;
        if (m) rows.push({ term: m[1], text: m[2].trim() });
        else if (rows.length) rows[rows.length - 1].text += ' ' + l.trim();
      }
      out.push({ kind: 'terms', rows });
      continue;
    }
    if (starts.length >= 2 && starts.every((l) => STEP.test(l.trim()))) {
      const items: string[] = [];
      for (const l of rel) {
        const m = /^\S/.test(l) ? l.match(STEP) : null;
        if (m) items.push(m[2].trim());
        else if (items.length) items[items.length - 1] += ' ' + l.trim();
      }
      out.push({ kind: 'steps', items });
      continue;
    }
    // Mixed: a lead sentence then a numbered list ("What it does, in order:" + "1. ...").
    const firstStep = rel.findIndex((l) => STEP.test(l.trim()));
    if (firstStep > 0 && rel.slice(firstStep).filter((l) => /^\s*\d+[.)]\s/.test(l)).length >= 2) {
      out.push({ kind: 'para', text: rel.slice(0, firstStep).map((l) => l.trim()).join(' ') });
      const stepInd = rel[firstStep].match(/^ */)![0].length;
      const items: string[] = [];
      for (const l of rel.slice(firstStep)) {
        const m = l.match(/^ *(\d+)[.)]\s+(.*)$/);
        if (m && l.match(/^ */)![0].length === stepInd) items.push(m[2].trim());
        else if (items.length) items[items.length - 1] += ' ' + l.trim();
      }
      out.push({ kind: 'steps', items });
      continue;
    }
    out.push({ kind: 'para', text: rel.map((l) => l.trim()).join(' ') });
  }
  return out;
}
