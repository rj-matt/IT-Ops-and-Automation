import Fuse, { type IFuseOptions } from 'fuse.js';
import type { Catalog, Runbook, Symptom, Tool } from '../types/catalog';

export type SearchHit =
  | { kind: 'tool'; tool: Tool; score: number }
  | { kind: 'symptom'; symptom: Symptom; score: number }
  | { kind: 'runbook'; runbook: Runbook; score: number };

interface ToolDoc {
  tool: Tool;
  id: string;
  name: string;
  purpose: string;
  useCase: string;
  files: string;
  params: string;
  tags: string;
  text: string;
}

const toolOptions: IFuseOptions<ToolDoc> = {
  includeScore: true,
  ignoreLocation: true,
  threshold: 0.34,
  keys: [
    { name: 'id', weight: 3 },
    { name: 'name', weight: 2.5 },
    { name: 'files', weight: 1.5 },
    { name: 'purpose', weight: 1.4 },
    { name: 'useCase', weight: 1.4 },
    { name: 'tags', weight: 1 },
    { name: 'params', weight: 0.8 },
    { name: 'text', weight: 0.5 },
  ],
};

export function toolDocs(tools: Tool[]): ToolDoc[] {
  return tools.map((t) => ({
    tool: t,
    id: t.id,
    name: t.displayName,
    purpose: t.purpose ?? '',
    useCase: t.useCase ?? '',
    files: t.variants.map((v) => `${v.fileName} ${v.scriptName}`).join(' '),
    params: [...new Set(t.variants.flatMap((v) => v.parameters.map((p) => p.flag)))].join(' '),
    tags: [t.domainLabel, t.functionLabel, t.category ?? '', ...t.tags, ...t.platforms].join(' '),
    text: [t.title ?? '', t.variants[0]?.synopsis ?? '', t.scope ?? ''].join(' '),
  }));
}

export function createToolSearch(tools: Tool[]) {
  const fuse = new Fuse(toolDocs(tools), toolOptions);
  return (query: string): Tool[] => {
    const q = query.trim();
    if (!q) return tools;
    // An exact catalog ID wins outright ("b5", "RC4").
    const exact = tools.find((t) => t.id.toLowerCase() === q.toLowerCase());
    const hits = fuse.search(q).map((r) => r.item.tool);
    return exact ? [exact, ...hits.filter((t) => t !== exact)] : hits;
  };
}

export function createGlobalSearch(catalog: Catalog) {
  const tools = new Fuse(toolDocs(catalog.tools), toolOptions);
  const symptoms = new Fuse(catalog.symptoms, {
    includeScore: true, ignoreLocation: true, threshold: 0.36,
    keys: [{ name: 'title', weight: 2 }, { name: 'keywords', weight: 2 }, { name: 'summary', weight: 1 }],
  });
  const runbooks = new Fuse(catalog.runbooks, {
    includeScore: true, ignoreLocation: true, threshold: 0.3,
    keys: [{ name: 'title', weight: 2 }, { name: 'markdown', weight: 0.4 }],
  });
  return (query: string, limit = 8): SearchHit[] => {
    const q = query.trim();
    if (!q) return [];
    const exact = catalog.tools.find((t) => t.id.toLowerCase() === q.toLowerCase());
    const out: SearchHit[] = [
      ...tools.search(q, { limit }).map((r) => ({ kind: 'tool' as const, tool: r.item.tool, score: r.score ?? 1 })),
      ...symptoms.search(q, { limit: 5 }).map((r) => ({ kind: 'symptom' as const, symptom: r.item, score: (r.score ?? 1) + 0.02 })),
      ...runbooks.search(q, { limit: 3 }).map((r) => ({ kind: 'runbook' as const, runbook: r.item, score: (r.score ?? 1) + 0.05 })),
    ];
    out.sort((a, b) => a.score - b.score);
    if (exact) return [{ kind: 'tool', tool: exact, score: 0 }, ...out.filter((h) => !(h.kind === 'tool' && h.tool === exact))];
    return out;
  };
}
