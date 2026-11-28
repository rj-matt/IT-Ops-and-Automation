import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Catalog } from '../src/types/catalog';

const path = join(__dirname, '..', 'public', 'catalog.json');
if (!existsSync(path)) throw new Error('public/catalog.json is missing: run "npm run catalog" before the tests');
export const catalog: Catalog = JSON.parse(readFileSync(path, 'utf8'));
export const tool = (id: string) => {
  const t = catalog.tools.find((x) => x.id === id);
  if (!t) throw new Error(`no tool ${id}`);
  return t;
};
