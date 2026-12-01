// The verified data loader (src/lib/data.ts). jsdom loads no stylesheets, so chunks are provided
// as if they had loaded; the real file:// loading is checked in headless Chrome by
// scripts/check-offline.ts.
import { beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { _provideChunkForTests, _resetDataForTests, loadCatalogText, loadFileBytes, releaseRecord, ReleaseIntegrityError } from '../src/lib/data';

const sha = (b: string | Uint8Array) => createHash('sha256').update(b).digest('hex');
const setRecord = (catalogSha: string) => {
  document.getElementById('ah-release')?.remove();
  const s = document.createElement('script');
  s.id = 'ah-release';
  s.type = 'application/json';
  s.textContent = JSON.stringify({ id: '2026.11.30-test', commit: null, dirty: false, signed: false, catalog: { file: 'data/catalog.js', sha256: catalogSha } });
  document.head.appendChild(s);
};

describe('verified data loading', () => {
  beforeEach(() => _resetDataForTests());

  it('reads the release record embedded in the page', () => {
    setRecord('a'.repeat(64));
    expect(releaseRecord()?.id).toBe('2026.11.30-test');
  });

  it('accepts a catalog whose SHA-256 matches the release record', async () => {
    const text = '{"schemaVersion":1}';
    setRecord(sha(text));
    _provideChunkForTests('catalog', new TextEncoder().encode(text));
    await expect(loadCatalogText(100)).resolves.toBe(text);
  });

  it('refuses a catalog that does not match (partly synchronized or changed)', async () => {
    setRecord(sha('{"a":1}'));
    _provideChunkForTests('catalog', new TextEncoder().encode('{"a":2}'));
    await expect(loadCatalogText(100)).rejects.toThrow(/does not match its release record/);
  });

  it('refuses when the page has no release record', async () => {
    document.getElementById('ah-release')?.remove();
    await expect(loadCatalogText(100)).rejects.toBeInstanceOf(ReleaseIntegrityError);
  });

  it('accepts file bytes only with the catalog hash, and refuses altered bytes', async () => {
    const bytes = new TextEncoder().encode('Write-Output "hello"\n');
    const h = sha(bytes);
    _provideChunkForTests(`f-${h}`, bytes);
    expect(new TextDecoder().decode(await loadFileBytes(h, 'x.ps1', 100))).toBe('Write-Output "hello"\n');
    const h2 = sha('other');
    _provideChunkForTests(`f-${h2}`, new TextEncoder().encode('tampered'));
    await expect(loadFileBytes(h2, 'y.ps1', 100)).rejects.toThrow(/y\.ps1 does not match the catalog/);
  });

  it('loads only content-addressed chunk paths', async () => {
    await expect(loadFileBytes('../../evil', 'x', 100)).rejects.toThrow(/no valid hash/);
  });

  it('no data path executes code: the loader uses stylesheets, never scripts', async () => {
    const src = (await import('node:fs')).readFileSync(require('node:path').join(__dirname, '..', 'src', 'lib', 'data.ts'), 'utf8');
    expect(src).not.toMatch(/createElement\('script'\)/);
    expect(src).toMatch(/link\.rel = 'stylesheet'/);
  });
});
