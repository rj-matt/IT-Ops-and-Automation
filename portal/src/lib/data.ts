// Loading the catalog and file bytes without fetch().
//
// Browsers block fetch()/XHR for pages opened from disk (file://), which is how technicians open
// the portal from the SharePoint-synchronized folder. Classic <script> tags still load there, so
// every data file is a small script, `window.__AH_DATA(key, payload)`. The same mechanism is used
// on a web host, so there is one code path and the page can forbid all connections
// (CSP connect-src 'none').
//
// Every payload is checked before use:
//   catalog  SHA-256 of the JSON text must equal the release record in index.html
//   files    SHA-256 of the decoded bytes must equal the catalog's hash for that file
// A missing chunk (still synchronizing) or a mismatch (incomplete or altered) is an error the UI
// shows; nothing unverified is ever used. This is integrity against the release record, not
// proof of who built the release (no signing yet: ADR-25).

export interface ReleaseRecord {
  id: string;
  commit: string | null;
  dirty: boolean;
  signed: boolean;
  catalog: { file: string; sha256: string };
}

export class ReleaseIntegrityError extends Error {
  constructor(message: string, readonly kind: 'missing' | 'mismatch' | 'no-record') {
    super(message);
    this.name = 'ReleaseIntegrityError';
  }
}

type Waiter = { resolve: (p: string) => void; reject: (e: Error) => void };
const waiting = new Map<string, Waiter[]>();
const received = new Map<string, string>();

declare global {
  interface Window { __AH_DATA?: (key: string, payload: string) => void }
}

function install() {
  if (typeof window === 'undefined' || window.__AH_DATA) return;
  window.__AH_DATA = (key: string, payload: string) => {
    if (typeof key !== 'string' || typeof payload !== 'string') return;
    received.set(key, payload);
    for (const w of waiting.get(key) ?? []) w.resolve(payload);
    waiting.delete(key);
  };
}
install();

/** Base of the release folder (where index.html is), for chunk paths. */
function base(): string {
  return import.meta.env.BASE_URL || './';
}

/** Injects the chunk's <script> once and resolves with its payload. Paths come only from the release record or catalog hashes. */
function loadScript(key: string, path: string, timeoutMs: number): Promise<string> {
  const have = received.get(key);
  if (have !== undefined) return Promise.resolve(have);
  if (!/^data\/(catalog\.js|f\/[0-9a-f]{64}\.js)$/.test(path)) return Promise.reject(new ReleaseIntegrityError(`refused to load ${path}`, 'mismatch'));
  return new Promise((resolve, reject) => {
    const list = waiting.get(key) ?? [];
    list.push({ resolve, reject });
    waiting.set(key, list);
    if (list.length > 1) return;
    const s = document.createElement('script');
    s.src = base() + path;
    s.async = true;
    const fail = (why: string) => {
      for (const w of waiting.get(key) ?? []) w.reject(new ReleaseIntegrityError(why, 'missing'));
      waiting.delete(key);
    };
    const timer = window.setTimeout(() => fail(`${path} did not load in time`), timeoutMs);
    s.onload = () => { window.clearTimeout(timer); if (!received.has(key)) fail(`${path} loaded but held no data`); };
    s.onerror = () => { window.clearTimeout(timer); fail(`${path} is missing (the release may still be synchronizing)`); };
    document.head.appendChild(s);
  });
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** The release record embedded in index.html at build time. */
export function releaseRecord(doc: Document = document): ReleaseRecord | null {
  const el = doc.getElementById('ah-release');
  if (!el?.textContent) return null;
  try { return JSON.parse(el.textContent) as ReleaseRecord; } catch { return null; }
}

/** Loads and verifies the catalog JSON text. */
export async function loadCatalogText(timeoutMs = 30000): Promise<string> {
  const rec = releaseRecord();
  if (!rec) throw new ReleaseIntegrityError('This page has no release record (index.html is incomplete).', 'no-record');
  const text = await loadScript('catalog', rec.catalog.file, timeoutMs);
  if ((await sha256Hex(text)) !== rec.catalog.sha256) {
    throw new ReleaseIntegrityError(`The catalog of release ${rec.id} does not match its release record: the release is incomplete or was changed.`, 'mismatch');
  }
  return text;
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Bytes of one published file, verified against the catalog hash. */
export async function loadFileBytes(sha256: string, label: string, timeoutMs = 30000): Promise<Uint8Array> {
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new ReleaseIntegrityError(`${label}: no valid hash in the catalog`, 'mismatch');
  const b64 = await loadScript(sha256, `data/f/${sha256}.js`, timeoutMs);
  const bytes = fromBase64(b64);
  if ((await sha256Hex(bytes)) !== sha256) throw new ReleaseIntegrityError(`${label} does not match the catalog: the release is incomplete or was changed.`, 'mismatch');
  return bytes;
}

/** Saves verified bytes as a download (works from file:// and on a web host). */
export function saveBytes(bytes: Uint8Array, name: string, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer>], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/** For tests: forget received chunks. */
export function _resetDataForTests() {
  received.clear();
  waiting.clear();
}
