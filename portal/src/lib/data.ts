// Loading the catalog and file bytes without fetch() and without executing anything.
//
// Browsers refuse fetch()/XHR and Subresource Integrity for pages opened from disk (file://),
// which is how technicians open the portal from the SharePoint-synchronized folder. So each data
// file is a stylesheet that sets one CSS custom property to a Base64 string
// (`:root{--ah-catalog:"..."}`). A stylesheet cannot run code. The loader adds the <link>,
// reads the property, removes the <link>, decodes the Base64, and checks the SHA-256 before
// anything uses it:
//   catalog  against the release record embedded in index.html
//   files    against the catalog's hash for that file
// A missing chunk (still synchronizing) or a mismatch (incomplete or altered) is an error the UI
// shows; nothing unverified is used. This is integrity against the release record, not proof of
// who built the release (no signing yet: ADR-25). The same mechanism runs on a web host, and the
// page can forbid all connections (CSP connect-src 'none').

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

const received = new Map<string, Uint8Array>();
const inflight = new Map<string, Promise<Uint8Array>>();

/** Base of the release folder (where index.html is), for chunk paths. */
function base(): string {
  return import.meta.env.BASE_URL || './';
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Loads a data stylesheet and returns its decoded (not yet verified) bytes. Paths come only from the release record or catalog hashes. */
function loadChunk(prop: string, path: string, timeoutMs: number): Promise<Uint8Array> {
  const have = received.get(prop);
  if (have) return Promise.resolve(have);
  if (!/^data\/(catalog\.css|f\/[0-9a-f]{64}\.css)$/.test(path) || !/^(catalog|f-[0-9a-f]{64})$/.test(prop)) {
    return Promise.reject(new ReleaseIntegrityError(`refused to load ${path}`, 'mismatch'));
  }
  const running = inflight.get(prop);
  if (running) return running;
  const p = new Promise<Uint8Array>((resolve, reject) => {
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = base() + path;
    const done = (err: Error | null) => {
      window.clearTimeout(timer);
      let value = '';
      if (!err) value = getComputedStyle(document.documentElement).getPropertyValue(`--ah-${prop}`).trim();
      link.remove();
      inflight.delete(prop);
      if (err) { reject(err); return; }
      const m = value.match(/^"([A-Za-z0-9+/=]*)"$/);
      if (!m) { reject(new ReleaseIntegrityError(`${path} loaded but held no data`, 'missing')); return; }
      try {
        const bytes = fromBase64(m[1]);
        received.set(prop, bytes);
        resolve(bytes);
      } catch {
        reject(new ReleaseIntegrityError(`${path} holds invalid data`, 'mismatch'));
      }
    };
    const timer = window.setTimeout(() => done(new ReleaseIntegrityError(`${path} did not load in time`, 'missing')), timeoutMs);
    link.onload = () => done(null);
    link.onerror = () => done(new ReleaseIntegrityError(`${path} is missing (the release may still be synchronizing)`, 'missing'));
    document.head.appendChild(link);
  });
  inflight.set(prop, p);
  return p;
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
  const bytes = await loadChunk('catalog', rec.catalog.file, timeoutMs);
  if ((await sha256Hex(bytes)) !== rec.catalog.sha256) {
    throw new ReleaseIntegrityError(`The catalog of release ${rec.id} does not match its release record: the release is incomplete or was changed.`, 'mismatch');
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

/** Bytes of one published file, verified against the catalog hash. */
export async function loadFileBytes(sha256: string, label: string, timeoutMs = 30000): Promise<Uint8Array> {
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new ReleaseIntegrityError(`${label}: no valid hash in the catalog`, 'mismatch');
  const bytes = await loadChunk(`f-${sha256}`, `data/f/${sha256}.css`, timeoutMs);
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

export interface PublishedState {
  release: string;
  previous: string | null;
  revoked: { release: string; date: string; reason: string }[];
}

/**
 * The published folder's pointer (../../current.css, written by tools/Publish-Portal.ps1), when
 * this page is a release inside it. A stylesheet holding Base64 JSON (never executed). Used only
 * to warn: a newer release is current, or this one was revoked. Resolves null when there is no
 * such file (a web host, a copied release, an offline copy without it): the absence of a warning
 * is not proof that a release is current.
 */
export function loadPublishedState(timeoutMs = 5000): Promise<PublishedState | null> {
  return new Promise((resolve) => {
    if (typeof document === 'undefined') { resolve(null); return; }
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = '../../current.css';
    const done = (v: PublishedState | null) => { window.clearTimeout(t); link.remove(); resolve(v); };
    const t = window.setTimeout(() => done(null), timeoutMs);
    link.onerror = () => done(null);
    link.onload = () => {
      const m = getComputedStyle(document.documentElement).getPropertyValue('--ah-current').trim().match(/^"([A-Za-z0-9+/=]*)"$/);
      let c: Partial<PublishedState> | null = null;
      try { c = m ? JSON.parse(new TextDecoder().decode(fromBase64(m[1]))) : null; } catch { c = null; }
      if (!c || typeof c.release !== 'string') { done(null); return; }
      const revoked = Array.isArray(c.revoked) ? c.revoked.filter((r) => r && typeof r.release === 'string').map((r) => ({ release: r.release, date: String(r.date ?? ''), reason: String(r.reason ?? '') })) : [];
      done({ release: c.release, previous: typeof c.previous === 'string' ? c.previous : null, revoked });
    };
    document.head.appendChild(link);
  });
}

/** For tests (jsdom loads no stylesheets): forget chunks, or provide one as if it had loaded. */
export function _resetDataForTests() {
  received.clear();
  inflight.clear();
}
export function _provideChunkForTests(prop: string, bytes: Uint8Array) {
  received.set(prop, bytes);
}
