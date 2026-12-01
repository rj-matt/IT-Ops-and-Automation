// Results Analyzer: reading toolkit result files (schema 2.0) entirely in the browser.
//
// Imported files are UNTRUSTED. They are parsed with JSON.parse only (no eval), every field is
// type-checked before use, and everything is displayed as text. Nothing is stored or sent: the
// page forbids connections (CSP connect-src 'none') and this module has no network code.
//
// The verdict rules mirror tests/Test-MSPResultSchema.ps1 message for message; the parity test
// (tests/results-parity.test.ts) runs both on the same fixtures. Beyond the verdict, the analyzer
// still shows whatever is readable from an invalid or partial file.

export const STATUSES = ['PASS', 'WARN', 'FAIL', 'INFO', 'SKIPPED', 'ERROR'] as const;
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;
const PLATFORMS = ['Windows', 'macOS', 'Linux'];
const RISKS = ['Read-Only', 'Safe', 'Elevated', 'Destructive'];
const TOP_LEVEL = ['SchemaVersion', 'CheckId', 'ScriptName', 'Version', 'Platform', 'OSVersion', 'Shell', 'Host', 'User',
  'IsAdmin', 'RiskLevel', 'Parameters', 'Timestamp', 'EndTime', 'Summary', 'Findings', 'Data'];
const FINDING_FIELDS = ['Id', 'Category', 'Check', 'Status', 'Severity', 'Target', 'Detail', 'Recommendation', 'Evidence'];
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/;

export const LIMITS = { fileBytes: 5 * 1024 * 1024, totalBytes: 25 * 1024 * 1024, files: 50, tableRows: 200, rawChars: 300_000, evidenceChars: 10_000 };

export type Status = (typeof STATUSES)[number];
export type Verdict = 'PASS' | 'FAIL' | 'LEGACY';

export interface Finding {
  id: string;
  category: string;
  check: string;
  status: Status | 'UNKNOWN';
  severity: string;
  target: string;
  detail: string;
  recommendation: string;
  /** the Evidence object as indented JSON text (capped), or null */
  evidence: string | null;
  /** names of fields in the finding that schema 2.0 does not define */
  unknownFields: string[];
}

export interface ResultFile {
  name: string;
  bytes: number;
  verdict: Verdict;
  /** true when not even the top level could be read (not JSON, not an object, too large) */
  unreadable: boolean;
  errors: string[];
  warnings: string[];
  /** readable parts (best effort, also for invalid files); every value already type-checked */
  meta: {
    schemaVersion?: string; checkId?: string; scriptName?: string; version?: string; platform?: string;
    osVersion?: string; shell?: string; host?: string; user?: string; isAdmin?: boolean; riskLevel?: string;
    timestamp?: string; endTime?: string; parameters: [string, string][];
  };
  findings: Finding[];
  tables: { name: string; columns: string[]; rows: string[][]; total: number }[];
  /** findings that did not run (SKIPPED / ERROR): the result is incomplete for those checks */
  notRun: number;
  /** the file's text (capped at LIMITS.rawChars), for the raw view; shown as text only */
  raw: string;
  rawTruncated: boolean;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
/** How PowerShell's -f renders a value in these messages ($null and missing become ""). */
const show = (v: unknown): string => (v === null || v === undefined ? '' : isStr(v) ? v : typeof v === 'object' ? (Array.isArray(v) ? v.map(show).join(' ') : 'System.Management.Automation.PSCustomObject') : typeof v === 'boolean' ? (v ? 'True' : 'False') : String(v));
const str = (v: unknown): string | undefined => (isStr(v) ? v : undefined);
/** PowerShell's -contains / -notcontains compare strings case-insensitively; so does this. */
const canon = (set: readonly string[], v: unknown): string | undefined => (isStr(v) ? set.find((x) => x.toLowerCase() === v.toLowerCase()) : undefined);

/** Text of a field as written in the file, for the timestamps (as the PowerShell validator does). */
function rawString(json: string, name: string): string | null {
  const m = json.match(new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:\\s*"([^"]*)"`));
  return m ? m[1] : null;
}

/** A cell of a data table as text, whatever the file contains. */
function evidenceText(v: unknown): string {
  let t: string;
  try { t = JSON.stringify(v, null, 2) ?? ''; } catch { t = '[unreadable]'; }
  return t.length > LIMITS.evidenceChars ? t.slice(0, LIMITS.evidenceChars) + '\n...' : t;
}

function cell(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (isStr(v)) return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try { return JSON.stringify(v); } catch { return '[unreadable]'; }
}

function empty(name: string, bytes: number): ResultFile {
  return { name, bytes, verdict: 'FAIL', unreadable: true, errors: [], warnings: [], meta: { parameters: [] }, findings: [], tables: [], notRun: 0, raw: '', rawTruncated: false };
}

/** Validate and read one result file. `text` is the file content; it is never evaluated. */
export function analyzeResult(name: string, text: string, bytes = text.length): ResultFile {
  const r = empty(name, bytes);
  if (bytes > LIMITS.fileBytes) {
    r.errors.push(`File is larger than ${LIMITS.fileBytes / 1024 / 1024} MB; not read.`);
    return r;
  }
  const raw = text.replace(/^﻿/, '');
  r.raw = raw.length > LIMITS.rawChars ? raw.slice(0, LIMITS.rawChars) : raw;
  r.rawTruncated = raw.length > LIMITS.rawChars;
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    r.errors.push('Not valid JSON: ' + (e instanceof Error ? e.message : String(e)));
    return r;
  }
  if (!isObj(data)) {
    r.errors.push('Top level is not a JSON object.');
    return r;
  }
  r.unreadable = false;
  readParts(r, data);

  const names = Object.keys(data);
  if (show(data.SchemaVersion) === '1.0') {
    r.verdict = 'LEGACY';
    r.warnings.push('SchemaVersion 1.0 (readable by the report; new output must be 2.0).');
    return r;
  }
  for (const f of TOP_LEVEL) if (!names.includes(f)) r.errors.push(`Missing top-level field "${f}".`);
  for (const f of names) if (!TOP_LEVEL.includes(f)) r.warnings.push(`Unknown top-level field "${f}".`);
  if (r.errors.length) return r;

  const d = data;
  if (show(d.SchemaVersion).toLowerCase() !== '2.0') r.errors.push(`SchemaVersion is "${show(d.SchemaVersion)}", expected "2.0".`);
  if (!isStr(d.CheckId) || !/^[A-Za-z][A-Za-z0-9-]*$/.test(d.CheckId)) r.errors.push('CheckId must be a catalog ID such as "A1".');
  for (const f of ['ScriptName', 'OSVersion', 'Shell', 'Host', 'User']) if (!isStr(d[f]) || !d[f]) r.errors.push(`${f} must be a non-empty string.`);
  if (!isStr(d.Version) || !/^\d+\.\d+\.\d+$/.test(d.Version)) r.errors.push('Version must look like 1.2.3.');
  if (!canon(PLATFORMS, d.Platform)) r.errors.push(`Platform "${show(d.Platform)}" is not one of ${PLATFORMS.join(', ')}.`);
  if (!canon(RISKS, d.RiskLevel)) r.errors.push(`RiskLevel "${show(d.RiskLevel)}" is not one of ${RISKS.join(', ')}.`);
  if (typeof d.IsAdmin !== 'boolean') r.errors.push('IsAdmin must be true or false (JSON boolean).');
  if (!isObj(d.Parameters)) r.errors.push('Parameters must be a JSON object.');
  else for (const [k, v] of Object.entries(d.Parameters)) if (!isStr(v)) r.errors.push(`Parameter "${k}" must be a string.`);
  for (const f of ['Timestamp', 'EndTime']) {
    const t = rawString(raw, f);
    if (!t || !ISO.test(t)) r.errors.push(`${f} must be ISO 8601 with offset, e.g. 2026-10-16T14:05:09+02:00 (found "${t ?? ''}").`);
  }

  const findings = Array.isArray(d.Findings) ? d.Findings : d.Findings === null || d.Findings === undefined ? [] : [d.Findings];
  if (!Array.isArray(d.Findings) && d.Findings !== null && d.Findings !== undefined) r.errors.push('Findings must be a JSON array.');
  const counts: Record<string, number> = Object.fromEntries(STATUSES.map((s) => [s, 0]));
  findings.forEach((f, i) => {
    const where = `Finding #${i}`;
    if (!isObj(f)) { r.errors.push(`${where} is not an object.`); return; }
    const fn = Object.keys(f);
    for (const k of FINDING_FIELDS) if (!fn.includes(k)) r.errors.push(`${where}: missing "${k}".`);
    for (const k of ['Id', 'Category', 'Check', 'Target']) if (fn.includes(k) && (!isStr(f[k]) || !f[k])) r.errors.push(`${where}: "${k}" must be a non-empty string.`);
    for (const k of ['Detail', 'Recommendation']) if (fn.includes(k) && !isStr(f[k])) r.errors.push(`${where}: "${k}" must be a string (may be empty).`);
    const st = canon(STATUSES, f.Status);
    if (!st) r.errors.push(`${where}: Status "${show(f.Status)}" not allowed.`);
    else counts[st]++;
    if (!canon(SEVERITIES, f.Severity)) r.errors.push(`${where}: Severity "${show(f.Severity)}" not allowed.`);
    if (isStr(f.Id) && !f.Id.startsWith(`${show(d.CheckId)}.`)) r.errors.push(`${where}: Id "${f.Id}" does not start with "${show(d.CheckId)}.".`);
    if (fn.includes('Evidence') && f.Evidence !== null && !isObj(f.Evidence)) r.errors.push(`${where}: Evidence must be an object or null.`);
  });

  if (!isObj(d.Summary)) r.errors.push('Summary must be a JSON object.');
  else {
    for (const s of STATUSES) {
      const v = d.Summary[s];
      if (v === null || v === undefined || typeof v !== 'number' || !Number.isInteger(v)) r.errors.push(`Summary.${s} must be an integer.`);
      else if (v !== counts[s]) r.errors.push(`Summary.${s} is ${v} but ${counts[s]} finding(s) have that status.`);
    }
  }

  if (!isObj(d.Data)) r.errors.push('Data must be a JSON object.');
  else {
    for (const [t, rows] of Object.entries(d.Data)) {
      if (rows !== null && !Array.isArray(rows) && !isObj(rows)) { r.errors.push(`Data.${t} must be an array of objects.`); continue; }
      const list = Array.isArray(rows) ? rows : rows === null ? [] : [rows];
      if (list.some((row) => row !== null && !isObj(row))) r.errors.push(`Data.${t} contains a row that is not an object.`);
    }
  }

  r.verdict = r.errors.length ? 'FAIL' : 'PASS';
  return r;
}

/** Best-effort, type-checked extraction of everything displayable. */
function readParts(r: ResultFile, d: Obj) {
  r.meta = {
    schemaVersion: isStr(d.SchemaVersion) ? d.SchemaVersion : d.SchemaVersion !== undefined ? show(d.SchemaVersion) : undefined,
    checkId: str(d.CheckId), scriptName: str(d.ScriptName), version: str(d.Version), platform: str(d.Platform),
    osVersion: str(d.OSVersion), shell: str(d.Shell), host: str(d.Host), user: str(d.User), isAdmin: typeof d.IsAdmin === 'boolean' ? d.IsAdmin : undefined,
    riskLevel: str(d.RiskLevel), timestamp: str(d.Timestamp), endTime: str(d.EndTime),
    parameters: isObj(d.Parameters) ? Object.entries(d.Parameters).slice(0, 50).map(([k, v]) => [k, cell(v)]) : [],
  };
  const list = Array.isArray(d.Findings) ? d.Findings : [];
  for (const f of list.slice(0, 5000)) {
    if (!isObj(f)) continue;
    const status = (canon(STATUSES, f.Status) as Status | undefined) ?? 'UNKNOWN';
    r.findings.push({
      id: cell(f.Id), category: cell(f.Category), check: cell(f.Check), status, severity: cell(f.Severity), target: cell(f.Target),
      detail: cell(f.Detail), recommendation: cell(f.Recommendation),
      evidence: f.Evidence === null || f.Evidence === undefined ? null : evidenceText(f.Evidence),
      unknownFields: Object.keys(f).filter((k) => !FINDING_FIELDS.includes(k)),
    });
  }
  r.notRun = r.findings.filter((f) => f.status === 'SKIPPED' || f.status === 'ERROR').length;
  if (isObj(d.Data)) {
    for (const [name, rows] of Object.entries(d.Data).slice(0, 50)) {
      const arr = Array.isArray(rows) ? rows.filter(isObj) : isObj(rows) ? [rows] : [];
      const columns = [...new Set(arr.slice(0, LIMITS.tableRows).flatMap((o) => Object.keys(o)))].slice(0, 30);
      r.tables.push({ name, columns, rows: arr.slice(0, LIMITS.tableRows).map((o) => columns.map((c) => cell(o[c]))), total: arr.length });
    }
  }
}

/** Plain-text summary of findings that need attention, for a ticket. */
export function ticketText(files: ResultFile[]): string {
  const lines: string[] = [];
  for (const f of files.filter((x) => !x.unreadable)) {
    const attention = f.findings.filter((x) => ['FAIL', 'WARN', 'ERROR'].includes(x.status));
    lines.push(`${f.meta.checkId ?? '?'} ${f.meta.scriptName ?? f.name} on ${f.meta.host ?? 'unknown host'} (${f.meta.platform ?? '?'}), ${f.meta.timestamp ?? 'no time'}: ${attention.length} need attention${f.notRun ? `, ${f.notRun} not run` : ''}${f.verdict === 'FAIL' ? ' [file did not pass schema validation]' : ''}`);
    for (const x of attention) lines.push(`  ${x.status} ${x.check}${x.target ? ` (${x.target})` : ''}: ${x.detail}${x.recommendation ? ` -> ${x.recommendation}` : ''}`);
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------------------------
// Overall summary and before/after comparison. Both only restate what the files contain: counts
// of statuses and severities, and status changes of findings with the same Id. No conclusion is
// drawn beyond that.

export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;

export interface Overview {
  files: number;
  valid: number; legacy: number; invalid: number; unreadable: number;
  devices: number;
  byStatus: Record<string, number>;
  bySeverity: Record<string, number>;
  /** FAIL, ERROR or WARN findings */
  attention: number;
  /** files with checks that did not run, or that failed validation but whose findings were partly read */
  partialFiles: number;
}

export function severityKey(s: string): string {
  return (SEVERITY_ORDER as readonly string[]).find((x) => x.toLowerCase() === s.toLowerCase()) ?? 'Other';
}

export function overview(files: ResultFile[]): Overview {
  const byStatus: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  for (const f of files) for (const x of f.findings) {
    byStatus[x.status] = (byStatus[x.status] ?? 0) + 1;
    const sev = severityKey(x.severity);
    bySeverity[sev] = (bySeverity[sev] ?? 0) + 1;
  }
  return {
    files: files.length,
    valid: files.filter((f) => !f.unreadable && f.verdict === 'PASS').length,
    legacy: files.filter((f) => f.verdict === 'LEGACY').length,
    invalid: files.filter((f) => !f.unreadable && f.verdict === 'FAIL').length,
    unreadable: files.filter((f) => f.unreadable).length,
    devices: new Set(files.map((f) => f.meta.host?.toLowerCase()).filter(Boolean)).size,
    byStatus, bySeverity,
    attention: (byStatus.FAIL ?? 0) + (byStatus.ERROR ?? 0) + (byStatus.WARN ?? 0),
    partialFiles: files.filter((f) => isPartial(f)).length,
  };
}

/** A result is partial when some checks did not run, or the file failed validation but findings could still be read. */
export function isPartial(f: ResultFile): boolean {
  return !f.unreadable && (f.notRun > 0 || (f.verdict === 'FAIL' && f.findings.length > 0));
}

/** Two results can be compared when both are readable schema 2.0 results of the same tool on the same device. */
export function comparable(a: ResultFile, b: ResultFile): boolean {
  return a !== b && !a.unreadable && !b.unreadable && a.verdict !== 'LEGACY' && b.verdict !== 'LEGACY'
    && !!a.meta.checkId && a.meta.checkId === b.meta.checkId
    && !!a.meta.host && a.meta.host.toLowerCase() === (b.meta.host ?? '').toLowerCase();
}

export interface ComparisonRow {
  id: string;
  check: string;
  before: string | null;
  after: string | null;
  kind: 'changed' | 'same' | 'new' | 'gone';
  detailBefore: string;
  detailAfter: string;
}

export interface Comparison {
  before: ResultFile;
  after: ResultFile;
  rows: ComparisonRow[];
  /** facts that limit the comparison (different script versions, parameters, invalid files) */
  caveats: string[];
}

/** Orders the two by Timestamp and pairs findings by Id. Reports status changes only. */
export function compareResults(x: ResultFile, y: ResultFile): Comparison {
  const t = (f: ResultFile) => Date.parse(f.meta.timestamp ?? '') || 0;
  const [before, after] = t(x) <= t(y) ? [x, y] : [y, x];
  const caveats: string[] = [];
  if (t(before) === 0 || t(after) === 0) caveats.push('A timestamp is missing or unreadable: the order of the two may be wrong.');
  if (before.meta.version !== after.meta.version) caveats.push(`Different script versions (${before.meta.version ?? '?'} and ${after.meta.version ?? '?'}): checks may have changed between them.`);
  const params = (f: ResultFile) => f.meta.parameters.map(([k, v]) => `${k}=${v}`).sort().join(' ');
  if (params(before) !== params(after)) caveats.push('Run with different options: some differences may come from that.');
  for (const f of [before, after]) {
    if (f.verdict === 'FAIL') caveats.push(`${f.name} did not pass schema validation: the comparison uses what could be read.`);
    if (f.findings.some((z) => !z.id)) caveats.push(`${f.name} has findings without an Id: they are not compared.`);
  }
  const index = (f: ResultFile) => new Map(f.findings.filter((z) => z.id).map((z) => [z.id, z]));
  const b = index(before), a = index(after);
  const rows: ComparisonRow[] = [];
  for (const id of new Set([...b.keys(), ...a.keys()])) {
    const p = b.get(id), q = a.get(id);
    rows.push({
      id, check: (q ?? p)!.check, before: p?.status ?? null, after: q?.status ?? null,
      kind: !p ? 'new' : !q ? 'gone' : p.status !== q.status ? 'changed' : 'same',
      detailBefore: p?.detail ?? '', detailAfter: q?.detail ?? '',
    });
  }
  const rank = { changed: 0, new: 1, gone: 2, same: 3 };
  rows.sort((m, n) => rank[m.kind] - rank[n.kind] || m.id.localeCompare(n.id));
  return { before, after, rows, caveats };
}
