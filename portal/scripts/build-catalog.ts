// Builds public/catalog.json for the Automation Hub from:
//   portal/catalog/.generated/raw-catalog.json  (tools/Export-PortalCatalog.ps1: script metadata)
//   README.md                                   (Script Catalog table, runbook sections)
//   docs/toolkit-review/final-summary.md        (validation status, hand tests)
//   git history                                 (last change per script, recent changes, tags)
//   portal/catalog/supplement.yml               (display names, traffic, limits)
//   docs/workflows/*.md                         (diagnostic workflows; drafts only with AH_INCLUDE_DRAFTS=1)
//   docs/operations/approvals.yml               (operational approval, schema-checked)
// and copies every active script (byte for byte) and the data files it reads into public/files/.
//
// Runs no toolkit script. Errors (exit 1) stop the build; warnings are printed and shipped in the
// catalog's health list. Usage: npm run catalog (extract + build) or npm run catalog:build.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { zipSync, type Zippable } from 'fflate';
import { codeFacts, computeDelivery, staleQuotes, type DeliverySupplement } from './delivery';
import { checkApprovals, parseApprovals, resolveApproval, type ApprovalsFile } from './approvals';
import { dryRunFlag, dryRunFor } from './dryrun';
import type {
  Catalog, CatalogWarning, CommitInfo, DryRun, EndpointSecurityProduct, Elevation, Platform, ReleaseInfo, ReleaseMembership, RiskLevel, RmmPlatform, Runbook,
  ScriptParameter, ScriptVariant, Symptom, Tool, VersionEntry, ToolConstraint, ValidationCell, ValidationLevel, ValidationOutcome,
} from '../src/types/catalog';
import { normalizeName } from '../src/lib/names';

const here = dirname(fileURLToPath(import.meta.url));
const portalDir = resolve(here, '..');
const repoRoot = resolve(portalDir, '..');
const rawPath = join(portalDir, 'catalog/.generated/raw-catalog.json');
const outDir = join(portalDir, 'public');
const filesDir = join(outDir, 'files');

const REPO = { owner: 'rj-matt', name: 'IT-Ops-and-Automation' };
const REPO_URL = `https://github.com/${REPO.owner}/${REPO.name}`;

const warnings: CatalogWarning[] = [];
const errors: string[] = [];
const warn = (file: string, message: string) => warnings.push({ file, message });

// ---------------------------------------------------------------------------------------------
// Inputs

interface RawParam extends Omit<ScriptParameter, 'sendsTraffic' | 'builderRestricted'> { splitsCommas?: boolean }
interface RawScript {
  path: string; language: 'powershell' | 'bash'; checkId: string; scriptName: string; title?: string;
  riskFromCode?: string; versionFromCode?: string; synopsis?: string; description?: string;
  notes: Record<string, string>; examples: string[]; usage?: string | null; parameters: RawParam[];
  parameterSets: string[]; defaultParameterSet?: string | null; supportsShouldProcess: boolean;
  requiresVersion?: string | null; lineCount: number; generatedRegion?: { startLine: number; endLine: number } | null;
}
interface RawCatalog { commit: string | null; scripts: RawScript[]; warnings: CatalogWarning[] }

interface Supplement {
  displayNames: Record<string, string>;
  quickAccess: string[];
  domains?: Record<string, string>;
  networkTraffic: Record<string, { option: string | null; sends: string }[]>;
  constraints: { tool: string; kind: ToolConstraint['kind']; params: string[]; text: string; source: string }[];
  builder: { tool: string; param: string; contexts: string[]; restriction: string; reason: string }[];
  delivery?: DeliverySupplement;
  rmmPlatforms?: RmmPlatform[];
  endpointSecurity?: EndpointSecurityProduct[];
}

/** docs/workflows/*.md: YAML front matter plus an optional Markdown body. See docs/workflows/README.md. */
function readWorkflows(errors: string[]): Symptom[] {
  const dir = join(repoRoot, 'docs/workflows');
  if (!existsSync(dir)) return [];
  const out: Symptom[] = [];
  for (const name of readdirSync(dir).filter((n) => n.endsWith('.md') && n !== 'README.md').sort()) {
    const source = `docs/workflows/${name}`;
    const id = name.slice(0, -3);
    const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(readFileSync(join(dir, name), 'utf8'));
    if (!m) { errors.push(`${source}: no front matter`); continue; }
    let fm: Record<string, unknown>;
    try { fm = parseYaml(m[1]) as Record<string, unknown>; } catch (e) { errors.push(`${source}: ${(e as Error).message}`); continue; }
    const str = (k: string) => (typeof fm[k] === 'string' && (fm[k] as string).trim() ? (fm[k] as string) : undefined);
    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(id)) errors.push(`${source}: file name must be lower-case-with-dashes`);
    if (!str('title') || !str('summary')) errors.push(`${source}: title and summary are required`);
    if (fm.status !== 'draft' && fm.status !== 'reviewed') errors.push(`${source}: status must be draft or reviewed`);
    const reviewed = fm.status === 'reviewed';
    if (reviewed && (!str('reviewedBy') || !/^\d{4}-\d{2}-\d{2}$/.test(String(fm.reviewedOn ?? ''))))
      errors.push(`${source}: a reviewed workflow needs reviewedBy (GitHub login) and reviewedOn (YYYY-MM-DD)`);
    const steps = Array.isArray(fm.steps) ? (fm.steps as { tool?: unknown; why?: unknown; options?: unknown }[]) : [];
    if (!steps.length) errors.push(`${source}: at least one step is required`);
    out.push({
      id, title: str('title') ?? id, keywords: Array.isArray(fm.keywords) ? fm.keywords.map(String) : [], summary: str('summary') ?? '',
      steps: steps.map((st) => ({ tool: String(st.tool ?? ''), why: String(st.why ?? ''), ...(st.options ? { options: String(st.options) } : {}) })),
      ...(str('notCovered') ? { notCovered: str('notCovered') } : {}),
      reviewed, reviewedBy: reviewed ? str('reviewedBy') : undefined, reviewedOn: reviewed ? String(fm.reviewedOn) : undefined,
      body: m[2].trim(), source,
    });
  }
  return out;
}

function readText(rel: string): string {
  return readFileSync(join(repoRoot, rel), 'utf8');
}

function git(args: string[]): string {
  try {
    return execFileSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------------------------
// Markdown helpers

function tableRows(markdown: string, headerStartsWith: string): string[][] {
  const lines = markdown.split(/\r?\n/);
  const start = lines.findIndex((l) => l.startsWith(headerStartsWith));
  if (start < 0) return [];
  const rows: string[][] = [];
  for (let i = start + 2; i < lines.length && lines[i].startsWith('|'); i++) {
    rows.push(splitRow(lines[i]));
  }
  return rows;
}

function splitRow(line: string): string[] {
  // split on | that is not inside backticks
  const cells: string[] = [];
  let cur = '';
  let tick = false;
  for (const ch of line.trim().replace(/^\|/, '').replace(/\|$/, '')) {
    if (ch === '`') tick = !tick;
    if (ch === '|' && !tick) { cells.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

/** The text of a "## Heading" section up to the next heading of the same or higher level. */
function section(markdown: string, heading: string): string | null {
  const lines = markdown.split(/\r?\n/);
  const level = heading.match(/^#+/)?.[0].length ?? 2;
  const start = lines.findIndex((l) => l.trim() === heading);
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const m = lines[i].match(/^(#+)\s/);
    if (m && m[1].length <= level) { end = i; break; }
  }
  return lines.slice(start + 1, end).join('\n').trim();
}

const plain = (s: string) => s.replace(/\*\*/g, '').replace(/`/g, '').trim();

// ---------------------------------------------------------------------------------------------
// Folder taxonomy

const DOMAINS: Record<string, string> = {
  'endpoint-systems': 'Endpoint Systems',
  'core-infrastructure': 'Core Infrastructure',
  'cloud-services': 'Cloud Services',
  'security-operations': 'Security Operations',
};
const FUNCTIONS: Record<string, string> = {
  diagnostics: 'Diagnostics', audit: 'Audit', remediation: 'Remediation', hardening: 'Hardening', response: 'Response',
};
const CATEGORY_LABELS: Record<string, string> = {
  m365: 'Microsoft 365', 'backups-dr': 'Backups & DR', networking: 'Networking', servers: 'Servers',
  'system-info': 'System info', 'event-logs': 'Event logs', storage: 'Storage', performance: 'Performance',
  'endpoint-posture': 'Endpoint posture', 'software-inventory': 'Software inventory', 'local-admins': 'Local admins',
  'restart-services': 'Services', 'clear-caches': 'Caches', 'network-resets': 'Network', 'server-hardening': 'Server hardening',
};
const label = (s: string) => CATEGORY_LABELS[s] ?? s.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase());

function taxonomy(path: string) {
  const parts = path.split('/').slice(0, -1);
  const domain = parts[0];
  const fn = parts.find((p) => p in FUNCTIONS) ?? 'other';
  const rest = parts.slice(1).filter((p) => p !== fn && !['safe', 'elevated', 'windows', 'linux'].includes(p));
  const tier = parts.includes('safe') ? 'safe' : parts.includes('elevated') ? 'elevated' : undefined;
  return { domain, fn, category: rest[0], tier };
}

// ---------------------------------------------------------------------------------------------
// README catalog

interface ReadmeRow { id: string; cells: Record<string, string> }
function readmeCatalog(readme: string): Map<string, ReadmeRow> {
  const header = '| ID | Windows | macOS | Linux | Folder | Purpose | Risk | Privileges | Dependencies |';
  const cols = splitRow(header);
  const map = new Map<string, ReadmeRow>();
  for (const r of tableRows(readme, header)) {
    const id = plain(r[0]);
    if (!id || id === '-') continue;
    const cells: Record<string, string> = {};
    cols.forEach((c, i) => (cells[c] = r[i] ?? ''));
    map.set(id, { id, cells });
  }
  if (map.size === 0) errors.push('README.md: the Script Catalog table was not found (header changed?)');
  return map;
}

/** Which platforms each file of an ID runs on, from the README's Windows/macOS/Linux cells. */
function platformsFromReadme(row: ReadmeRow | undefined, files: string[]): Map<string, Platform[]> {
  const out = new Map<string, Platform[]>();
  if (!row) return out;
  const fileIn = (cell: string) => {
    const names = [...cell.matchAll(/`([^`]+\.(?:ps1|sh))`/g)].map((m) => m[1]);
    return names;
  };
  const resolved: Partial<Record<Platform, string[]>> = {};
  for (const p of ['Windows', 'macOS', 'Linux'] as Platform[]) {
    const cell = row.cells[p] ?? '';
    if (!cell.trim()) continue;
    if (/^same\s*`?\.ps1/i.test(cell)) resolved[p] = files.filter((f) => f.endsWith('.ps1'));
    else if (/^same$/i.test(cell.trim())) resolved[p] = resolved.macOS ?? resolved.Windows ?? [];
    else resolved[p] = fileIn(cell);
  }
  for (const [p, names] of Object.entries(resolved) as [Platform, string[]][]) {
    for (const n of names) {
      const f = files.find((x) => x.endsWith('/' + n) || x === n);
      if (!f) { warn('README.md', `${row.id}: ${p} cell names ${n}, which is not an active script`); continue; }
      out.set(f, [...(out.get(f) ?? []), p]);
    }
  }
  return out;
}

function inferPlatforms(path: string): Platform[] {
  if (path.endsWith('.ps1')) return ['Windows'];
  if (path.endsWith('-macos.sh')) return ['macOS'];
  if (path.endsWith('-linux.sh')) return ['Linux'];
  return ['macOS', 'Linux'];
}

function elevationFrom(priv: string | undefined): Elevation {
  if (!priv) return 'unknown';
  const t = plain(priv);
  if (/^admin/i.test(t)) return 'required';
  if (/^(Global Reader|Exchange:)/i.test(t)) return 'cloud-role';
  if (/^The affected user/i.test(t)) return 'user';
  if (/^None/i.test(t)) return /(adds|recommended|for other users|sees|measures|shows|;)/i.test(t) ? 'recommended' : 'none';
  if (/^Safe/i.test(t)) return 'none';
  return 'unknown';
}

// ---------------------------------------------------------------------------------------------
// final-summary.md validation table

function levelOf(text: string): ValidationLevel {
  const t = plain(text).toLowerCase();
  if (t === '-' || t === '') return 'none';
  if (t.startsWith('run')) return 'run';
  if (t.startsWith('ci only')) return 'ci';
  if (t.startsWith('mocked')) return 'mocked';
  if (t.startsWith('stubbed')) return 'stubbed';
  return 'not-run';
}

/**
 * The outcome a status cell records. final-summary.md lists runs that passed (its harness totals
 * are 0 failed); a failure would say so. "not run (reason)" is a deliberate skip, "not run" alone
 * is untested; mocked and stubbed are simulations, not runs.
 */
export function outcomeOf(text: string): { outcome: ValidationOutcome; qualifier?: string } {
  const t = plain(text);
  const level = levelOf(t);
  const qualifier = t.match(/\(([^)]*)\)/)?.[1] ?? (level === 'mocked' || level === 'stubbed' ? t.split(/[,;]/).slice(1).join(',').trim() || undefined : undefined);
  if (/\bfail(ed|s|ing)?\b/i.test(t) && !/\b0 failed\b/i.test(t)) return { outcome: 'failed', qualifier };
  if (level === 'none') return { outcome: 'not-applicable' };
  if (level === 'run' || level === 'ci') return { outcome: 'passed', qualifier };
  if (level === 'mocked' || level === 'stubbed') return { outcome: 'simulated', qualifier };
  return qualifier ? { outcome: 'skipped', qualifier } : { outcome: 'untested' };
}

function validationTable(summary: string) {
  const header = '| ID | Script(s) | Windows | Tested | macOS | Tested | Linux | Tested |';
  const rows = tableRows(summary, header);
  if (rows.length === 0) errors.push('final-summary.md: the "Status by script and platform" table was not found');
  const map = new Map<string, Partial<Record<Platform, ValidationCell>>>();
  for (const r of rows) {
    const id = plain(r[0]);
    const cell = (i: number): ValidationCell => ({ level: levelOf(r[i] ?? ''), ...outcomeOf(r[i] ?? ''), text: plain(r[i] ?? ''), tested: plain(r[i + 1] ?? '') });
    map.set(id, { Windows: cell(2), macOS: cell(4), Linux: cell(6) });
  }
  const updated = summary.match(/^Updated (\d{4}-\d{2}-\d{2})/m)?.[1];
  const handTests = [...summary.matchAll(/^### (\d+\. .+)$/gm)].map((m) => ({
    title: m[1],
    anchor: m[1].toLowerCase().replace(/[^a-z0-9 -]/g, '').trim().replace(/\s+/g, '-'),
  }));
  return { map, updated, handTests };
}

// ---------------------------------------------------------------------------------------------
// Files, tests, data files

function sha256(buf: Buffer) {
  return createHash('sha256').update(buf).digest('hex');
}

function copyIntoSite(rel: string): { sha256: string; bytes: number; downloadPath: string } {
  const top = rel.split('/')[0];
  if (['_archive', 'tests', 'docs', '.github', 'tools', 'portal'].includes(top)) {
    errors.push(`refusing to publish ${rel}: ${top}/ is never published`);
  }
  const src = join(repoRoot, rel);
  const dst = join(filesDir, rel);
  mkdirSync(dirname(dst), { recursive: true });
  copyFileSync(src, dst);
  const a = readFileSync(src);
  const b = readFileSync(dst);
  const h = sha256(a);
  if (sha256(b) !== h) errors.push(`copy of ${rel} differs from its source`);
  return { sha256: h, bytes: a.length, downloadPath: posix.join('files', rel) };
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(relative(repoRoot, p).split('\\').join('/'));
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}

function outputTables(outputHelp: string | undefined): string[] {
  if (!outputHelp) return [];
  const m = outputHelp.match(/with (?:an? )?((?:[A-Z][A-Za-z0-9]+)(?:(?:, | and |,? and )[A-Z][A-Za-z0-9]+)*) tables?\b/);
  if (!m) return [];
  return m[1].split(/, | and |,? and /).map((s) => s.trim()).filter(Boolean);
}

// ---------------------------------------------------------------------------------------------
// Build

function main() {
  if (!existsSync(rawPath)) {
    console.error(`Missing ${relative(portalDir, rawPath)}. Run "npm run catalog:extract" first (needs PowerShell 7).`);
    process.exit(1);
  }
  const raw: RawCatalog = JSON.parse(readFileSync(rawPath, 'utf8'));
  warnings.push(...raw.warnings);

  const readme = readText('README.md');
  const summary = readText('docs/toolkit-review/final-summary.md');
  const supplement = parseYaml(readFileSync(join(portalDir, 'catalog/supplement.yml'), 'utf8')) as Supplement;

  const catalogRows = readmeCatalog(readme);
  const validation = validationTable(summary);

  const tracked = new Set(git(['ls-files']).split('\n').filter(Boolean));
  const testFiles = [...tracked].filter((f) => f.startsWith('tests/'));
  const testText = new Map(testFiles.map((f) => [f, readText(f)]));

  rmSync(filesDir, { recursive: true, force: true });
  mkdirSync(filesDir, { recursive: true });

  // group scripts by catalog ID
  const byId = new Map<string, RawScript[]>();
  for (const s of raw.scripts) byId.set(s.checkId, [...(byId.get(s.checkId) ?? []), s]);

  const allIds = new Set(byId.keys());
  const checkRef = (id: string, where: string) => {
    if (!allIds.has(id)) errors.push(`supplement.yml ${where}: unknown tool ID "${id}"`);
  };
  supplement.quickAccess.forEach((id) => checkRef(id, 'quickAccess'));
  Object.keys(supplement.displayNames).forEach((id) => checkRef(id, 'displayNames'));
  Object.keys(supplement.networkTraffic).forEach((id) => checkRef(id, 'networkTraffic'));
  supplement.constraints.forEach((c) => checkRef(c.tool, 'constraints'));
  supplement.builder.forEach((b) => checkRef(b.tool, 'builder'));
  const allWorkflows = readWorkflows(errors);
  allWorkflows.forEach((s) => s.steps.forEach((st) => { if (!allIds.has(st.tool)) errors.push(`${s.source}: unknown tool ID "${st.tool}"`); }));

  const dataFileCandidates = [...tracked].filter((f) => f.endsWith('.txt') && !f.startsWith('_archive/') && !f.startsWith('tests/'));

  // Release approval = being in a tagged release; read from git, separate from validation.
  const tags = git(['tag', '--list', 'v*', '--sort=creatordate']).split('\n').filter(Boolean);
  const tagTrees = new Map(tags.map((t) => [t, new Set(git(['ls-tree', '-r', '--name-only', t]).split('\n').filter(Boolean))]));
  const releasesFor = (path: string): ReleaseMembership[] => tags.filter((t) => tagTrees.get(t)!.has(path)).map((t) => {
    const text = git(['show', `${t}:${path}`]);
    const v = text.match(/^\s*#?\s*Version\s*:\s*(\S+)/m)?.[1];
    return { tag: t, version: v };
  });
  // Version history: the commits that changed the Version header line, oldest version first.
  // Each entry is the commit where that version first appeared. History at the current path only:
  // --follow is not used, because its similarity guess pairs new scripts with unrelated old ones.
  if (git(['rev-parse', '--is-shallow-repository']).trim() === 'true') warn('git', 'shallow clone: version history and the changelog are incomplete (fetch with full history)');
  const versionHistory = (path: string): VersionEntry[] => {
    const log = git(['log', '--format=%x1e%H%x1f%aI%x1f%s', '--name-only', '-G', '^\\s*#?\\s*Version\\s*:', '--', path]);
    const out: VersionEntry[] = [];
    for (const rec of log.split('\x1e').filter((r) => r.trim())) {
      const [head, ...rest] = rec.split('\n');
      const [commit, date, subject] = head.split('\x1f');
      const at = rest.map((l) => l.trim()).filter(Boolean)[0] ?? path;
      const version = git(['show', `${commit}:${at}`]).match(/^\s*#?\s*Version\s*:\s*(\S+)/m)?.[1];
      if (version) out.push({ version, date, commit, subject });
    }
    out.reverse();
    return out.filter((e, i) => i === 0 || e.version !== out[i - 1].version);
  };

  const tools: Tool[] = [];
  for (const [id, scripts] of [...byId.entries()].sort()) {
    const row = catalogRows.get(id);
    if (!row) warn('README.md', `${id} has no row in the Script Catalog table (privileges and dependencies not documented)`);
    const files = scripts.map((s) => s.path);
    const fromReadme = platformsFromReadme(row, files);

    const variants: ScriptVariant[] = scripts.map((s) => {
      let platforms = fromReadme.get(s.path);
      if (!platforms || platforms.length === 0) {
        platforms = inferPlatforms(s.path);
        if (row) warn(s.path, 'platforms not in the README catalog row; inferred from the file name');
      }
      const shells: Partial<Record<Platform, string>> = {};
      for (const p of platforms) {
        if (s.language === 'bash') shells[p] = 'bash 3.2+';
        else if (p === 'Windows') shells[p] = s.requiresVersion?.startsWith('7') ? 'PowerShell 7' : 'Windows PowerShell 5.1 or PowerShell 7';
        else shells[p] = 'PowerShell 7 (pwsh)';
      }
      const text = readText(s.path);
      const dataFiles = dataFileCandidates.filter((f) => text.includes(posix.basename(f)));
      const fileName = posix.basename(s.path);
      const tests = testFiles.filter((t) => testText.get(t)!.includes(fileName));
      const last = git(['log', '-1', '--format=%cI%x09%s', '--', s.path]).trim().split('\t');
      const copied = copyIntoSite(s.path);
      dataFiles.forEach((f) => copyIntoSite(f));
      const version = (s.notes['Version'] ?? '').split(/\s/)[0] || s.versionFromCode || undefined;
      const risk = ((s.notes['Risk Level'] ?? '').split(/\s/)[0] || s.riskFromCode) as RiskLevel | undefined;
      const outputHelp = s.parameters.find((p) => p.name === 'OutputPath' || p.name === 'output')?.help ?? undefined;

      const params: ScriptParameter[] = s.parameters.map((p) => {
        const { splitsCommas, ...rest } = p;
        const out: ScriptParameter = { ...rest, excludes: [...p.excludes], requires: [...(p.requires ?? [])] };
        if (s.language === 'powershell' && p.kind === 'array' && !splitsCommas) {
          out.builderRestricted = 'single-value: this script does not split a comma-separated list, and powershell.exe -File passes a list as one string.';
        }
        const r = supplement.builder.find((b) => b.tool === id && normalizeName(b.param) === normalizeName(p.name));
        if (r) out.builderRestricted = `${r.restriction}: ${r.reason}`;
        const t = (supplement.networkTraffic[id] ?? []).find((n) => n.option && normalizeName(n.option) === normalizeName(p.name));
        if (t) out.sendsTraffic = t.sends;
        return out;
      });
      // make exclusions symmetric
      for (const p of params) {
        for (const ex of p.excludes) {
          const other = params.find((q) => normalizeName(q.name) === normalizeName(ex));
          if (!other) { warn(s.path, `${p.flag} says it cannot be combined with "${ex}", which is not a parameter`); continue; }
          if (!other.excludes.some((e) => normalizeName(e) === normalizeName(p.name))) other.excludes.push(p.name);
        }
      }

      return {
        path: s.path,
        fileName,
        language: s.language,
        platforms,
        shells,
        scriptName: s.scriptName,
        version,
        riskLevel: risk,
        synopsis: s.synopsis ?? undefined,
        description: s.description ?? undefined,
        notes: s.notes,
        examples: s.examples ?? [],
        usage: s.usage,
        parameters: params,
        parameterSets: s.parameterSets ?? [],
        defaultParameterSet: s.defaultParameterSet,
        supportsWhatIf: s.supportsShouldProcess,
        supportsRmm: params.some((p) => ['rmm'].includes(normalizeName(p.name))),
        supportsForce: params.some((p) => normalizeName(p.name) === 'force'),
        requiresVersion: s.requiresVersion,
        lineCount: s.lineCount,
        generatedRegion: s.generatedRegion,
        ...copied,
        lastModified: last[0] || undefined,
        lastCommit: last[1] || undefined,
        dataFiles,
        tests,
        outputTables: outputTables(outputHelp),
        delivery: {},
        packages: {},
        releases: releasesFor(s.path),
        versionHistory: versionHistory(s.path),
        dryRun: {},
      };
    });

    // platform order Windows, macOS, Linux
    const order: Platform[] = ['Windows', 'macOS', 'Linux'];
    variants.sort((a, b) => order.indexOf(a.platforms[0]) - order.indexOf(b.platforms[0]));
    const seen = new Map<Platform, string>();
    for (const v of variants) {
      for (const p of v.platforms) {
        if (seen.has(p)) errors.push(`${id}: two scripts for ${p} (${seen.get(p)} and ${v.path})`);
        seen.set(p, v.path);
      }
    }

    const primary = variants[0];
    const tax = taxonomy(primary.path);
    for (const v of variants.slice(1)) {
      const t = taxonomy(v.path);
      if (t.domain !== tax.domain) warn(v.path, `${id}: variants are in different domains (${tax.domain}, ${t.domain})`);
    }
    if (!(tax.domain in DOMAINS)) warn(primary.path, `unknown domain folder "${tax.domain}"`);
    const risks = new Set(variants.map((v) => v.riskLevel).filter(Boolean));
    if (risks.size > 1) warn(primary.path, `${id}: variants have different risk levels (${[...risks].join(', ')})`);

    const notes = primary.notes;
    const val = validation.map.get(id);
    if (!val) warn('docs/toolkit-review/final-summary.md', `${id} is not in the "Status by script and platform" table`);
    const platforms = order.filter((p) => variants.some((v) => v.platforms.includes(p)));
    const validationFor: Partial<Record<Platform, ValidationCell>> = {};
    for (const p of platforms) if (val?.[p]) validationFor[p] = val[p];

    // dry-run support: offered only where the validation record shows a passing run with the flag
    for (const v of variants) {
      const raw = scripts.find((x) => x.path === v.path)!;
      const flag = dryRunFlag(v.language, raw.supportsShouldProcess, v.parameters.map((p) => p.name));
      if (!flag) continue;
      const dr: Partial<Record<Platform, DryRun>> = {};
      for (const p of v.platforms) dr[p] = dryRunFor(flag, val?.[p], 'docs/toolkit-review/final-summary.md');
      v.dryRun = dr;
    }

    const constraints: ToolConstraint[] = supplement.constraints
      .filter((c) => c.tool === id)
      .map(({ kind, params, text, source }) => ({ kind, params, text, source }));

    const riskLevel = primary.riskLevel;
    const missing: string[] = [];
    if (!notes['Purpose']) missing.push('purpose');
    if (!notes['Use Case']) missing.push('use cases');
    if (!notes['Scope']) missing.push('scope');
    if (!notes['Limitations']) missing.push('limitations');
    if (!row?.cells['Privileges']) missing.push('privileges');
    if (!row?.cells['Dependencies']) missing.push('dependencies');
    if (!val) missing.push('validation status');
    if (!supplement.displayNames[id]) warn('portal/catalog/supplement.yml', `${id} has no displayName; the script name is used`);

    const tags = new Set<string>([
      tax.fn, tax.category ?? '', ...platforms.map((p) => p.toLowerCase()), ...variants.map((v) => v.language),
      riskLevel ?? '', variants.some((v) => v.supportsRmm) ? 'rmm' : '', variants.some((v) => v.supportsWhatIf) ? 'whatif' : '',
      (supplement.networkTraffic[id] ?? []).length ? 'network' : '',
    ].filter(Boolean));

    const lastModified = variants.map((v) => v.lastModified).filter(Boolean).sort().pop();

    tools.push({
      id,
      displayName: supplement.displayNames[id] ?? primary.scriptName,
      title: scripts[0].title,
      purpose: notes['Purpose']?.replace(/^"|"$/g, ''),
      useCase: notes['Use Case'],
      scope: notes['Scope'],
      domain: tax.domain,
      domainLabel: DOMAINS[tax.domain] ?? tax.domain,
      function: tax.fn,
      functionLabel: FUNCTIONS[tax.fn] ?? tax.fn,
      category: tax.category ? label(tax.category) : undefined,
      riskLevel,
      riskText: notes['Risk Level'],
      changesSystem: !!riskLevel && riskLevel !== 'Read-Only',
      platforms,
      languages: [...new Set(variants.map((v) => v.language))],
      variants,
      privileges: row ? plain(row.cells['Privileges']) : undefined,
      elevation: elevationFrom(row?.cells['Privileges']),
      dependencies: row ? (plain(row.cells['Dependencies']) === '-' ? 'None beyond the operating system' : plain(row.cells['Dependencies'])) : undefined,
      limitations: notes['Limitations'],
      validation: validationFor,
      validationDate: validation.updated,
      networkTraffic: supplement.networkTraffic[id] ?? [],
      runOn: supplement.delivery?.technicianComputer?.tools.includes(id) ? 'technician' : id === 'A9' ? 'either' : 'endpoint',
      constraints,
      approval: { summary: 'none', grants: [], outdated: [] },
      tags: [...tags],
      lastModified,
      missing,
    });
  }

  // delivery methods and per-tool packages
  for (const q of staleQuotes(supplement.delivery, readme)) errors.push(`supplement.yml delivery: README.md no longer says "${q}"`);
  const deliveryIds = [...(supplement.delivery?.technicianComputer?.tools ?? []), ...(supplement.delivery?.rmm ?? []).map((r) => r.tool), ...(supplement.delivery?.remoteShell ?? []).map((r) => r.tool)];
  deliveryIds.forEach((d) => checkRef(d, 'delivery'));
  const pkgDir = join(outDir, 'packages');
  rmSync(pkgDir, { recursive: true, force: true });
  mkdirSync(pkgDir, { recursive: true });
  const commitDate = new Date(git(['log', '-1', '--format=%cI']).trim() || '2020-01-01T00:00:00Z');
  const byToolId = new Map(tools.map((t) => [t.id, t]));
  for (const t of tools) {
    const deps = catalogRows.get(t.id)?.cells['Dependencies'];
    const siblingIds = (() => {
      const m = plain(deps ?? '').match(/\b([A-Z])(\d)-\1(\d) scripts\b/);
      if (!m) return [] as string[];
      const ids: string[] = [];
      for (let i = Number(m[2]); i <= Number(m[3]); i++) ids.push(`${m[1]}${i}`);
      return ids;
    })();
    for (const v of t.variants) {
      const facts = codeFacts(v, deps);
      for (const p of v.platforms) {
        v.delivery[p] = computeDelivery(t, v, p, facts, supplement.delivery);
        // package: the script, its data files, and for the bundles the scripts they run (+ A9)
        const members: string[] = [v.path, ...v.dataFiles];
        if (facts.runsSiblings) {
          for (const sid of [...siblingIds, 'A9']) {
            const st = byToolId.get(sid);
            const sv = st?.variants.find((x) => x.platforms.includes(p));
            if (!sv) { warn(v.path, `package for ${p}: ${sid} has no ${p} script`); continue; }
            members.push(sv.path, ...sv.dataFiles);
          }
        }
        const unique = [...new Set(members)];
        const names = unique.map((m) => posix.basename(m));
        if (new Set(names).size !== names.length) { errors.push(`${t.id} ${p} package: two files with the same name`); continue; }
        const files: Zippable = {};
        const sums: string[] = [];
        const folder = `${t.id}-${p}`;
        for (const m of unique) {
          const buf = readFileSync(join(repoRoot, m));
          sums.push(`${sha256(buf)}  ${posix.basename(m)}`);
          files[`${folder}/${posix.basename(m)}`] = [new Uint8Array(buf), { mtime: commitDate, os: 3, attrs: (m.endsWith('.sh') ? 0o100755 : 0o100644) << 16 }];
        }
        files[`${folder}/SHA256SUMS`] = [new TextEncoder().encode(sums.join('\n') + '\n'), { mtime: commitDate, os: 3, attrs: 0o100644 << 16 }];
        const zip = Buffer.from(zipSync(files, { level: 9 }));
        const rel = `packages/${folder}.zip`;
        writeFileSync(join(outDir, rel), zip);
        v.packages[p] = { path: rel, sha256: sha256(zip), bytes: zip.length, files: [...names, 'SHA256SUMS'] };
      }
    }
  }

  // RMM platforms (metadata only) and operational approvals
  const rmmPlatforms: RmmPlatform[] = (supplement.rmmPlatforms ?? []).map((r) => ({
    ...r, version: r.version ?? null, findings: r.findings ?? [],
    limits: { scriptChars: r.limits?.scriptChars ?? null, outputChars: r.limits?.outputChars ?? null, timeoutSeconds: r.limits?.timeoutSeconds ?? null },
  }));
  const endpointSecurity: EndpointSecurityProduct[] = (supplement.endpointSecurity ?? []).map((e) => ({ ...e, version: e.version ?? null, findings: e.findings ?? [] }));
  if (new Set(endpointSecurity.map((e) => e.id)).size !== endpointSecurity.length) errors.push('supplement.yml endpointSecurity: duplicate id');
  const rmmIds = rmmPlatforms.map((r) => r.id);
  if (new Set(rmmIds).size !== rmmIds.length) errors.push('supplement.yml rmmPlatforms: duplicate id');
  rmmPlatforms.forEach((r) => r.findings.forEach((f) => checkRef(f.tool, `rmmPlatforms.${r.id}.findings`)));
  const approvalsRel = 'docs/operations/approvals.yml';
  let approvalsFile: ApprovalsFile = { schemaVersion: 1, maintainers: [], approvals: [] };
  if (!existsSync(join(repoRoot, approvalsRel))) errors.push(`${approvalsRel} is missing (every tool would be unapproved; create it, even empty)`);
  else {
    const schema = JSON.parse(readText('docs/operations/approvals.schema.json'));
    const parsed = parseApprovals(parseYaml(readText(approvalsRel)), schema);
    errors.push(...parsed.errors);
    if (parsed.file) {
      approvalsFile = parsed.file;
      const today = new Date().toISOString().slice(0, 10);
      const checked = checkApprovals(approvalsFile, tools, rmmIds, today);
      errors.push(...checked.errors);
      checked.warnings.forEach((w) => warn(approvalsRel, w));
    }
  }
  for (const t of tools) t.approval = resolveApproval(approvalsFile, t);

  // archived (superseded) scripts, from _archive/README.md: listed, never published
  const archiveReadme = existsSync(join(repoRoot, '_archive/README.md')) ? readText('_archive/README.md') : '';
  const archived = tableRows(archiveReadme, '| File | Archived | Reason | Replaced by |').map((r) => ({
    file: plain(r[0]), archived: plain(r[1]), reason: plain(r[2]), replacedBy: plain(r[3]),
  }));

  // runbooks from the README (existing procedures only, verbatim)
  const idsIn = (md: string) => {
    const found = new Set<string>();
    for (const t of tools) {
      if (new RegExp(`\\b${t.id}\\b`).test(md)) found.add(t.id);
      for (const v of t.variants) if (md.includes(v.fileName)) found.add(t.id);
    }
    return [...found].sort();
  };
  const runbookDefs: { id: string; heading: string; title: string }[] = [
    { id: 'home-network-audit', heading: '## Home Network Audit Runbook', title: 'Home network audit' },
    { id: 'reading-output', heading: '## How to Read the Output', title: 'How to read the output' },
    { id: 'rmm', heading: '## Running from an RMM', title: 'Running from an RMM' },
  ];
  const runbooks: Runbook[] = [];
  for (const r of runbookDefs) {
    const md = section(readme, r.heading);
    if (!md) { warn('README.md', `runbook section "${r.heading}" not found`); continue; }
    runbooks.push({ id: r.id, title: r.title, markdown: md, source: `README.md, ${r.heading.replace(/^#+\s*/, '')}`, tools: idsIn(md) });
  }

  // recent changes (subject + date only: no author names or emails)
  const pathToId = new Map<string, string>();
  tools.forEach((t) => t.variants.forEach((v) => pathToId.set(v.path, t.id)));
  const log = git(['log', '-n', '40', '--format=@@%H%x09%cI%x09%s', '--name-only']);
  const recentChanges: CommitInfo[] = [];
  for (const block of log.split('@@').filter(Boolean)) {
    const [head, ...names] = block.trim().split('\n');
    const [hash, date, subject] = head.split('\t');
    const ids = [...new Set(names.map((n) => pathToId.get(n.trim())).filter((x): x is string => !!x))];
    recentChanges.push({ hash, date, subject, tools: ids });
  }
  if (recentChanges.length === 0) warn('', 'git history not available: recent changes and last-modified dates are empty');

  // tags (and GitHub Releases when the deploy workflow passes them in)
  const releases: ReleaseInfo[] = [];
  const ghReleasesPath = process.env.AH_RELEASES_JSON;
  let ghReleases: { tag_name: string; html_url: string; published_at: string; body?: string; assets?: { name: string; browser_download_url: string; size: number }[] }[] = [];
  if (ghReleasesPath && existsSync(ghReleasesPath)) {
    try { ghReleases = JSON.parse(readFileSync(ghReleasesPath, 'utf8')); } catch { warn('', 'AH_RELEASES_JSON could not be read'); }
  }
  for (const line of git(['for-each-ref', 'refs/tags', '--sort=-creatordate', '--format=%(refname:short)%09%(creatordate:iso-strict)%09%(*objectname)%(objectname)']).split('\n').filter(Boolean)) {
    const [tag, date, obj] = line.split('\t');
    const gh = ghReleases.find((r) => r.tag_name === tag);
    releases.push({
      tag, date, commit: obj.slice(0, 40), isGitHubRelease: !!gh,
      url: gh ? gh.html_url : `${REPO_URL}/tree/${tag}`,
      notes: gh?.body,
      assets: (gh?.assets ?? []).map((a) => ({ name: a.name, url: a.browser_download_url, size: a.size })),
    });
  }
  const releaseSection = readme.match(/### Release package\n([\s\S]*?)(?=\n### )/)?.[1]?.trim() ?? '';

  // domains
  const domains = Object.entries(DOMAINS)
    .map(([dId, l]) => ({ id: dId, label: l, count: tools.filter((t) => t.domain === dId).length, description: supplement.domains?.[dId] }))
    .filter((d) => d.count > 0);
  for (const d of domains) if (!d.description) warn('portal/catalog/supplement.yml', `domain ${d.id} has no description`);
  for (const k of Object.keys(supplement.domains ?? {})) if (!(k in DOMAINS)) errors.push(`supplement.yml domains: unknown domain "${k}"`);

  // diagnostic workflows: drafts only when asked for (demonstrations, review)
  const includeDrafts = process.env.AH_INCLUDE_DRAFTS === '1';
  const symptoms: Symptom[] = allWorkflows.filter((w) => w.reviewed || includeDrafts);
  const workflowPolicy = { draftsIncluded: includeDrafts, draftsExcluded: allWorkflows.length - symptoms.length, total: allWorkflows.length };

  const branch = git(['rev-parse', '--abbrev-ref', 'HEAD']).trim() || 'main';
  // release identity: commit date + short commit; "-dev" when the toolkit or portal sources have
  // uncommitted changes (build outputs and node_modules are ignored by git)
  const head = git(['rev-parse', 'HEAD']).trim() || null;
  if (raw.commit && head && raw.commit !== head) warn('portal/catalog/.generated/raw-catalog.json', `extracted at ${raw.commit.slice(0, 7)}, building at ${head.slice(0, 7)}: run "npm run catalog" to extract again`);
  const short = (head ?? 'nocommit').slice(0, 7);
  const commitDay = (git(['log', '-1', '--format=%cs']).trim() || new Date().toISOString().slice(0, 10)).replace(/-/g, '.');
  const dirty = git(['status', '--porcelain']).trim() !== '';
  const release = { id: `${commitDay}-${short}${dirty ? '-dev' : ''}`, commit: head, dirty, signed: false };

  // every published file with its hash (downloads and paste blocks are checked against these)
  const fileIndex: Record<string, { sha256: string; bytes: number }> = {};
  for (const f of listFiles(filesDir)) {
    const buf = readFileSync(join(repoRoot, f));
    fileIndex[f.replace(/^portal\/public\//, '')] = { sha256: sha256(buf), bytes: buf.length };
  }
  for (const f of listFiles(pkgDir)) {
    const buf = readFileSync(join(repoRoot, f));
    fileIndex[f.replace(/^portal\/public\//, '')] = { sha256: sha256(buf), bytes: buf.length };
  }
  const catalog: Catalog = {
    schemaVersion: 1,
    product: 'Automation Hub',
    release,
    files: fileIndex,
    repository: { url: REPO_URL, owner: REPO.owner, name: REPO.name, commit: raw.commit, branch },
    generatedAt: new Date().toISOString(),
    tools,
    domains,
    symptoms,
    quickAccess: supplement.quickAccess,
    runbooks,
    workflowPolicy,
    recentChanges,
    releases,
    releaseNote: releaseSection,
    handTests: validation.handTests,
    validationSource: { file: 'docs/toolkit-review/final-summary.md', updated: validation.updated },
    approvalsSource: { file: approvalsRel, maintainers: approvalsFile.maintainers.length, entries: approvalsFile.approvals.length },
    rmmPlatforms,
    endpointSecurity,
    warnings,
    archived,
  };

  const problems = validateCatalog(catalog);
  errors.push(...problems);

  for (const w of warnings) console.warn(`warning: ${w.file ? w.file + ': ' : ''}${w.message}`);
  if (errors.length) {
    for (const e of errors) console.error(`error: ${e}`);
    process.exit(1);
  }
  const catalogJson = JSON.stringify(catalog);
  writeFileSync(join(outDir, 'catalog.json'), catalogJson);
  writeDataChunks(catalogJson, catalog);
  const nFiles = listFiles(filesDir).length;
  console.log(`catalog.json: ${tools.length} tools, ${tools.reduce((n, t) => n + t.variants.length, 0)} scripts, ${nFiles} files published, ${warnings.length} warnings`);
}

/**
 * Data chunks. The portal is opened from disk (file://), where browsers refuse fetch() and
 * Subresource Integrity, so data cannot be fetched and verified before use the usual way.
 * Each chunk is therefore a STYLESHEET that only sets one custom property to a Base64 string,
 * e.g. data/catalog.css: :root{--ah-catalog:"<base64>"}. Stylesheets cannot run code: the
 * app reads the property, removes the stylesheet, decodes, and checks the SHA-256 (catalog:
 * against the release record in index.html; files: against the catalog) before any use.
 * No data chunk is ever executed (decision register ADR-49).
 */
function writeDataChunks(catalogJson: string, catalog: Catalog) {
  const dataDir = join(outDir, 'data');
  rmSync(dataDir, { recursive: true, force: true });
  mkdirSync(join(dataDir, 'f'), { recursive: true });
  const chunk = (prop: string, bytes: Buffer) => `:root{--ah-${prop}:"${bytes.toString('base64')}"}\n`;
  writeFileSync(join(dataDir, 'catalog.css'), chunk('catalog', Buffer.from(catalogJson, 'utf8')));
  for (const [path, f] of Object.entries(catalog.files)) {
    const buf = readFileSync(join(outDir, path));
    if (sha256(buf) !== f.sha256) throw new Error(`${path}: changed while the data chunks were written`);
    writeFileSync(join(dataDir, 'f', `${f.sha256}.css`), chunk(`f-${f.sha256}`, buf));
  }
  const record = { ...catalog.release, catalog: { file: 'data/catalog.css', sha256: createHash('sha256').update(catalogJson, 'utf8').digest('hex') } };
  writeFileSync(join(dataDir, 'release.json'), JSON.stringify(record));
}

/** Structural checks; returns error messages. Also used by the tests. */
export function validateCatalog(c: Catalog): string[] {
  const out: string[] = [];
  const ids = new Set<string>();
  for (const t of c.tools) {
    if (ids.has(t.id)) out.push(`duplicate tool ID ${t.id}`);
    ids.add(t.id);
    if (!t.variants.length) out.push(`${t.id}: no scripts`);
    if (!t.platforms.length) out.push(`${t.id}: no platforms`);
    for (const v of t.variants) {
      if (!/^[0-9a-f]{64}$/.test(v.sha256)) out.push(`${v.path}: no SHA-256`);
      if (/^(_archive|tests|docs|tools|portal)\//.test(v.path)) out.push(`${v.path}: excluded folder`);
      for (const [p, d] of Object.entries(v.dryRun ?? {})) if (d && !v.platforms.includes(p as Platform)) out.push(`${v.path}: dry-run record for ${p}, which it does not run on`);
      for (const p of v.platforms) {
        if (!v.delivery?.[p]?.length) out.push(`${v.path}: no delivery methods for ${p}`);
        if (!v.packages?.[p]) out.push(`${v.path}: no package for ${p}`);
      }
      const names = new Set<string>();
      for (const p of v.parameters) {
        if (names.has(p.name)) out.push(`${v.path}: duplicate parameter ${p.name}`);
        names.add(p.name);
        if (p.range && p.range.min > p.range.max) out.push(`${v.path}: ${p.flag} range min > max`);
      }
    }
  }
  for (const t of c.tools) {
    if (!t.approval) { out.push(`${t.id}: no approval record`); continue; }
    for (const g of t.approval.grants) {
      const v = t.variants.find((x) => x.platforms.includes(g.platform));
      if (!v || v.sha256 !== g.sha256 || v.version !== g.version) out.push(`${t.id}: an approval is applied to a script it does not name`);
      if (g.state === 'production' && !g.organizationalApproval) out.push(`${t.id}: production approval without organizational approval`);
    }
  }
  for (const id of c.quickAccess) if (!ids.has(id)) out.push(`quickAccess: unknown ${id}`);
  for (const s of c.symptoms) for (const st of s.steps) if (!ids.has(st.tool)) out.push(`symptom ${s.id}: unknown ${st.tool}`);
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
