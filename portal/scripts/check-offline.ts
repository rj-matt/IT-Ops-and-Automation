// Opens the built portal from disk (file://) in headless Chrome and checks that it works the way
// technicians use it from the SharePoint-synchronized folder: no web server, no network.
//   npx tsx scripts/check-offline.ts [dist folder]
// Checks: the page and catalog load; navigation, search, a tool page, the source view (file bytes
// through a verified chunk) and the Command Builder render; the release id is shown; the page
// forbids connections (CSP); a corrupted and a missing chunk are each refused with a message
// instead of being used. Skips (exit 0 with a note) when Chrome is not installed.
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const dist = resolve(process.argv[2] ?? 'dist');
const chrome = ['google-chrome', 'chromium', 'chromium-browser', 'microsoft-edge'].find((c) => spawnSync(c, ['--version']).status === 0);
if (!chrome) { console.log('check-offline: no Chrome/Edge found; skipped (run it on a machine with one).'); process.exit(0); }
if (!existsSync(join(dist, 'index.html'))) { console.error(`check-offline: ${dist}/index.html not found (build first).`); process.exit(1); }

function text(dir: string, hash: string): string {
  const r = spawnSync(chrome!, ['--headless=new', '--no-sandbox', '--disable-gpu', '--virtual-time-budget=10000', '--dump-dom', `file://${dir}/index.html${hash}`], { encoding: 'utf8', timeout: 90000 });
  const body = r.stdout.slice(r.stdout.indexOf('<body'));
  return body.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/g, ' ').replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/\s+/g, ' ');
}

let failed = 0;
const check = (name: string, ok: boolean, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: ${detail.slice(0, 300)}`}`);
  if (!ok) failed++;
};

const html = readFileSync(join(dist, 'index.html'), 'utf8');
const record = JSON.parse(html.match(/<script id="ah-release" type="application\/json">([\s\S]*?)<\/script>/)?.[1] ?? '{}');
check('index.html carries the release record', !!record.id && /^[0-9a-f]{64}$/.test(record.catalog?.sha256 ?? ''));
check('CSP forbids connections, workers and frames', /connect-src 'none'/.test(html) && /worker-src 'none'/.test(html) && /default-src 'self'/.test(html));
check('no module scripts (refused from file://)', !/type="module"/.test(html));
const scripts = [...html.matchAll(/<script\b[^>]*\bsrc="([^"]+)"/g)].map((m) => m[1]);
const dataScripts = readdirSync(join(dist, 'data'), { recursive: true }).map(String).filter((f) => f.endsWith('.js'));
check('data never executes: chunks are stylesheets; the only script is the app bundle', dataScripts.length === 0 && scripts.length === 1 && /^\.\/assets\/index-[^/]+\.js$/.test(scripts[0]), `scripts ${scripts.join(', ')}; data scripts ${dataScripts.join(', ')}`);

const home = text(dist, '');
check('home page renders from file://', /Operational domains/.test(home), home);
check('release id is shown', home.includes(`Release ${record.id}`), home);
check('unsigned builds say so', record.signed ? true : /Unsigned build/.test(home), home);
const tool = text(dist, '#/tools/B1');
check('tool page renders', /Client health snapshot/.test(tool) && /Not approved for production/.test(tool), tool);
const search = text(dist, '#/tools?q=disk');
check('client-side search works', /Disk space report/.test(search) && !/Router security check/.test(search), search.slice(-600));
const source = text(dist, '#/tools/B5/source');
check('script bytes load through a verified chunk', /Get-DiskSpaceReport|SYNOPSIS/.test(source) && !/could not be loaded/.test(source), source);
const builder = text(dist, '#/builder/B5?platform=Windows');
const squeezed = builder.replace(/\s+/g, '');
check('Command Builder generates a command', squeezed.includes('powershell.exe-NoProfile-ExecutionPolicyBypass-File') && squeezed.includes('Get-DiskSpaceReport.ps1'), builder.slice(-800));

const analyzer = text(dist, '#/analyzer?samples=1');
check('Results Analyzer reads the synthetic samples offline', /Synthetic samples/.test(analyzer) && /Pending restart/.test(analyzer) && /Legacy 1\.0/.test(analyzer), analyzer.slice(0, 600));
check('Results Analyzer summary and before/after comparison render offline', /Need attention/.test(analyzer) && /Partial/.test(analyzer) && /1 of 4 check\(s\) differ in status/.test(analyzer), analyzer.slice(0, 600));
check('hostile sample text is shown as text', /<script>alert\('x'\)<\/script>/.test(analyzer), analyzer.slice(0, 400));

const runbook = text(dist, '#/runbooks/rmm');
check('a runbook renders from file://', /Running from an RMM/.test(runbook) && /as written/.test(runbook), runbook.slice(0, 400));
const workflows = text(dist, '#/workflows');
check('workflows: drafts are labelled, or left out and counted', /Drafts, not operational guidance/.test(workflows) || /are not included in this build/.test(workflows), workflows.slice(0, 400));
const compat = text(dist, '#/compatibility');
check('compatibility matrix renders with its limits stated', /Compatibility matrix/.test(compat) && /What this does not show/.test(compat), compat.slice(0, 400));
const changelog = text(dist, '#/changelog');
check('changelog renders version history', /Script versions/.test(changelog) && /Not in a release yet/.test(changelog), changelog.slice(0, 400));

// a partly synchronized / altered release: work on copies
const work = mkdtempSync(join(tmpdir(), 'ah-offline-'));
try {
  const bad = join(work, 'corrupt');
  cpSync(dist, bad, { recursive: true });
  // change one byte of the Base64 catalog (still well-formed, different content)
  const cat = join(bad, 'data', 'catalog.css');
  writeFileSync(cat, readFileSync(cat, 'utf8').replace(/:"([A-Za-z0-9+/]{4})/, (_m, x: string) => `:"${x === 'AAAA' ? 'BBBB' : 'AAAA'}`));
  const t1 = text(bad, '');
  check('an altered catalog is refused', /incomplete, still synchronizing, or was changed/.test(t1) && !/Operational domains/.test(t1), t1);

  const missing = join(work, 'missing');
  cpSync(dist, missing, { recursive: true });
  rmSync(join(missing, 'data', 'catalog.css'));
  const t2 = text(missing, '');
  check('a missing catalog chunk is reported, not guessed', /is missing \(the release may still be synchronizing\)/.test(t2), t2);

  const partial = join(work, 'partial');
  cpSync(dist, partial, { recursive: true });
  // alter every B5 script chunk (the page shows the variant for the detected platform)
  const b5 = JSON.parse(readFileSync(join(dist, 'catalog.json'), 'utf8')).tools.find((t: { id: string }) => t.id === 'B5');
  for (const v of b5.variants as { sha256: string }[]) {
    const chunk = join(partial, 'data', 'f', `${v.sha256}.css`);
    // change the first 8 characters of the Base64 payload
    writeFileSync(chunk, readFileSync(chunk, 'utf8').replace(/:"([A-Za-z0-9+/]{8})/, (_m, x: string) => `:"${x === 'AAAAAAAA' ? 'BBBBBBBB' : 'AAAAAAAA'}`));
  }
  const t3 = text(partial, '#/tools/B5/source');
  check('an altered script chunk is refused', /does not match the catalog/.test(t3) && !/SYNOPSIS|Usage:/.test(t3), t3.slice(-600));
} finally {
  rmSync(work, { recursive: true, force: true });
}

const chunks = readdirSync(join(dist, 'data', 'f')).length;
console.log(`\n${failed ? failed + ' failed' : 'all passed'} (${chrome}, ${chunks} file chunks, release ${record.id})`);
process.exit(failed ? 1 : 0);
