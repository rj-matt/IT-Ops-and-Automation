import { useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ArrowRight, ChevronDown, ChevronRight, FileJson, FlaskConical, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { Page, PageHeader, Section, EmptyState } from '../../components/PageHeader';
import { StatusBadge } from '../../components/badges';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { CopyButton } from '../../components/CodeBlock';
import { analyzeResult, comparable, compareResults, isPartial, LIMITS, overview, SEVERITY_ORDER, severityKey, STATUSES, ticketText, type ResultFile } from '../../lib/results';
import type { Catalog } from '../../types/catalog';
import { cn } from '../../lib/utils';

// Synthetic samples for demonstrations (tests/fixtures/results; invented data, labelled as such).
const SAMPLES = import.meta.glob('../../../tests/fixtures/results/*.json', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

const VERDICT = {
  PASS: { label: 'Valid', tone: 'pass' as const },
  LEGACY: { label: 'Legacy 1.0', tone: 'warn' as const },
  FAIL: { label: 'Invalid', tone: 'fail' as const },
};
const ORDER: Record<string, number> = { FAIL: 0, ERROR: 1, WARN: 2, SKIPPED: 3, INFO: 4, PASS: 5, UNKNOWN: 6 };

interface Loaded { files: ResultFile[]; samples: boolean; notes: string[] }

export function AnalyzerPage() {
  const c = useLoadedCatalog();
  const [state, setState] = useState<Loaded>({ files: [], samples: false, notes: [] });
  const [show, setShow] = useState<string[]>(['FAIL', 'ERROR', 'WARN', 'SKIPPED', 'UNKNOWN']);
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);
  const [group, setGroup] = useState<'status' | 'severity'>('status');
  const [pair, setPair] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  const readFiles = async (list: FileList | File[]) => {
    const notes: string[] = [];
    const picked = Array.from(list);
    if (picked.length > LIMITS.files) notes.push(`Only the first ${LIMITS.files} files were read.`);
    let total = 0;
    const out: ResultFile[] = [];
    for (const f of picked.slice(0, LIMITS.files)) {
      if (total + f.size > LIMITS.totalBytes) { notes.push(`Stopped at ${f.name}: more than ${LIMITS.totalBytes / 1024 / 1024} MB in total.`); break; }
      total += f.size;
      if (f.size > LIMITS.fileBytes) { out.push(analyzeResult(f.name, '', f.size)); continue; }
      out.push(analyzeResult(f.name, await f.text(), f.size));
    }
    setState((s) => ({ files: s.samples ? out : [...s.files, ...out], samples: false, notes }));
  };
  const loadSamples = () => {
    const files = Object.entries(SAMPLES).sort(([a], [b]) => a.localeCompare(b)).map(([path, text]) => analyzeResult(path.split('/').pop()!, text, new TextEncoder().encode(text).length));
    setState({ files, samples: true, notes: [] });
  };
  // #/analyzer?samples=1 opens with the synthetic samples (demonstrations, the offline check)
  const [params] = useSearchParams();
  useEffect(() => { if (params.get('samples') === '1') loadSamples(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); if (e.dataTransfer.files.length) void readFiles(e.dataTransfer.files); };

  const toolName = (id?: string) => (id ? c.tool(id)?.displayName : undefined);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return state.files.flatMap((f) => f.findings.map((x) => ({ f, x })))
      .filter(({ x }) => show.includes(x.status))
      .filter(({ f, x }) => !needle || [x.check, x.detail, x.target, x.recommendation, f.meta.host, f.meta.checkId, x.category].some((v) => (v ?? '').toLowerCase().includes(needle)))
      .sort((a, b) => ORDER[a.x.status] - ORDER[b.x.status]);
  }, [state.files, show, q]);
  const ov = useMemo(() => overview(state.files), [state.files]);
  const counts = ov.byStatus;
  const pairs = useMemo(() => state.files.flatMap((a, i) => state.files.slice(i + 1).filter((b) => comparable(a, b)).map((b) => [a, b] as const)), [state.files]);
  const groups = useMemo(() => {
    if (group === 'status') return [{ key: '', rows }];
    return [...SEVERITY_ORDER, 'Other'].map((k) => ({ key: k, rows: rows.filter(({ x }) => severityKey(x.severity) === k) })).filter((g) => g.rows.length);
  }, [rows, group]);

  return (
    <>
      <PageHeader eyebrow="Results Analyzer" title="Results Analyzer"
        description="Open the JSON results the toolkit scripts write (-OutputPath / --output) to review findings across devices, check each file against result schema 2.0, and copy a summary for the ticket." />
      <Page>
        <div role="note" className="mb-6 flex gap-3 border-l-2 border-teal bg-teal-soft/40 px-4 py-3 text-[13px]">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-teal" />
          <div className="text-fg-2">
            <span className="font-medium text-fg">Files stay in this browser tab.</span> They are read here, never uploaded or stored, and are cleared when you
            close or reload the page. This page is not allowed to open any connection. Results contain customer details: handle them like the ticket.
          </div>
        </div>

        <div onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
          className={cn('flex flex-wrap items-center gap-3 rounded-md border border-dashed px-5 py-5 transition-colors', drag ? 'border-blue bg-blue-soft' : 'border-line-strong bg-surface')}>
          <FileJson className="size-5 text-fg-3" />
          <span className="text-[13.5px] text-fg-2">Drop result files here, or</span>
          <Button variant="secondary" onClick={() => input.current?.click()}><Upload />Choose files</Button>
          <input ref={input} type="file" accept=".json,application/json" multiple className="sr-only" aria-label="Result files"
            onChange={(e) => { if (e.target.files?.length) void readFiles(e.target.files); e.target.value = ''; }} />
          <Button variant="ghost" onClick={loadSamples}><FlaskConical />Load synthetic samples</Button>
          {state.files.length > 0 && <Button variant="ghost" className="ml-auto" onClick={() => setState({ files: [], samples: false, notes: [] })}><Trash2 />Clear</Button>}
          <span className="basis-full text-[12px] text-fg-3">Up to {LIMITS.files} files, {LIMITS.fileBytes / 1024 / 1024} MB each, {LIMITS.totalBytes / 1024 / 1024} MB in total. Schema 2.0; 1.0 files are read as legacy.</span>
        </div>
        {state.notes.map((n) => <p key={n} role="status" className="mt-2 text-[12.5px] text-warn">{n}</p>)}
        {state.samples && (
          <p role="note" className="mt-3 flex items-center gap-2 text-[13px] text-warn"><FlaskConical className="size-4" />Synthetic samples: invented data for demonstration and testing, not real results.</p>
        )}

        {state.files.length === 0 ? (
          <div className="mt-8"><EmptyState title="No results open">Choose one or more result files, or load the synthetic samples to see how the analyzer works.</EmptyState></div>
        ) : (
          <>
            <Section size="sm" className="mt-6" title="Summary">
              <div className="grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
                <Stat label="Files" value={ov.files}
                  sub={[`${ov.valid} valid`, ov.legacy && `${ov.legacy} legacy`, ov.invalid && `${ov.invalid} invalid`, ov.unreadable && `${ov.unreadable} unreadable`].filter(Boolean).join(' · ')}
                  tone={ov.invalid || ov.unreadable ? 'fail' : undefined} />
                <Stat label="Devices" value={ov.devices} sub={ov.partialFiles ? `${ov.partialFiles} partial result(s)` : 'no partial results'} tone={ov.partialFiles ? 'warn' : undefined} />
                <Stat label="Need attention" value={ov.attention} sub={`FAIL ${counts.FAIL ?? 0} · ERROR ${counts.ERROR ?? 0} · WARN ${counts.WARN ?? 0}`} tone={ov.attention ? 'fail' : undefined} />
                <Stat label="Other findings" value={(counts.PASS ?? 0) + (counts.INFO ?? 0) + (counts.SKIPPED ?? 0) + (counts.UNKNOWN ?? 0)}
                  sub={`PASS ${counts.PASS ?? 0} · INFO ${counts.INFO ?? 0} · SKIPPED ${counts.SKIPPED ?? 0} · unknown ${counts.UNKNOWN ?? 0}`} tone={counts.UNKNOWN ? 'warn' : undefined} />
              </div>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11.5px] text-fg-3">
                <span>By severity:</span>
                {[...SEVERITY_ORDER, 'Other'].filter((k) => ov.bySeverity[k]).map((k) => <span key={k}>{k} {ov.bySeverity[k]}</span>)}
              </div>
              <p className="mt-2 text-[12px] text-fg-3">Counts of what the files report, nothing more. Severity is the script's own rating. A partial result has checks that did not run, or failed schema validation but still had findings that could be read.</p>
            </Section>

            <Section size="sm" className="mt-6" title="Files">
              <div className="divide-y divide-line border-y border-line">
                {state.files.map((f, i) => {
                  const key = `${i}:${f.name}`;
                  const v = f.unreadable ? { label: 'Unreadable', tone: 'fail' as const } : VERDICT[f.verdict];
                  const expanded = open === key;
                  return (
                    <div key={key}>
                      <button type="button" onClick={() => setOpen(expanded ? null : key)} aria-expanded={expanded}
                        className="grid w-full grid-cols-[18px_96px_minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1fr)_auto] items-center gap-3 px-2 py-2.5 text-left text-[13px] hover:bg-hover max-md:grid-cols-[18px_96px_minmax(0,1fr)]">
                        {expanded ? <ChevronDown className="size-4 text-fg-3" /> : <ChevronRight className="size-4 text-fg-3" />}
                        <Badge tone={v.tone}>{v.label}</Badge>
                        <span className="flex min-w-0 items-center gap-2"><span className="truncate font-mono text-[12px] text-fg">{f.name}</span>{isPartial(f) && <Badge tone="warn">Partial</Badge>}</span>
                        <span className="min-w-0 truncate text-fg-2 max-md:hidden">{f.meta.checkId ?? '?'}{toolName(f.meta.checkId) ? ` · ${toolName(f.meta.checkId)}` : ''}</span>
                        <span className="min-w-0 truncate text-fg-2 max-md:hidden">{f.meta.host ?? 'unknown host'} · {f.meta.platform ?? '?'}</span>
                        <span className="whitespace-nowrap font-mono text-[11.5px] text-fg-3 max-md:hidden" title="passed · failed (FAIL, ERROR) · skipped · unknown status">{fileCounts(f)}</span>
                      </button>
                      {expanded && <FileDetail f={f} catalog={c} />}
                    </div>
                  );
                })}
              </div>
            </Section>

            <Section size="sm" className="mt-9" title="Findings" actions={<CopyButton text={ticketText(state.files)} label="Copy for ticket" />}>
              <div className="mb-3 flex flex-wrap items-center gap-1.5">
                {[...STATUSES, 'UNKNOWN'].map((s) => {
                  const on = show.includes(s);
                  return (
                    <button key={s} type="button" aria-pressed={on} onClick={() => setShow((cur) => (on ? cur.filter((x) => x !== s) : [...cur, s]))}
                      className={cn('h-7 rounded-sm border px-2.5 font-mono text-[11.5px]', on ? 'border-blue bg-blue-soft text-fg' : 'border-line-strong text-fg-3 hover:text-fg-2')}>
                      {s === 'UNKNOWN' ? 'unknown' : s} {s === 'UNKNOWN' ? counts.UNKNOWN ?? 0 : counts[s] ?? 0}
                    </button>
                  );
                })}
                <div role="group" aria-label="Group findings" className="ml-3 flex overflow-hidden rounded-sm border border-line-strong">
                  {(['status', 'severity'] as const).map((g) => (
                    <button key={g} type="button" aria-pressed={group === g} onClick={() => setGroup(g)}
                      className={cn('h-7 px-2.5 text-[12px]', group === g ? 'bg-blue-soft text-fg' : 'text-fg-3 hover:text-fg-2')}>By {g}</button>
                  ))}
                </div>
                <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter findings" aria-label="Filter findings" className="ml-auto h-8 w-[240px] max-sm:w-full" />
              </div>
              {rows.length === 0 ? <p className="text-[13px] text-fg-3">No findings match.</p> : (
                <div className="overflow-x-auto">
                  <table className="w-full text-[13px]">
                    <thead><tr className="border-b border-line text-left">
                      {['Status', 'Device', 'Tool', 'Check', 'Detail', 'What to do'].map((h) => <th key={h} className="ah-label px-2 py-2 font-normal">{h}</th>)}
                    </tr></thead>
                    {groups.map((g) => (
                    <tbody key={g.key}>
                      {g.key && <tr><th colSpan={6} className="bg-surface px-2 py-1.5 text-left text-[12px] font-medium text-fg">{g.key} <span className="font-mono font-normal text-fg-3">{g.rows.length}</span></th></tr>}
                      {g.rows.slice(0, 1000).map(({ f, x }, i) => (
                        <tr key={i} className="border-b border-line align-top last:border-0">
                          <td className="px-2 py-2">{x.status === 'UNKNOWN' ? <Badge tone="warn">unknown</Badge> : <StatusBadge status={x.status} />}<div className="mt-1 text-[11px] text-fg-3">{x.severity}</div></td>
                          <td className="px-2 py-2 text-fg-2">{f.meta.host ?? '?'}</td>
                          <td className="px-2 py-2 font-mono text-[12px] text-fg-2">{f.meta.checkId ?? '?'}</td>
                          <td className="max-w-[220px] px-2 py-2 text-fg">{x.check}{x.target && x.target !== f.meta.host ? <div className="text-[12px] text-fg-3">{x.target}</div> : null}</td>
                          <td className="max-w-[420px] px-2 py-2 text-fg-2"><Clamp text={x.detail} />{x.evidence !== null && <TextBlock summary="Evidence" text={x.evidence} />}</td>
                          <td className="max-w-[320px] px-2 py-2 text-fg-2"><Clamp text={x.recommendation} /></td>
                        </tr>
                      ))}
                    </tbody>
                    ))}
                  </table>
                  {rows.length > 1000 && <p className="mt-2 text-[12px] text-fg-3">Showing the first 1,000 of {rows.length} findings; filter to narrow them down.</p>}
                </div>
              )}
            </Section>

            <Section size="sm" className="mt-9" title="Before and after">
              {pairs.length === 0 ? (
                <p className="text-[13px] text-fg-3">Open two schema 2.0 results of the same tool from the same device to compare them.</p>
              ) : (() => {
                const [a, b] = pairs[Math.min(pair, pairs.length - 1)];
                const cmp = compareResults(a, b);
                const changed = cmp.rows.filter((r) => r.kind !== 'same');
                return (
                  <>
                    {pairs.length > 1 && (
                      <select aria-label="Results to compare" value={Math.min(pair, pairs.length - 1)} onChange={(e) => setPair(Number(e.target.value))}
                        className="mb-3 h-8 rounded-sm border border-line-strong bg-bg px-2 text-[13px]">
                        {pairs.map(([x, y], i) => <option key={i} value={i}>{x.meta.checkId} on {x.meta.host}: {x.name} and {y.name}</option>)}
                      </select>
                    )}
                    <p className="text-[13px] text-fg-2">
                      {cmp.before.meta.checkId} on {cmp.before.meta.host}: <span className="font-mono text-[12px]">{cmp.before.name}</span> ({cmp.before.meta.timestamp ?? '?'}) then{' '}
                      <span className="font-mono text-[12px]">{cmp.after.name}</span> ({cmp.after.meta.timestamp ?? '?'}). {changed.length} of {cmp.rows.length} check(s) differ in status.
                    </p>
                    {cmp.caveats.map((t) => <p key={t} role="note" className="mt-1 text-[12.5px] text-warn">{t}</p>)}
                    <div className="mt-3 overflow-x-auto">
                      <table className="w-full text-[13px]">
                        <thead><tr className="border-b border-line text-left">{['Check', 'Before', 'After', 'Detail before', 'Detail after'].map((h) => <th key={h} className="ah-label px-2 py-2 font-normal">{h}</th>)}</tr></thead>
                        <tbody>
                          {cmp.rows.map((r) => (
                            <tr key={r.id} className={cn('border-b border-line align-top last:border-0', r.kind === 'same' && 'text-fg-3')}>
                              <td className="px-2 py-2">{r.check}<div className="font-mono text-[11px] text-fg-3">{r.id}{r.kind === 'new' ? ' · only after' : r.kind === 'gone' ? ' · only before' : ''}</div></td>
                              <td className="px-2 py-2">{r.before ? <StatusBadge status={r.before} /> : '–'}</td>
                              <td className="px-2 py-2">{r.after ? <StatusBadge status={r.after} /> : '–'}</td>
                              <td className="max-w-[320px] px-2 py-2"><Clamp text={r.detailBefore} /></td>
                              <td className="max-w-[320px] px-2 py-2"><Clamp text={r.detailAfter} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="mt-2 text-[12px] text-fg-3">Shows status changes of checks with the same Id. It does not say why a status changed.</p>
                  </>
                );
              })()}
            </Section>
          </>
        )}
      </Page>
    </>
  );
}

function Stat({ label, value, sub, tone }: { label: string; value: number; sub: string; tone?: 'fail' | 'warn' }) {
  return (
    <div className="bg-bg px-4 py-3">
      <div className="ah-label text-fg-3">{label}</div>
      <div className={cn('mt-0.5 font-mono text-[22px] leading-tight', tone === 'fail' ? 'text-fail' : tone === 'warn' ? 'text-warn' : 'text-fg')}>{value}</div>
      <div className="mt-0.5 text-[11.5px] text-fg-3">{sub}</div>
    </div>
  );
}

function fileCounts(f: ResultFile): string {
  const n = (s: string) => f.findings.filter((x) => x.status === s).length;
  return `${n('PASS')} passed · ${n('FAIL') + n('ERROR')} failed · ${n('SKIPPED')} skipped · ${n('UNKNOWN')} unknown`;
}

function TextBlock({ summary, text, truncated }: { summary: string; text: string; truncated?: boolean }) {
  return (
    <details className="mt-1">
      <summary className="cursor-pointer text-[12px] text-fg-3 hover:text-fg-2">{summary}</summary>
      <div className="mt-1 flex items-start gap-2">
        <pre className="max-h-[320px] min-w-0 flex-1 overflow-auto whitespace-pre-wrap break-words rounded-sm border border-line bg-bg p-2 font-mono text-[11.5px] text-fg-2">{text}</pre>
        <CopyButton text={text} label="Copy" />
      </div>
      {truncated && <p className="text-[11.5px] text-warn">Cut off at {LIMITS.rawChars.toLocaleString()} characters: open the file itself for the rest.</p>}
    </details>
  );
}

function Clamp({ text }: { text: string }) {
  const [all, setAll] = useState(false);
  if (text.length <= 400 || all) return <span className="whitespace-pre-wrap break-words">{text}</span>;
  return <span className="whitespace-pre-wrap break-words">{text.slice(0, 400)}… <button type="button" className="text-blue-text hover:underline" onClick={() => setAll(true)}>more</button></span>;
}

function FileDetail({ f, catalog }: { f: ResultFile; catalog: Catalog }) {
  const m = f.meta;
  const tool = m.checkId ? catalog.tools.find((t) => t.id === m.checkId) : undefined;
  const drafts = m.checkId ? catalog.symptoms.filter((s) => s.steps.some((st) => st.tool === m.checkId)) : [];
  const unknown = [...new Set(f.findings.flatMap((x) => x.unknownFields))];
  return (
    <div className="space-y-4 bg-surface px-9 py-4 text-[12.5px]">
      {f.errors.length > 0 && (
        <div>
          <div className="ah-label mb-1 text-fail">{f.unreadable ? 'Could not be read' : 'Does not match result schema 2.0'}</div>
          <ul className="list-disc space-y-0.5 pl-5 text-fg-2">{f.errors.slice(0, 50).map((e, i) => <li key={i}>{e}</li>)}</ul>
          {f.errors.length > 50 && <p className="text-fg-3">…and {f.errors.length - 50} more.</p>}
          {!f.unreadable && <p className="mt-1 text-fg-3">What could be read is still shown below and in the findings.</p>}
        </div>
      )}
      {(f.warnings.length > 0 || unknown.length > 0) && (
        <div>
          <div className="ah-label mb-1 text-warn">Notes</div>
          <ul className="list-disc space-y-0.5 pl-5 text-fg-2">
            {f.warnings.map((w, i) => <li key={i}>{w}</li>)}
            {unknown.length > 0 && <li>Findings contain fields schema 2.0 does not define: {unknown.join(', ')} (not shown).</li>}
          </ul>
        </div>
      )}
      {!f.unreadable && (
        <dl className="grid grid-cols-[120px_minmax(0,1fr)] gap-x-4 gap-y-1">
          {([['Script', `${m.scriptName ?? '?'} ${m.version ?? ''}`], ['Schema', m.schemaVersion], ['Device', m.host], ['User', `${m.user ?? '?'}${m.isAdmin === undefined ? '' : m.isAdmin ? ' (admin)' : ' (not admin)'}`],
            ['System', `${m.platform ?? '?'} · ${m.osVersion ?? '?'} · ${m.shell ?? '?'}`], ['Ran', `${m.timestamp ?? '?'} to ${m.endTime ?? '?'}`],
            ['Options', m.parameters.length ? m.parameters.map(([k, v]) => `${k}=${v}`).join('  ') : 'none']] as [string, string | undefined][]).map(([k, v]) => (
            <div key={k} className="contents"><dt className="text-fg-3">{k}</dt><dd className="min-w-0 break-words text-fg-2">{v ?? '?'}</dd></div>
          ))}
        </dl>
      )}
      {f.notRun > 0 && <p className="text-warn">{f.notRun} check(s) did not run (SKIPPED or ERROR): this result is incomplete for those checks.</p>}
      {(tool || drafts.length > 0) && (
        <div>
          <div className="ah-label mb-1 text-fg-3">Related</div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            {tool && <Link to={`/tools/${tool.id}`} className="inline-flex items-center gap-1 text-blue-text hover:underline">{tool.id} · {tool.displayName}<ArrowRight className="size-3" /></Link>}
            {tool && <Link to={`/builder/${tool.id}`} className="inline-flex items-center gap-1 text-blue-text hover:underline">Run it again (Command Builder)<ArrowRight className="size-3" /></Link>}
          </div>
          {drafts.length > 0 && (
            <p className="mt-1 text-fg-3">
              <Badge tone="warn">Draft</Badge> Unreviewed workflows that use this tool: {drafts.map((d) => d.title).join('; ')}.
            </p>
          )}
        </div>
      )}
      {f.raw && <TextBlock summary="Raw file (text)" text={f.raw} truncated={f.rawTruncated} />}
      {f.tables.map((t) => (
        <details key={t.name}>
          <summary className="cursor-pointer text-fg-2">Data: {t.name} <span className="font-mono text-fg-3">({t.total} rows{t.total > t.rows.length ? `, first ${t.rows.length} shown` : ''})</span></summary>
          {t.rows.length > 0 && (
            <div className="mt-2 max-h-[320px] overflow-auto rounded-sm border border-line">
              <table className="w-full font-mono text-[11.5px]">
                <thead><tr>{t.columns.map((col) => <th key={col} className="sticky top-0 bg-surface px-2 py-1 text-left font-normal text-fg-3">{col}</th>)}</tr></thead>
                <tbody>{t.rows.map((r, i) => <tr key={i} className="border-t border-line">{r.map((v, j) => <td key={j} className="max-w-[320px] truncate px-2 py-1 text-fg-2" title={v}>{v}</td>)}</tr>)}</tbody>
              </table>
            </div>
          )}
        </details>
      ))}
    </div>
  );
}
