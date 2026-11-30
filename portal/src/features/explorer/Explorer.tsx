import { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { Search, SlidersHorizontal, X } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { EmptyState, Page, PageHeader } from '../../components/PageHeader';
import { ToolRow } from '../../components/ToolCard';
import { Input } from '../../components/ui/input';
import { Button } from '../../components/ui/button';
import { VALIDATION } from '../../components/badges';
import { createToolSearch } from '../../lib/search';
import { STATE_LABEL } from '../../lib/approval';
import { EMPTY_FILTERS, activeFilterCount, filtersFromParams, filtersToParams, matchesFilters, type ToolFilters } from '../../lib/filters';
import type { Elevation, Platform, RiskLevel, Tool, ValidationLevel } from '../../types/catalog';
import { cn, plural } from '../../lib/utils';
import { NotFound } from '../NotFound';

type ListKey = 'domain' | 'fn' | 'platform' | 'language' | 'risk' | 'elevation' | 'validation' | 'approval';
type BoolKey = 'rmm' | 'whatIf' | 'network';

function Facet({ title, options, selected, onToggle }: {
  title: string; options: { value: string; label: string; count: number }[]; selected: string[]; onToggle: (v: string) => void;
}) {
  return (
    <fieldset className="py-4 first:pt-0">
      <legend className="ah-label mb-2">{title}</legend>
      <div className="space-y-px">
        {options.map((o) => {
          const on = selected.includes(o.value);
          return (
            <label key={o.value}
              className={cn('flex h-7 cursor-pointer items-center gap-2.5 rounded-sm px-1.5 text-[13px] transition-colors duration-[var(--ah-fast)] hover:bg-hover',
                on ? 'text-fg' : 'text-fg-2', o.count === 0 && !on && 'text-fg-disabled')}>
              <input type="checkbox" checked={on} onChange={() => onToggle(o.value)}
                className="size-3.5 shrink-0 appearance-none rounded-[3px] border border-line-strong bg-bg transition-colors checked:border-blue checked:bg-blue checked:bg-[url('data:image/svg+xml,%3Csvg%20xmlns=%22http://www.w3.org/2000/svg%22%20viewBox=%220%200%2016%2016%22%20fill=%22white%22%3E%3Cpath%20d=%22M6.2%2011.2%203%208l1.1-1.1%202.1%202.1L11.9%203.3%2013%204.4z%22/%3E%3C/svg%3E')] bg-center" />
              <span className="flex-1 truncate">{o.label}</span>
              <span className="font-mono text-[11px] text-fg-3">{o.count}</span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

function TriState({ label, value, onChange }: { label: string; value: boolean | null; onChange: (v: boolean | null) => void }) {
  const opts: [boolean | null, string][] = [[null, 'Any'], [true, 'Yes'], [false, 'No']];
  return (
    <div className="flex items-center justify-between gap-2 py-1">
      <span className="text-[13px] text-fg-2">{label}</span>
      <div className="flex rounded-sm border border-line-strong p-px" role="radiogroup" aria-label={label}>
        {opts.map(([v, l]) => (
          <button key={l} type="button" role="radio" aria-checked={value === v} onClick={() => onChange(v)}
            className={cn('h-6 rounded-[4px] px-2 text-[11.5px]', value === v ? 'bg-nav-active text-fg' : 'text-fg-3 hover:text-fg-2')}>{l}</button>
        ))}
      </div>
    </div>
  );
}

export function Explorer() {
  const c = useLoadedCatalog();
  const { domain } = useParams();
  const [params, setParams] = useSearchParams();
  const initial = useMemo(() => filtersFromParams(params), []); // eslint-disable-line react-hooks/exhaustive-deps
  const [q, setQ] = useState(initial.q);
  const [filters, setFilters] = useState<ToolFilters>(initial.filters);
  const [showFilters, setShowFilters] = useState(false);

  const domainIndex = domain ? c.domains.findIndex((d) => d.id === domain) : -1;
  const domainInfo = domainIndex >= 0 ? c.domains[domainIndex] : undefined;
  const effective = useMemo<ToolFilters>(() => (domain ? { ...filters, domain: [domain] } : filters), [filters, domain]);

  useEffect(() => {
    const next = filtersToParams(domain ? { ...filters, domain: [] } : filters, q);
    if (next.toString() !== params.toString()) setParams(next, { replace: true });
  }, [filters, q, domain]); // eslint-disable-line react-hooks/exhaustive-deps

  const search = useMemo(() => createToolSearch(c.tools), [c.tools]);
  const searched = useMemo(() => search(q), [search, q]);
  if (domain && !domainInfo) return <NotFound what={`No operational domain "${domain}".`} />;
  const results = searched.filter((t) => matchesFilters(t, effective));

  const toggle = (k: ListKey, v: string) =>
    setFilters((f) => ({ ...f, [k]: (f[k] as string[]).includes(v) ? (f[k] as string[]).filter((x) => x !== v) : [...(f[k] as string[]), v] }));
  const setBool = (k: BoolKey, v: boolean | null) => setFilters((f) => ({ ...f, [k]: v }));
  const countFor = (k: ListKey, value: string) => searched.filter((t) => matchesFilters(t, { ...effective, [k]: [value] })).length;
  const facet = (k: ListKey, values: { value: string; label: string }[]) => values.map((o) => ({ ...o, count: countFor(k, o.value) }));
  const fns = [...new Map(c.tools.map((t) => [t.function, t.functionLabel])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const n = activeFilterCount(filters) + (q ? 1 : 0);

  // With no search, list by domain (in catalog order) so the library reads like the repository.
  const groups: { id: string; label: string; index: number; tools: Tool[] }[] = q.trim()
    ? [{ id: 'results', label: '', index: -1, tools: results }]
    : c.domains.map((d, i) => ({ id: d.id, label: d.label, index: i, tools: results.filter((t) => t.domain === d.id) })).filter((g) => g.tools.length);

  return (
    <>
      <PageHeader
        eyebrow={domainInfo ? `Operational domain ${String(domainIndex + 1).padStart(2, '0')}` : 'Tool Library'}
        title={domainInfo ? domainInfo.label : 'Tool Library'}
        description={domainInfo ? domainInfo.description : undefined}
        actions={domainInfo ? <Link to="/tools" className="text-[13px] text-blue-text hover:underline">All domains</Link> : undefined}
      />
      <Page>
        <div className="grid gap-10 lg:grid-cols-[208px_minmax(0,1fr)]">
          <aside className={cn('lg:block', showFilters ? 'block' : 'hidden')} aria-label="Filters">
            <div className="divide-y divide-line lg:sticky lg:top-6">
              {!domain && <Facet title="Domain" options={facet('domain', c.domains.map((d) => ({ value: d.id, label: d.label })))} selected={filters.domain} onToggle={(v) => toggle('domain', v)} />}
              <Facet title="Function" options={facet('fn', fns.map(([value, label]) => ({ value, label })))} selected={filters.fn} onToggle={(v) => toggle('fn', v)} />
              <Facet title="Operating system" options={facet('platform', (['Windows', 'macOS', 'Linux'] as Platform[]).map((p) => ({ value: p, label: p })))} selected={filters.platform} onToggle={(v) => toggle('platform', v)} />
              <Facet title="Risk" options={facet('risk', (['Read-Only', 'Safe', 'Elevated'] as RiskLevel[]).map((r) => ({ value: r, label: r === 'Read-Only' ? 'Read-only' : r })))} selected={filters.risk} onToggle={(v) => toggle('risk', v)} />
              <Facet title="Privileges" options={facet('elevation', ([
                ['none', 'No admin needed'], ['recommended', 'Admin optional'], ['required', 'Admin required'], ['cloud-role', 'Microsoft 365 role'], ['user', 'Signed-in user'],
              ] as [Elevation, string][]).map(([value, label]) => ({ value, label })))} selected={filters.elevation} onToggle={(v) => toggle('elevation', v)} />
              <Facet title="Validation" options={facet('validation', (['run', 'ci', 'mocked', 'stubbed', 'not-run'] as ValidationLevel[]).map((l) => ({ value: l, label: VALIDATION[l].label })))} selected={filters.validation} onToggle={(v) => toggle('validation', v)} />
              <Facet title="Approval" options={facet('approval', (['production', 'pilot', 'none', 'revoked'] as const).map((st) => ({ value: st, label: STATE_LABEL[st] })))} selected={filters.approval} onToggle={(v) => toggle('approval', v)} />
              <Facet title="Language" options={facet('language', [{ value: 'powershell', label: 'PowerShell' }, { value: 'bash', label: 'Bash' }])} selected={filters.language} onToggle={(v) => toggle('language', v)} />
              <div className="py-4">
                <div className="ah-label mb-1.5">Execution</div>
                <TriState label="RMM mode" value={filters.rmm} onChange={(v) => setBool('rmm', v)} />
                <TriState label="Plan-only run" value={filters.whatIf} onChange={(v) => setBool('whatIf', v)} />
                <TriState label="Network traffic" value={filters.network} onChange={(v) => setBool('network', v)} />
              </div>
            </div>
          </aside>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[240px] flex-1">
                <Search strokeWidth={1.75} className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-fg-3" />
                <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by name, ID, file, parameter or task" className="h-9 pl-9" aria-label="Search tools" />
              </div>
              <Button variant="outline" className="h-9 lg:hidden" onClick={() => setShowFilters((v) => !v)} aria-expanded={showFilters}><SlidersHorizontal />Filters</Button>
              {n > 0 && <Button variant="ghost" className="h-9" onClick={() => { setFilters(EMPTY_FILTERS); setQ(''); }}><X />Clear {n}</Button>}
            </div>
            <div className="mt-4 flex items-center justify-between border-b border-line-strong pb-2 font-mono text-[11px] text-fg-3" aria-live="polite">
              <span>{plural(results.length, 'tool')}{q.trim() ? ' · by relevance' : ''}</span>
              <span className="max-lg:hidden">function · platforms · risk · approval</span>
            </div>
            {results.length === 0 ? (
              <div className="mt-6"><EmptyState title="No tool matches">Try fewer filters, or other words for the task.</EmptyState></div>
            ) : (
              groups.map((g) => (
                <div key={g.id}>
                  {g.label && !domain && (
                    <div className="flex items-baseline gap-2.5 px-3 pb-1 pt-6">
                      <span className="font-mono text-[11px] text-teal">{String(g.index + 1).padStart(2, '0')}</span>
                      <span className="text-[13px] font-medium text-fg">{g.label}</span>
                      <span className="font-mono text-[11px] text-fg-3">{g.tools.length}</span>
                    </div>
                  )}
                  <div className={cn(g.label && !domain && 'border-t border-line')}>{g.tools.map((t) => <ToolRow key={t.id} tool={t} />)}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </Page>
    </>
  );
}
