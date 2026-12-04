import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, ArrowUpRight, Search, SquareTerminal } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { Wordmark } from '../../app/Layout';
import { Section } from '../../components/PageHeader';
import { IdChip } from '../../components/badges';
import { Kbd } from '../../components/ui/kbd';
import { DOMAIN_IMAGES, HERO_IMAGE } from '../../components/art';
import { formatDate } from '../../lib/utils';

export function Overview() {
  const c = useLoadedCatalog();
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const platforms = (['Windows', 'macOS', 'Linux'] as const).map((p) => `${p} ${c.tools.filter((t) => t.platforms.includes(p)).length}`);

  const recent = useMemo(
    () => [...c.tools].filter((t) => t.lastModified).sort((a, b) => (b.lastModified! > a.lastModified! ? 1 : -1)).slice(0, 7),
    [c.tools],
  );
  const quick = c.quickAccess.map((id) => c.tool(id)).filter((t): t is NonNullable<typeof t> => !!t);

  return (
    <div className="mx-auto max-w-[1320px] px-10 pb-16 max-md:px-5">
      {/* 1. Masthead */}
      <header className="relative overflow-hidden pb-8 pt-14 max-md:pt-8">
        <img src={HERO_IMAGE} alt="" decoding="async" draggable={false}
          className="pointer-events-none absolute -right-10 top-0 h-full w-[68%] object-cover object-right [mask-composite:intersect] [mask-image:linear-gradient(to_right,transparent_30%,black_60%),linear-gradient(to_bottom,black_65%,transparent)] dark:[mask-image:linear-gradient(to_right,transparent,black_45%),linear-gradient(to_bottom,black_65%,transparent)] max-md:hidden" />
        <div className="relative">
          <Wordmark size="lg" />
          <p className="mt-5 font-mono text-[12px] tracking-wide text-fg-3">
            IT operations toolkit · {c.tools.length} tools · {platforms.join(' · ')}
          </p>
        </div>
      </header>

      {/* 2. Search */}
      <form role="search" onSubmit={(e) => { e.preventDefault(); navigate(`/tools${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ''}`); }}>
        <label className="relative block">
          <span className="sr-only">Search tools, tasks, or issues</span>
          <Search strokeWidth={1.75} className="pointer-events-none absolute left-4 top-1/2 size-[18px] -translate-y-1/2 text-fg-3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search tools, tasks, or issues..."
            className="h-12 w-full rounded-md border border-line-strong bg-surface pl-11 pr-24 text-[15px] text-fg placeholder:text-fg-3 transition-colors duration-[var(--ah-fast)] hover:border-fg-3/50 focus-visible:border-blue focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue/25" />
          <span className="pointer-events-none absolute right-4 top-1/2 flex -translate-y-1/2 items-center gap-1 text-[11px] text-fg-3">
            <Kbd>↵</Kbd><span className="mx-1">or</span><Kbd>⌘</Kbd><Kbd>K</Kbd>
          </span>
        </label>
      </form>

      {/* 3. Domains */}
      <section aria-labelledby="domains" className="mt-12">
        <h2 id="domains" className="ah-eyebrow mb-4">Operational domains</h2>
        <div className="grid gap-4 md:grid-cols-2">
          {c.domains.map((d, i) => {
            const image = DOMAIN_IMAGES[d.id];
            return (
              <Link key={d.id} to={`/domains/${d.id}`}
                className="group relative isolate flex min-h-[176px] overflow-hidden rounded-md border border-line-strong bg-surface transition-colors duration-[var(--ah-fast)] hover:border-blue/60 hover:bg-elevated">
                {image && (
                  <img src={image} alt="" loading="lazy" decoding="async" draggable={false}
                    className="absolute inset-0 -z-10 h-full w-full object-cover object-right opacity-90 transition-opacity duration-[var(--ah-medium)] [mask-image:linear-gradient(to_right,transparent_58%,black_74%)] dark:[mask-image:linear-gradient(to_right,transparent_25%,black_60%)] group-hover:opacity-100" />
                )}
                <div className="flex w-[60%] flex-col p-5 max-sm:w-[68%]">
                  <div className="font-mono text-[11px] tracking-[0.12em] text-fg-3">{String(i + 1).padStart(2, '0')} / {d.id.toUpperCase()}</div>
                  <h3 className="mt-2 font-display text-[20px] font-semibold text-fg">{d.label}</h3>
                  <p className="mt-1.5 line-clamp-2 text-[13px] leading-relaxed text-fg-2">{d.description}</p>
                  <div className="mt-auto flex items-center gap-2 pt-4 text-[13px] text-fg-2">
                    <span className="font-mono text-[12px] text-fg-3">{d.count} tools</span>
                    <ArrowRight strokeWidth={1.75} className="size-4 text-blue-text transition-transform duration-[var(--ah-fast)] group-hover:translate-x-0.5" />
                  </div>
                </div>
              </Link>
            );
          })}
        </div>
      </section>

      {/* 4. Recent changes + quick actions */}
      <div className="mt-12 grid gap-10 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <Section title="Recently updated" actions={<span className="font-mono text-[11px] text-fg-3">from git history</span>}>
          <ul className="divide-y divide-line">
            {recent.map((t) => {
              const v = t.variants.find((x) => x.lastModified === t.lastModified) ?? t.variants[0];
              return (
                <li key={t.id}>
                  <Link to={`/tools/${t.id}`} className="group -mx-3 grid grid-cols-[48px_minmax(0,1fr)_auto] items-baseline gap-x-3 rounded-sm px-3 py-2.5 transition-colors duration-[var(--ah-fast)] hover:bg-hover">
                    <IdChip id={t.id} />
                    <div className="min-w-0">
                      <div className="truncate text-[14px] text-fg">{t.displayName}</div>
                      <div className="mt-0.5 truncate text-[12.5px] text-fg-3 group-hover:text-fg-2" title={v.lastCommit}>{v.lastCommit}</div>
                    </div>
                    <span className="font-mono text-[11.5px] text-fg-3">{formatDate(t.lastModified)}</span>
                  </Link>
                </li>
              );
            })}
            {recent.length === 0 && <li className="py-3 text-[13px] text-fg-3">No git history in this build.</li>}
          </ul>
        </Section>

        <Section title="Quick actions" actions={<Link to="/tools" className="text-blue-text hover:underline">Tool Library</Link>}>
          <ul className="divide-y divide-line">
            {quick.map((t) => (
              <li key={t.id} className="group -mx-3 flex items-center gap-3 rounded-sm px-3 py-2 transition-colors duration-[var(--ah-fast)] hover:bg-hover">
                <IdChip id={t.id} />
                <Link to={`/tools/${t.id}`} className="min-w-0 flex-1 truncate text-[14px] text-fg-2 hover:text-fg">{t.displayName}</Link>
                <Link to={`/builder/${t.id}`} className="inline-flex items-center gap-1.5 rounded-sm px-2 py-1 text-[12.5px] text-blue-text transition-colors hover:bg-blue-soft" aria-label={`Build a command for ${t.displayName}`}>
                  <SquareTerminal strokeWidth={1.75} className="size-3.5" />Build command
                </Link>
              </li>
            ))}
          </ul>
          <a href={c.repository.url} target="_blank" rel="noopener noreferrer" className="mt-4 inline-flex items-center gap-1 text-[13px] text-fg-3 hover:text-fg-2">
            Repository on GitHub <ArrowUpRight strokeWidth={1.75} className="size-3.5" />
          </a>
        </Section>
      </div>
    </div>
  );
}
