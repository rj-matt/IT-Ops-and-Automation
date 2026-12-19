import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Command } from 'cmdk';
import { ArrowRight, BookOpen, ChartNoAxesColumn, Search, Terminal } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { SearchHits } from '../../app/CommandPalette';
import { createGlobalSearch } from '../../lib/search';
import { BRAND } from '../../brand';
import { domainIcon, Mark } from '../../components/art';
import { Kbd } from '../../components/ui/kbd';

const descriptions: Record<string, string> = {
  'endpoint-systems': 'Workstations, operating systems, and applications.',
  'core-infrastructure': 'Servers, networking, Active Directory, and backups.',
  'cloud-services': 'Microsoft 365, Exchange, Entra, and cloud administration.',
  'security-operations': 'Endpoint security, access, investigations, and hardening.',
};

const shortcuts = [
  { to: '/workflows', icon: BookOpen, label: 'Troubleshooting Guides' },
  { to: '/builder', icon: Terminal, label: 'Build a Command' },
  { to: '/analyzer', icon: ChartNoAxesColumn, label: 'Analyze Results' },
];

function LauncherSearch() {
  const catalog = useLoadedCatalog();
  const search = useMemo(() => createGlobalSearch(catalog), [catalog]);
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [focused, setFocused] = useState(false);
  const open = focused && !!query.trim();
  const hits = useMemo(() => search(query, 10), [search, query]);

  return (
    <Command label="Search Service Engine" shouldFilter={false} loop
      onFocus={() => setFocused(true)}
      onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setFocused(false); }}
      onKeyDown={e => { if (e.key === 'Escape') setQuery(''); }}
      className="relative mx-auto mt-7 max-w-[760px]">
      <div className="flex h-14 items-center gap-3 rounded-lg border border-[var(--ah-search-border)] bg-elevated px-4 hover:border-fg-3 focus-within:border-blue focus-within:ring-2 focus-within:ring-blue/40">
        <Search className="size-5 shrink-0 text-fg-2" />
        <Command.Input data-launcher-search="" ref={input => { input?.setAttribute('aria-expanded', String(open)); }} value={query} onValueChange={setQuery} placeholder="Search for a tool, issue, or task..."
          className="h-full min-w-0 flex-1 bg-transparent text-[15px] placeholder:text-fg-3 focus-visible:outline-none max-sm:text-sm" />
        <span aria-hidden className="hidden gap-1 sm:flex"><Kbd>{/Mac/.test(navigator.platform) ? '⌘' : 'Ctrl'}</Kbd><Kbd>K</Kbd></span>
      </div>
      <Command.List hidden={!open} className="absolute inset-x-0 top-full z-10 mt-2 max-h-[45vh] overflow-y-auto rounded-md border border-line-strong bg-elevated p-2 shadow-lg">
        {open && <>
          <SearchHits hits={hits} go={to => navigate(to)} />
          <Command.Item value="all-tools" onSelect={() => navigate('/tools?q=' + encodeURIComponent(query.trim()))}
            className="cursor-pointer rounded-sm px-3 py-2 text-blue-text data-[selected=true]:bg-blue-soft">
            {hits.length ? 'See all matching tools' : 'No direct matches. Search the tool catalog'}
          </Command.Item>
        </>}
      </Command.List>
    </Command>
  );
}

export function Overview() {
  const { domains } = useLoadedCatalog();
  return (
    <div className="launcher @container mx-auto max-w-[1320px] px-10 pb-5 max-md:px-5">
      <header className="relative pt-[clamp(28px,7vh,76px)]">
        <div className="flex flex-col items-center gap-2">
          <Mark className="w-[60px] max-sm:w-12" />
          <h1 className="text-[clamp(26px,5.5cqw,46px)] font-semibold leading-tight tracking-tight">{BRAND.product}</h1>
        </div>
        <p className="mt-1 text-center text-lg text-fg-2">Technical service, streamlined.</p>
        <LauncherSearch />
      </header>
      <section aria-labelledby="domains" className="mt-10">
        <h2 id="domains" className="mb-3 text-lg font-semibold">Operational Domains</h2>
        <div className="grid gap-4 @[480px]:grid-cols-2 @[944px]:grid-cols-4">
          {domains.map(d => {
            const Icon = domainIcon(d.id);
            return (
              <Link key={d.id} to={'/domains/' + d.id}
                className="group flex flex-col rounded-lg border border-line-strong bg-surface px-5 py-4 transition-colors hover:border-blue/70 hover:bg-elevated">
                <span className="domain-icon mb-2 grid size-11 place-items-center rounded-md" data-domain={d.id}>
                  <Icon className="size-6" strokeWidth={1.6} />
                </span>
                <h3 className="text-base font-semibold">{d.label}</h3>
                <p className="mt-1 text-sm leading-5 text-fg-2">{descriptions[d.id] ?? d.description}</p>
                <span className="mt-auto self-center pt-4 text-fg-2 group-hover:text-blue-light">
                  <ArrowRight className="size-5" strokeWidth={1.6} />
                </span>
              </Link>
            );
          })}
        </div>
      </section>
      <section aria-labelledby="quick" className="mt-9">
        <h2 id="quick" className="mb-3 text-lg font-semibold">Quick Links</h2>
        <div className="flex flex-wrap gap-5">
          {shortcuts.map(({ to, icon: Icon, label }) => (
            <Link key={to} to={to} className="flex min-h-11 items-center gap-3 rounded-lg border border-line-strong bg-surface px-5 text-sm font-medium text-fg hover:border-fg-3 hover:bg-elevated hover:text-fg @max-[480px]:w-full">
              <Icon className="size-5 text-fg-2" strokeWidth={1.6} />{label}
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}
