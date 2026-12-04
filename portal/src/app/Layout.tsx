import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { BookOpen, FileSearch, FolderGit2, Grid3x3, History, LayoutGrid, Library, Menu, Moon, Search, SquareTerminal, Stethoscope, Sun, X } from 'lucide-react';
import { useLoadedCatalog } from './catalog';
import { useSettings } from './settings';
import { CommandPalette } from './CommandPalette';
import { Kbd } from '../components/ui/kbd';
import { Mark } from '../components/art';
import { BRAND } from '../brand';
import { cn } from '../lib/utils';

type Icon = typeof LayoutGrid;

function Item({ to, icon: Icon, children, count }: { to: string; icon: Icon; children: string; count?: number }) {
  return (
    <NavLink to={to} end={to === '/'}
      className={({ isActive }) => cn(
        'group relative flex h-8 items-center gap-2.5 rounded-sm px-2.5 text-[14px] font-medium transition-colors duration-[var(--ah-fast)]',
        isActive ? 'bg-nav-active text-fg' : 'text-fg-2 hover:bg-hover hover:text-fg',
      )}>
      {({ isActive }) => (
        <>
          <span aria-hidden className={cn('absolute -left-3 top-1.5 bottom-1.5 w-[2px] rounded-full bg-teal transition-opacity', isActive ? 'opacity-100' : 'opacity-0')} />
          <Icon strokeWidth={1.75} className={cn('size-4 shrink-0', isActive ? 'text-blue-light' : 'text-fg-3 group-hover:text-fg-2')} />
          <span className="flex-1 truncate">{children}</span>
          {count !== undefined && <span className="font-mono text-[11px] font-normal text-fg-3">{count}</span>}
        </>
      )}
    </NavLink>
  );
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="mt-6 first:mt-0">
      <div className="mb-1.5 px-2.5 font-mono text-[10.5px] tracking-[0.14em] text-fg-3">{label}</div>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

export function Wordmark({ size = 'sm' }: { size?: 'sm' | 'lg' }) {
  if (size === 'lg') {
    return (
      <div>
        <div className="font-sans text-[56px] font-black leading-none tracking-[0.015em] text-fg max-md:text-[40px] max-sm:text-[32px]">
          AUTOMATION{' '}
          <span className="bg-[linear-gradient(90deg,var(--ah-teal),var(--ah-blue))] bg-clip-text text-transparent dark:bg-[linear-gradient(90deg,var(--ah-teal-bright),var(--ah-blue-bright))]">HUB</span>
        </div>
        <div aria-hidden className="mt-5 h-[3px] w-[min(560px,62%)] rounded-full bg-[linear-gradient(90deg,var(--ah-teal),var(--ah-blue)_60%,transparent)] dark:bg-[linear-gradient(90deg,var(--ah-teal-bright),var(--ah-blue-bright)_60%,transparent)]" />
      </div>
    );
  }
  return (
    <span className="flex items-center gap-2.5">
      <Mark className="size-6" />
      <span className="font-display text-[14px] font-bold tracking-[0.06em] text-fg">AUTOMATION <span className="text-teal-bright">HUB</span></span>
    </span>
  );
}

function ThemeToggle() {
  const { settings, update } = useSettings();
  const dark = settings.theme === 'dark';
  return (
    <button type="button" onClick={() => update({ theme: dark ? 'light' : 'dark' })} aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
      className="grid size-7 place-items-center rounded-sm text-fg-3 transition-colors hover:bg-hover hover:text-fg">
      {dark ? <Sun strokeWidth={1.75} className="size-4" /> : <Moon strokeWidth={1.75} className="size-4" />}
    </button>
  );
}

function Sidebar({ onOpenPalette }: { onOpenPalette: () => void }) {
  const c = useLoadedCatalog();
  return (
    <nav aria-label="Main" className="flex h-full flex-col">
      <div className="flex h-16 items-center px-5"><Wordmark /></div>
      <div className="px-4">
        <button type="button" onClick={onOpenPalette}
          className="flex h-8 w-full items-center gap-2 rounded-sm border border-line-strong bg-bg px-2.5 text-[13px] text-fg-3 transition-colors hover:border-fg-3/50 hover:text-fg-2">
          <Search strokeWidth={1.75} className="size-3.5" />
          <span className="flex-1 text-left">Search</span>
          <span className="flex gap-0.5"><Kbd>⌘</Kbd><Kbd>K</Kbd></span>
        </button>
      </div>
      <div className="flex-1 overflow-y-auto px-4 py-6">
        <Group label="AUTOMATION HUB">
          <Item to="/" icon={LayoutGrid}>Overview</Item>
          <Item to="/tools" icon={Library} count={c.tools.length}>Tool Library</Item>
          <Item to="/builder" icon={SquareTerminal}>Command Builder</Item>
          <Item to="/analyzer" icon={FileSearch}>Results Analyzer</Item>
        </Group>
        <Group label="REFERENCE">
          <Item to="/runbooks" icon={BookOpen} count={c.runbooks.length}>Runbooks</Item>
          <Item to="/workflows" icon={Stethoscope} count={c.symptoms.length}>Workflows</Item>
          <Item to="/compatibility" icon={Grid3x3}>Compatibility</Item>
          <Item to="/changelog" icon={History}>Changelog</Item>
        </Group>
      </div>
      <div className="border-t border-line px-5 py-3">
        <div className="flex items-center justify-between">
          <div className="font-mono text-[10.5px] leading-relaxed text-fg-3">
            <div data-testid="release-id" title={`Commit ${c.release.commit ?? 'unknown'}`}>Release {c.release.id}</div>
            <div className={c.release.signed ? '' : 'text-warn'} title={c.release.signed ? 'Release manifest signature verified' : 'No signed release manifest: files are checked against this release\'s own record (integrity), but nothing proves who built it.'}>{c.release.signed ? 'Signed release' : 'Unsigned build'}{c.release.dirty ? ' · uncommitted changes' : ''}</div>
            <div>{BRAND.organization}</div>
          </div>
          <div className="flex items-center">
            <a href={c.repository.url} target="_blank" rel="noopener noreferrer" aria-label="GitHub repository (opens in a new tab)"
              className="grid size-7 place-items-center rounded-sm text-fg-3 transition-colors hover:bg-hover hover:text-fg">
              <FolderGit2 strokeWidth={1.75} className="size-4" />
            </a>
            <ThemeToggle />
          </div>
        </div>
      </div>
    </nav>
  );
}

export function Layout() {
  const [palette, setPalette] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const location = useLocation();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette((v) => !v); }
      const t = e.target;
      const typing = t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || (t instanceof HTMLElement && t.isContentEditable);
      if (e.key === '/' && !typing) { e.preventDefault(); setPalette(true); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => { setMobileNav(false); window.scrollTo(0, 0); }, [location.pathname]);

  return (
    <div className="min-h-screen bg-bg">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-sm focus:bg-elevated focus:px-3 focus:py-2">Skip to content</a>
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-[240px] border-r border-line-strong bg-sidebar lg:block">
        <Sidebar onOpenPalette={() => setPalette(true)} />
      </aside>
      <div className="sticky top-0 z-20 flex h-12 items-center justify-between border-b border-line-strong bg-sidebar px-3 lg:hidden">
        <button type="button" aria-label="Open navigation" onClick={() => setMobileNav(true)} className="rounded-sm p-1.5 text-fg-2 hover:bg-hover"><Menu className="size-4" /></button>
        <Wordmark />
        <button type="button" aria-label="Search" onClick={() => setPalette(true)} className="rounded-sm p-1.5 text-fg-2 hover:bg-hover"><Search className="size-4" /></button>
      </div>
      {mobileNav && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileNav(false)} aria-hidden />
          <aside className="absolute inset-y-0 left-0 w-[264px] border-r border-line-strong bg-sidebar">
            <button type="button" aria-label="Close navigation" onClick={() => setMobileNav(false)} className="absolute right-2 top-4 rounded-sm p-1.5 text-fg-2 hover:bg-hover"><X className="size-4" /></button>
            <Sidebar onOpenPalette={() => { setMobileNav(false); setPalette(true); }} />
          </aside>
        </div>
      )}
      <main id="main" className="lg:pl-[240px]" tabIndex={-1}>
        {import.meta.env.VITE_AH_PREVIEW === '1' && (
          <div className="border-b border-line bg-surface px-10 py-1.5 font-mono text-[11px] text-fg-3 max-md:px-5">
            Design review build · script files are not included, so source previews and downloads are unavailable here
          </div>
        )}
        <Outlet context={{ openPalette: () => setPalette(true) }} />
      </main>
      <CommandPalette open={palette} onOpenChange={setPalette} />
    </div>
  );
}
