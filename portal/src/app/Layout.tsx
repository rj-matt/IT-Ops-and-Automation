import { useEffect, useState, type ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { ChevronRight, BookOpen, ChartNoAxesColumn, FolderGit2, Layers, History, House, Menu, Moon, Search, Terminal, Sun, X } from 'lucide-react';
import { useLoadedCatalog } from './catalog';
import { useSettings } from './settings';
import { CommandPalette } from './CommandPalette';
import { Kbd } from '../components/ui/kbd';
import { Mark, domainIcon } from '../components/art';
import { BRAND } from '../brand';
import { cn } from '../lib/utils';

type Icon = typeof House;

function Item({ to, icon: Icon, children }: { to: string; icon: Icon; children: string }) {
  return (
    <NavLink to={to} end={to === '/'}
      className={({ isActive }) => cn(
        'group relative flex min-h-9 items-center gap-2 rounded-sm px-2 text-[14px] font-medium transition-colors duration-[var(--ah-fast)]',
        isActive ? 'bg-nav-active text-fg' : 'text-fg-2 hover:bg-hover hover:text-fg',
      )}>
      {({ isActive }) => (
        <>
          <span aria-hidden className={cn('absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-[var(--ah-gold)] transition-opacity', isActive ? 'opacity-100' : 'opacity-0')} />
          <Icon strokeWidth={1.75} className={cn('size-[18px] shrink-0', isActive ? 'text-blue-light' : 'text-fg-2 group-hover:text-fg')} />
          <span className="flex-1">{children}</span>
          {to.startsWith('/domains/') && <ChevronRight className="size-3.5 text-fg-3" />}
        </>
      )}
    </NavLink>
  );
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="mt-3 border-t border-line-strong pt-3 first:mt-0 first:border-0 first:pt-0">
      {label && <div className="mb-2 px-2.5 text-[11px] font-medium uppercase tracking-wide text-fg-3">{label}</div>}
      <div className="space-y-px">{children}</div>
    </div>
  );
}

function Wordmark() {
  return (
    <span className="flex items-center gap-2.5">
      <Mark className="w-11 shrink-0" />
      <span className="text-base font-semibold">{BRAND.product}
        <span className="block text-[11px] font-medium uppercase tracking-[0.1em] text-blue-light">{BRAND.organization}</span>
      </span>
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
  const { pathname } = useLocation();
  const home = pathname === '/';
  return (
    <nav aria-label="Main" className="flex h-full flex-col">
      <div className="flex min-h-20 items-center px-6"><Wordmark /></div>
      {!home && <div className="px-4 pb-4">
        <button type="button" onClick={onOpenPalette}
          className="flex h-8 w-full items-center gap-2 rounded-sm border border-line-strong bg-bg px-2.5 text-[13px] text-fg-3 transition-colors hover:border-fg-3/50 hover:text-fg-2">
          <Search strokeWidth={1.75} className="size-3.5" />
          <span className="flex-1 text-left">Search</span>
          <span className="flex gap-0.5"><Kbd>{/Mac/.test(navigator.platform) ? '⌘' : 'Ctrl'}</Kbd><Kbd>K</Kbd></span>
        </button>
      </div>}
      <div className="flex-1 overflow-y-auto px-3 pb-2">
        <Group label="">
          <Item to="/" icon={House}>Home</Item>
          <Item to="/tools" icon={Search}>Find a Tool</Item>
          <Item to={pathname.startsWith('/workflows') ? '/workflows' : '/runbooks'} icon={BookOpen}>Guides</Item>
          <Item to="/builder" icon={Terminal}>Build a Command</Item>
          <Item to="/analyzer" icon={ChartNoAxesColumn}>Analyze Results</Item>
        </Group>
        <Group label="Domains">
          {c.domains.map(d => <Item key={d.id} to={'/domains/' + d.id} icon={domainIcon(d.id)}>{d.label}</Item>)}
        </Group>
        <Group label="Reference">
          <Item to="/compatibility" icon={Layers}>Compatibility</Item>
          <Item to="/changelog" icon={History}>What's New</Item>
        </Group>
      </div>
      <div className="border-t border-line px-4 py-2">
        <div className="flex items-center justify-between">
          <div className="text-xs leading-relaxed [overflow-wrap:anywhere] text-fg-3">
            <div className="font-mono text-[11px]" data-testid="release-id" title={`Commit ${c.release.commit ?? 'unknown'}`}>Release {c.release.id}</div>
            <div className={c.release.signed ? '' : 'text-warn'} title={c.release.signed ? 'Release manifest signature verified' : 'No signed release manifest: files are checked against this release\'s own record (integrity), but nothing proves who built it.'}>{c.release.signed ? 'Signed release' : 'Unsigned build'}{c.release.dirty ? ' · uncommitted changes' : ''}</div>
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
      const shortcut = (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k';
      const t = e.target;
      const typing = t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || (t instanceof HTMLElement && t.isContentEditable);
      if (shortcut || (e.key === '/' && !typing)) {
        e.preventDefault();
        setMobileNav(false);
        const launcher = document.querySelector('[data-launcher-search]');
        if (launcher instanceof HTMLInputElement) { launcher.focus(); launcher.select(); }
        else setPalette(v => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => { setMobileNav(false); window.scrollTo(0, 0); }, [location.key]);

  return (
    <div className="min-h-screen bg-bg">
      <a href="#main" onClick={e => { e.preventDefault(); document.getElementById('main')?.focus(); }} className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-sm focus:bg-elevated focus:px-3 focus:py-2">Skip to content</a>
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-[240px] border-r border-line-strong bg-sidebar lg:block">
        <Sidebar onOpenPalette={() => setPalette(true)} />
      </aside>
      <Dialog.Root open={mobileNav} onOpenChange={setMobileNav}>
      <div className="sticky top-0 z-20 flex h-12 items-center justify-between border-b border-line-strong bg-sidebar px-3 lg:hidden">
        <Dialog.Trigger type="button" aria-label="Open navigation" className="rounded-sm p-1.5 text-fg-2 hover:bg-hover"><Menu className="size-4" /></Dialog.Trigger>
        <Wordmark />
        {location.pathname === '/' ? <span className="w-7" /> : <button type="button" aria-label="Search" onClick={() => setPalette(true)} className="rounded-sm p-1.5 text-fg-2 hover:bg-hover"><Search className="size-4" /></button>}
      </div>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <Dialog.Content aria-describedby={undefined} className="fixed inset-y-0 left-0 z-40 w-[min(264px,100vw)] border-r border-line-strong bg-sidebar">
          <Dialog.Title className="sr-only">Navigation</Dialog.Title>
          <Dialog.Close aria-label="Close navigation" className="absolute right-2 top-5 rounded-sm p-1.5 text-fg-2 hover:bg-hover"><X className="size-4" /></Dialog.Close>
          <Sidebar onOpenPalette={() => { setMobileNav(false); setPalette(true); }} />
        </Dialog.Content>
      </Dialog.Portal>
      </Dialog.Root>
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
