import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Command } from 'cmdk';
import * as Dialog from '@radix-ui/react-dialog';
import { BookOpen, BookOpenText, CornerDownLeft, FileSearch, Grid3x3, History, LayoutGrid, Rows3, Search, SquareTerminal, Stethoscope } from 'lucide-react';
import { useLoadedCatalog } from './catalog';
import { createGlobalSearch } from '../lib/search';
import { IdChip, PlatformChips } from '../components/badges';
import { Kbd } from '../components/ui/kbd';

const ENABLED_KINDS = new Set<string>(['symptom', 'runbook']);

const PAGES = [
  { to: '/', label: 'Overview', icon: LayoutGrid },
  { to: '/tools', label: 'Tool Index', icon: Rows3 },
  { to: '/builder', label: 'Command Builder', icon: SquareTerminal },
  { to: '/analyzer', label: 'Results Analyzer', icon: FileSearch },
  { to: '/runbooks', label: 'Runbooks', icon: BookOpen },
  { to: '/workflows', label: 'Diagnostic workflows', icon: Stethoscope },
  { to: '/compatibility', label: 'Compatibility matrix', icon: Grid3x3 },
  { to: '/changelog', label: 'Changelog', icon: History },
];

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const catalog = useLoadedCatalog();
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const search = useMemo(() => createGlobalSearch(catalog), [catalog]);
  // Workflows appear only when the build includes them (drafts need AH_INCLUDE_DRAFTS=1), labelled draft.
  const hits = useMemo(() => search(q, 10).filter((h) => h.kind === 'tool' || ENABLED_KINDS.has(h.kind)), [search, q]);
  const go = (to: string) => { onOpenChange(false); setQ(''); navigate(to); };

  return (
    <Dialog.Root open={open} onOpenChange={(v) => { onOpenChange(v); if (!v) setQ(''); }}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/55" />
        <Dialog.Content aria-describedby={undefined}
          className="fixed left-1/2 top-[12vh] z-50 w-[min(640px,calc(100vw-24px))] -translate-x-1/2 overflow-hidden rounded-md border border-line-strong bg-elevated shadow-2xl shadow-black/50">
          <Dialog.Title className="sr-only">Search Automation Hub</Dialog.Title>
          <Command shouldFilter={false} loop label="Search Automation Hub">
            <div className="flex items-center gap-2 border-b border-line px-3.5">
              <Search className="size-4 text-fg-3" />
              <Command.Input value={q} onValueChange={setQ} autoFocus placeholder="Search tools, IDs, files, parameters…"
                className="h-12 flex-1 bg-transparent text-[14px] text-fg outline-none placeholder:text-fg-3" />
              <Kbd>esc</Kbd>
            </div>
            <Command.List className="max-h-[60vh] overflow-y-auto p-1.5">
              <Command.Empty className="px-3 py-8 text-center text-[13px] text-fg-3">No matching tool.</Command.Empty>
              {q.trim() === '' && (
                <Command.Group heading="Go to" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:font-mono [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:tracking-[0.14em] [&_[cmdk-group-heading]]:text-fg-3">
                  {PAGES.map((p) => (
                    <Command.Item key={p.to} value={p.to} onSelect={() => go(p.to)}
                      className="flex h-9 cursor-pointer items-center gap-2.5 rounded-sm px-2 text-[13px] text-fg-2 data-[selected=true]:bg-blue-soft data-[selected=true]:text-fg">
                      <p.icon className="size-4 text-fg-3" />{p.label}
                    </Command.Item>
                  ))}
                </Command.Group>
              )}
              {hits.map((h) => {
                if (h.kind === 'tool') {
                  return (
                    <Command.Item key={'t' + h.tool.id} value={'tool:' + h.tool.id} onSelect={() => go(`/tools/${h.tool.id}`)}
                      className="flex min-h-11 cursor-pointer items-center gap-3 rounded-sm px-2 py-1.5 data-[selected=true]:bg-blue-soft">
                      <IdChip id={h.tool.id} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[13px] text-fg">{h.tool.displayName}</div>
                        <div className="truncate text-[12px] text-fg-3">{h.tool.purpose}</div>
                      </div>
                      <PlatformChips platforms={h.tool.platforms} />
                    </Command.Item>
                  );
                }
                if (h.kind === 'symptom') {
                  return (
                    <Command.Item key={'s' + h.symptom.id} value={'symptom:' + h.symptom.id} onSelect={() => go(`/workflows/${h.symptom.id}`)}
                      className="flex min-h-10 cursor-pointer items-center gap-3 rounded-sm px-2 py-1.5 data-[selected=true]:bg-blue-soft">
                      <Stethoscope className="size-4 shrink-0 text-teal" />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[13px] text-fg">{h.symptom.title}</div>
                        <div className="truncate text-[12px] text-fg-3">Workflow{h.symptom.reviewed ? '' : ' (draft)'} · {h.symptom.steps.map((s) => s.tool).join(' → ')}</div>
                      </div>
                    </Command.Item>
                  );
                }
                return (
                  <Command.Item key={'r' + h.runbook.id} value={'runbook:' + h.runbook.id} onSelect={() => go(`/runbooks/${h.runbook.id}`)}
                    className="flex min-h-10 cursor-pointer items-center gap-3 rounded-sm px-2 py-1.5 data-[selected=true]:bg-blue-soft">
                    <BookOpenText className="size-4 shrink-0 text-fg-3" />
                    <div className="truncate text-[13px] text-fg">{h.runbook.title} <span className="text-fg-3">· Runbook</span></div>
                  </Command.Item>
                );
              })}
            </Command.List>
            <div className="flex items-center gap-3 border-t border-line px-3.5 py-2 text-[11px] text-fg-3">
              <span className="flex items-center gap-1"><CornerDownLeft className="size-3" /> open</span>
              <span className="flex items-center gap-1"><Kbd>↑</Kbd><Kbd>↓</Kbd> move</span>
              <span className="ml-auto">Tip: type a catalog ID such as <span className="font-mono text-teal">B5</span></span>
            </div>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
