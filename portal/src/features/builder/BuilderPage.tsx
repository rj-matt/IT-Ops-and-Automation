import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import * as Popover from '@radix-ui/react-popover';
import { ArrowUpRight, ChevronsUpDown, Search } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { detectPlatform, useSettings } from '../../app/settings';
import { IdChip, RiskBadge } from '../../components/badges';
import { CommandBuilder } from '../tool/CommandBuilder';
import { createToolSearch } from '../../lib/search';
import type { Platform, Tool } from '../../types/catalog';
import { cn } from '../../lib/utils';

function ToolPicker({ tools, current, onPick }: { tools: Tool[]; current?: Tool; onPick: (t: Tool) => void }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const search = useMemo(() => createToolSearch(tools), [tools]);
  const list = search(q);
  return (
    <Popover.Root open={open} onOpenChange={(v) => { setOpen(v); if (!v) setQ(''); }}>
      <Popover.Trigger asChild>
        <button type="button" className="flex h-9 min-w-[280px] max-w-full items-center gap-2.5 rounded-sm border border-line-strong bg-bg px-2.5 text-left transition-colors hover:border-fg-3/50">
          {current ? <><IdChip id={current.id} /><span className="truncate text-[14px] text-fg">{current.displayName}</span></> : <span className="text-[14px] text-fg-3">Choose a tool</span>}
          <ChevronsUpDown strokeWidth={1.75} className="ml-auto size-4 shrink-0 text-fg-3" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} className="z-50 w-[420px] max-w-[calc(100vw-24px)] overflow-hidden rounded-md border border-line-strong bg-elevated shadow-xl shadow-black/40">
          <div className="flex items-center gap-2 border-b border-line px-3">
            <Search strokeWidth={1.75} className="size-4 text-fg-3" />
            <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a tool" aria-label="Find a tool"
              onKeyDown={(e) => { if (e.key === 'Enter' && list[0]) { onPick(list[0]); setOpen(false); } }}
              className="h-10 flex-1 bg-transparent text-[14px] text-fg outline-none placeholder:text-fg-3" />
          </div>
          <ul className="max-h-[50vh] overflow-y-auto p-1" role="listbox" aria-label="Tools">
            {list.map((t) => (
              <li key={t.id}>
                <button type="button" role="option" aria-selected={t.id === current?.id} onClick={() => { onPick(t); setOpen(false); }}
                  className={cn('flex w-full items-center gap-2.5 rounded-sm px-2 py-1.5 text-left hover:bg-hover', t.id === current?.id && 'bg-nav-active')}>
                  <IdChip id={t.id} />
                  <span className="min-w-0 flex-1 truncate text-[13.5px] text-fg-2">{t.displayName}</span>
                  {t.changesSystem && <span className="text-[11px] text-warn">changes</span>}
                </button>
              </li>
            ))}
            {list.length === 0 && <li className="px-3 py-6 text-center text-[13px] text-fg-3">No matching tool.</li>}
          </ul>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function BuilderPage() {
  const c = useLoadedCatalog();
  const { id } = useParams();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { settings } = useSettings();
  const tool = c.tool(id);
  const requested = params.get('platform') as Platform | null;
  const preferred = settings.platform === 'auto' ? detectPlatform() : settings.platform;
  const [platform, setPlatform] = useState<Platform | null>(requested);

  const active: Platform | undefined = tool
    ? (platform && tool.platforms.includes(platform) ? platform : tool.platforms.includes(preferred) ? preferred : tool.platforms[0])
    : undefined;
  const variant = tool && active ? tool.variants.find((v) => v.platforms.includes(active)) ?? tool.variants[0] : undefined;

  return (
    <div className="flex flex-col lg:h-screen">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line-strong px-8 py-3 max-md:px-5">
        <h1 className="ah-eyebrow mr-2">Command Builder</h1>
        <ToolPicker tools={c.tools} current={tool} onPick={(t) => navigate(`/builder/${t.id}`)} />
        {tool && (
          <>
            <div className="flex rounded-sm border border-line-strong p-px" role="radiogroup" aria-label="Platform">
              {tool.platforms.map((p) => (
                <button key={p} type="button" role="radio" aria-checked={active === p} onClick={() => setPlatform(p)}
                  className={cn('h-8 rounded-[4px] px-3 text-[13px]', active === p ? 'bg-nav-active text-fg' : 'text-fg-2 hover:text-fg')}>{p}</button>
              ))}
            </div>
            {tool.changesSystem && <RiskBadge risk={tool.riskLevel} />}
            <span className="font-mono text-[12px] text-fg-3 max-xl:hidden">{variant?.path}</span>
            <Link to={`/tools/${tool.id}`} className="ml-auto inline-flex items-center gap-1 text-[13px] text-blue-text hover:underline">Tool details <ArrowUpRight strokeWidth={1.75} className="size-3.5" /></Link>
          </>
        )}
      </div>
      {tool && variant && active ? (
        <CommandBuilder key={`${tool.id}-${variant.path}-${active}`} tool={tool} variant={variant} platform={active} />
      ) : (
        <div className="grid flex-1 place-items-center px-6">
          <div className="max-w-md text-center">
            <p className="text-[15px] text-fg">Choose a tool to configure.</p>
            <p className="mt-1.5 text-[13px] text-fg-2">Options come from each script's own parameter definitions. The builder produces text for you to copy; it never runs anything.</p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              {c.quickAccess.slice(0, 6).map((qid) => (
                <Link key={qid} to={`/builder/${qid}`} className="inline-flex items-center gap-2 rounded-sm border border-line-strong px-2.5 py-1.5 text-[13px] text-fg-2 transition-colors hover:border-blue/60 hover:text-fg">
                  <IdChip id={qid} />{c.tool(qid)?.displayName}
                </Link>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
