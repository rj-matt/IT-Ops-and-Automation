import { Fragment, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight, CircleAlert } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { Page, PageHeader } from '../../components/PageHeader';
import { ApprovalBadge, ElevationBadge, IdChip, ValidationBadge } from '../../components/badges';
import { Badge } from '../../components/ui/badge';
import { Input } from '../../components/ui/input';
import { DeliveryStatusBadge } from '../tool/DeliveryPanel';
import type { Platform, ScriptVariant, Tool } from '../../types/catalog';
import { cn } from '../../lib/utils';

// Tool x platform, from the catalog only: the script and its version, the validation record
// (final-summary.md), RMM delivery status (code and README), release membership (git tags) and
// operational approval (approvals.yml). Prerequisites are quoted from the script headers as
// written, never normalised into an OS-version claim.

const PLATFORMS: Platform[] = ['Windows', 'macOS', 'Linux'];

const variantFor = (t: Tool, p: Platform): ScriptVariant | undefined => t.variants.find((v) => v.platforms.includes(p));

export function CompatibilityPage() {
  const c = useLoadedCatalog();
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const latestTag = c.releases.at(-1)?.tag;
  const rmmRecorded = c.rmmPlatforms.some((r) => r.findings.length > 0);
  const tools = useMemo(() => {
    const n = q.trim().toLowerCase();
    return c.tools.filter((t) => !n || [t.id, t.displayName, t.domainLabel, ...t.variants.map((v) => v.scriptName)].some((s) => s.toLowerCase().includes(n)));
  }, [c.tools, q]);

  return (
    <>
      <PageHeader eyebrow="Reference" title="Compatibility matrix"
        description="Each tool on each platform: the script, how it was validated, whether it can be run from an RMM, release membership and approval. Open a row for the prerequisites as each script states them." />
      <Page>
        <div role="note" className="mb-5 flex gap-3 border-l-2 border-warn bg-warn/10 px-4 py-3 text-[13px]">
          <CircleAlert className="mt-0.5 size-4 shrink-0 text-warn" />
          <div className="text-fg-2">
            <span className="font-medium text-fg">What this does not show.</span> Validation is the record in final-summary.md (CI runners and passive
            runs), not validation on client systems. {rmmRecorded ? '' : 'No RMM acceptance test has been recorded yet: RMM status comes from the code and README, and running as SYSTEM through an RMM agent is not verified. '}
            Operating-system versions are not normalised: read each script's prerequisites.
          </div>
        </div>
        <div className="mb-3 flex items-center gap-3">
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter tools" aria-label="Filter tools" className="h-8 w-[260px]" />
          <span className="font-mono text-[12px] text-fg-3">{tools.length} of {c.tools.length} tools</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[980px] text-[13px]">
            <thead>
              <tr className="border-b border-line text-left">
                <th className="ah-label px-2 py-2 font-normal">Tool</th>
                {PLATFORMS.map((p) => <th key={p} className="ah-label px-2 py-2 font-normal">{p}</th>)}
                <th className="ah-label px-2 py-2 font-normal">Privileges</th>
                <th className="ah-label px-2 py-2 font-normal">Release {latestTag ?? ''}</th>
                <th className="ah-label px-2 py-2 font-normal">Approval</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t) => {
                const expanded = open === t.id;
                return (
                  <Fragment key={t.id}>
                    <tr className="border-b border-line align-top">
                      <td className="px-2 py-2.5">
                        <button type="button" onClick={() => setOpen(expanded ? null : t.id)} aria-expanded={expanded} className="flex items-start gap-1.5 text-left">
                          {expanded ? <ChevronDown className="mt-0.5 size-4 text-fg-3" /> : <ChevronRight className="mt-0.5 size-4 text-fg-3" />}
                          <IdChip id={t.id} />
                          <span className="text-fg">{t.displayName}</span>
                        </button>
                      </td>
                      {PLATFORMS.map((p) => <PlatformCell key={p} tool={t} platform={p} />)}
                      <td className="px-2 py-2.5"><ElevationBadge elevation={t.elevation} detail={t.privileges} /></td>
                      <td className="px-2 py-2.5"><ReleaseCell tool={t} tag={latestTag} /></td>
                      <td className="px-2 py-2.5"><ApprovalBadge state={t.approval.summary} compact /></td>
                    </tr>
                    {expanded && (
                      <tr className="border-b border-line bg-surface">
                        <td colSpan={7} className="px-9 py-3 text-[12.5px]">
                          <dl className="grid grid-cols-[150px_minmax(0,1fr)] gap-x-4 gap-y-1.5">
                            {t.variants.map((v) => (
                              <Fragment key={v.path}>
                                <dt className="text-fg-3">{v.fileName}</dt>
                                <dd className="text-fg-2">
                                  <div>Prerequisites (as written): {v.notes.Prerequisites ? <span className="text-fg">{v.notes.Prerequisites}</span> : <span className="text-warn">not stated in the header</span>}</div>
                                  <div className="text-fg-3">
                                    {Object.entries(v.shells).map(([p, s]) => `${p}: ${s}`).join(' · ')}
                                    {v.requiresVersion ? ` · #Requires -Version ${v.requiresVersion}` : ''}
                                  </div>
                                </dd>
                              </Fragment>
                            ))}
                            <dt className="text-fg-3">Dependencies</dt><dd className="text-fg-2">{t.dependencies ?? 'not documented'}</dd>
                            <dt className="text-fg-3">Validation record</dt>
                            <dd className="font-mono text-[11.5px] text-fg-2">{PLATFORMS.map((p) => `${p}: ${t.validation[p]?.text ?? 'none'}`).join('   ')}</dd>
                          </dl>
                          <Link to={`/tools/${t.id}`} className="mt-2 inline-block text-blue-text hover:underline">Tool page</Link>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[12px] text-fg-3">
          Sources: script headers and code (version, shells, RMM switch), docs/toolkit-review/final-summary.md (validation), git tags (release),
          docs/operations/approvals.yml (approval).
        </p>
      </Page>
    </>
  );
}

function PlatformCell({ tool, platform }: { tool: Tool; platform: Platform }) {
  const v = variantFor(tool, platform);
  if (!v) return <td className="px-2 py-2.5 text-[12px] text-fg-disabled">No script</td>;
  const rmm = v.delivery[platform]?.find((m) => m.id === 'rmm');
  return (
    <td className="px-2 py-2.5">
      <div className="font-mono text-[11.5px] text-fg-2">{v.language === 'powershell' ? 'ps1' : 'sh'} {v.version ?? '?'}</div>
      <div className="mt-1"><ValidationBadge cell={tool.validation[platform]} /></div>
      {rmm && <div className="mt-1 flex items-center gap-1 text-[11px] text-fg-3">RMM <DeliveryStatusBadge status={rmm.status} /></div>}
    </td>
  );
}

function ReleaseCell({ tool, tag }: { tool: Tool; tag?: string }) {
  if (!tag) return <span className="text-[12px] text-fg-3">No release yet</span>;
  const rows = tool.variants.map((v) => {
    const r = v.releases.find((x) => x.tag === tag);
    return { v, r, changed: !r || r.version !== v.version };
  });
  if (rows.every((x) => !x.r)) return <Badge tone="skip">Not in {tag}</Badge>;
  return (
    <div className="space-y-0.5">
      {rows.map(({ v, r, changed }) => (
        <div key={v.path} className={cn('font-mono text-[11.5px]', changed ? 'text-warn' : 'text-fg-2')} title={changed ? 'The current version is not the one in the release' : undefined}>
          {v.language === 'powershell' ? 'ps1' : 'sh'} {r ? r.version ?? '?' : 'not in it'}{changed && r ? ` (now ${v.version})` : ''}
        </div>
      ))}
    </div>
  );
}
