import { useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { AlertTriangle, Download, FileCode2, FolderGit2, Info, ListTree, PackageOpen, SquareTerminal, TestTube2 } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { detectPlatform, useSettings } from '../../app/settings';
import { NotDocumented, Page, PageHeader, Section } from '../../components/PageHeader';
import { ApprovalBadge, IdChip, PlatformChips, RiskBadge, ValidationBadge, VALIDATION } from '../../components/badges';
import { BASE_CONTEXT_LABELS, approvalsOn, contextLabel, platformState, STATE_LABEL } from '../../lib/approval';
import { Badge } from '../../components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../../components/ui/tabs';
import { CodeBlock } from '../../components/CodeBlock';
import { HelpText } from '../../components/HelpText';
import { buttonVariants } from '../../components/ui/button';
import { SourcePreview } from './SourcePreview';
import { VerifiedDownload } from '../../components/VerifiedDownload';
import { DeliveryPanel } from './DeliveryPanel';
import { ParameterTable } from './ParameterTable';
import type { Catalog, Platform, ScriptVariant, Tool } from '../../types/catalog';
import { cn, formatBytes, formatDate } from '../../lib/utils';
import { NotFound } from '../NotFound';

type Source = 'header' | 'readme' | 'summary' | 'code' | 'git' | 'portal';
const SOURCE_LABEL: Record<Source, string> = {
  header: 'script header', readme: 'README catalog', summary: 'final-summary.md', code: 'script code', git: 'git', portal: 'portal (supplement.yml)',
};

function Fact({ label, children, source, missing }: { label: string; children?: ReactNode; source?: Source; missing?: boolean }) {
  return (
    <div className="grid grid-cols-[112px_minmax(0,1fr)] gap-3 border-b border-line py-2.5 text-[13px] last:border-0">
      <dt className="text-fg-3">{label}</dt>
      <dd className="min-w-0 text-fg">
        {missing || children === undefined || children === null || children === '' ? <NotDocumented /> : children}
        {source && !missing && <span className="ml-1.5 align-middle font-mono text-[10px] text-fg-3">· {SOURCE_LABEL[source]}</span>}
      </dd>
    </div>
  );
}

function Prose({ text }: { text?: string }) {
  if (!text) return <NotDocumented />;
  return <div className="whitespace-pre-line text-[14px] leading-relaxed text-fg-2">{text.replace(/^ {4}/gm, '').trim()}</div>;
}

function variantFor(tool: Tool, platform: Platform): ScriptVariant {
  return tool.variants.find((v) => v.platforms.includes(platform)) ?? tool.variants[0];
}

export function ToolPage() {
  const { id, tab = 'overview' } = useParams();
  const c = useLoadedCatalog();
  const navigate = useNavigate();
  const { settings } = useSettings();
  const tool = c.tool(id);
  const preferred = settings.platform === 'auto' ? detectPlatform() : settings.platform;
  const [platform, setPlatform] = useState<Platform | null>(null);

  const active: Platform | undefined = tool ? (platform && tool.platforms.includes(platform) ? platform : tool.platforms.includes(preferred) ? preferred : tool.platforms[0]) : undefined;
  const variant = useMemo(() => (tool && active ? variantFor(tool, active) : undefined), [tool, active]);
  if (!tool || !variant || !active) return <NotFound what={`No tool with the ID "${id}".`} />;

  const ghUrl = `${c.repository.url}/blob/${c.repository.commit ?? 'main'}/${variant.path}`;
  const lang = variant.language === 'bash' ? 'bash' : 'powershell';
  const versions = [...new Set(tool.variants.map((v) => v.version).filter(Boolean))];

  return (
    <>
      <PageHeader
        eyebrow={`${tool.domainLabel} / ${tool.functionLabel}${tool.category ? ` / ${tool.category}` : ''}`}
        title={<span className="flex items-center gap-3"><IdChip id={tool.id} className="h-6 min-w-[48px] text-[12px]" />{tool.displayName}</span>}
        description={tool.purpose ?? variant.synopsis}
        actions={
          <>
            <a href={ghUrl} target="_blank" rel="noopener noreferrer" aria-label="Source on GitHub (opens in a new tab)" className={buttonVariants({ variant: 'ghost', size: 'icon' })}><FolderGit2 /></a>
            <VerifiedDownload sha256={variant.sha256} name={variant.fileName} className={buttonVariants({ variant: 'secondary' })}><Download />Download</VerifiedDownload>
            <Link to={`/builder/${tool.id}?platform=${active}`} className={buttonVariants({ variant: 'primary' })}><SquareTerminal />Build command</Link>
          </>
        }>
        <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px]">
          <RiskBadge risk={tool.riskLevel} />
          <ApprovalBadge state={tool.approval.summary} />
          <PlatformChips platforms={tool.platforms} />
          {versions.length > 0 && <span className="font-mono text-[12px] text-fg-3">{versions.map((v) => `v${v}`).join(' · ')}</span>}
        </div>
      </PageHeader>
      <Page>
        {tool.approval.summary !== 'production' && (
          <div role="note" className="mb-3 flex gap-3 border-l-2 border-line-strong bg-surface px-4 py-2.5 text-[13px]">
            <Info className="mt-0.5 size-4 shrink-0 text-fg-3" />
            <div className="text-fg-2">
              <span className="font-medium text-fg">{tool.approval.summary === 'pilot' ? 'Pilot only: not approved for production customer environments.' : tool.approval.summary === 'revoked' ? 'Approval revoked: do not use this version in customer environments.' : 'Not approved for production customer environments.'}</span>{' '}
              Validation results and release membership are shown separately and do not imply approval.
            </div>
          </div>
        )}
        {tool.changesSystem && (
          <div role="note" className="mb-6 flex gap-3 border-l-2 border-warn bg-warn/[0.06] px-4 py-3 text-[13px]">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
            <div>
              <div className="font-medium text-fg">This tool changes the computer ({tool.riskLevel}).</div>
              <div className="mt-0.5 text-fg-2">{tool.riskText}</div>
            </div>
          </div>
        )}

        {tool.variants.length > 1 || tool.platforms.length > 1 ? (
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <span className="ah-label">Version for</span>
            <div className="flex rounded-sm border border-line-strong p-px" role="radiogroup" aria-label="Platform">
              {tool.platforms.map((p) => (
                <button key={p} type="button" role="radio" aria-checked={active === p} onClick={() => setPlatform(p)}
                  className={cn('h-7 rounded-[3px] px-3 text-[12.5px]', active === p ? 'bg-blue-soft text-fg' : 'text-fg-2 hover:text-fg')}>{p}</button>
              ))}
            </div>
            <span className="font-mono text-[12px] text-fg-3">{variant.path}</span>
          </div>
        ) : null}

        <Tabs value={tab} onValueChange={(t) => navigate(`/tools/${tool.id}${t === 'overview' ? '' : '/' + t}`, { replace: true })}>
          <TabsList>
            <TabsTrigger value="overview"><Info />Overview</TabsTrigger>
            <TabsTrigger value="delivery"><PackageOpen />Delivery</TabsTrigger>
            <TabsTrigger value="parameters"><ListTree />Parameters <span className="font-mono text-[11px] text-fg-3">{variant.parameters.length}</span></TabsTrigger>
            <TabsTrigger value="validation"><TestTube2 />Validation &amp; approval</TabsTrigger>
            <TabsTrigger value="source"><FileCode2 />Source</TabsTrigger>
          </TabsList>

          <TabsContent value="overview">
            <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_360px]">
              <div className="space-y-9">
                <Section size="sm" title="What it does">
                  <p className="mb-4 text-[14px] text-fg">{variant.synopsis}</p>
                  <HelpText text={variant.description} />
                </Section>
                <Section size="sm" title="When to use it">
                  <Prose text={tool.useCase} />
                </Section>
                <Section size="sm" title="Examples" actions={<span className="font-mono text-[11px] text-fg-3">from the script header</span>}>
                  {variant.examples.length ? (
                    <div className="space-y-2">{variant.examples.map((e, i) => <CodeBlock key={i} code={e} language={lang} />)}</div>
                  ) : <NotDocumented what="No examples in the header." />}
                  <Link to={`/builder/${tool.id}?platform=${active}`} className="mt-3 inline-flex items-center gap-1.5 text-[13px] text-blue-text hover:underline"><SquareTerminal className="size-3.5" />Configure options in the Command Builder</Link>
                </Section>
                <Section size="sm" title="Output">
                  <p className="text-[13px] text-fg-2">
                    Every check prints one line, then a summary and a <span className="font-mono text-fg">COPY FOR TICKET</span> block. With
                    <span className="font-mono text-teal"> {variant.language === 'bash' ? '--output DIR' : '-OutputPath'}</span> it also writes JSON and CSV
                    results (toolkit schema 2.0){variant.outputTables.length ? ' with these tables:' : '.'}
                  </p>
                  {variant.outputTables.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">{variant.outputTables.map((t) => <Badge key={t} tone="teal" mono>{t}</Badge>)}</div>
                  )}
                </Section>
                <Section size="sm" title="Limitations">
                  <Prose text={tool.limitations} />
                  {tool.constraints.length > 0 && (
                    <ul className="mt-3 space-y-1.5 border-t border-line pt-3">
                      {tool.constraints.map((k, i) => (
                        <li key={i} className="text-[13px] text-fg-2">{k.text} <span className="font-mono text-[10.5px] text-fg-3">· {k.source}</span></li>
                      ))}
                    </ul>
                  )}
                </Section>
              </div>

              <aside className="space-y-9 lg:border-l lg:border-line lg:pl-8">
                <Section size="sm" title="Details" actions={<span className="font-mono text-[10.5px] text-fg-3">source per row</span>}>
                  <dl>
                    <Fact label="Version" source="header">{variant.version}</Fact>
                    <Fact label="Risk" source="header">{tool.riskText}</Fact>
                    <Fact label="Scope" source="header">{tool.scope}</Fact>
                    <Fact label="Prerequisites" source="header">{variant.notes['Prerequisites']}</Fact>
                    <Fact label="Privileges" source="readme">{tool.privileges}</Fact>
                    <Fact label="Dependencies" source="readme">{tool.dependencies}</Fact>
                    <Fact label="Runs with" source="readme">{Object.entries(variant.shells).map(([p, s]) => <div key={p}>{p}: {s}</div>)}</Fact>
                    {variant.dataFiles.length > 0 && (
                      <Fact label="Data files" source="code">
                        {variant.dataFiles.map((f) => (
                          <div key={f}><VerifiedDownload sha256={c.files[`files/${f}`]?.sha256} name={f.split('/').pop()!} className="font-mono text-[12px] text-blue-text hover:underline">{f.split('/').pop()}</VerifiedDownload> <span className="text-fg-3">(keep next to the script)</span></div>
                        ))}
                      </Fact>
                    )}
                    <Fact label="RMM mode" source="code">{variant.supportsRmm ? 'Supported (-Rmm / --rmm). Not yet verified under a real RMM agent (hand test 8).' : 'No'}</Fact>
                    <Fact label="Dry run" source={variant.dryRun?.[active] ? 'summary' : 'code'}>{(() => {
                      const dr = variant.dryRun?.[active];
                      if (!dr) return tool.changesSystem ? 'No dry-run switch' : 'Not needed (read-only)';
                      return <span><span className="font-mono text-teal">{dr.flag}</span> {dr.verified ? 'verified on ' + active : <span className="text-warn">not verified on {active}: not offered</span>}<span className="block text-[11.5px] text-fg-3">{dr.evidence}</span></span>;
                    })()}</Fact>
                    <Fact label="Network" source="portal">{tool.networkTraffic.length ? tool.networkTraffic.map((n, i) => <div key={i}>{n.option ? <span className="font-mono text-teal">{n.option}: </span> : null}{n.sends}</div>) : 'Sends nothing beyond this computer'}</Fact>
                    <Fact label="Last changed" source="git">{variant.lastModified ? <span title={variant.lastCommit}>{formatDate(variant.lastModified)}</span> : undefined}</Fact>
                    <Fact label="File">
                      <div className="font-mono text-[11.5px] text-fg-2">{formatBytes(variant.bytes)} · {variant.lineCount} lines</div>
                      <div className="mt-0.5 break-all font-mono text-[10.5px] text-fg-3" title="SHA-256 of the published file">sha256 {variant.sha256}</div>
                    </Fact>
                  </dl>
                </Section>
                <Section size="sm" title={`Status on ${active}`} actions={<Link to={`/tools/${tool.id}/validation`} className="text-blue-text hover:underline">Details</Link>}>
                  <StatusFacts tool={tool} variant={variant} platform={active} catalog={c} />
                </Section>
                {tool.missing.length > 0 && (
                  <Section size="sm" title="Not documented">
                    <p className="text-[13px] text-fg-2">The repository does not record: {tool.missing.join(', ')}.</p>
                  </Section>
                )}
              </aside>
            </div>
          </TabsContent>

          <TabsContent value="delivery">
            <DeliveryPanel tool={tool} variant={variant} platform={active} />
          </TabsContent>

          <TabsContent value="parameters">
            <ParameterTable variant={variant} />
          </TabsContent>

          <TabsContent value="validation">
            <ValidationDetail tool={tool} />
          </TabsContent>

          <TabsContent value="source">
            <SourcePreview variant={variant} ghUrl={ghUrl} />
          </TabsContent>
        </Tabs>
      </Page>
    </>
  );
}

function releaseText(variant: ScriptVariant, c: Catalog) {
  const r = variant.releases;
  if (!r.length) return <span>Not in a release{c.releases[0] ? <span className="text-fg-3"> (latest tag {c.releases[0].tag} predates it)</span> : null}</span>;
  const last = r[r.length - 1];
  return <span>{last.tag}{last.version ? <> as v{last.version}</> : null}{last.version && variant.version && last.version !== variant.version ? <span className="text-warn"> · v{variant.version} not released yet</span> : null}</span>;
}

/** The three separate dimensions for one platform: validation, release, approval. */
function StatusFacts({ tool, variant, platform, catalog }: { tool: Tool; variant: ScriptVariant; platform: Platform; catalog: Catalog }) {
  const state = platformState(tool, platform);
  const contexts = [...new Set(tool.approval.grants.filter((g) => g.platform === platform).map((g) => g.context))];
  return (
    <dl>
      <Fact label="Validation" source="summary"><ValidationBadge cell={tool.validation[platform]} /></Fact>
      <Fact label="Release" source="git">{releaseText(variant, catalog)}</Fact>
      <Fact label="Approval">
        <ApprovalBadge state={state} />
        {contexts.length > 0 && <div className="mt-1 text-[12px] text-fg-2">{contexts.map((x) => contextLabel(x, catalog.rmmPlatforms)).join(' · ')}</div>}
        <span className="ml-1.5 align-middle font-mono text-[10px] text-fg-3">· approvals.yml</span>
      </Fact>
    </dl>
  );
}

function ApprovalDetail({ tool }: { tool: Tool }) {
  const c = useLoadedCatalog();
  const all = [...Object.keys(BASE_CONTEXT_LABELS), ...c.rmmPlatforms.map((r) => `rmm:${r.id}`)];
  return (
    <Section size="sm" title="Operational approval" className="mt-10" actions={<span className="font-mono text-[11px] text-fg-3">{c.approvalsSource.file}</span>}>
      <p className="mb-3 text-[13px] text-fg-2">Approval for customer environments is recorded per script version (bound to its SHA-256), platform and execution context. It is separate from the validation above and from release membership.</p>
      <div className="overflow-x-auto">
        <table className="w-full text-[13px]">
          <thead><tr className="border-b border-line text-left"><th className="py-2 pr-4 font-normal ah-label">Context</th>{tool.platforms.map((p) => <th key={p} className="px-2 py-2 font-normal ah-label">{p}</th>)}</tr></thead>
          <tbody>
            {all.map((ctx) => (
              <tr key={ctx} className="border-b border-line last:border-0 align-top">
                <td className="py-2.5 pr-4 text-fg-2">{contextLabel(ctx, c.rmmPlatforms)}</td>
                {tool.platforms.map((p) => {
                  const a = approvalsOn(tool, p, [ctx])[0];
                  return (
                    <td key={p} className="px-2 py-2.5">
                      <span className={a.state === 'none' ? 'text-fg-3' : 'text-fg'}>{a.state === 'none' ? 'Not approved' : STATE_LABEL[a.state]}</span>
                      {a.grant && <div className="mt-0.5 text-[11.5px] text-fg-3">v{a.grant.version} · {a.grant.approvedOn} · {a.grant.approvedBy}{a.grant.organizationalApproval ? ` · ${a.grant.organizationalApproval.reference}` : ''}{a.grant.conditions ? ` · ${a.grant.conditions}` : ''}{a.grant.revocation ? ` · revoked ${a.grant.revocation.date}: ${a.grant.revocation.reason}` : ''}</div>}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {tool.approval.outdated.length > 0 && (
        <div className="mt-4 border-l-2 border-warn pl-3">
          <div className="ah-label mb-1">Approvals that no longer apply</div>
          {tool.approval.outdated.map((o, i) => <p key={i} className="text-[12.5px] text-fg-2">{o.platform} · {STATE_LABEL[o.state]} for v{o.version}: {o.reason}. Re-approval needed.</p>)}
        </div>
      )}
      {c.approvalsSource.entries === 0 && <p className="mt-3 text-[12.5px] text-fg-3">No script has been approved yet{c.approvalsSource.maintainers === 0 ? ', and no maintainers are designated' : ''}.</p>}
    </Section>
  );
}

function ValidationDetail({ tool }: { tool: Tool }) {
  const c = useLoadedCatalog();
  const tests = [...new Set(tool.variants.flatMap((v) => v.tests))];
  return (
    <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_340px]">
      <div>
      <Section size="sm" title="Functional validation by platform" actions={<span className="font-mono text-[11px] text-fg-3">{c.validationSource.file}</span>}>
        <table className="w-full text-[13px]">
          <thead><tr className="border-b border-line text-left"><th className="py-2 pr-4 font-normal ah-label">Platform</th><th className="px-2 py-2 font-normal ah-label">Level</th><th className="py-2 pl-4 font-normal ah-label">As recorded</th></tr></thead>
          <tbody>
            {tool.platforms.map((p) => (
              <tr key={p} className="border-b border-line last:border-0 align-top">
                <td className="py-2.5 pr-4 text-fg">{p}</td>
                <td className="px-2 py-2.5"><ValidationBadge cell={tool.validation[p]} detailed /></td>
                <td className="py-2.5 pl-4 text-fg-2">{tool.validation[p]?.text ?? <NotDocumented what="Not in the status table" />}{tool.validation[p]?.qualifier ? <div className="mt-0.5 text-[12px] text-fg-3">Limited to / noted: {tool.validation[p]!.qualifier}</div> : null}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <dl className="mt-5 space-y-1.5 text-[12.5px]">
          {Object.values(VALIDATION).filter((v) => v.label !== 'n/a').map((v) => <div key={v.label}><dt className="inline font-medium text-fg-2">{v.label}: </dt><dd className="inline text-fg-3">{v.text}</dd></div>)}
        </dl>
        <p className="mt-3 text-[12.5px] text-fg-3">Table updated {formatDate(tool.validationDate)}.</p>
      </Section>
      <ApprovalDetail tool={tool} />
      </div>
      <div className="space-y-9 lg:border-l lg:border-line lg:pl-8">
        <Section size="sm" title="Automated tests that name this tool">
          {tests.length ? <ul className="space-y-1">{tests.map((t) => <li key={t} className="font-mono text-[12px] text-fg-2">{t}</li>)}</ul> : <NotDocumented what="No test file names these scripts." />}
          <p className="mt-3 text-[12.5px] text-fg-3">The harness runs passive only; CI never sends network traffic or signs in to a tenant.</p>
        </Section>
        <Section size="sm" title="Hand tests still open">
          <ul className="space-y-1 text-[12.5px]">
            {c.handTests.map((h) => (
              <li key={h.anchor}><a className="text-blue-text hover:underline" target="_blank" rel="noopener noreferrer"
                href={`${c.repository.url}/blob/${c.repository.commit ?? 'main'}/docs/toolkit-review/final-summary.md#${h.anchor}`}>{h.title}</a></li>
            ))}
          </ul>
          <p className="mt-3 text-[12.5px] text-fg-3">No readiness score is shown. Functional validation, release membership and operational approval are separate records.</p>
        </Section>
      </div>
    </div>
  );
}
