import { GuideNav } from '../../components/GuideNav';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, CircleAlert, Stethoscope } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { Page, PageHeader, Section, EmptyState } from '../../components/PageHeader';
import { Markdown } from '../../components/Markdown';
import { IdChip } from '../../components/badges';
import { Badge } from '../../components/ui/badge';
import type { Symptom } from '../../types/catalog';

// Diagnostic workflows from docs/workflows/*.md. Drafts are in the catalog only when the build
// asked for them (AH_INCLUDE_DRAFTS=1), and are labelled Draft on every view.

export function ReviewBadge({ w }: { w: Symptom }) {
  return w.reviewed
    ? <Badge tone="pass" title={`Reviewed by ${w.reviewedBy} on ${w.reviewedOn}`}>Reviewed</Badge>
    : <Badge tone="warn" title="Written for the portal; not reviewed by a maintainer">Draft</Badge>;
}

function DraftNotice() {
  return (
    <div role="note" className="mb-6 flex gap-3 border-l-2 border-warn bg-warn/10 px-4 py-3 text-[13px]">
      <CircleAlert className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="text-fg-2">
        <span className="font-medium text-fg">Drafts, not operational guidance.</span> These were written for the portal from the scripts' own
        Purpose and Use Case fields and have not been reviewed by a maintainer. Check each step against the tool's help before relying on it.
        Releases published to technicians leave drafts out.
      </div>
    </div>
  );
}

export function WorkflowsPage() {
  const c = useLoadedCatalog();
  const { id } = useParams();
  if (id) return <WorkflowDetail id={id} />;
  const p = c.workflowPolicy;
  const drafts = c.symptoms.filter((w) => !w.reviewed).length;
  return (
    <>
      <PageHeader eyebrow="Guides" title="Diagnostic workflows"
        description="From a symptom to the tools to run, in order, and what no tool covers. Kept in docs/workflows in the repository and reviewed like code." />
      <Page>
        <GuideNav />
        {drafts > 0 && <DraftNotice />}
        {p.draftsExcluded > 0 && (
          <p role="note" className="mb-6 text-[13px] text-fg-2">
            {p.draftsExcluded} draft workflow(s) are not included in this build because none has been reviewed yet. They are in
            <span className="font-mono text-[12px]"> docs/workflows/</span>; the README there describes the review.
          </p>
        )}
        {c.symptoms.length === 0 ? (
          <EmptyState title="No reviewed workflows yet">Use Find a Tool and the runbooks until workflows have been reviewed.</EmptyState>
        ) : (
          <div className="divide-y divide-line border-y border-line">
            {c.symptoms.map((w) => (
              <Link key={w.id} to={`/workflows/${w.id}`} className="flex items-center gap-4 px-2 py-3 hover:bg-hover">
                <Stethoscope className="size-4 shrink-0 text-teal" />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-[14px] font-medium text-fg">{w.title}<ReviewBadge w={w} /></div>
                  <div className="truncate text-[12px] text-fg-3">{w.summary}</div>
                </div>
                <span className="hidden font-mono text-[11.5px] text-fg-3 md:block">{w.steps.map((s) => s.tool).join(' → ')}</span>
                <ArrowRight className="size-4 text-fg-3" />
              </Link>
            ))}
          </div>
        )}
      </Page>
    </>
  );
}

function WorkflowDetail({ id }: { id: string }) {
  const c = useLoadedCatalog();
  const w = c.symptoms.find((x) => x.id === id);
  if (!w) {
    return (
      <Page>
        <EmptyState title="Workflow not available">
          No workflow "{id}" in this build{c.workflowPolicy.draftsExcluded ? ': drafts are left out until they are reviewed' : ''}. <Link to="/workflows" className="text-blue-text hover:underline">All workflows</Link>
        </EmptyState>
      </Page>
    );
  }
  return (
    <>
      <PageHeader eyebrow="Diagnostic workflow" title={<span className="flex flex-wrap items-center gap-3">{w.title}<ReviewBadge w={w} /></span>}
        description={<>{w.summary} <span className="text-fg-3">Source: <span className="font-mono text-[12px]">{w.source}</span>{w.reviewed ? `, reviewed by ${w.reviewedBy} on ${w.reviewedOn}` : ''}.</span></>} />
      <Page className="max-w-[960px]">
        {!w.reviewed && <DraftNotice />}
        <Section title="Steps">
          <ol className="space-y-3">
            {w.steps.map((st, i) => {
              const tool = c.tool(st.tool);
              return (
                <li key={i} className="grid grid-cols-[28px_minmax(0,1fr)] gap-3">
                  <span className="pt-0.5 font-mono text-[13px] text-fg-3">{i + 1}.</span>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Link to={`/tools/${st.tool}`} className="flex items-center gap-2 text-[14px] font-medium text-fg hover:underline"><IdChip id={st.tool} />{tool?.displayName ?? st.tool}</Link>
                      {tool && <Link to={`/builder/${st.tool}`} className="text-[12.5px] text-blue-text hover:underline">Command Builder</Link>}
                    </div>
                    <p className="mt-1 text-[13.5px] text-fg-2">{st.why}</p>
                    {st.options && <p className="mt-0.5 font-mono text-[12px] text-fg-3">{st.options}</p>}
                  </div>
                </li>
              );
            })}
          </ol>
        </Section>
        {w.notCovered && (
          <Section className="mt-8" title="Not covered by the toolkit"><p className="text-[13.5px] text-fg-2">{w.notCovered}</p></Section>
        )}
        {w.body && <Section className="mt-8" title="Notes"><Markdown source={w.body} /></Section>}
      </Page>
    </>
  );
}
