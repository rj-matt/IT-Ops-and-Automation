import { GuideNav } from '../../components/GuideNav';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, BookOpen } from 'lucide-react';
import { useLoadedCatalog } from '../../app/catalog';
import { Page, PageHeader, Section, EmptyState } from '../../components/PageHeader';
import { Markdown } from '../../components/Markdown';
import { IdChip } from '../../components/badges';

// Runbooks are existing procedures from the repository's README, shown as written. The portal
// adds links to the tools they name and nothing else.

export function RunbooksPage() {
  const c = useLoadedCatalog();
  const { id } = useParams();
  if (id) return <RunbookDetail id={id} />;
  return (
    <>
      <PageHeader eyebrow="Guides" title="Runbooks"
        description="Procedures from the repository's README, shown as written. They change only when README.md changes." />
      <Page>
        <GuideNav />
        {c.runbooks.length === 0 ? <EmptyState title="No runbooks">README.md has no runbook sections in this build.</EmptyState> : (
          <div className="divide-y divide-line border-y border-line">
            {c.runbooks.map((r) => (
              <Link key={r.id} to={`/runbooks/${r.id}`} className="flex items-center gap-4 px-2 py-3.5 hover:bg-hover">
                <BookOpen className="size-4 shrink-0 text-teal" />
                <div className="min-w-0 flex-1">
                  <div className="text-[14px] font-medium text-fg">{r.title}</div>
                  <div className="text-[12px] text-fg-3">{r.source}{r.tools.length ? ` · ${r.tools.length} tool(s)` : ''}</div>
                </div>
                <ArrowRight className="size-4 text-fg-3" />
              </Link>
            ))}
          </div>
        )}
      </Page>
    </>
  );
}

function RunbookDetail({ id }: { id: string }) {
  const c = useLoadedCatalog();
  const r = c.runbooks.find((x) => x.id === id);
  if (!r) {
    return (
      <Page><EmptyState title="Runbook not found">No runbook with the ID "{id}". <Link to="/runbooks" className="text-blue-text hover:underline">All runbooks</Link></EmptyState></Page>
    );
  }
  return (
    <>
      <PageHeader eyebrow="Runbook" title={r.title} description={<>From {r.source}, as written. <Link to="/runbooks" className="text-blue-text hover:underline">All runbooks</Link></>} />
      <Page className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_260px]">
        <Markdown source={r.markdown} className="min-w-0 max-w-3xl" />
        {r.tools.length > 0 && (
          <aside className="lg:sticky lg:top-6 lg:self-start">
            <Section size="sm" title="Tools it names">
              <ul className="space-y-1">
                {r.tools.map((t) => {
                  const tool = c.tool(t);
                  return (
                    <li key={t}>
                      <Link to={`/tools/${t}`} className="flex items-center gap-2 rounded-sm px-1 py-1 text-[13px] text-fg-2 hover:bg-hover hover:text-fg">
                        <IdChip id={t} /><span className="truncate">{tool?.displayName ?? t}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </Section>
          </aside>
        )}
      </Page>
    </>
  );
}
