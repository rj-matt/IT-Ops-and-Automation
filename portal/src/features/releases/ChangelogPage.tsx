import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useLoadedCatalog } from '../../app/catalog';
import { Page, PageHeader, Section } from '../../components/PageHeader';
import { IdChip } from '../../components/badges';
import { Badge } from '../../components/ui/badge';

// Built from git only: each script's Version header over time, and the tags. No release notes are
// written here; the commit subjects are the record.

const day = (iso: string) => iso.slice(0, 10);

export function ChangelogPage() {
  const c = useLoadedCatalog();
  const [tool, setTool] = useState('');
  const latest = c.releases.at(-1);
  const commitUrl = (h: string) => `${c.repository.url}/commit/${h}`;
  const scripts = useMemo(() => c.tools.flatMap((t) => t.variants.map((v) => ({ t, v }))), [c.tools]);

  const unreleased = latest ? scripts
    .map(({ t, v }) => ({ t, v, r: v.releases.find((x) => x.tag === latest.tag) }))
    .filter(({ v, r }) => !r || r.version !== v.version) : [];

  const history = useMemo(() => scripts
    .filter(({ t }) => !tool || t.id === tool)
    .flatMap(({ t, v }) => v.versionHistory.map((e, i) => ({ t, v, e, previous: v.versionHistory[i - 1]?.version })))
    .sort((a, b) => b.e.date.localeCompare(a.e.date) || a.t.id.localeCompare(b.t.id)), [scripts, tool]);

  return (
    <>
      <PageHeader eyebrow="Reference" title="Changelog"
        description="Script versions over time, read from git: each Version header and the commit that set it, and what each tagged release contains." />
      <Page>
        {latest && !latest.isGitHubRelease && (
          <p role="note" className="mb-6 text-[13px] text-fg-2">
            No GitHub Release has been published, so there are no release notes. Tag <span className="font-mono">{latest.tag}</span> exists; the commit subjects below are the record.
          </p>
        )}

        <Section title={latest ? `Not in a release yet (since ${latest.tag})` : 'Not in a release yet'}>
          {!latest ? <p className="text-[13px] text-fg-3">No release has been tagged.</p> : unreleased.length === 0 ? (
            <p className="text-[13px] text-fg-3">Every script is at the version in {latest.tag}.</p>
          ) : (
            <table className="w-full text-[13px]">
              <thead><tr className="border-b border-line text-left">{['Tool', 'Script', `In ${latest.tag}`, 'Now'].map((h) => <th key={h} className="ah-label px-2 py-2 font-normal">{h}</th>)}</tr></thead>
              <tbody>
                {unreleased.map(({ t, v, r }) => (
                  <tr key={v.path} className="border-b border-line last:border-0">
                    <td className="px-2 py-1.5"><Link to={`/tools/${t.id}`} className="flex items-center gap-2 hover:underline"><IdChip id={t.id} /><span className="text-fg">{t.displayName}</span></Link></td>
                    <td className="px-2 py-1.5 font-mono text-[12px] text-fg-2">{v.fileName}</td>
                    <td className="px-2 py-1.5 font-mono text-[12px] text-fg-3">{r ? r.version ?? '?' : <Badge tone="skip">new</Badge>}</td>
                    <td className="px-2 py-1.5 font-mono text-[12px] text-fg">{v.version ?? '?'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Section>

        <Section className="mt-10" title="Releases">
          {c.releases.length === 0 ? <p className="text-[13px] text-fg-3">No release has been tagged.</p> : (
            <ul className="space-y-2 text-[13px]">
              {[...c.releases].reverse().map((r) => {
                const n = scripts.filter(({ v }) => v.releases.some((x) => x.tag === r.tag)).length;
                return (
                  <li key={r.tag} className="flex flex-wrap items-baseline gap-x-3">
                    <span className="font-mono text-fg">{r.tag}</span>
                    <span className="text-fg-3">{day(r.date)}</span>
                    <a href={commitUrl(r.commit)} target="_blank" rel="noopener noreferrer" className="font-mono text-[12px] text-blue-text hover:underline">{r.commit.slice(0, 7)}</a>
                    <span className="text-fg-2">{n} of {scripts.length} current scripts</span>
                    {r.isGitHubRelease ? <Badge tone="pass">GitHub Release</Badge> : <Badge tone="neutral">tag only</Badge>}
                  </li>
                );
              })}
            </ul>
          )}
        </Section>

        <Section className="mt-10" title="Script versions"
          actions={
            <select aria-label="Filter by tool" value={tool} onChange={(e) => setTool(e.target.value)} className="h-8 rounded-sm border border-line-strong bg-bg px-2 text-[13px]">
              <option value="">All tools</option>
              {c.tools.map((t) => <option key={t.id} value={t.id}>{t.id} · {t.displayName}</option>)}
            </select>
          }>
          <div className="overflow-x-auto">
            <table className="w-full text-[13px]">
              <thead><tr className="border-b border-line text-left">{['Date', 'Tool', 'Script', 'Version', 'Commit'].map((h) => <th key={h} className="ah-label px-2 py-2 font-normal">{h}</th>)}</tr></thead>
              <tbody>
                {history.map(({ t, v, e, previous }) => (
                  <tr key={v.path + e.commit} className="border-b border-line align-top last:border-0">
                    <td className="whitespace-nowrap px-2 py-1.5 font-mono text-[12px] text-fg-3">{day(e.date)}</td>
                    <td className="px-2 py-1.5"><IdChip id={t.id} /></td>
                    <td className="px-2 py-1.5 font-mono text-[12px] text-fg-2">{v.fileName}</td>
                    <td className="whitespace-nowrap px-2 py-1.5 font-mono text-[12px] text-fg">{previous ? <span className="text-fg-3">{previous} → </span> : null}{e.version}</td>
                    <td className="px-2 py-1.5 text-fg-2">
                      <a href={commitUrl(e.commit)} target="_blank" rel="noopener noreferrer" className="mr-2 font-mono text-[12px] text-blue-text hover:underline">{e.commit.slice(0, 7)}</a>{e.subject}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[12px] text-fg-3">History at each script's current path; a renamed script's earlier versions are under its old name in git.</p>
        </Section>
      </Page>
    </>
  );
}
