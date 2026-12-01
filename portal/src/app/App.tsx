import { useEffect, useState } from 'react';
import { HashRouter, Route, Routes } from 'react-router-dom';
import { loadPublishedState, type PublishedState } from '../lib/data';
import type { Catalog } from '../types/catalog';
import { CatalogProvider, useCatalog } from './catalog';
import { SettingsProvider } from './settings';
import { Layout } from './Layout';
import { TooltipProvider } from '../components/ui/tooltip';
import { Overview } from '../features/overview/Overview';
import { Explorer } from '../features/explorer/Explorer';
import { ToolPage } from '../features/tool/ToolPage';
import { BuilderPage } from '../features/builder/BuilderPage';
import { AnalyzerPage } from '../features/analyzer/AnalyzerPage';
import { RunbooksPage } from '../features/runbooks/RunbooksPage';
import { WorkflowsPage } from '../features/troubleshooting/WorkflowsPage';
import { CompatibilityPage } from '../features/compatibility/CompatibilityPage';
import { ChangelogPage } from '../features/releases/ChangelogPage';
import { NotFound } from '../features/NotFound';

function Loaded() {
  const { catalog, error } = useCatalog();
  // When this page is a release inside the published folder: is it still the current one?
  const [published, setPublished] = useState<PublishedState | null>(null);
  useEffect(() => { if (!import.meta.env.DEV && import.meta.env.MODE !== 'test') void loadPublishedState().then(setPublished); }, []);
  const revoked = catalog && published?.revoked.find((r) => r.release === catalog.release.id);
  if (revoked) {
    return (
      <div className="grid min-h-screen place-items-center p-6 text-center">
        <div className="max-w-[560px]">
          <div className="ah-eyebrow mb-2">Automation Hub</div>
          <p className="text-fg">Release {revoked.release} was revoked on {revoked.date}.</p>
          <p className="mt-1 text-[13px] text-fg-2">{revoked.reason}</p>
          <p className="mt-3 text-[13px] text-fg-2">Nothing from it is shown. <a className="text-blue-text hover:underline" href="../../Open%20Automation%20Hub.html">Open the current release</a>.</p>
        </div>
      </div>
    );
  }
  if (error) {
    return (
      <div className="grid min-h-screen place-items-center p-6 text-center">
        <div className="max-w-[560px]">
          <div className="ah-eyebrow mb-2">Automation Hub</div>
          <p className="text-fg">{error.integrity ? 'This release is incomplete, still synchronizing, or was changed.' : 'The script catalog could not be loaded.'}</p>
          <p className="mt-1 font-mono text-[12px] text-fg-3">{error.message}</p>
          {error.integrity && (
            <p className="mt-3 text-[13px] text-fg-2">
              Nothing from it is shown. Wait for OneDrive to finish synchronizing and reload, or{' '}
              <a className="text-blue-text hover:underline" href="../../Open%20Automation%20Hub.html?previous=1">open the previous release</a>{' '}
              from the published folder.
            </p>
          )}
        </div>
      </div>
    );
  }
  if (!catalog) {
    return <div className="grid min-h-screen place-items-center text-[13px] text-fg-3" role="status">Loading catalog…</div>;
  }
  const stale = published && catalog && published.release !== catalog.release.id;
  return (
    <>
    {stale && (
      <div role="alert" className="border-b border-warn bg-warn-soft px-4 py-2 text-center text-[13px] text-fg">
        This is release {catalog.release.id}; the current release is {published.release}.{' '}
        <a className="text-blue-text underline" href="../../Open%20Automation%20Hub.html">Open the current release</a>.
      </div>
    )}
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="tools" element={<Explorer />} />
        <Route path="domains/:domain" element={<Explorer />} />
        <Route path="tools/:id" element={<ToolPage />} />
        <Route path="tools/:id/:tab" element={<ToolPage />} />
        <Route path="builder" element={<BuilderPage />} />
        <Route path="builder/:id" element={<BuilderPage />} />
        <Route path="analyzer" element={<AnalyzerPage />} />
        <Route path="runbooks" element={<RunbooksPage />} />
        <Route path="runbooks/:id" element={<RunbooksPage />} />
        <Route path="workflows" element={<WorkflowsPage />} />
        <Route path="workflows/:id" element={<WorkflowsPage />} />
        <Route path="compatibility" element={<CompatibilityPage />} />
        <Route path="changelog" element={<ChangelogPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
    </>
  );
}

export function App({ catalog }: { catalog?: Catalog }) {
  return (
    <SettingsProvider>
      <CatalogProvider initial={catalog}>
        <TooltipProvider>
          <HashRouter>
            <Loaded />
          </HashRouter>
        </TooltipProvider>
      </CatalogProvider>
    </SettingsProvider>
  );
}
