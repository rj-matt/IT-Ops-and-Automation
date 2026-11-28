import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import type { Catalog, Tool } from '../types/catalog';

interface CatalogState {
  catalog: Catalog | null;
  error: string | null;
  tool: (id: string | undefined) => Tool | undefined;
}

const Ctx = createContext<CatalogState>({ catalog: null, error: null, tool: () => undefined });

export function CatalogProvider({ children, initial }: { children: ReactNode; initial?: Catalog }) {
  const [catalog, setCatalog] = useState<Catalog | null>(initial ?? null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initial) return;
    let cancelled = false;
    fetch(`${import.meta.env.BASE_URL}catalog.json`, { cache: 'no-cache' })
      .then((r) => {
        if (!r.ok) throw new Error(`catalog.json: HTTP ${r.status}`);
        return r.json() as Promise<Catalog>;
      })
      .then((c) => { if (!cancelled) setCatalog(c); })
      .catch((e: unknown) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, [initial]);

  const value = useMemo<CatalogState>(() => {
    const byId = new Map((catalog?.tools ?? []).map((t) => [t.id.toLowerCase(), t]));
    return { catalog, error, tool: (id) => (id ? byId.get(id.toLowerCase()) : undefined) };
  }, [catalog, error]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useCatalog() {
  return useContext(Ctx);
}

/** For pages: the catalog is loaded by the time they render (App shows a loading state). */
export function useLoadedCatalog(): Catalog & { tool: CatalogState['tool'] } {
  const { catalog, tool } = useContext(Ctx);
  if (!catalog) throw new Error('catalog not loaded');
  return { ...catalog, tool };
}
