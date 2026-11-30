import { useState, type ReactNode } from 'react';
import { loadFileBytes, saveBytes } from '../lib/data';
import { cn } from '../lib/utils';

/**
 * A download whose bytes are loaded from the release and checked against the catalog's SHA-256
 * before the browser saves them. Works when the portal is opened from disk and on a web host.
 */
export function VerifiedDownload({ sha256, name, children, className, title }: { sha256: string | undefined; name: string; children: ReactNode; className?: string; title?: string }) {
  const [state, setState] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null });
  const go = async () => {
    if (!sha256) { setState({ busy: false, error: `${name} is not in this release.` }); return; }
    setState({ busy: true, error: null });
    try {
      saveBytes(await loadFileBytes(sha256, name), name);
      setState({ busy: false, error: null });
    } catch (e) {
      setState({ busy: false, error: e instanceof Error ? e.message : String(e) });
    }
  };
  return (
    <>
      <button type="button" onClick={go} disabled={state.busy} title={title ?? `Download ${name} (checked against this release's SHA-256)`} className={cn(className, state.busy && 'opacity-60')}>{children}</button>
      {state.error && <span role="alert" className="text-[12px] text-fail">{state.error}</span>}
    </>
  );
}
