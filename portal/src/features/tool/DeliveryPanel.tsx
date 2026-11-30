import { Link } from 'react-router-dom';
import { CircleCheck, CircleDashed, CircleMinus, CircleSlash, Clock, Download, PackageOpen, SquareTerminal } from 'lucide-react';
import type { DeliveryMethod, DeliveryStatus, Platform, ScriptVariant, Tool } from '../../types/catalog';
import { Badge } from '../../components/ui/badge';
import { buttonVariants } from '../../components/ui/button';
import { formatBytes } from '../../lib/utils';
import { VerifiedDownload } from '../../components/VerifiedDownload';
import { useLoadedCatalog } from '../../app/catalog';
import { platformState } from '../../lib/approval';

const LABEL: Record<DeliveryMethod['id'], string> = {
  command: 'Generate execution command',
  paste: 'Copy configured script (self-extracting block)',
  'raw-paste': 'Paste the script text into a shell',
  download: 'Download standalone script',
  package: 'Download package with dependencies',
  rmm: 'RMM execution',
  'remote-shell': 'Remote shell on the endpoint',
};

const STATUS: Record<DeliveryStatus, { label: string; tone: 'pass' | 'warn' | 'skip' | 'fail' | 'neutral'; icon: typeof CircleCheck }> = {
  supported: { label: 'Supported', tone: 'pass', icon: CircleCheck },
  conditional: { label: 'With conditions', tone: 'warn', icon: CircleDashed },
  pending: { label: 'Pending verification', tone: 'skip', icon: Clock },
  unsupported: { label: 'Not supported', tone: 'fail', icon: CircleSlash },
  'not-applicable': { label: 'Not applicable', tone: 'neutral', icon: CircleMinus },
};

const ORDER: DeliveryMethod['id'][] = ['command', 'paste', 'package', 'download', 'rmm', 'remote-shell', 'raw-paste'];

export function DeliveryStatusBadge({ status }: { status: DeliveryStatus }) {
  const s = STATUS[status];
  const Icon = s.icon;
  return <Badge tone={s.tone}><Icon />{s.label}</Badge>;
}

export function DeliveryPanel({ tool, variant, platform }: { tool: Tool; variant: ScriptVariant; platform: Platform }) {
  const methods = [...(variant.delivery[platform] ?? [])].sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id));
  const pkg = variant.packages[platform];
  const canPaste = methods.some((m) => m.id === 'paste' && (m.status === 'supported' || m.status === 'conditional'));
  const c = useLoadedCatalog();
  const approved = platformState(tool, platform) === 'production';
  const rmmMethod = methods.find((m) => m.id === 'rmm');
  return (
    <div>
      {!approved && (
        <p className="mb-4 text-[12.5px] text-fg-2">
          Downloads and commands are available for evaluation and the internal pilot. This version is <span className="font-medium text-fg">not approved for production customer environments</span> on {platform}.
        </p>
      )}
      <div className="mb-5 flex flex-wrap items-center gap-2">
        <Link to={`/builder/${tool.id}?platform=${platform}`} className={buttonVariants({ variant: 'primary' })}><SquareTerminal />{canPaste ? 'Build command or paste block' : 'Build command'}</Link>
        {pkg && <VerifiedDownload sha256={pkg.sha256} name={pkg.path.split('/').pop()!} className={buttonVariants({ variant: 'secondary' })}><PackageOpen />Package <span className="font-mono text-[11px] text-fg-3">{formatBytes(pkg.bytes)}</span></VerifiedDownload>}
        <VerifiedDownload sha256={variant.sha256} name={variant.fileName} className={buttonVariants({ variant: 'ghost' })}><Download />{variant.fileName}</VerifiedDownload>
        <span className="text-[12.5px] text-fg-3">
          Runs on {tool.runOn === 'technician' ? 'the technician’s computer' : tool.runOn === 'either' ? 'any computer with the results' : 'the computer being checked'}.
        </span>
      </div>
      <div className="divide-y divide-line border-y border-line">
        {methods.map((m) => (
          <div key={m.id} className="grid grid-cols-[minmax(0,240px)_150px_minmax(0,1fr)] gap-x-6 gap-y-1 py-3 max-md:grid-cols-1">
            <div className="text-[14px] font-medium text-fg">{LABEL[m.id]}</div>
            <div><DeliveryStatusBadge status={m.status} /></div>
            <div className="text-[13px] leading-relaxed text-fg-2">
              <p>{m.summary}</p>
              {m.reasons.length > 0 && <ul className="mt-1 space-y-0.5 text-[12.5px] text-fg-3">{m.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
            </div>
          </div>
        ))}
      </div>
      {rmmMethod && rmmMethod.status !== 'not-applicable' && rmmMethod.status !== 'unsupported' && c.rmmPlatforms.length > 0 && (
        <div className="mt-4 text-[12.5px] text-fg-3">
          <span className="ah-label mr-2">RMM platforms</span>
          {c.rmmPlatforms.map((r) => {
            const f = r.findings.filter((x) => x.tool === tool.id && x.platform === platform);
            return <span key={r.id} className="mr-3">{r.name}: {f.length ? f.map((x) => `${x.result} (${x.testedOn})`).join(', ') : 'not acceptance-tested'}{r.status === 'unconfirmed' ? ' · use not confirmed' : ''}</span>;
          })}
        </div>
      )}
      {methods.some((m) => m.id === 'paste' && m.status !== 'not-applicable') && c.endpointSecurity.length > 0 && (
        <div className="mt-2 text-[12.5px] text-fg-3">
          <span className="ah-label mr-2">Endpoint security</span>
          {c.endpointSecurity.map((e) => {
            const f = e.findings.filter((x) => x.platform === platform);
            return <span key={e.id} className="mr-3">{e.name}: {f.length ? f.map((x) => `${x.method} ${x.result} (${x.testedOn})`).join(', ') : 'not acceptance-tested'}{e.status === 'unconfirmed' ? ' · use not confirmed' : ''}</span>;
          })}
        </div>
      )}
      {pkg && (
        <p className="mt-4 text-[12.5px] text-fg-3">
          Package <span className="font-mono">{pkg.path.split('/').pop()}</span>: {pkg.files.join(', ')}. <span className="font-mono">sha256 {pkg.sha256.slice(0, 16)}…</span>
        </p>
      )}
      <p className="mt-2 text-[12.5px] text-fg-3">Statuses come from the script’s code and the README (see <span className="font-mono">docs/portal/delivery.md</span>); “Pending verification” forms are held back until hand-tested on that platform.</p>
    </div>
  );
}
