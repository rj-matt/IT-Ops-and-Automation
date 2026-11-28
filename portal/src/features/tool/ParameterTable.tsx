import type { ScriptVariant } from '../../types/catalog';
import { Badge } from '../../components/ui/badge';
import { EmptyState } from '../../components/PageHeader';
import { parametersFor } from '../../lib/command';

export function ParameterTable({ variant }: { variant: ScriptVariant }) {
  const params = parametersFor(variant);
  if (params.length === 0) return <EmptyState title="No parameters">This script takes no options.</EmptyState>;
  const fromHelp = variant.language === 'bash';
  return (
    <div className="overflow-hidden rounded-md border border-line bg-surface">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-[13px]">
          <thead>
            <tr className="border-b border-line text-left">
              <th className="px-4 py-2 font-normal ah-label">Parameter</th>
              <th className="px-2 py-2 font-normal ah-label">Type</th>
              <th className="px-2 py-2 font-normal ah-label">Default</th>
              <th className="px-2 py-2 font-normal ah-label">Allowed</th>
              <th className="px-4 py-2 font-normal ah-label">Description</th>
            </tr>
          </thead>
          <tbody>
            {params.map((p) => (
              <tr key={p.name} className="border-b border-line align-top last:border-0">
                <td className="whitespace-nowrap px-4 py-2.5">
                  <span className="font-mono text-[12.5px] text-teal">{p.flag}</span>
                  {p.argName && <span className="ml-1 font-mono text-[11.5px] text-fg-3">{p.argName}</span>}
                  <div className="mt-1 flex flex-wrap gap-1">
                    {p.mandatory && <Badge tone="blue">Required</Badge>}
                    {p.mandatoryIn.map((s) => <Badge key={s} tone="blue">Required in “{s}”</Badge>)}
                    {p.optionalIn.map((s) => <Badge key={s}>Set “{s}”</Badge>)}
                    {p.sendsTraffic && <Badge tone="warn">Network</Badge>}
                  </div>
                </td>
                <td className="px-2 py-2.5 font-mono text-[12px] text-fg-2">{p.kind}{p.type && p.type !== p.argName ? <div className="text-[11px] text-fg-3">{p.type}</div> : null}</td>
                <td className="px-2 py-2.5 font-mono text-[12px] text-fg-2">{p.default ? p.default.text : <span className="text-fg-3">—</span>}</td>
                <td className="px-2 py-2.5 text-[12px] text-fg-2">
                  {p.range && <div className="font-mono">{p.range.min}–{p.range.max}</div>}
                  {p.validateSet && <div className="font-mono">{p.validateSet.join(' | ')}</div>}
                  {p.pattern && <div className="break-all font-mono text-[11px] text-fg-3">/{p.pattern}/</div>}
                  {p.aliases?.length ? <div className="text-fg-3">alias {p.aliases.map((a) => '-' + a).join(', ')}</div> : null}
                  {!p.range && !p.validateSet && !p.pattern && !p.aliases?.length && <span className="text-fg-3">—</span>}
                </td>
                <td className="px-4 py-2.5 text-[12.5px] leading-relaxed text-fg-2">
                  {p.help || <span className="italic text-fg-3">Not documented</span>}
                  {(p.excludes.length > 0 || (p.requires?.length ?? 0) > 0) && (
                    <div className="mt-1 text-[11.5px] text-fg-3">
                      {p.excludes.length > 0 && <>Not with {p.excludes.join(', ')}. </>}
                      {(p.requires ?? []).map((r) => (r === 'rmm' ? 'RMM mode only. ' : `Needs ${r}. `))}
                    </div>
                  )}
                  {p.builderRestricted && <div className="mt-1 text-[11.5px] text-warn">Command builder: {p.builderRestricted.replace(/^single-value:\s*/, 'one value only. ')}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-line px-4 py-2.5 text-[12px] text-fg-3">
        {fromHelp
          ? 'Read from the script header (Usage and Options). Ranges and defaults come from the help text; the script itself is the authority.'
          : "Read with PowerShell's parser from the param() block, the comment-based help and the script's own range checks."}
      </p>
    </div>
  );
}
