import { Link } from 'react-router-dom';
import type { Tool } from '../types/catalog';
import { ApprovalBadge, IdChip, PlatformChips, RiskBadge } from './badges';

/** One row of the Tool Library: a flat, aligned line rather than a card. */
export function ToolRow({ tool }: { tool: Tool }) {
  return (
    <Link to={`/tools/${tool.id}`}
      className="group grid grid-cols-[56px_minmax(0,1fr)_140px_118px_104px_128px] items-center gap-4 border-b border-line px-3 py-3 transition-colors duration-[var(--ah-fast)] last:border-b-0 hover:bg-hover max-lg:grid-cols-[56px_minmax(0,1fr)_104px_128px] max-sm:grid-cols-[56px_minmax(0,1fr)]">
      <IdChip id={tool.id} />
      <span className="min-w-0">
        <span className="block truncate text-[14px] font-medium text-fg">{tool.displayName}</span>
        <span className="mt-0.5 block truncate text-[13px] text-fg-3 group-hover:text-fg-2">{tool.purpose ?? tool.variants[0]?.synopsis}</span>
      </span>
      <span className="truncate text-[13px] text-fg-2 max-lg:hidden">{tool.functionLabel}{tool.category ? <span className="text-fg-3"> · {tool.category}</span> : null}</span>
      <span className="max-lg:hidden"><PlatformChips platforms={tool.platforms} /></span>
      <span className="max-sm:hidden">{tool.changesSystem ? <RiskBadge risk={tool.riskLevel} /> : <span className="text-[12.5px] text-fg-3">Read-only</span>}</span>
      <span className="max-sm:hidden"><ApprovalBadge state={tool.approval.summary} compact /></span>
    </Link>
  );
}
