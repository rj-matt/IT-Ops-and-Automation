import { ShieldCheck, ShieldAlert, Wrench, Lock, KeyRound, User, Cloud, CircleDashed } from 'lucide-react';
import type { Elevation, Platform, RiskLevel, ValidationCell, ValidationLevel } from '../types/catalog';
import { Badge } from './ui/badge';
import { Tooltip } from './ui/tooltip';
import { cn } from '../lib/utils';

const PLATFORM_SHORT: Record<Platform, string> = { Windows: 'WIN', macOS: 'MAC', Linux: 'LNX' };

export function PlatformChips({ platforms, className }: { platforms: Platform[]; className?: string }) {
  const all: Platform[] = ['Windows', 'macOS', 'Linux'];
  return (
    <span className={cn('inline-flex items-center gap-px font-mono text-[10px] tracking-wide', className)} aria-label={`Platforms: ${platforms.join(', ')}`}>
      {all.map((p) => (
        <span key={p} title={p}
          className={cn('rounded-[3px] px-1 py-px', platforms.includes(p) ? 'bg-hover text-fg-2' : 'text-fg-disabled')}>
          {PLATFORM_SHORT[p]}
        </span>
      ))}
    </span>
  );
}

const RISK: Record<RiskLevel, { tone: 'neutral' | 'warn' | 'fail'; icon: typeof ShieldCheck; text: string }> = {
  'Read-Only': { tone: 'neutral', icon: ShieldCheck, text: 'Reads only; changes nothing.' },
  Safe: { tone: 'warn', icon: Wrench, text: 'Changes something, reversibly (for example restarts services). Plan first with -WhatIf.' },
  Elevated: { tone: 'fail', icon: ShieldAlert, text: 'Makes meaningful changes; some cannot be undone. Read the plan before typing YES.' },
  Destructive: { tone: 'fail', icon: ShieldAlert, text: 'Irreversible.' },
};

export function RiskBadge({ risk }: { risk?: RiskLevel }) {
  if (!risk) return <Badge tone="skip"><CircleDashed />Risk not documented</Badge>;
  const r = RISK[risk];
  const Icon = r.icon;
  return (
    <Tooltip content={r.text}>
      <Badge tone={r.tone} tabIndex={0}><Icon />{risk === 'Read-Only' ? 'Read-only' : risk}</Badge>
    </Tooltip>
  );
}

const ELEVATION: Record<Elevation, { label: string; icon: typeof Lock; tone: 'neutral' | 'warn' | 'info' | 'skip' }> = {
  none: { label: 'No admin', icon: User, tone: 'neutral' },
  recommended: { label: 'Admin optional', icon: KeyRound, tone: 'neutral' },
  required: { label: 'Admin required', icon: Lock, tone: 'warn' },
  'cloud-role': { label: 'M365 role', icon: Cloud, tone: 'info' },
  user: { label: 'Signed-in user', icon: User, tone: 'neutral' },
  unknown: { label: 'Not documented', icon: CircleDashed, tone: 'skip' },
};

export function ElevationBadge({ elevation, detail }: { elevation: Elevation; detail?: string }) {
  const e = ELEVATION[elevation];
  const Icon = e.icon;
  const badge = <Badge tone={e.tone} tabIndex={detail ? 0 : undefined}><Icon />{e.label}</Badge>;
  return detail ? <Tooltip content={detail}>{badge}</Tooltip> : badge;
}

export const VALIDATION: Record<ValidationLevel, { label: string; tone: 'pass' | 'info' | 'skip' | 'warn' | 'neutral'; text: string }> = {
  run: { label: 'Run', tone: 'pass', text: 'Run for real on this platform (passive, without admin unless noted). Not yet validated on client hardware.' },
  ci: { label: 'CI only', tone: 'info', text: 'Run for real on a clean GitHub-hosted runner in its passive / -WhatIf / refusal form only. Hand tests still apply.' },
  mocked: { label: 'Mocked', tone: 'skip', text: 'Logic run against stand-in cmdlets; never run against a real system or tenant.' },
  stubbed: { label: 'Stubbed', tone: 'skip', text: 'Logic run against stub commands and a fake file system only.' },
  'not-run': { label: 'Not run', tone: 'warn', text: 'Not run on this platform yet.' },
  none: { label: 'n/a', tone: 'neutral', text: 'No version for this platform.' },
};

export function ValidationBadge({ cell }: { cell?: ValidationCell }) {
  if (!cell) return <Badge tone="skip">Not recorded</Badge>;
  const v = VALIDATION[cell.level];
  return (
    <Tooltip content={<span><span className="block">{v.text}</span><span className="mt-1 block font-mono text-[11px] text-fg-2">final-summary.md: {cell.text}</span></span>}>
      <Badge tone={v.tone} tabIndex={0}>{v.label}</Badge>
    </Tooltip>
  );
}

const STATUS_TONE = { PASS: 'pass', WARN: 'warn', FAIL: 'fail', INFO: 'info', SKIPPED: 'skip', ERROR: 'error' } as const;
export type Status = keyof typeof STATUS_TONE;

export function StatusBadge({ status }: { status: string }) {
  const tone = STATUS_TONE[status as Status] ?? 'neutral';
  return <Badge tone={tone} mono className="min-w-[58px] justify-center">{status}</Badge>;
}

export function statusColor(status: string): string {
  const map: Record<string, string> = {
    PASS: 'var(--ah-pass)', WARN: 'var(--ah-warn)', FAIL: 'var(--ah-fail)', INFO: 'var(--ah-info)', SKIPPED: 'var(--ah-skip)', ERROR: 'var(--ah-error)',
  };
  return map[status] ?? 'var(--ah-text-3)';
}

export function IdChip({ id, className }: { id: string; className?: string }) {
  return <span className={cn('inline-flex h-5 min-w-[40px] items-center justify-center rounded-[3px] border border-teal/25 bg-teal-soft px-1 font-mono text-[11px] font-medium text-teal-light', className)}>{id}</span>;
}
