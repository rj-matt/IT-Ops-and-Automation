import { ShieldCheck, ShieldAlert, Wrench, Lock, KeyRound, User, Cloud, CircleDashed, CircleCheck, CircleX, CircleSlash, FlaskConical, BadgeCheck, Ban } from 'lucide-react';
import type { ApprovalState, Elevation, Platform, RiskLevel, ValidationCell, ValidationLevel, ValidationOutcome } from '../types/catalog';
import { STATE_LABEL, STATE_TEXT } from '../lib/approval';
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
  run: { label: 'Passed: real run', tone: 'pass', text: 'Run for real on this platform and passed (passive, without admin unless noted). Not the same as validated on client systems.' },
  ci: { label: 'Passed: CI runner', tone: 'info', text: 'Run for real on a clean GitHub-hosted runner and passed, in its passive / plan-only / refusal form only.' },
  mocked: { label: 'Simulated: mocked', tone: 'skip', text: 'Only the logic was tested, against stand-in commands. Never run against a real system or tenant.' },
  stubbed: { label: 'Simulated: stubbed', tone: 'skip', text: 'Only the logic was tested, against stub commands and a fake file system.' },
  'not-run': { label: 'Not run', tone: 'warn', text: 'No run of any kind recorded on this platform.' },
  none: { label: 'No version', tone: 'neutral', text: 'There is no script for this platform.' },
};

const OUTCOME: Record<ValidationOutcome, { label: string; tone: 'pass' | 'info' | 'skip' | 'warn' | 'fail' | 'neutral'; icon: typeof ShieldCheck }> = {
  passed: { label: 'Passed', tone: 'pass', icon: CircleCheck },
  failed: { label: 'Failed', tone: 'fail', icon: CircleX },
  skipped: { label: 'Skipped', tone: 'warn', icon: CircleSlash },
  untested: { label: 'Untested', tone: 'warn', icon: CircleDashed },
  simulated: { label: 'Simulated only', tone: 'skip', icon: FlaskConical },
  'not-applicable': { label: 'No version', tone: 'neutral', icon: CircleDashed },
};

/** Outcome first (passed / failed / skipped / untested / simulated), then how it was run. */
export function ValidationBadge({ cell, detailed = false }: { cell?: ValidationCell; detailed?: boolean }) {
  if (!cell) return <Badge tone="warn"><CircleDashed />Not recorded</Badge>;
  const o = OUTCOME[cell.outcome];
  const Icon = o.icon;
  const how = cell.outcome === 'passed' ? (cell.level === 'run' ? 'real run' : 'CI runner') : cell.outcome === 'simulated' ? cell.level : cell.outcome === 'skipped' ? cell.qualifier : undefined;
  return (
    <Tooltip content={<span><span className="block">{VALIDATION[cell.level].text}</span><span className="mt-1 block font-mono text-[11px] text-fg-2">final-summary.md: {cell.text}</span></span>}>
      <Badge tone={o.tone} tabIndex={0}><Icon />{o.label}{how && (detailed || cell.outcome !== 'skipped') ? <span className="font-normal opacity-80">· {how}</span> : null}</Badge>
    </Tooltip>
  );
}

const APPROVAL: Record<ApprovalState | 'none', { tone: 'pass' | 'info' | 'fail' | 'neutral'; icon: typeof ShieldCheck; short: string }> = {
  production: { tone: 'pass', icon: BadgeCheck, short: 'Production' },
  pilot: { tone: 'info', icon: FlaskConical, short: 'Pilot only' },
  revoked: { tone: 'fail', icon: Ban, short: 'Revoked' },
  none: { tone: 'neutral', icon: CircleDashed, short: 'Not approved' },
};

/** Operational approval (docs/operations/approvals.yml). Separate from validation and releases. */
export function ApprovalBadge({ state, compact = false, detail }: { state: ApprovalState | 'none'; compact?: boolean; detail?: string }) {
  const a = APPROVAL[state];
  const Icon = a.icon;
  return (
    <Tooltip content={<span><span className="block">{STATE_TEXT[state]}</span>{detail ? <span className="mt-1 block text-[11.5px] text-fg-2">{detail}</span> : null}<span className="mt-1 block font-mono text-[11px] text-fg-2">docs/operations/approvals.yml</span></span>}>
      <Badge tone={a.tone} tabIndex={0}><Icon />{compact ? a.short : STATE_LABEL[state]}</Badge>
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
