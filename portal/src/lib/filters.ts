import type { ApprovalState, Elevation, Language, Platform, RiskLevel, Tool, ValidationLevel } from '../types/catalog';
import { platformState } from './approval';

export interface ToolFilters {
  domain: string[];
  fn: string[];
  platform: Platform[];
  language: Language[];
  risk: RiskLevel[];
  elevation: Elevation[];
  /** a tool matches when ANY of its platforms has one of these levels */
  validation: ValidationLevel[];
  /** operational approval; a tool matches when ANY selected platform has one of these states */
  approval: (ApprovalState | 'none')[];
  rmm: boolean | null;
  whatIf: boolean | null;
  network: boolean | null;
}

export const EMPTY_FILTERS: ToolFilters = {
  domain: [], fn: [], platform: [], language: [], risk: [], elevation: [], validation: [], approval: [], rmm: null, whatIf: null, network: null,
};

const any = <T,>(selected: T[], values: T[]) => selected.length === 0 || values.some((v) => selected.includes(v));

export function matchesFilters(t: Tool, f: ToolFilters): boolean {
  if (!any(f.domain, [t.domain])) return false;
  if (!any(f.fn, [t.function])) return false;
  if (!any(f.platform, t.platforms)) return false;
  if (!any(f.language, t.languages)) return false;
  if (f.risk.length && (!t.riskLevel || !f.risk.includes(t.riskLevel))) return false;
  if (!any(f.elevation, [t.elevation])) return false;
  if (f.validation.length) {
    const levels = Object.entries(t.validation)
      .filter(([p]) => f.platform.length === 0 || f.platform.includes(p as Platform))
      .map(([, c]) => c!.level);
    if (!levels.some((l) => f.validation.includes(l))) return false;
  }
  if (f.approval.length) {
    const states = t.platforms.filter((p) => f.platform.length === 0 || f.platform.includes(p)).map((p) => platformState(t, p));
    if (!states.some((st) => f.approval.includes(st))) return false;
  }
  if (f.rmm !== null && t.variants.some((v) => v.supportsRmm) !== f.rmm) return false;
  if (f.whatIf !== null && t.variants.some((v) => v.supportsWhatIf) !== f.whatIf) return false;
  if (f.network !== null && (t.networkTraffic.length > 0) !== f.network) return false;
  return true;
}

export function activeFilterCount(f: ToolFilters): number {
  return (Object.values(f) as unknown[]).reduce<number>((n, v) => n + (Array.isArray(v) ? v.length : v === null ? 0 : 1), 0);
}

/** Filters <-> URL query (so a filtered list can be linked). */
export function filtersToParams(f: ToolFilters, q: string): URLSearchParams {
  const p = new URLSearchParams();
  if (q) p.set('q', q);
  for (const [k, v] of Object.entries(f)) {
    if (Array.isArray(v) && v.length) p.set(k, v.join(','));
    else if (typeof v === 'boolean') p.set(k, v ? '1' : '0');
  }
  return p;
}

export function filtersFromParams(p: URLSearchParams): { filters: ToolFilters; q: string } {
  const list = (k: string) => (p.get(k) ? p.get(k)!.split(',').filter(Boolean) : []);
  const bool = (k: string) => (p.get(k) === '1' ? true : p.get(k) === '0' ? false : null);
  return {
    q: p.get('q') ?? '',
    filters: {
      domain: list('domain'), fn: list('fn'), platform: list('platform') as Platform[], language: list('language') as Language[],
      risk: list('risk') as RiskLevel[], elevation: list('elevation') as Elevation[], validation: list('validation') as ValidationLevel[], approval: list('approval') as (ApprovalState | 'none')[],
      rmm: bool('rmm'), whatIf: bool('whatIf'), network: bool('network'),
    },
  };
}
