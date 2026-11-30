// Command generation for the Automation Hub command builder.
//
// Rules (see ARCHITECTURE.md, "Command builder"):
// - Only parameters the script declares are offered; nothing is invented.
// - Each execution context has one quoting rule. Values a context cannot pass safely are
//   REJECTED with a message instead of being escaped in a way nobody has verified.
// - "powershell.exe -File" passes a list as one string: lists are only offered there for
//   parameters the script splits on commas itself (detected in the script), one value otherwise.
// - Nothing is ever executed. The output is text for the technician to copy.

import type { DryRun, Platform, ScriptParameter, ScriptVariant, Tool } from '../types/catalog';
import { normalizeName } from './names';

export type ContextId = 'powershell-file' | 'powershell-session' | 'rmm-windows' | 'pwsh' | 'bash' | 'rmm-unix' | 'paste-windows' | 'paste-unix';

export interface ExecutionContext {
  id: ContextId;
  label: string;
  description: string;
  /** source of this invocation form */
  documentedIn: string;
  /** true when the form passes arguments through powershell.exe/pwsh -File */
  viaFile: boolean;
  rmm: boolean;
}

export const CONTEXTS: Record<ContextId, ExecutionContext> = {
  'powershell-file': {
    id: 'powershell-file', label: 'PowerShell window', viaFile: true, rmm: false,
    description: 'Paste into a PowerShell window opened in the toolkit folder. The one-time -ExecutionPolicy Bypass applies to this process only.',
    documentedIn: 'README.md, Home Network Audit Runbook (Windows PCs, step 2)',
  },
  'powershell-session': {
    id: 'powershell-session', label: 'Existing PowerShell session', viaFile: false, rmm: false,
    description: 'Run the script directly in a PowerShell session where scripts are already allowed (for example after Unblock-File).',
    documentedIn: 'docs/toolkit-review/final-summary.md, Outstanding hand tests',
  },
  'rmm-windows': {
    id: 'rmm-windows', label: 'RMM shell step (Windows)', viaFile: true, rmm: true,
    description: 'A shell-command step of an RMM agent procedure, run as SYSTEM. Copy the toolkit to the device first.',
    documentedIn: 'README.md, Running from an RMM',
  },
  pwsh: {
    id: 'pwsh', label: 'pwsh (macOS / Linux)', viaFile: true, rmm: false,
    description: 'PowerShell 7 from a macOS or Linux terminal, in the toolkit folder.',
    documentedIn: 'README.md, Microsoft 365 (C1, C2, C4, C5); final-summary.md hand test 4',
  },
  bash: {
    id: 'bash', label: 'Terminal (bash)', viaFile: false, rmm: false,
    description: 'Paste into Terminal in the toolkit folder. Scripts run with bash, so they do not need to be executable.',
    documentedIn: 'README.md, Home Network Audit Runbook (Macs, Linux computers)',
  },
  'paste-windows': {
    id: 'paste-windows', label: 'Self-extracting block (PowerShell)', viaFile: true, rmm: false,
    description: 'One block to paste into a remote PowerShell session on the computer: it writes the script to a new TEMP folder, checks its SHA-256, runs it as a file with these options, then removes the folder.',
    documentedIn: 'docs/portal/delivery.md (portal form; see its verification status)',
  },
  'paste-unix': {
    id: 'paste-unix', label: 'Self-extracting block (bash)', viaFile: false, rmm: false,
    description: 'One block to paste into a remote terminal on the computer: it writes the script to a new temporary folder, checks its SHA-256, runs it with bash with these options, then removes the folder.',
    documentedIn: 'docs/portal/delivery.md (portal form; see its verification status)',
  },
  'rmm-unix': {
    id: 'rmm-unix', label: 'RMM shell step (macOS / Linux)', viaFile: false, rmm: true,
    description: 'A shell-command step of an RMM agent procedure, run as root. Copy the toolkit to the device first.',
    documentedIn: 'README.md, Running from an RMM',
  },
};

/** Delivery status of a method on a platform, from the catalog. */
export function deliveryOf(variant: ScriptVariant, platform: Platform, id: string) {
  return variant.delivery?.[platform]?.find((d) => d.id === id);
}

const usable = (status?: string) => status === 'supported' || status === 'conditional';

/** Contexts the builder offers, in order. Unsupported or unverified forms are not offered. */
export function contextsFor(variant: ScriptVariant, platform: Platform): ExecutionContext[] {
  const rmm = usable(deliveryOf(variant, platform, 'rmm')?.status ?? (variant.supportsRmm ? 'supported' : 'unsupported'));
  const paste = usable(deliveryOf(variant, platform, 'paste')?.status);
  if (variant.language === 'bash') return [CONTEXTS.bash, ...(paste ? [CONTEXTS['paste-unix']] : []), ...(rmm ? [CONTEXTS['rmm-unix']] : [])];
  if (platform === 'Windows') {
    return [CONTEXTS['powershell-file'], CONTEXTS['powershell-session'], ...(paste ? [CONTEXTS['paste-windows']] : []), ...(rmm ? [CONTEXTS['rmm-windows']] : [])];
  }
  return [CONTEXTS.pwsh];
}

/** Contexts that exist for this script but are held back, with the reason (shown, not offered). */
export function heldContexts(variant: ScriptVariant, platform: Platform): { context: ExecutionContext; status: string; reasons: string[] }[] {
  const out: { context: ExecutionContext; status: string; reasons: string[] }[] = [];
  const paste = deliveryOf(variant, platform, 'paste');
  if (paste && !usable(paste.status) && paste.status !== 'not-applicable') {
    out.push({ context: CONTEXTS[variant.language === 'bash' ? 'paste-unix' : 'paste-windows'], status: paste.status, reasons: paste.reasons });
  }
  const rmm = deliveryOf(variant, platform, 'rmm');
  if (rmm && !usable(rmm.status) && variant.supportsRmm) {
    out.push({ context: CONTEXTS[variant.language === 'bash' ? 'rmm-unix' : 'rmm-windows'], status: rmm.status, reasons: rmm.reasons });
  }
  return out;
}

export interface BuilderSettings {
  /** Windows toolkit folder for interactive use; '' = the current folder (".\") */
  windowsRoot: string;
  /** macOS/Linux toolkit folder for interactive use; '' = the current folder */
  unixRoot: string;
  /** toolkit folder on RMM-managed devices */
  rmmWindowsRoot: string;
  rmmUnixRoot: string;
  useSudo: boolean;
}

export const DEFAULT_SETTINGS: BuilderSettings = {
  windowsRoot: '',
  unixRoot: '',
  rmmWindowsRoot: 'C:\\MSP-Toolkit',
  rmmUnixRoot: '/opt/msp-toolkit',
  useSudo: false,
};

/** Value per parameter name: boolean for switches, string for scalars, string[] for lists. */
export type Values = Record<string, boolean | string | string[] | undefined>;

export interface BuildInput {
  tool: Tool;
  variant: ScriptVariant;
  platform: Platform;
  context: ContextId;
  parameterSet?: string;
  values: Values;
  settings: BuilderSettings;
}

export interface Issue {
  param?: string;
  message: string;
}

export interface BuildResult {
  command: string | null;
  /** the quoted arguments alone (for paste blocks) */
  args: string[];
  errors: Issue[];
  warnings: string[];
  notes: string[];
  explanation: string[];
}

// ---------------------------------------------------------------------------------------------
// Parameters offered

/** A synthetic -WhatIf for PowerShell scripts with SupportsShouldProcess (a common parameter). */
export const WHATIF_PARAM: ScriptParameter = {
  name: 'WhatIf', flag: '-WhatIf', kind: 'switch', mandatory: false, mandatoryIn: [], optionalIn: [],
  excludes: [], requires: [], source: 'ast',
  help: 'Show the current state and the plan only; change nothing. Provided by SupportsShouldProcess.',
};

export function parametersFor(variant: ScriptVariant, parameterSet?: string): ScriptParameter[] {
  const list = variant.parameters.filter((p) => {
    const sets = [...p.mandatoryIn, ...p.optionalIn];
    return sets.length === 0 || !parameterSet || sets.includes(parameterSet);
  });
  if (variant.language === 'powershell' && variant.supportsWhatIf && !list.some((p) => p.name === 'WhatIf')) list.push(WHATIF_PARAM);
  return list;
}

/** Dry-run support of this script on this platform (absent: the script has no dry-run switch). */
export function dryRunOf(variant: ScriptVariant, platform: Platform): DryRun | undefined {
  return variant.dryRun?.[platform];
}

/** True for the -WhatIf / --what-if parameter. */
export function isDryRunParam(p: ScriptParameter) {
  return normalizeName(p.name) === 'whatif';
}

export function isRequired(p: ScriptParameter, parameterSet?: string) {
  return p.mandatory || (!!parameterSet && p.mandatoryIn.includes(parameterSet));
}

export function isRmmParam(p: ScriptParameter) {
  return normalizeName(p.name) === 'rmm';
}

function isSet(v: Values[string]): boolean {
  if (v === undefined || v === false) return false;
  if (Array.isArray(v)) return v.some((x) => x.trim() !== '');
  if (typeof v === 'string') return v.trim() !== '';
  return v === true;
}

/** Restriction applying in this context ("single-value" for -File lists), if any. */
export function restrictionIn(p: ScriptParameter, ctx: ExecutionContext): string | null {
  if (!p.builderRestricted) return null;
  if (!ctx.viaFile) return null;
  return p.builderRestricted;
}

// ---------------------------------------------------------------------------------------------
// Quoting

type Shell = 'powershell' | 'cmd' | 'sh';

function shellOf(ctx: ContextId): Shell {
  if (ctx === 'powershell-file' || ctx === 'powershell-session' || ctx === 'paste-windows') return 'powershell';
  if (ctx === 'rmm-windows') return 'cmd';
  return 'sh';
}

/** Returns an error message if the value cannot be passed safely in this shell, else null. */
export function unsafeValue(value: string, shell: Shell): string | null {
  if (/[\r\n]/.test(value)) return 'Line breaks cannot be passed on a command line.';
  if (/^\s|\s$/.test(value)) return 'Remove the spaces at the start or end.';
  if (/^[-\u2013\u2014\u2015]/.test(value)) return 'A value cannot start with a dash (it would be read as a parameter name).';
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(value)) return 'Control characters are not allowed.';
  if (shell === 'powershell' && /\s/.test(value) && value.endsWith('\\')) {
    return 'Remove the trailing backslash: Windows PowerShell 5.1 would pass it as an escaped quote.';
  }
  if (shell === 'powershell' && /["\u201C\u201D\u201E]/.test(value)) {
    return 'Double quotes (" or typographic quotes) are not passed reliably to powershell.exe by Windows PowerShell 5.1. Remove them.';
  }
  if (shell === 'cmd') {
    if (value.includes('"')) return 'Double quotes (") cannot be passed in an RMM shell step. Remove them.';
    if (value.includes('%')) return '"%" would be expanded by the Windows command shell. Remove it.';
  }
  return null;
}

/** Quote one value for the shell. Callers check unsafeValue first. */
export function quote(value: string, shell: Shell): string {
  if (shell === 'powershell') {
    // Single-quoted PowerShell string: everything literal, ' doubled. Bare words only when they
    // cannot mean anything else to PowerShell (no @ splatting, no commas, no $ or `).
    // PowerShell also ends a single-quoted string at the typographic single quotes, so each of
    // those is doubled too.
    return /^[A-Za-z0-9_+:./\\-]+$/.test(value) ? value : `'${value.replace(/['\u2018\u2019\u201A\u201B]/g, '$&$&')}'`;
  }
  if (shell === 'cmd') {
    // CommandLineToArgvW: inside "...", backslashes are literal unless they precede a quote,
    // so a trailing backslash is doubled.
    return /^[A-Za-z0-9_+:./\\-]+$/.test(value) ? value : `"${value.replace(/(\\+)$/, '$1$1')}"`;
  }
  // POSIX sh: single quotes, ' as '\''
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}

function joinPath(root: string, rel: string, windows: boolean): string {
  const r = windows ? rel.replace(/\//g, '\\') : rel;
  if (!root) return windows ? `.\\${r}` : r;
  const sep = windows ? '\\' : '/';
  return root.replace(/[\\/]+$/, '') + sep + r;
}

// ---------------------------------------------------------------------------------------------
// Build

export function buildCommand(input: BuildInput): BuildResult {
  const { tool, variant, context, values, settings } = input;
  const ctx = CONTEXTS[context];
  const shell = shellOf(context);
  const errors: Issue[] = [];
  const warnings: string[] = [];
  const notes: string[] = [];
  const explanation: string[] = [];
  const set = variant.parameterSets.length ? (input.parameterSet ?? variant.defaultParameterSet ?? variant.parameterSets[0]) : undefined;
  const params = parametersFor(variant, set);

  // In RMM contexts the RMM switch is always on.
  const vals: Values = { ...values };
  const rmmParam = params.find(isRmmParam);
  if (ctx.rmm) {
    if (!rmmParam) errors.push({ message: 'This script has no RMM mode.' });
    else vals[rmmParam.name] = true;
  }
  const rmmOn = !!rmmParam && vals[rmmParam.name] === true;

  const args: string[] = [];
  for (const p of params) {
    const v = vals[p.name];
    const required = isRequired(p, set);
    if (!isSet(v)) {
      if (required) errors.push({ param: p.name, message: `${p.flag} is required.` });
      continue;
    }
    // a dry-run switch is only passed where it is verified on this platform
    if (isDryRunParam(p)) {
      const dr = dryRunOf(variant, input.platform);
      if (!dr?.verified) {
        errors.push({ param: p.name, message: `${p.flag} is not verified on ${input.platform}, so it is not offered. ${dr?.evidence ?? 'No validation record.'}` });
        continue;
      }
    }
    // requirements and exclusions
    for (const r of p.requires ?? []) {
      if (r === 'rmm') {
        if (!rmmOn) errors.push({ param: p.name, message: `${p.flag} only applies in RMM mode.` });
        continue;
      }
      const other = params.find((q) => normalizeName(q.name) === normalizeName(r));
      if (other && !isSet(vals[other.name])) errors.push({ param: p.name, message: `${p.flag} needs ${other.flag}.` });
    }
    for (const ex of p.excludes) {
      const other = params.find((q) => normalizeName(q.name) === normalizeName(ex));
      if (other && isSet(vals[other.name]) && params.indexOf(other) > params.indexOf(p)) {
        errors.push({ param: p.name, message: `${p.flag} cannot be combined with ${other.flag}.` });
      }
    }

    if (p.kind === 'switch' || p.kind === 'bool') {
      args.push(p.flag);
      if (p.help) explanation.push(`${p.flag}: ${firstSentence(p.help)}`);
      if (p.sendsTraffic) warnings.push(`${p.flag} sends network traffic: ${p.sendsTraffic}.`);
      continue;
    }

    const items = (Array.isArray(v) ? v : [String(v)]).map((x) => x.trim()).filter(Boolean);
    let bad = false;
    for (const item of items) {
      const problem = unsafeValue(item, shell);
      if (problem) { errors.push({ param: p.name, message: `${p.flag}: ${problem}` }); bad = true; }
      if (p.kind === 'int') {
        if (!/^\d+$/.test(item)) { errors.push({ param: p.name, message: `${p.flag} must be a whole number.` }); bad = true; }
        else if (p.range && (Number(item) < p.range.min || Number(item) > p.range.max)) {
          errors.push({ param: p.name, message: `${p.flag} must be between ${p.range.min} and ${p.range.max}.` }); bad = true;
        }
      }
      if (p.validateSet?.length && !p.validateSet.some((s) => s.toLowerCase() === item.toLowerCase())) {
        errors.push({ param: p.name, message: `${p.flag} must be one of: ${p.validateSet.join(', ')}.` }); bad = true;
      }
      if (p.pattern) {
        let re: RegExp | null = null;
        try { re = new RegExp(p.pattern, 'i'); } catch { re = null; }
        if (re && !re.test(item)) { errors.push({ param: p.name, message: `${p.flag} does not match the allowed format.` }); bad = true; }
      }
    }
    if (p.kind === 'array' && items.length > 1) {
      if (items.some((i) => i.includes(','))) { errors.push({ param: p.name, message: `${p.flag}: a single value cannot contain a comma.` }); bad = true; }
      const restriction = restrictionIn(p, ctx);
      if (restriction) { errors.push({ param: p.name, message: `${p.flag}: only one value in this context. ${restriction.replace(/^single-value:\s*/, '')}` }); bad = true; }
    }
    if (bad) continue;

    let rendered: string;
    if (p.kind === 'array') {
      if (shell === 'powershell' && !ctx.viaFile) rendered = items.map((i) => quote(i, shell)).join(',');
      else rendered = quote(items.join(','), shell);
    } else {
      rendered = quote(items[0], shell);
    }
    args.push(`${p.flag} ${rendered}`);
    if (p.help) explanation.push(`${p.flag} ${items.join(', ')}: ${firstSentence(p.help)}`);
    if (p.sendsTraffic) warnings.push(`${p.flag} sends network traffic: ${p.sendsTraffic}.`);
  }

  // traffic sent by default (not tied to an option)
  for (const t of tool.networkTraffic.filter((n) => n.option === null)) {
    const passive = params.find((p) => ['passive', 'skipconnectivitytest'].includes(normalizeName(p.name)));
    if (passive && vals[passive.name] === true) continue;
    if (rmmOn && params.some((p) => normalizeName(p.name) === 'activenetwork') && !params.some((p) => normalizeName(p.name) === 'activenetwork' && vals[p.name] === true)) {
      notes.push('RMM mode keeps network traffic off unless -ActiveNetwork / --active-network is given.');
      continue;
    }
    warnings.push(`This run sends network traffic: ${t.sends}. Only scan networks the client owns and has asked you to check.`);
  }

  // change scripts
  const dryRun = dryRunOf(variant, input.platform);
  const whatIf = dryRun?.verified ? params.find(isDryRunParam) : undefined;
  const whatIfOn = !!whatIf && vals[whatIf.name] === true;
  if (tool.changesSystem) {
    if (whatIfOn) notes.push(`Plan only: with ${whatIf!.flag} nothing is changed and no administrator rights are needed (verified: ${dryRun!.evidence}).`);
    else {
      warnings.push(`${tool.displayName} CHANGES this computer (risk: ${tool.riskLevel}). It shows the plan and asks you to type YES before changing anything.`);
      if (whatIf) notes.push(`Run with ${whatIf.flag} first to see the plan.`);
      else notes.push(`No verified dry-run on ${input.platform}: this command makes changes.`);
    }
    const force = params.find((p) => normalizeName(p.name) === 'force');
    if (force && vals[force.name] === true) warnings.push(`${force.flag} skips the YES confirmation.`);
    if (rmmOn && force && vals[force.name] !== true) notes.push(`In RMM mode nothing is changed without ${force.flag} (the run records SKIPPED and exits 3).`);
  }
  if (tool.elevation === 'required' && !whatIfOn) {
    notes.push(variant.language === 'bash' || input.platform !== 'Windows' ? 'Needs root: run with sudo.' : 'Needs administrator rights: open PowerShell with "Run as administrator".');
  } else if (tool.elevation === 'recommended') {
    const detail = (tool.privileges ?? '').replace(/^None[;,]?\s*/i, '').trim();
    notes.push(`Runs without admin rights. ${detail ? detail.charAt(0).toUpperCase() + detail.slice(1) + '.' : `${variant.language === 'bash' ? 'sudo' : 'Administrator'} gives more complete results.`}`.replace(/\.\.$/, '.'));
  } else if (tool.elevation === 'cloud-role') {
    notes.push(`Microsoft 365 role needed: ${tool.privileges ?? 'see the tool page'}.`);
  }
  for (const c of tool.constraints) notes.push(c.text);
  if (context === 'paste-windows' || context === 'paste-unix') notes.push('The block checks each file’s SHA-256 before running anything, and removes its temporary folder afterwards. Results you ask for with -OutputPath / --output stay where you put them.');
  if (ctx.rmm) notes.push('RMM mode: no prompts, the JSON result is saved to the fixed results folder, the last output line is the summary, and the exit code follows the findings (0 OK, 1 WARN, 2 FAIL, 3 ERROR or not run).');

  // toolkit folders from the settings must be passable too
  const root = context === 'rmm-windows' ? settings.rmmWindowsRoot : context === 'rmm-unix' ? settings.rmmUnixRoot
    : context === 'powershell-file' || context === 'powershell-session' ? settings.windowsRoot
      : context === 'paste-windows' || context === 'paste-unix' ? '' : settings.unixRoot;
  if (root) {
    const problem = unsafeValue(root, shell);
    if (problem) errors.push({ message: `Toolkit folder (Settings): ${problem}` });
  }

  // the command line
  let command: string | null = null;
  if (errors.length === 0) {
    const tail = args.length ? ' ' + args.join(' ') : '';
    switch (context) {
      case 'powershell-file': {
        const path = joinPath(settings.windowsRoot, variant.path, true);
        command = `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ${quote(path, 'powershell')}${tail}`;
        break;
      }
      case 'powershell-session': {
        const path = joinPath(settings.windowsRoot, variant.path, true);
        const q = quote(path, 'powershell');
        command = `${q.startsWith("'") ? '& ' : ''}${q}${tail}`;
        break;
      }
      case 'rmm-windows': {
        const path = joinPath(settings.rmmWindowsRoot, variant.path, true);
        command = `"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${path}"${tail}`;
        break;
      }
      case 'pwsh': {
        const path = joinPath(settings.unixRoot, variant.path, false);
        command = `pwsh -NoProfile -File ${quote(path.startsWith('/') ? path : './' + path, 'sh')}${tail}`;
        break;
      }
      case 'bash': {
        const path = joinPath(settings.unixRoot, variant.path, false);
        command = `${settings.useSudo ? 'sudo ' : ''}bash ${quote(path, 'sh')}${tail}`;
        break;
      }
      case 'rmm-unix': {
        const path = joinPath(settings.rmmUnixRoot, variant.path, false);
        command = `${input.platform === 'macOS' ? '/bin/bash' : 'bash'} ${quote(path, 'sh')}${tail}; echo "EXIT=$?"`;
        break;
      }
      case 'paste-windows':
        command = `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <temp folder>\\${variant.fileName}${tail}`;
        break;
      case 'paste-unix':
        command = `${settings.useSudo ? 'sudo ' : ''}bash <temp folder>/${variant.fileName}${tail}`;
        break;
    }
  }

  return { command, args, errors, warnings: [...new Set(warnings)], notes: [...new Set(notes)], explanation };
}

function firstSentence(text: string): string {
  const m = text.match(/^(.+?[.!?])(\s|$)/);
  return (m ? m[1] : text).trim();
}

/**
 * Initial values: every switch off, documented static defaults are left to the script. Change
 * scripts start in plan-only mode, but only where the dry-run switch is verified on the platform.
 */
export function initialValues(tool: Tool, variant: ScriptVariant, platform: Platform): Values {
  const v: Values = {};
  const whatIf = parametersFor(variant).find(isDryRunParam);
  if (tool.changesSystem && whatIf && dryRunOf(variant, platform)?.verified) v[whatIf.name] = true;
  return v;
}
