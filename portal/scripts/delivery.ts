// Works out which delivery methods each script genuinely supports, per platform.
// Inputs are facts, never assumptions: the script's parameters and code (RMM switch, -Force,
// data files it reads next to itself, prompts), the README sentences quoted in
// catalog/supplement.yml (checked to still exist), and the paste-block verification recorded
// there. See docs/portal/delivery.md for the method definitions.

import type { DeliveryMethod, Platform, ScriptVariant, Tool } from '../src/types/catalog';
import { normalizeName } from '../src/lib/names';

export interface DeliverySupplement {
  technicianComputer?: { tools: string[]; quote: string };
  rmm?: { tool: string; status: 'unsupported' | 'conditional'; reason: string; quote: string }[];
  remoteShell?: { tool: string; status: 'unsupported' | 'conditional'; reason: string; quote: string }[];
  pasteVerification?: Partial<Record<Platform, { status: 'verified' | 'pending'; note: string }>>;
}

/** Collapses Markdown emphasis and whitespace so a quote matches across line wraps. */
export function normalizeQuote(s: string): string {
  return s.replace(/\*\*|`/g, '').replace(/\s+/g, ' ').trim();
}

/** Quotes in the supplement that the README no longer contains. */
export function staleQuotes(sup: DeliverySupplement | undefined, readme: string): string[] {
  if (!sup) return [];
  const text = normalizeQuote(readme);
  const quotes = [sup.technicianComputer?.quote, ...(sup.rmm ?? []).map((r) => r.quote), ...(sup.remoteShell ?? []).map((r) => r.quote)]
    .filter((q): q is string => !!q);
  return quotes.filter((q) => !text.includes(normalizeQuote(q)));
}

export interface CodeFacts {
  /** the script runs sibling toolkit scripts (the bundles) */
  runsSiblings: boolean;
  /** an interactive question that has a documented "skip" switch */
  promptSkip?: string;
}

/**
 * Facts for one script. Whether it runs sibling scripts comes from the README Script Catalog's
 * Dependencies cell (the bundles: "The A1-A8 scripts"); the prompt switch from its parameters.
 */
export function codeFacts(variant: Pick<ScriptVariant, 'parameters'>, readmeDependencies: string | undefined): CodeFacts {
  const runsSiblings = /\bA\d-A\d scripts\b|\bthe .* scripts\b/i.test(readmeDependencies ?? '');
  const skip = variant.parameters.find((p) => /^(SkipChecklistPrompt|skip-checklist-prompt)$/.test(p.name));
  return { runsSiblings, promptSkip: skip?.flag };
}

export function computeDelivery(tool: Pick<Tool, 'id' | 'changesSystem' | 'riskLevel'>, variant: ScriptVariant, platform: Platform,
  facts: CodeFacts, sup: DeliverySupplement | undefined): DeliveryMethod[] {
  const has = (n: string) => variant.parameters.some((p) => normalizeName(p.name) === normalizeName(n));
  const technician = !!sup?.technicianComputer?.tools.includes(tool.id);
  const out: DeliveryMethod[] = [];
  const forceNote = tool.changesSystem && has('Force')
    ? `Changes something: a non-interactive run changes nothing without ${variant.language === 'bash' ? '--force' : '-Force'} (it cannot ask for YES); plan first with ${variant.language === 'bash' ? '--what-if' : '-WhatIf'}.`
    : null;

  // 1. Command (documented forms)
  out.push({
    id: 'command', status: 'supported',
    summary: 'Command line in a documented form, built from the script’s own parameters.',
    reasons: ['Forms from README.md (runbooks, Running from an RMM) and final-summary.md hand tests.'],
  });

  // 2. Raw paste of the script text into a live shell
  out.push({
    id: 'raw-paste', status: 'unsupported',
    summary: 'Pasting the script’s text straight into an open shell.',
    reasons: [
      variant.language === 'powershell'
        ? 'The script ends with exit, which closes a pasted-into PowerShell session; param() and its parameters only bind when the code runs as a script file.'
        : 'The script ends with exit, which closes a pasted-into shell; its options are read from the command line ($@), which a paste does not have.',
      'Use the self-extracting block or a downloaded file instead.',
    ],
  });

  // 3. Self-extracting paste block (writes the files to a temp folder, runs them as a file)
  const ver = sup?.pasteVerification?.[platform];
  const rsRule = sup?.remoteShell?.find((r) => r.tool === tool.id);
  if (rsRule?.status === 'unsupported') {
    out.push({ id: 'paste', status: 'unsupported', summary: 'Self-extracting paste block for a remote shell.', reasons: [rsRule.reason] });
  } else if (variant.language === 'powershell' && platform !== 'Windows') {
    out.push({ id: 'paste', status: 'not-applicable', summary: 'Self-extracting paste block for a remote shell.', reasons: ['Runs with PowerShell 7 (pwsh) on this platform: download it or use the package.'] });
  } else if (technician) {
    out.push({ id: 'paste', status: 'not-applicable', summary: 'Self-extracting paste block for a remote shell.', reasons: ['Runs on the technician’s computer (README.md: “Run from the technician’s computer”), not on a client endpoint: download it or use the package.'] });
  } else if (facts.runsSiblings) {
    out.push({ id: 'paste', status: 'unsupported', summary: 'Self-extracting paste block for a remote shell.', reasons: ['Runs the other audit scripts from its own folder: deliver the package instead.'] });
  } else {
    out.push({
      id: 'paste', status: ver?.status === 'verified' ? (forceNote ? 'conditional' : 'supported') : 'pending',
      summary: 'Self-extracting paste block: writes the script (and its data files) to a new temporary folder and runs it there as a file, with the options you set.',
      reasons: [ver?.note ?? 'Not verified on this platform.', ...(forceNote ? [forceNote] : []), ...(rsRule ? [rsRule.reason] : []), ...(facts.promptSkip ? [`Asks questions at a terminal: add ${facts.promptSkip} when nobody can answer.`] : [])],
    });
  }

  // 4. Download the script alone
  if (facts.runsSiblings) {
    out.push({ id: 'download', status: 'unsupported', summary: 'Download the script file alone.', reasons: ['It needs the other audit scripts next to it: use the package.'] });
  } else if (variant.dataFiles.length) {
    out.push({ id: 'download', status: 'conditional', summary: 'Download the script file alone.', reasons: [`Reads ${variant.dataFiles.map((f) => f.split('/').pop()).join(', ')} from its own folder; without it the related checks are weaker or SKIPPED. Use the package, or download the data file too.`] });
  } else {
    out.push({ id: 'download', status: 'supported', summary: 'Download the script file alone.', reasons: ['Self-contained: the shared helper code is embedded in the script.'] });
  }

  // 5. Package with what it needs
  out.push({ id: 'package', status: 'supported', summary: 'Download a zip with the script and everything it needs, side by side.', reasons: [facts.runsSiblings ? 'Contains the audit scripts it runs, their data files and the report builder, in one flat folder (the bundle looks next to itself first: README.md, Home Network Audit Runbook).' : variant.dataFiles.length ? 'Contains the script and its data file.' : 'Contains the script and a checksum file.'] });

  // 6. RMM
  const rmmRule = sup?.rmm?.find((r) => r.tool === tool.id);
  if (technician) {
    out.push({ id: 'rmm', status: 'not-applicable', summary: 'Run from an RMM agent.', reasons: ['Needs an interactive Microsoft 365 sign-in on the technician’s computer.'] });
  } else if (!variant.supportsRmm) {
    out.push({ id: 'rmm', status: 'unsupported', summary: 'Run from an RMM agent.', reasons: ['The script has no RMM mode (-Rmm / --rmm).'] });
  } else if (rmmRule) {
    out.push({ id: 'rmm', status: rmmRule.status, summary: 'Run from an RMM agent.', reasons: [rmmRule.reason, 'README.md, Running from an RMM.'] });
  } else {
    out.push({ id: 'rmm', status: forceNote ? 'conditional' : 'supported', summary: 'Run from an RMM agent.', reasons: [
      'RMM mode: no prompts, fixed results folder, summary line, exit code to alert on (README.md, Running from an RMM).',
      ...(forceNote ? [`Changes nothing in RMM mode without ${variant.language === 'bash' ? '--force' : '-Force'}; run with ${variant.language === 'bash' ? '--what-if' : '-WhatIf'} first.`] : []),
      'Not yet run from a real RMM agent (final-summary.md, hand test 8).',
    ] });
  }

  // 7. Remote shell (an interactive remote session to the endpoint)
  const rs = sup?.remoteShell?.find((r) => r.tool === tool.id);
  if (technician) {
    out.push({ id: 'remote-shell', status: 'not-applicable', summary: 'Run in a remote shell on the endpoint.', reasons: ['Runs on the technician’s computer.'] });
  } else if (rs) {
    out.push({ id: 'remote-shell', status: rs.status, summary: 'Run in a remote shell on the endpoint.', reasons: [rs.reason] });
  } else {
    out.push({ id: 'remote-shell', status: forceNote || facts.promptSkip ? 'conditional' : 'supported', summary: 'Run in a remote shell on the endpoint (with a copied file, the package or a paste block).', reasons: [
      ...(forceNote ? [forceNote] : []),
      ...(facts.promptSkip ? [`Asks questions at a terminal: use ${facts.promptSkip} when nobody can answer.`] : []),
      ...(!forceNote && !facts.promptSkip ? ['Read-only and never waits for input unless it is a change script.'] : []),
    ] });
  }
  return out;
}
