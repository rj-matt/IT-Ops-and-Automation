// Dry-run support (-WhatIf / --what-if) per script and platform.
//
// A dry-run switch is offered by the command builder, and turned on by default for change
// scripts, only when it is VERIFIED on that platform: the validation record
// (docs/toolkit-review/final-summary.md) shows a passing run that used the switch. Declaring the
// switch in code is not enough.

import type { DryRun, Language, ValidationCell } from '../src/types/catalog';

export function dryRunFlag(language: Language, supportsShouldProcess: boolean, paramNames: string[]): string | null {
  if (language === 'powershell') return supportsShouldProcess || paramNames.some((n) => n.toLowerCase() === 'whatif') ? '-WhatIf' : null;
  return paramNames.some((n) => n.toLowerCase().replace(/^-+/, '') === 'what-if') ? '--what-if' : null;
}

export function dryRunFor(flag: string, cell: ValidationCell | undefined, source: string): DryRun {
  if (!cell) return { flag, verified: false, evidence: `No validation record in ${source}.` };
  const mentions = cell.text.toLowerCase().includes(flag.toLowerCase());
  if (cell.outcome === 'passed' && mentions) {
    return { flag, verified: true, evidence: `${source}: "${cell.text}"${cell.tested ? ` (tested: ${cell.tested})` : ''}` };
  }
  const why = !mentions ? `the record does not show a run with ${flag}` : `the recorded outcome is ${cell.outcome}`;
  return { flag, verified: false, evidence: `${source}: "${cell.text}": ${why}.` };
}
