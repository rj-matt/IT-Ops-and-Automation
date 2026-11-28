# Automation Hub: Stop 1 (catalog) and design prototype (2026-11-27)

Branch `feature/automation-hub` (local; not pushed). Development machine: Linux container,
PowerShell 7.4.6, Node 22. Everything passive: no network scans, no tenant, nothing executed.

## Summary

| Item | Result |
|---|---|
| Catalog extraction | 54 scripts, 30 catalog IDs, 0 errors, 2 warnings (D1 and D3 help unreadable by `Get-Help`) |
| Platforms (from README rows) | Windows 30, macOS 24, Linux 25: matches the README |
| Domains | Endpoint Systems 13, Core Infrastructure 5, Cloud Services 4, Security Operations 8 |
| Risk (from headers, cross-checked with the run call) | 25 Read-Only, 2 Safe, 3 Elevated; no mismatches |
| `tests/Test-PortalCatalog.ps1` (new) | 37 passed: AST and bash parsing, exclusions, broken help, never executes, real repo |
| `tests/Test-BuildRelease.ps1` (1.1.0) | 33 passed, including the new "no portal files in the zip" check |
| `Sync-MSPEmbeddedHelper.ps1 -Check` (2.2.0) | 54 matching, 0 problems |
| Toolkit harness (2.13.0), passive, pwsh 7 on Linux | 147 steps: 47 passed, 9 failed, 91 not run, **identical on `main`** (the 9 come from this container: root with no signed-in user, no systemd / `timedatectl`) |
| PSScriptAnalyzer 1.25.0 | 0 findings in the new and changed `.ps1` files |
| Portal tests (Vitest) | 47 passed: catalog, quoting, commands for every script and context, search, filters, pages |
| Type check / production build | Clean; CSP present in the built `index.html` |

Changed toolkit files (D2): `tools/Build-Release.ps1` 1.1.0 (`portal` excluded), `tests/Test-BuildRelease.ps1`
1.1.0, `tests/Invoke-ToolkitTests.ps1` 2.13.0 and `Sync-MSPEmbeddedHelper.ps1` 2.2.0 (`portal/` skipped).
No operational script changed.

## Outstanding hand tests

On a Windows 10/11 PC (decides whether the Command Builder may offer a list for B4 through `-File`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\endpoint-systems\remediation\safe\restart-services\Restart-CommonServices.ps1 -Services Spooler,BITS -WhatIf
```

Check: the plan lists Spooler and BITS (not a parameter-binding error about "Spooler,BITS").
If it works, remove the `builder:` entry for B4 in `portal/catalog/supplement.yml`.

On your machine (any OS with Node 22 and pwsh): `cd portal && npm ci && npm run check`, then
`npm run dev` and review the prototype at full width.

## Active-network commands

None.

## Not done yet (next stops, after design approval)

Results Analyzer, Diagnostic Workflows (symptom sequences drafted in `supplement.yml`, not
shown), Runbooks, Compatibility Matrix, Changelog/Releases, the GitHub Pages workflow and the
GitHub Release step in `ci.yml` (D4).
