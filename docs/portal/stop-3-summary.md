# Automation Hub: review stop 3 (2026-11-27)

Branch `feature/automation-hub` (local; not pushed; nothing deployed).

| Request | Done | Where |
|---|---|---|
| Fix the D1 and D3 help blocks, no functional change | Rewrapped the line PowerShell read as a help keyword; D1 2.2.1, D3 2.1.1; `Get-Help` now reads every active script. The same check found four development scripts with `#Requires` above their help (`Build-Release.ps1`, `Test-BuildRelease.ps1` and the two portal scripts): fixed. D1 logic test 21/21 | commit "Help blocks Get-Help can read" |
| Document the nine sandbox failures, no test weakened | Each explained and re-checked as a normal account (54, 33, 31, 64, 609 checks pass) or traced to what the container lacks | `docs/toolkit-review/sandbox-harness-run-2026-11-27.md` |
| Keep B4's list restricted | Unchanged; hand test listed | `docs/portal/delivery.md` |
| Passed / failed / skipped / untested, never implied validation | Outcome and method are separate fields; mocked and stubbed read "Simulated only"; "not run (reason)" reads "Skipped"; no readiness score; release membership shown apart | catalog + badges + tests |
| Hosting with Entra SSO, low cost, endpoints never authenticate | Options compared and priced; recommendation: Azure Static Web Apps Standard with a tenant-locked Entra provider (~$9/month), Cloudflare Access ($0 up to 50 users) as the alternative; the public-repository question raised | `docs/portal/hosting-options.md` |
| Delivery methods, validated and documented | Seven methods per tool and platform, worked out from code and README quotes; per-tool packages; self-extracting paste blocks with checksum; raw paste refused for every script; unverified forms held back with the reason; 49 automated delivery tests | `docs/portal/delivery.md`, Delivery tab, Command Builder |
| Data-driven architecture | Sources-of-truth table; release approval separate from validation; archived scripts from `_archive/README.md`; README quotes verified at build | `portal/ARCHITECTURE.md` |
| Audit before the remaining surfaces | Results Analyzer and Runbooks ready; Compatibility and Changelog partly; Diagnostic Workflows need owner content | `docs/portal/remaining-surfaces-audit.md` |

## Test results (this machine: Linux, PowerShell 7.4.6, bash 5.2, Node 22)

- `tests/Test-PortalCatalog.ps1` 1.1.0: 40 passed. `tests/Test-BuildRelease.ps1`: 33 passed. `Sync-MSPEmbeddedHelper.ps1 -Check`: 54 matching, 0 problems.
- Portal (Vitest): 107 passed, including 49 delivery tests that run the paste blocks for real.
- PSScriptAnalyzer: 0 findings in every changed `.ps1`.

## Outstanding hand tests

- D-1 Windows PowerShell 5.1 paste block, D-2 macOS bash 3.2 paste block, B4 list through `-File` (all in `docs/portal/delivery.md`).
- Toolkit hand tests in `docs/toolkit-review/final-summary.md` (unchanged).

## Decisions needed

- Hosting: H1 (repository public or private), H2 (Azure SWA Standard or Cloudflare Access), H3 (group or named users; Entra ID P1?), H4 (hostname).
- Diagnostic Workflows: approve the proposed repository format and review the drafts, or leave the surface out.
- Next build order (proposed): Runbooks and Results Analyzer (ready), then Compatibility Matrix and Changelog, then the D4 release step, then the deploy workflow for the approved host.

## Active-network commands

None.
