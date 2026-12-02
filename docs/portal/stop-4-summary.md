# Automation Hub: review stop 4 (2026-11-30): Step 1 and the zero-cost architecture

Branch `feature/automation-hub`, local only. Nothing has been pushed, deployed, purchased or
provisioned. Repository visibility, DNS and identity resources are unchanged.

| Request | Done | Where |
|---|---|---|
| Operational approval: YAML with schema validation; maintainers and organizational approval; version-, platform- and context-specific; pilot, production and revoked states; bound to digests; unapproved never shown as production-ready | Built and tested. No maintainers or approvals yet, so every tool reads "Not approved for production" | `docs/operations/`, `portal/scripts/approvals.ts`, approval column, filter, badge, notice and table; builder and Delivery tab |
| Prepare CODEOWNERS and protected branches without paid licensing | CODEOWNERS added (interim owner). Enforcement is not available for private repositories on GitHub Free; the compensating controls are documented | `.github/CODEOWNERS`, ADR-12 |
| Verified dry run before offering or defaulting it | Only where the validation record shows a passing run with the switch; otherwise refused with the evidence. All 5 change tools have that evidence today | ADR-17, `portal/scripts/dryrun.ts` |
| Keep insufficiently secured methods restricted | The self-extracting block is now held back on Linux too, until hardened and acceptance-tested | ADR-19 |
| RMM-agnostic; candidate RMM platforms as metadata (not named, see ADR-23); no API integration | `rmmPlatforms`: all unconfirmed, no findings | `supplement.yml`, ADR-23 |
| Change-aware CI | `Get-CIScope.ps1` plus 30-check test; ci.yml scope job; draft, superseded and dedup handling; portal job. **Not run on GitHub; actionlint was not run either** (downloading it was not permitted in this session) | ADR-28, `docs/portal/ci-strategy.md` |
| Zero-cost hosting, cost inventory, signing and distribution, contingency, organizational questions | Verified against provider pages on 2026-11-30 | `docs/portal/zero-cost-architecture.md` |
| Updated decision register and MVP acceptance criteria | Renumbered (ADR-nn and AC-nn): the old IDs clashed with catalog IDs. Pilot and production gates are separate | `decision-register.md`, `mvp-acceptance-criteria.md` |
| Technician acceptance checklist | Drafted for step 2 | `docs/portal/acceptance-checklist.md` |

## Test results (Linux container, PowerShell 7.4.6, Node 22)

- Portal (Vitest): 129 passed. Approval rules, schema, resolution, filters, dry-run gating and
  pages are included.
- `tests/Test-CIScope.ps1`: 30 passed.
- Toolkit harness 2.14.0: 148 steps, 48 passed, 9 failed, 91 not run. The 9 failures are the
  same environmental ones as on 2026-11-27, documented in
  `docs/toolkit-review/sandbox-harness-run-2026-11-27.md`. The new CI scope step passes.
- PSScriptAnalyzer: no findings in the new or changed `.ps1` files.

## Not verified here

- The workflow on GitHub (scope outputs, artifact lookup, skipped-job handling).
- The portal job's runtime: it is estimated at 5 minutes in the cost tables.

## Decisions needed

See "Open decisions" in `decision-register.md` and the 13 questions in
`zero-cost-architecture.md`, section 5.
