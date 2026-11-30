# Automation Hub: architecture decision register

Updated 2026-11-30. Status values:
- **Accepted**: decided and in force.
- **Accepted, pending verification**: the direction is set; a named check must pass first.
- **Proposed**: needs approval.
- **Open**: needs a decision.
- **Superseded**: no longer applies.

Nothing in this register has been pushed, deployed or provisioned.

## A. Data and catalog

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| A1 | The catalog unit is the catalog ID; each platform's implementation is a variant under it. | Accepted | The repository is organized that way. |
| A2 | The catalog is generated at build time: PowerShell is read with the AST, bash headers as text, and no script is ever executed. | Accepted | One source of truth; a new script appears without frontend changes. |
| A3 | Facts that exist only in the portal live in `portal/catalog/supplement.yml`. Wherever it restates the README, it quotes the README, and the build fails if the quote disappears. | Accepted | Prevents a second, drifting source of truth. |
| A4 | **Three separate dimensions per tool and platform: functional validation, release membership, operational approval.** None implies another. | Accepted (new) | A tested or released script is not approved for customer environments. |
| A5 | Functional validation = outcome (passed / failed / skipped / untested / simulated) plus method (real run / CI / mocked / stubbed) plus the recorded limitation. Source: `final-summary.md`. | Accepted | The portal never shows a simulated or skipped run as passed. |
| A6 | Release membership = the git tags (and, after D4, the release manifest), with the script version in each release. | Accepted | Independent of validation. |
| A7 | Operational approval comes from a new owner-maintained file, e.g. `docs/operations/approvals.yml`. Each entry gives catalog ID, script version, platforms, scope (interactive / RMM / SYSTEM), approver, date and conditions. **An approval applies to one version only**: a version bump returns the tool to "approval needed". With no entry, the tool shows "Not approved for production". | Proposed | The only new source of truth, and it holds the owner's decision alone. |
| A8 | Validation status is currently parsed from a Markdown table in `final-summary.md`. Moving it to a structured file (e.g. `validation.yml`, with the summary generated from it) would remove a fragile parser. | Proposed (later) | Not needed for the MVP. |
| A9 | Archived scripts are listed from `_archive/README.md` and are never published or offered. | Accepted | |

## B. Delivery

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| B1 | Delivery methods and their statuses are data, derived per tool and platform from code facts, the README catalog and quoted README sentences. | Accepted | |
| B2 | Pasting a script's text straight into a shell is never offered: every script ends with `exit`, and parameters only bind when it runs as a file. | Accepted | |
| B3 | The self-extracting block is treated as a **production component**: it stays restricted on every platform until the acceptance checklist passes there. On Linux it currently passes automated tests only. | Accepted (change) | The Linux status moves from "verified" back to "pending" until real-world tests pass. |
| B4 | **Integrity against a trusted release manifest.** See the threat model below. | Proposed (detail below) | A checksum carried in the same paste detects truncation, not tampering. |
| B5 | Block hardening before any acceptance test: `try/finally` (PowerShell) and `trap` (bash) so the temp folder is removed even when the run is interrupted; exit code passed on to the caller; temp folder access limited to the running account; size check against RMM terminal limits; no `-EncodedCommand`. | Accepted (to implement, step 2) | Review findings below. |
| B6 | B4 (Restart-CommonServices) `-Services` stays at one value through `-File` until hand-tested. Every unvalidated form stays restricted. | Accepted | |
| B7 | Per-tool packages (script, data files, `SHA256SUMS`; the bundles include the scripts they run) are built from the catalog. Once B4 is in place, they are listed in the signed release manifest. | Accepted | |
| B8 | Client endpoints never contact the portal. No token or credential is placed on any endpoint. | Accepted | |

### B4: trusted manifest, threat model and proposal

A checksum carried in the same paste only proves that the paste arrived complete. Anyone able to
change the paste (clipboard, remote-tool relay) can change the checksum too. Real authenticity on
the endpoint needs a trust anchor that is **already on the endpoint**, never one carried by the
paste.

1. **Release manifest (in CI).** Each release produces `manifest.json`: tag, commit, every
   published file with its SHA-256, size and version. CI signs it with a key held as a protected
   GitHub secret. The portal build verifies that signature and refuses to publish any file that
   does not match it. Every paste block, package and download then names the manifest version and
   carries hashes taken *from* the manifest.
2. **Endpoint verification, Windows (proposed): Authenticode.** Sign every `.ps1` in the release.
   The block (and an RMM step) checks `Get-AuthenticodeSignature`: Valid, from the expected signer,
   before running. The trust anchor is the signing certificate, deployed by RMM to each managed
   endpoint's Trusted Publishers. Microsoft Artifact Signing is a managed signing option (Basic
   tier: 5,000 signatures a month). Its price and eligibility must be confirmed in the Azure
   calculator before approval.
3. **Endpoint verification, macOS and Linux (proposed).** A manifest public key deployed once by
   RMM to a fixed path. The block verifies the manifest signature with the built-in `openssl`
   before it trusts any hash. Without that key, the block refuses with "verification unavailable"
   unless the technician explicitly chooses an unverified run (logged in the output).
4. **Until 2 and 3 exist,** the block's checksum is labelled "transfer integrity only", and paste
   blocks stay restricted.

### Block review findings (current implementation)

| Area | Current state | Required change |
|---|---|---|
| Parameter escaping | Same rules as the command builder; unsafe values refused | None beyond the B6 restriction; add fuzz tests for quoting |
| Integrity | SHA-256 in the same paste: detects truncation only | B4 |
| Temp permissions | bash: `mktemp -d` (0700). PowerShell: inherits `%TEMP%` (per user) or `C:\Windows\Temp` (SYSTEM) | Set an explicit owner-only ACL on Windows; verify under SYSTEM |
| Cleanup | Runs only on normal completion | `try/finally` and `trap ... EXIT INT TERM` |
| Interrupted runs | Ctrl+C leaves the folder behind | As above; document that change scripts keep their own rollback information |
| Exit code | Printed (`Exit code:` / `EXIT=`), not passed on | Set `$global:LASTEXITCODE` (PowerShell) and `exit $code` from the bash subshell |
| RMM terminal limits | Unknown: blocks run about 1.4 × the script's size (largest ~140 KB) | Measure per RMM terminal in the acceptance tests; show the block size; package-only above the measured limit |
| Endpoint security software | Base64 decoded to a file and run with `-ExecutionPolicy Bypass` from TEMP resembles malware behaviour; AMSI, antivirus or EDR may flag or block it | Test against the endpoint security in use. Signed scripts (B4.2) plus a publisher or hash allow-rule are the expected mitigation. Never use `-EncodedCommand` |

## C. Hosting and security

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| C1 | The repository will become private. **Visibility is not changed yet.** | Accepted, pending approval of the timing | See the cost analysis below. |
| C2 | Host: Azure Static Web Apps Standard with a custom Entra provider locked to the Bay Computing tenant. | Accepted, pending verification (C5) | Single vendor, tenant Conditional Access, SLA. |
| C3 | Access: Entra "assignment required" on the enterprise app plus **group-based assignment** (one security group, e.g. `AutomationHub-Technicians`). Requires Entra ID P1 or higher. Optionally, a role check in SWA: a `rolesSource` function maps the group claim to a `technician` role required by every route. | Accepted, pending licence confirmation | Group membership is the single list of who has access. |
| C4 | Hostname `automation.baymcp.com` (CNAME to the SWA default host, plus SWA's domain validation). **DNS not configured.** | Accepted, pending approval to configure | |
| C5 | Verification before the pilot. An unauthenticated client gets a sign-in redirect (or 401), never content, for every path: `/`, `index.html`, `assets/*`, `catalog.json`, `files/**`, `packages/**`, `releases/**`, unknown paths, and any SWA pre-production environment. A signed-in user outside the group is refused by Entra. Checked with scripted `curl` runs plus one browser test per case, and recorded. | Accepted (test plan) | "Protect every endpoint, not just the frontend." |
| C6 | Security headers set by the host (`staticwebapp.config.json`): CSP as today plus `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `catalog.json` and `releases/**`. | Accepted (to implement) | |
| C7 | GitHub Pages deployment. | **Superseded** by C2 | Public hosting is no longer the plan. |
| C8 | Paid infrastructure, DNS changes, repository visibility, pushes and deployments are made only with the owner's approval. | Accepted | |

### Private repository: GitHub Actions cost, from the actual CI

Data: the 45 CI runs between 2026-10-28 and 2026-11-27 (public Actions API).

- **Runner minutes:** Windows 691, macOS 318, Linux 323 (per job, rounded up).
- **Median job:** Windows 14.7 min, macOS 6.4 min, Linux 7.1 min. The longest Windows job took 28.6 min.
- **Triggers:** each pull request runs CI, and the merge to `main` runs it again.

Rates for private repositories, from GitHub's billing documentation: Linux $0.006, Windows $0.010
and macOS $0.062 per minute. The monthly included amount is $12 (Free, Free for organizations)
or $18 (Pro, Team).

| Scenario (per month) | Linux | Windows | macOS | Total | Over the $12 allowance (Free) | Over the $18 allowance (Team) |
|---|---|---|---|---|---|---|
| Last 30 days as is (45 runs; active development) | $1.94 | $6.91 | $19.72 | **$28.57** | $16.57 | $10.57 |
| Steady state, 20 runs | $0.86 | $3.07 | $8.76 | $12.69 | $0.69 | $0 |
| 45 runs, macOS on tags + weekly + on request only | $1.94 | $6.91 | $2.63 | $11.48 | $0 | $0 |
| 45 runs, macOS as above + docs-only changes skipped (assume 30% of runs) | $1.36 | $4.84 | $2.63 | $8.83 | $0 | $0 |

macOS is about 69% of the cost (10× Linux per minute, roughly 0.45 USD of each ~0.64 USD run).
Optimizations, in order of effect. Each one changes how often existing tests run, so each needs
owner approval:
1. macOS job only on tags, a weekly schedule and on request. Optionally, a self-hosted runner on the development Mac (free).
2. `paths-ignore` for documentation-only changes.
3. One CI run per change instead of PR plus push: run on PRs and tags, with branch protection requiring the PR check.
4. `concurrency` with `cancel-in-progress` for superseded runs.

The portal workflow is Linux only, about 3 to 5 minutes, about $0.03 per run. Set a GitHub budget
or spending limit so an overrun cannot happen unnoticed.

### Private repository: releases and distribution

- GitHub Release assets of a private repository need a GitHub sign-in, so technicians will **not**
  download from GitHub.
- The D4 release job publishes the zip, `SHA256SUMS` and the signed `manifest.json` as a
  (private) GitHub Release. That is the archival record.
- The portal deploy workflow fetches the release assets with its `GITHUB_TOKEN` and serves them
  under `releases/<tag>/` behind Entra (C5). Each release stays available at its own versioned
  path.
- The CI release job keeps building only after the validation jobs pass (unchanged). The GitHub
  Release is created only on a tag the owner pushes.

## D. Content

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| D1 | Runbooks and Diagnostic Workflows become Markdown files with structured front matter in the repository: `docs/runbooks/*.md`, `docs/workflows/*.md`. Front matter holds `title`, `status` (`draft` / `reviewed`), `reviewedBy`, `reviewedOn`, `appliesTo` (catalog IDs), `keywords` and `version`. | Accepted | Reviewed like code. |
| D2 | **Drafts are not in production builds.** A preview build may show them, watermarked "Draft: not approved guidance". The build fails if a reviewed file names an unknown catalog ID. | Accepted | |
| D3 | The 18 symptom drafts move from `supplement.yml` into `docs/workflows/` as `status: draft`. | Accepted (to do with step 7) | |
| D4 | The existing README runbooks are rendered from the README until they are moved into `docs/runbooks/` (moving them is the owner's choice). | Accepted | |

## E. Results Analyzer

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| E1 | Client-side only: files opened through a file picker or drag and drop, parsed in the browser, kept in memory, cleared on reload. No storage, no telemetry, no upload; the CSP keeps `connect-src 'self'`. | Accepted | |
| E2 | Imported data is untrusted. It is rendered as text only (never as HTML or Markdown), with size limits per file and in total. JSON is parsed in a Web Worker with a timeout. Malformed JSON, unknown schema versions, missing fields and unknown fields are each reported, and whatever is readable is still shown. | Accepted | |
| E3 | Schema rules follow `tests/Test-MSPResultSchema.ps1`. A test runs that script and the TypeScript parser on the same fixtures and fails on any disagreement. | Accepted | No second validator. |
| E4 | Fixtures are synthetic (contoso.com, documentation IP ranges), marked as samples, and kept under `portal/tests/fixtures/`. | Accepted | |

## F. Interface

| ID | Decision | Status |
|---|---|---|
| F1 | Brand kit tokens, typography and art direction; SVG artwork until photography is supplied. | Accepted |
| F2 | Only built sections are in the navigation. | Accepted |
| F3 | HashRouter. | Accepted (re-examine on SWA, where fallback routes allow clean paths) |
| F4 | Each tool shows its delivery status, validation, release and approval as **separate** labelled facts. | Accepted (approval display to add with A7) |

## Open decisions

1. A7: the location and format of the approvals file, and who may approve.
2. B4.2 / B4.3: Authenticode signing (cost and eligibility of Artifact Signing, or an existing code-signing certificate), and deploying the trust anchors by RMM.
3. C1: when to switch the repository to private, and which CI optimizations to approve.
4. C3: confirm Entra ID P1 (or Business Premium) for group assignment, and the group name.
5. The RMM platforms in use (the acceptance tests need the exact products and their terminal limits).
