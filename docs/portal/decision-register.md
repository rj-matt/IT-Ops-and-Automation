# Automation Hub: architecture decision register

Version 2, updated 2026-11-30. This register supersedes version 1 (same day) and the decision
table in `portal/ARCHITECTURE.md`.

**Numbering.** Decisions are numbered `ADR-nn`. Version 1 reused letter-number IDs (A1, B4, C5,
...) that clash with the toolkit's catalog IDs (B4 is Restart-CommonServices, C5 is Account
compromise triage) and with `ARCHITECTURE.md` A1–A21. Those IDs are retired. The mapping table at
the end lists what replaced them. Catalog IDs in this document always name a tool.

**Status:**

| Status | Meaning |
|---|---|
| Accepted | Decided and in force |
| Implemented | Accepted and built on `feature/automation-hub` (not pushed) |
| Accepted, pending | Direction set; it waits on the named check or permission |
| Proposed | Needs approval |
| Superseded | No longer applies |

## Constraints

| ID | Decision | Status |
|---|---|---|
| ADR-01 | **Zero incremental expenditure (mandatory).** No new recurring or one-time cost of any kind: infrastructure, software, licences, services, paid plans, paid APIs, commercial signing, uncontrolled metered services. Services Bay Computing already pays for may be used, with organizational approval. Every component is classed as free, free with a payment method on file, or already paid (`zero-cost-architecture.md`, cost inventory) | Accepted |
| ADR-02 | **Nothing personally owned in production**: no infrastructure, accounts, devices, payment methods or credentials. The repository is under a personal GitHub account today and moves to a Bay Computing GitHub organization (Free) before the pilot | Accepted, pending organizational approval |
| ADR-03 | **Approval first.** Nothing is pushed, deployed, purchased or provisioned without the owner's approval, and the same holds for repository visibility, DNS and production identity resources. Work goes in logical, independently reviewable commits on `feature/automation-hub` | Accepted |
| ADR-04 | **Static, data-driven, hosting-agnostic.** One static build: no database, persistent backend, endpoint agent or RMM API integration, and no unnecessary operational dependency. The build runs unchanged on any suitable static host | Accepted |

## Catalog and data model

| ID | Decision | Status |
|---|---|---|
| ADR-05 | The catalog unit is the catalog ID; each platform's script is a variant under it | Implemented |
| ADR-06 | The catalog is extracted at build time: PowerShell with its parser (AST), bash headers as text. No script is ever run. Number ranges come from the `Test-MSPParameterRange` call | Implemented |
| ADR-07 | **Single sources of truth.** Facts that only the portal holds live in `portal/catalog/supplement.yml`. Where it restates the README it quotes it, and the build fails if the quote disappears | Implemented |
| ADR-08 | **Three separate dimensions** for every tool, platform and version: functional validation, release membership, operational approval. None implies another: tested or released never means approved for customer environments | Implemented |
| ADR-09 | Functional validation = outcome (passed, failed, skipped, untested, simulated), method (real run, CI, mocked, stubbed) and the recorded limitation, read only from `docs/toolkit-review/final-summary.md`. There is no readiness score | Implemented |
| ADR-10 | Release membership = the git tags, and the signed release manifest once ADR-25 is built, with the script version in each release | Implemented (tags) |
| ADR-11 | **Operational approval** comes only from `docs/operations/approvals.yml`, checked against `approvals.schema.json` and the catalog. Each entry covers one script version bound to its SHA-256, one platform, and the execution contexts listed (interactive user, interactive admin, SYSTEM, `rmm:<platform>`). States: pilot, production (needs `organizationalApproval`), revoked (overrides the other two). Maintainers approve pilot use; production also needs organizational approval. An approval stops applying when the script changes. No entry means "Not approved for production" | Implemented (no maintainers or approvals yet) |
| ADR-12 | **Review enforcement within the GitHub plan.** `.github/CODEOWNERS` is prepared. GitHub Free does not enforce code-owner review or branch protection on private repositories, and no paid plan is bought. Instead the build validation fails on any malformed approval, the procedure is documented (`docs/operations/README.md`), and signed releases record the approvals they contain (ADR-25) | Implemented (CODEOWNERS); depends on plan |
| ADR-13 | The validation status could move from the Markdown table to a structured file, with the summary generated from it | Proposed (after the MVP) |
| ADR-14 | Archived scripts (`_archive/`) are listed and never published or offered | Implemented |

## Command builder and delivery

| ID | Decision | Status |
|---|---|---|
| ADR-15 | Only documented and verified execution forms are generated. Values a context cannot pass safely are rejected, not escaped by guesswork | Implemented |
| ADR-16 | Restart-CommonServices (catalog ID B4) `-Services` stays at one value through `powershell.exe -File` until it is hand-tested on Windows | Implemented |
| ADR-17 | **Dry run only where verified.** `-WhatIf` / `--what-if` is offered, and on by default for change scripts, only where the validation record shows a passing run with that switch on that platform. Otherwise it is refused with the evidence, and the builder says the command makes changes | Implemented |
| ADR-18 | Delivery methods are data, derived per tool and platform. A method that is not verified on a platform is held back and shown with the reason | Implemented |
| ADR-19 | **The self-extracting paste block is a production component.** Pasting raw script text is never offered. The block is held back on **every** platform, Linux included, until the hardening (ADR-20) is done and the acceptance checklist passes there. Its automated container test still runs on every build | Implemented (held back) |
| ADR-20 | Block hardening before acceptance testing: <ul><li>Same quoting rules as the builder, plus fuzz tests</li><li>Temp folder readable only by the running account</li><li>Cleanup with `try/finally` and `trap ... EXIT INT TERM`, **best effort**: a killed process, reboot or power loss may leave the folder, and the checklist records what remains</li><li>Exit code passed to the caller</li><li>Size shown, and package-only above the measured RMM limit</li><li>No `-EncodedCommand`</li></ul> | Accepted (step 2) |
| ADR-21 | **Three integrity properties, kept apart:** <ul><li>**Transfer integrity:** a SHA-256 in the block or package detects truncation only.</li><li>**Release authenticity:** the signed manifest (ADR-25) proves the portal serves exactly a signed release.</li><li>**Endpoint authenticity:** the endpoint verifies the signer. Deferred, because it needs a trust anchor deployed to every endpoint and there is no established requirement for one.</li></ul> The portal labels block hashes "transfer integrity only" | Accepted |
| ADR-22 | Per-tool packages (script, data files, `SHA256SUMS`; bundles include the scripts they run) are built from the catalog | Implemented |
| ADR-23 | **The existing RMM stays the primary managed execution layer.** The portal is RMM-agnostic, with vendor-neutral wording. The products to test (the RMM platforms in use (not named here), marked unconfirmed) and their recorded findings are metadata in `supplement.yml`. There is no RMM API integration in the MVP | Implemented (metadata) |
| ADR-24 | Customer endpoints never contact or authenticate to the portal. No antivirus or EDR exclusions are requested for portal delivery; a method that endpoint security blocks stays restricted | Accepted |

## Releases and distribution

| ID | Decision | Status |
|---|---|---|
| ADR-25 | **Signed release manifest.** On a `v*` tag, after all CI jobs pass, a `manifest.json` lists every file's SHA-256, size and version, plus the approvals in force. A maintainer signs it with OpenSSH (`ssh-keygen -Y sign`, Ed25519, namespace `automation-hub-release`), using a key owned by Bay Computing and kept in the company password manager. The public key is in `release-keys/allowed_signers`. The portal build verifies the signature and refuses unsigned or mismatched files. Publication is manual | Proposed (step 4) |
| ADR-26 | **Superseded and revoked releases.** <ul><li>Superseded: still reachable at `releases/<tag>/`, labelled as superseded, never offered by default.</li><li>Revoked: listed in a signed `revocations.json`. Its files are removed from the site, its page states the reason, and approvals for its versions stop applying.</li></ul> | Proposed (step 4) |
| ADR-27 | **Private-repository distribution.** GitHub Release assets need a GitHub sign-in, so technicians never download from GitHub. The portal host serves release files behind its own access control. The GitHub Release is the archive copy | Proposed (step 4) |

## CI/CD

| ID | Decision | Status |
|---|---|---|
| ADR-28 | **Change-aware CI** (`tools/Get-CIScope.ps1`, `tests/Test-CIScope.ps1`, `ci.yml`). <ul><li>Jobs are selected by the changed paths; any doubt selects all of them.</li><li>Draft PRs run Linux and portal only. Superseded PR runs are cancelled.</li><li>A push to main is not run again when a PR run already validated the same tree, unless CI configuration changed.</li><li>Tags run everything; a full regression runs monthly.</li><li>A portal job and one result job are added.</li></ul> See `ci-strategy.md` | Implemented (not yet run on GitHub) |
| ADR-29 | **Zero billable CI usage** is enforced by the billing configuration: no payment method, or a $0 budget with "stop usage". When usage is blocked, CI waits and the maintainer runs the documented local validation. No larger runners and no self-hosted runners | Accepted, pending organizational confirmation |

## Hosting and access

| ID | Decision | Status |
|---|---|---|
| ADR-30 | The repository becomes private **before the internal pilot**. Visibility is not changed yet | Accepted, pending approval of timing |
| ADR-31 | **Hosting, in order of preference:** <ol><li>Existing Bay Computing hosting.</li><li>Cloudflare Pages (direct upload) behind Cloudflare Access Zero Trust Free. $0, but needs a company payment method on file.</li><li>Azure Static Web Apps **Free**, if an Azure subscription already exists. Access is limited to 25 per-user invitations and cannot use the group.</li><li>A SharePoint-distributed offline build, as the fallback.</li></ol> See `zero-cost-architecture.md` | Proposed |
| ADR-32 | Access is granted to the Entra security group `BCG-AutomationHub-Technicians` (name proposed). This **does not depend on Entra ID P1**: Cloudflare Access reads group membership without SCIM, and SharePoint permissions accept groups. P1 "assignment required" would only be an optional extra layer | Proposed |
| ADR-33 | Hostname `automation.baymcp.com` (proposed). On Cloudflare it needs `baymcp.com` DNS moved to Cloudflare; the domain's DNS is at GoDaddy today. Until then the `*.pages.dev` hostname is used and the custom name is not attached, because an unattached CNAME would bypass Access | Proposed; DNS unchanged |
| ADR-34 | **Hosting verification (test HV-1) before the pilot.** An unauthenticated client gets a sign-in redirect, never content, on every path. That covers `catalog.json`, `files/**`, `packages/**` and `releases/**`, plus every preview deployment and alternate hostname. A signed-in user outside the group is refused. Results are recorded | Accepted |
| ADR-35 | Security headers are set by the host from one generated source: CSP, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, and `no-store` on `catalog.json` and `releases/**` | Accepted (step 5) |
| ADR-36 | Public GitHub Pages hosting, and Azure Static Web Apps **Standard** (about $9 per app per month) | **Superseded** by ADR-01 and ADR-31 |

## Results Analyzer

| ID | Decision | Status |
|---|---|---|
| ADR-37 | **Client-side only, untrusted input, no way out.** Files are opened through a file picker or drag-and-drop and parsed in memory. Nothing is stored, and everything is cleared on reload. To make transmission impossible, **same-origin included**, the analyzer runs in an isolated document: a sandboxed frame without `allow-same-origin`, with its own CSP `default-src 'none'; connect-src 'none'; form-action 'none'; img-src data: blob:`. Files reach it by `postMessage`. Imported text is rendered as text only, never as HTML or Markdown. Size limits apply per file and in total. JSON is parsed with a timeout. Malformed JSON, unsupported schema versions, missing fields, unknown fields and partial results are each reported, and the readable parts are still shown. A test checks that no network request is made | Accepted (step 3) |
| ADR-38 | Schema rules follow `tests/Test-MSPResultSchema.ps1`. A shared fixture set must get the same verdict from both validators. Fixtures are synthetic (contoso.com, documentation IP ranges) and labelled as samples | Accepted (step 3) |

## Content

| ID | Decision | Status |
|---|---|---|
| ADR-39 | Runbooks and diagnostic workflows are Markdown files with structured front matter (`title`, `status: draft or reviewed`, `reviewedBy`, `reviewedOn`, `appliesTo`, `keywords`, `version`) in `docs/runbooks/` and `docs/workflows/`. **Drafts never appear in production builds.** A preview build marks them "Draft: not approved guidance". The build fails if a reviewed file names an unknown catalog ID | Accepted (step 7) |
| ADR-40 | The 18 symptom drafts move from `supplement.yml` to `docs/workflows/` as drafts. The README runbooks are rendered from the README until the owner moves them | Accepted (step 7) |

## Interface

| ID | Decision | Status |
|---|---|---|
| ADR-41 | Brand kit tokens and SVG artwork; only built sections in the navigation; HashRouter | Implemented |
| ADR-42 | **Approval is shown separately on every surface:** Tool Library column and filter, tool page badge and notice, a status block with three facts, an approval table by context, the builder for its execution context, and the Delivery tab. A tool without production approval is never shown or distributed as production-ready. Downloads remain available for evaluation and the pilot, and say so | Implemented |

## Implementation order

| Step | Scope | Status |
|---|---|---|
| 1 | Tool Library, tool pages, Command Builder, operational approval model (ADR-11, 12, 17, 19, 23, 42) | **Done, awaiting review** |
| 2 | Block hardening (ADR-20) and acceptance-test preparation (`acceptance-checklist.md`) | Checklist drafted; hardening not started |
| 3 | Results Analyzer (ADR-37, 38) | Not started |
| 4 | Versioned, signed releases (ADR-25 to 27) | Not started |
| 5 | Authenticated hosting (ADR-30 to 35), after the organizational answers | Not started; nothing provisioned |
| 6 | Limited internal pilot | |
| 7 | Compatibility Matrix, Runbooks, Workflows, Changelog (ADR-39, 40) | |

## Controls that depend on organizational licensing or permissions

| Control | Depends on | If not available |
|---|---|---|
| Group-based portal access | Creating the Entra group; admin consent for the Cloudflare app (option 2) or SharePoint permissions (option 4) | Per-user invitations (option 3, at most 25): a documented deviation |
| Cloudflare Access | A company Cloudflare account with a company payment method on file | Option 3 or 4 |
| `automation.baymcp.com` | Moving `baymcp.com` DNS to Cloudflare (option 2), or a CNAME at the current DNS host (option 3) | `*.pages.dev` hostname |
| Enforced code-owner review and branch protection | A paid GitHub plan for a private repository (not bought) | Build validation, documented review, signed releases (ADR-12) |
| Zero billable CI | GitHub billing settings (an owner of the account) | **Blocking.** The repository stays public until confirmed |
| Repository under company ownership | A Bay Computing GitHub organization | **Blocking** for the pilot (ADR-02) |
| Production approvals | A named organizational approver and record | Pilot approvals only |
| Release signing | Storing a company-owned key in the company password manager | Unsigned releases are not published |
| RMM acceptance tests | Test access to each RMM platform in use | That RMM context stays unapproved |
| Endpoint security review | Access to endpoint security alerts on test devices | The method stays restricted on that platform |
| Entra ID P1 | Not required by any option | Not applicable |

## Open decisions

1. Which hosting option: answers to questions 1–3 in `zero-cost-architecture.md`.
2. Who the designated maintainers and the organizational approver are.
3. The repository's move to a company GitHub organization, and when it becomes private.
4. The GitHub billing configuration (no payment method, or a $0 stop-usage budget).
5. The RMM platforms and versions in active use, and the endpoint security products.
6. The DNS decision for `automation.baymcp.com`.

## Earlier IDs and what replaced them

| Earlier ID | Now |
|---|---|
| ARCHITECTURE.md A1, A2–A3, A4, A5 | ADR-05, ADR-06, ADR-09, ADR-22 |
| ARCHITECTURE.md A6, A13, A14 | ADR-41 |
| ARCHITECTURE.md A7 (CSP `connect-src 'self'`) | ADR-35, and ADR-37 for the Results Analyzer |
| ARCHITECTURE.md A8, A10 | ADR-15 |
| ARCHITECTURE.md A9 | ADR-16 |
| ARCHITECTURE.md A11 (plan-only by default) | ADR-17 (only where verified) |
| ARCHITECTURE.md A12 | ADR-23 |
| ARCHITECTURE.md A15, A17 | ADR-18 |
| ARCHITECTURE.md A16 | ADR-19 |
| ARCHITECTURE.md A18, A19 | ADR-08, ADR-09, ADR-10 |
| ARCHITECTURE.md A20 | ADR-22 |
| ARCHITECTURE.md A21 | ADR-04 |
| Planning decisions D1 (branch), D2 (exclusions), D3 (Runbooks), D4 (Releases), D5 (drafts), D6 (HashRouter), D7 (vendor-neutral) | ADR-03, ADR-14, ADR-39/40, ADR-25 to 27, ADR-39, ADR-41, ADR-23 |
| Register v1: A1–A9 | ADR-05 to 14 |
| Register v1: B1–B8 | ADR-18 to 24 (B4 → ADR-21, B6 → ADR-16) |
| Register v1: C1–C8 | ADR-30 to 36 (C5 → ADR-34, test "HV-1") |
| Register v1: D1–D4 | ADR-39, 40 |
| Register v1: E1–E4 | ADR-37, 38 |
| Register v1: F1–F4 | ADR-41, 42 |
