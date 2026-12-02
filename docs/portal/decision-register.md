# Automation Hub: architecture decision register

Version 4.1, updated 2026-12-02: the author owns the project (ADR-02 revised), GitHub Pages is the public home (ADR-53), and no RMM or endpoint security product is named (ADR-23).

Version 4, 2026-11-30, records (ADR-26, 39, 40, 43, 44 revised; ADR-49 to 52 new):
- data files that never run as code (stylesheet chunks) and the remaining root of trust;
- release packaging: metadata, notes, the `Scripts` mirror beside the existing library,
  rollback, revocation and pruning;
- diagnostic workflows as reviewed files, with drafts never published;
- the reference pages built from repository data only.

Version 3 recorded:
- SharePoint's actual role;
- the portable build;
- the three readiness gates;
- the Results Analyzer;
- the change of direction: organizational decisions are deployment dependencies, not blockers
  for local development.

It supersedes versions 1 and 2 and the decision table in `portal/ARCHITECTURE.md`.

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
| ADR-02 | **The project is owned by its author** (revised 2026-12-02; was "nothing personally owned in production"). It is a personal project being pitched to the company: the repository stays under the author's GitHub account, and the public site is hosted there (ADR-53). Still no paid services, payment methods or company credentials in it. If the company adopts it, ownership, hosting and the move of any company-specific data are decided then | Accepted (2026-12-02) |
| ADR-03 | **Approval first.** Nothing is pushed, deployed, purchased or provisioned without the owner's approval. The same holds for repository visibility, ownership transfers, DNS, tenant permissions, payment methods and production identity resources. This is an employee-led internal initiative: the owner cannot authorize corporate infrastructure changes. Work goes in logical, independently reviewable commits on `feature/automation-hub` | Accepted |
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
| ADR-15a | **Quoting is fuzz-tested.** About 340 values (known-awkward plus seeded random) are executed through bash and pwsh; every accepted value must arrive byte for byte. The fuzz test found that PowerShell also ends single-quoted strings at typographic quotes: those are now escaped, and leading en/em dashes and typographic double quotes for PowerShell are refused. Windows PowerShell 5.1 and `cmd` get a generated hand test (Q-1) | Implemented |
| ADR-16 | Restart-CommonServices (catalog ID B4) `-Services` stays at one value through `powershell.exe -File` until it is hand-tested on Windows | Implemented |
| ADR-17 | **Dry run only where verified.** `-WhatIf` / `--what-if` is offered, and on by default for change scripts, only where the validation record shows a passing run with that switch on that platform. Otherwise it is refused with the evidence, and the builder says the command makes changes | Implemented |
| ADR-18 | Delivery methods are data, derived per tool and platform. A method that is not verified on a platform is held back and shown with the reason | Implemented |
| ADR-19 | **The self-extracting paste block is a production component.** Pasting raw script text is never offered. The block is held back on **every** platform, Linux included, until the hardening (ADR-20) is done and the acceptance checklist passes there. Its automated container test still runs on every build | Implemented (held back) |
| ADR-20 | **Block hardening (implemented 2026-11-30; acceptance tests open):** <ul><li>Same quoting rules as the builder, plus fuzz tests</li><li>Temp folder readable only by the running account</li><li>Cleanup with `try/finally` and `trap ... EXIT INT TERM`, **best effort**: a killed process, reboot or power loss may leave the folder, and the checklist records what remains</li><li>Exit code passed to the caller</li><li>Size shown, and package-only above the measured RMM limit</li><li>No `-EncodedCommand`</li></ul> Tested for real with synthetic scripts: bash for INT/TERM, failure and the exit code; pwsh for `finally` and `$LASTEXITCODE` | Implemented; blocks stay held back (ADR-19) |
| ADR-21 | **Three integrity properties, kept apart:** <ul><li>**Transfer integrity:** a SHA-256 in the block or package detects truncation only.</li><li>**Release authenticity:** the signed manifest (ADR-25) proves the portal serves exactly a signed release.</li><li>**Endpoint authenticity:** the endpoint verifies the signer. Deferred, because it needs a trust anchor deployed to every endpoint and there is no established requirement for one.</li></ul> The portal labels block hashes "transfer integrity only" | Accepted |
| ADR-22 | Per-tool packages (script, data files, `SHA256SUMS`; bundles include the scripts they run) are built from the catalog | Implemented |
| ADR-23 | **The existing RMM stays the primary managed execution layer.** The portal is RMM-agnostic, with vendor-neutral wording. Acceptance-test metadata in `supplement.yml` is generic, **unconfirmed**, and names no product, because the repository and site are public: one RMM entry (`rmm`, with measured limits, null until measured) and one endpoint security entry. They hold recorded findings only. Which products are in use is recorded outside the public repository. There is no RMM API integration | Implemented (metadata) |
| ADR-24 | Customer endpoints never contact or authenticate to the portal. No antivirus or EDR exclusions are requested for portal delivery; a method that endpoint security blocks stays restricted | Accepted |

## Releases and distribution

| ID | Decision | Status |
|---|---|---|
| ADR-25 | **Signed release manifest (production objective; not provisioned).** No signing key or infrastructure is created until organizational ownership and key custody exist. Until then every build says "Unsigned build" and claims no release authenticity, demonstration builds included. On a `v*` tag, after all CI jobs pass, a `manifest.json` lists every file's SHA-256, size and version, plus the approvals in force. A maintainer signs it with OpenSSH (`ssh-keygen -Y sign`, Ed25519, namespace `automation-hub-release`), using a key owned by Bay Computing and kept in the company password manager. The public key is in `release-keys/allowed_signers`. The portal build verifies the signature and refuses unsigned or mismatched files. Publication is manual | Proposed (step 4) |
| ADR-26 | **Superseded and revoked releases.** <ul><li>Superseded: the newest five releases plus the current and previous stay in `releases/<id>/`; a superseded release opened directly shows a "stale" banner naming the current one. The launcher opens only the current release, or the previous one when the current is incomplete.</li><li>Revoked (`Publish-Portal.ps1 -Revoke <id> -Reason`): recorded in `current.css`, its folder deleted from the published library, never opened by the launcher, refused for republishing; a copy still in the synchronized folder shows only the revocation notice. The current release cannot be revoked (roll back first).</li><li>The revocation record is unsigned, like the releases (ADR-25). It does not remove copies already synchronized or copied elsewhere, and it does not withdraw approvals: those are revoked in `approvals.yml` (`release-security.md`).</li></ul> | Implemented locally (2026-11-30); was "signed revocations.json", which needs ADR-25 |
| ADR-27 | **Private-repository distribution.** GitHub Release assets need a GitHub sign-in, so technicians never download from GitHub. The portal host serves release files behind its own access control. The GitHub Release is the archive copy | Proposed (step 4) |

## CI/CD

| ID | Decision | Status |
|---|---|---|
| ADR-28 | **Change-aware CI** (no further additions until it has run on GitHub) (`tools/Get-CIScope.ps1`, `tests/Test-CIScope.ps1`, `ci.yml`). <ul><li>Jobs are selected by the changed paths; any doubt selects all of them.</li><li>Draft PRs run Linux and portal only. Superseded PR runs are cancelled.</li><li>A push to main skips a job only if a ready PR run **from this repository** passed **that job** on the same tree. Records from forks are ignored, and CI configuration changes always run (reviewed 2026-11-30).</li><li>Tags run everything; a full regression runs monthly.</li><li>A portal job and one result job are added.</li></ul> See `ci-strategy.md` | Implemented (not yet run on GitHub) |
| ADR-29a | **Manual paths stay supported:** <ul><li>Local validation: the harness on each platform, and `npm run check`.</li><li>Manual versioned release packaging: `Publish-Portal.ps1`, which runs every check itself.</li></ul> CI is a convenience, not a dependency | Accepted |
| ADR-29 | **Zero billable CI usage** is enforced by the billing configuration: no payment method, or a $0 budget with "stop usage". When usage is blocked, CI waits and the maintainer runs the documented local validation. No larger runners and no self-hosted runners | Accepted, pending organizational confirmation |

## Hosting and access

| ID | Decision | Status |
|---|---|---|
| ADR-30 | The repository becomes private **before the internal pilot**. Visibility is not changed yet | Accepted, pending approval of timing |
| ADR-31 | **Other hosting is a possible later enhancement, not a requirement.** The research is kept in `zero-cost-architecture.md`. The public site is GitHub Pages (ADR-53); company distribution through SharePoint (ADR-44) stays available | Deferred (revised 2026-12-02) |
| ADR-32 | Access is granted to the Entra security group `BCG-AutomationHub-Technicians` (name proposed). This **does not depend on Entra ID P1**: Cloudflare Access reads group membership without SCIM, and SharePoint permissions accept groups. P1 "assignment required" would only be an optional extra layer | Proposed |
| ADR-33 | **No DNS migration for a branded hostname.** Today the portal opens from the synchronized folder through its launcher or a shortcut. A future web host would use its provider hostname or an internal shortcut | Accepted |
| ADR-34 | **Access verification before the pilot.** For SharePoint distribution:<ul><li>an account outside the technician group cannot open or synchronize the published folder;</li><li>only maintainers can write to it (hand test S-1 plus a permissions review).</li></ul>For a hosted version later, test HV-1 applies: no unauthenticated access to any path, preview deployment or alternate hostname | Accepted |
| ADR-35 | Security headers: the CSP is in every page as a meta tag, which works from disk. A future web host would add the same headers from one generated source (`frame-ancestors 'none'`, `nosniff`, `no-referrer`) | Implemented (meta CSP) |
| ADR-36 | Public GitHub Pages hosting, and Azure Static Web Apps **Standard** (about $9 per app per month) | **Superseded** by ADR-01 and ADR-31 |

## Results Analyzer

| ID | Decision | Status |
|---|---|---|
| ADR-37 | **Client-side only, untrusted input, no way out.** <ul><li>Files are opened through a file picker or drag-and-drop and kept in memory only; nothing is stored, and everything is cleared on reload.</li><li>Transmission, **same-origin included**, is prevented app-wide rather than by an isolated frame (the frame needed cross-origin module loading, which fails from `file://`). The whole portal runs under CSP `connect-src 'none'`, `worker-src 'none'`, `frame-src 'none'` and `form-action 'none'`.</li><li>The source contains no network API: tested. The data loader only loads content-addressed chunk paths, never paths built from imported data.</li><li>Imported text is rendered as text only. Limits: 5 MB per file, 25 MB and 50 files in total. JSON.parse only, with type checks. Malformed JSON, unsupported schemas, missing or unknown fields and partial runs are each reported, and the readable parts are still shown.</li></ul> | Implemented |
| ADR-38 | Schema rules follow `tests/Test-MSPResultSchema.ps1`, message for message. The parity test runs both validators on 11 synthetic fixtures (CONTOSO, labelled) and requires the same verdict and errors. It found a validator bug: a one-element top-level array was accepted. Fixed in 1.0.1. The fixtures double as the analyzer's labelled demonstration samples | Implemented |

## Content

| ID | Decision | Status |
|---|---|---|
| ADR-39 | Diagnostic workflows are Markdown files with front matter (`title`, `status: draft or reviewed`, `reviewedBy`, `reviewedOn`, `keywords`, `summary`, `steps`, `notCovered`) in `docs/workflows/`, reviewed by pull request (`docs/workflows/README.md`). The build fails on an unknown tool ID, and on `reviewed` without `reviewedBy` and `reviewedOn`. **Drafts never appear in published releases:** they are built only with `AH_INCLUDE_DRAFTS=1`, and `Publish-Portal.ps1` clears that variable and refuses any build that contains a draft. Where drafts are built (demonstration, review) every view labels them Draft with a notice. `appliesTo` and `version` from the original proposal are not implemented: no workflow needs them yet | Implemented for workflows (2026-11-30). Runbooks stay README sections (ADR-40) |
| ADR-40 | The 19 symptom drafts moved from `supplement.yml` to `docs/workflows/`, all still `draft`. The three README runbooks are rendered as written from the README until the owner moves them; no new procedure is written for the portal | Implemented (2026-11-30) |

## Interface

| ID | Decision | Status |
|---|---|---|
| ADR-41 | Brand kit tokens and SVG artwork; only built sections in the navigation; HashRouter | Implemented |
| ADR-42 | **Approval is shown separately on every surface:** Tool Library column and filter, tool page badge and notice, a status block with three facts, an approval table by context, the builder for its execution context, and the Delivery tab. A tool without production approval is never shown or distributed as production-ready. Downloads remain available for evaluation and the pilot, and say so | Implemented |

## Portable build and SharePoint distribution

| ID | Decision | Status |
|---|---|---|
| ADR-43 | **One portable build** for every place the portal is opened. It runs from disk (`file://`) and on any web host: <ul><li>Relative paths and one classic script; browsers refuse ES modules from disk.</li><li>All data arrives as stylesheet chunks, never by `fetch()`, which browsers also refuse from disk: `data/catalog.css`, plus one content-addressed chunk per published file (ADR-49). Until 2026-11-30 they were script chunks.</li><li>Every chunk is checked against the release record in `index.html` (the catalog) or the catalog (file bytes) before use. Missing or altered chunks are refused with a message.</li><li>Downloads are saved from verified bytes.</li><li>A release id is shown everywhere.</li></ul> `scripts/check-offline.ts` verifies the build from `file://` in headless Chrome as part of `npm run check` | Implemented |
| ADR-44 | **SharePoint's role: distribution through the existing synchronized library, not hosting.** <ul><li>GitHub is the source of truth.</li><li>`tools/Publish-Portal.ps1` builds a chosen commit in a clean worktree and runs every check. It writes `releases/<id>/` (verified copy, then rename, with `release.json`, `RELEASE-NOTES.md` and `MANIFEST.sha256`), mirrors `Scripts/` (ADR-50) and writes `current.css` last, then refreshes the launcher. Publishing is one way: Git, build, published folder. A maintainer publishes a chosen tag or commit with one command; commits are not published automatically.</li><li>`-Verify`, `-Rollback <id>`, `-Revoke <id> -Reason` (ADR-26); pruning keeps `-Keep` (default 5) plus current and previous.</li><li>OneDrive brings each release to technicians' computers, where they open the launcher from disk. Nothing to install or extract, and no GitHub sign-in.</li><li>The launcher checks the current release's catalog hash and offers the previous release when the current one is incomplete.</li><li>SharePoint-native hosting is not used: it would need site or tenant script settings. See `sharepoint-distribution.md`.</li></ul> | Implemented locally; publishing to the real library waits for permission (ADR-47) |
| ADR-45 | **Maintainers' Git working copies live outside OneDrive.** A `.git` folder under file synchronization risks corruption, lock conflicts and placeholder problems, and it exposes uncommitted work to everyone who syncs. The published folder holds generated releases only. `Publish-Portal.ps1` refuses to write into a Git working copy | Recommended (maintainer's own machine; no permission needed) |

## Readiness gates and deployment dependencies

| ID | Decision | Status |
|---|---|---|
| ADR-46 | **Three readiness gates** (`mvp-acceptance-criteria.md`): <ol><li>**Demonstration-ready:** works locally with synthetic data and controlled test environments, with no production infrastructure.</li><li>**Pilot-ready:** organizational approval, controlled access, company ownership and the relevant delivery acceptance tests are complete.</li><li>**Production-ready:** every applicable security, approval, distribution and operational requirement is met.</li></ol> The demonstration gate never lowers the other two | Accepted |
| ADR-47 | **Organizational decisions are deployment dependencies, not development blockers.** They are revisited when the project is ready to demonstrate: <ul><li>existing hosting and accounts;</li><li>a payment method;</li><li>Entra app registration and admin consent;</li><li>a company GitHub organization;</li><li>owners and maintainers;</li><li>GitHub billing;</li><li>the production RMM and endpoint security configurations;</li><li>SharePoint library and folder permissions.</li></ul> | Accepted |
| ADR-48 | **No production approvals to populate the UI.** `approvals.yml` stays empty until real approvals exist. Demonstrations show "Not approved for production" | Accepted |
| ADR-49 | **Published data never runs as code.** Browsers refuse Subresource Integrity from `file://` (every integrity-checked script is blocked, tested), so a script chunk would run before its hash could be checked. The catalog, every published file and the `current.css` pointer are stylesheets carrying Base64 text in a CSS custom property: the page reads the text, removes the stylesheet, and checks the SHA-256 before use. Only the application bundle and `launcher.js` run. `check-offline.ts` fails the build if a data file is a script. **Residual risk:** the bundle, `index.html` and the launcher are the root of trust and are not verified; anyone with write access to the published folder could replace them. Closing that needs signing (ADR-25). See `release-security.md` | Implemented (2026-11-30) |
| ADR-50 | **The existing SharePoint script library is kept, not replaced.** Publishing writes only inside `Automation Hub/` and never touches the synchronized repository copy. `Automation Hub/Scripts/` mirrors the current release's scripts in the repository layout for technicians who browse files, with `SHA256SUMS` and `RELEASE.txt`; files it did not put there are left alone and reported. The portal is the primary interface for finding and configuring tools; the portal, the mirror and any later location are generated from the same Git commit, and none is maintained by hand | Implemented locally (2026-11-30) |
| ADR-51 | **Reference pages from repository data only.** Runbooks: README sections as written. Workflows: ADR-39. Compatibility matrix: script headers and code, `final-summary.md`, git tags, `approvals.yml`; prerequisites quoted as written, never normalised into OS-version claims; it states what it does not show (no RMM acceptance test recorded). Changelog: each script's Version header over time from git at its current path (`--follow` is not used: its similarity guess paired a new script with an unrelated older one), and the tags. No release notes are written for the portal | Implemented (2026-11-30) |
| ADR-53 | **GitHub Pages is the public home of the portal** (2026-12-02). `.github/workflows/pages.yml` builds with every check and deploys only when a version tag (`v*`) is pushed or the workflow is started by hand: commits are never published automatically. It refuses builds with draft workflows or uncommitted changes. Free for a public repository (no paid plan, no custom domain, no DNS change). Consequences: <ul><li>The site is public: it holds nothing that is not already public in the repository, and **no RMM or endpoint security product names** (ADR-23).</li><li>The Bay Computing branding is kept for now and can change later.</li><li>Approvals stay empty; builds say "Unsigned build".</li><li>The same build is still published to SharePoint with `Publish-Portal.ps1` if the company adopts it (ADR-44).</li></ul> Turning on Pages (Settings > Pages > Source: GitHub Actions) and the first push are the owner's steps | Accepted; workflow written, not yet pushed or enabled |
| ADR-52 | **One prioritized manual test guide** (`technician-testing-guide.md`) replaces the acceptance checklist and gathers every outstanding hand test with the gate it blocks. Test results change delivery status only through a reviewed commit | Accepted (2026-11-30) |

## Implementation order (roadmap)

| # | Scope | Status |
|---|---|---|
| 1 | Tool Library, tool pages, Command Builder, operational approval model (ADR-11, 12, 17, 19, 23, 42) | Done (accepted 2026-11-30, subject to code and visual review) |
| 2 | Delivery hardening and acceptance-test preparation (ADR-15a, 20, 23, 24) | Done (accepted at stop 5). Hand tests are in `technician-testing-guide.md`, none run yet |
| 2a | Portable build and SharePoint distribution (ADR-43 to 45) | Done locally (accepted at stop 5). Published only to local test folders; no SharePoint publication |
| 3 | Results Analyzer (ADR-37, 38) | Done (accepted at stop 5); summary, severity groups, partial results, raw view and before/after added at stop 6, **awaiting review** |
| 4 | Versioned release packaging and local release validation: metadata, notes, rollback, revocation, pruning, the `Scripts` mirror, data that never runs (ADR-26, 44, 49, 50) | **Done locally; awaiting review (stop 6).** The GitHub Release archive copy is not built (it needs a push) |
| 5 | Runbooks, Diagnostic Workflows, Compatibility Matrix, Changelog (ADR-39, 40, 51), consolidated test guide (ADR-52) | **Done; awaiting review (stop 6)** |
| 6 | Complete internal demonstration (demonstration gate) and the organizational deployment plan | Next, after review |
| 7 | Pilot, after the organizational decisions (ADR-47) | |

## Controls that depend on organizational licensing or permissions

| Control | Depends on | If not available |
|---|---|---|
| Access to the published portal | Read permission on the SharePoint folder for technicians; write for maintainers only (existing library and groups) | Not distributed until granted |
| A hosted web version (later) | Hosting decisions in `zero-cost-architecture.md` | Not needed: SharePoint distribution |
| Enforced code-owner review and branch protection | A paid GitHub plan for a private repository (not bought) | Build validation, documented review, signed releases (ADR-12) |
| Zero billable CI | GitHub billing settings (an owner of the account) | **Blocking.** The repository stays public until confirmed |
| Repository under company ownership | Not planned: the author owns the project (ADR-02) | Decided if the company adopts it |
| Production approvals | A named organizational approver and record | Pilot approvals only |
| Release signing | Storing a company-owned key in the company password manager | Unsigned releases go no further than the pilot (AC-45); integrity only, no authenticity claimed |
| RMM acceptance tests | Test access to each RMM platform in use | That RMM context stays unapproved |
| Endpoint security review | Access to endpoint security alerts on test devices | The method stays restricted on that platform |
| Entra ID P1 | Not required by any option | Not applicable |

## Open decisions (deployment dependencies, ADR-47)

1. Which SharePoint library and folder hold the published portal, and who may set its permissions.
2. Who the maintainers and the organizational approver are.
3. If the company adopts the portal: where its company-specific data (RMM, endpoint security, approvals) lives, outside the public repository.
4. The GitHub billing configuration.
5. The RMM platforms and endpoint security products in production, with versions and policies.
6. Release signing key custody (ADR-25).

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
| Register v1: C1–C8 | ADR-30 to 36 (C5 → ADR-34, test "HV-1"); hosting now deferred (ADR-31) |
| Register v1: D1–D4 | ADR-39, 40 |
| Register v1: E1–E4 | ADR-37, 38 |
| Register v1: F1–F4 | ADR-41, 42 |
