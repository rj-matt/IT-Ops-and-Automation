# Web portal: Phase 1 discovery and plan (2026-11-27)

This plan is based on `main` at commit `f18a0df` (2026-11-27). **Approved 2026-11-27** with decisions
D1-D7 as proposed (D7: vendor-neutral wording), the product name Automation Hub and the brand kit.
Progress: `stop-1-2-summary.md`; decisions and deviations: `portal/ARCHITECTURE.md`.

---

## 1. What the toolkit is today

### 1.1 Shape

- **30 catalog IDs** (one ID = one tool) and **54 script files**: 30 `.ps1` and 24 `.sh`. The 3
  shared-helper files in `endpoint-systems/utilities/` are not counted; they are for development only.
- Every tool has a **catalog ID** (`A1`…`E4`, `Bundle`, `RC4`, `IdleLock`). The same ID is used on
  every platform: `Get-DiskSpaceReport.ps1` and `get-disk-space-report.sh` are both `B5`. The
  ID is written into each script's `Initialize-MSPRun -CheckId` / `msp_init` call.
  **The portal's unit is the catalog ID, not the file.** Each tool page has Windows, macOS and
  Linux variants.
- Platform coverage: Windows 30 IDs, macOS 24, Linux 25. C1, C2, C4, C5 and A9 are one `.ps1` that
  runs under `pwsh` on macOS/Linux. D1, D2, D3, RC4 and IdleLock are Windows only. E4 has no
  macOS version.

| Domain (top folder) | Tools | IDs |
|---|---|---|
| Endpoint Systems | 13 | A5, A6, A8, B1–B6, D1, D2, E1, E2 |
| Core Infrastructure | 5 | A2, A3, A7, E3, E4 |
| Cloud Services | 4 | C1, C2, C4, D3 |
| Security Operations | 8 | A1, A4, A9, Bundle, C3, C5, RC4, IdleLock |

Function (second folder level): `diagnostics`, `audit`, `remediation` (split into `safe` and
`elevated`), `hardening`. Several folders hold only a `.gitkeep`: `azure`, `google-workspace`,
`shared-utilities`, `virtualization`, `servers/audit`, `security-operations/response`,
`endpoint-systems/utilities` for scripts. **The portal will not show empty categories.**

Risk (from headers, four-level scale `Read-Only / Safe / Elevated / Destructive`):
25 Read-Only, 2 Safe (B4, D1), 3 Elevated (D2, D3, IdleLock), 0 Destructive.

### 1.2 Metadata that already exists (and is very consistent)

**PowerShell**: comment-based help in every script: `.SYNOPSIS`, `.DESCRIPTION`, one
`.PARAMETER` per parameter, `.EXAMPLE`. `.NOTES` holds fixed fields: `Purpose`, `Use Case`,
`Scope`, `Risk Level`, `Prerequisites`, `Version`, `Limitations`. The `param()` block holds the
types and defaults, plus `Mandatory`, `ParameterSetName` (C2 `Users`/`All`, IdleLock
`Set`/`Remove`), `ValidateSet` (B4 `-Services`), `ValidatePattern` (D3) and `Alias`.
`SupportsShouldProcess` (→ `-WhatIf`) is set on the 5 change scripts.
**Number ranges are not attributes.** They are a one-line call in the body:
`Test-MSPParameterRange -Bound $PSBoundParameters -Range ([ordered]@{ Days = 1, 30 })`. That
call is statically parseable.

**Bash**: a fixed header: description, `# Usage:`, `# Options:` (flag, argument name,
description, often "(10-600, default 60)"), `# Checks`, `# Examples:`, then the same
`Purpose`…`Limitations` fields. There are small inconsistencies. For example, B5's `Usage:`
line leaves out `--rmm`, but its `Options:` block lists it. The extractor will warn about
these rather than guess.

**Repository documents:**
- `README.md`: Script Catalog table (purpose, risk, privileges, dependencies per ID), the
  runbooks, "How to Read the Output", "Running from an RMM", output schema 2.0.
- `docs/toolkit-review/final-summary.md`: the **validation status per ID and platform**
  (`run` / `CI only` / `mocked` / `stubbed` / `not run`) and the outstanding hand tests.
  The table was last updated 2026-11-18. The audit-fixes file dated 2026-11-27 adds to it.
- `.github/workflows/ci.yml`: the harness on Windows 5.1 + 7, Linux and macOS, behind a network
  guard. On a `v*` tag a release job builds the technician zip **as a workflow artifact only**
  (90-day retention, needs a GitHub sign-in to download). It is not published as a GitHub Release.
- One tag, `v0.9.0` (2026-11-03). It predates C4, C5, B5, B6 and RMM mode.

### 1.3 Output

Every script writes **the same JSON schema (2.0)** on every platform: `CheckId`, `ScriptName`,
`Version`, `Platform`, `Host`, `User`, `IsAdmin`, `RiskLevel`, `Parameters`, `Timestamp`,
`Summary` (six status counts), `Findings[]` (`Id, Category, Check, Status, Severity, Target,
Detail, Recommendation, Evidence`) and `Data` (named tables). The CSVs are a findings CSV plus
one CSV per table. RMM mode writes the same JSON. Because the format is uniform, one well-built
viewer covers **every** script. The existing A9 HTML report reads the same files and stays the
client deliverable.

### 1.4 Spec items that do not match the repository

| Spec item | What the repo actually has | Proposal |
|---|---|---|
| 5.7 Playbooks | **None.** `_archive/.playbooks/README.md` described five playbooks that never existed. It was archived today (Phase 2 decision 4). | Replace with **Runbooks**, rendered from the existing README sections (Home Network Audit per platform, Running from an RMM, How to Read the Output). No new procedures. See decision D3. |
| 5.8 GitHub Releases | No GitHub Release objects. The package exists only as a 90-day CI artifact. | Decision D4 |
| 5.5 examples: VPN failure, account lockouts | No VPN-specific or AD-lockout tool. B2 covers the network layers. C5 covers M365 sign-ins. | Show what B2/C5 do cover and say plainly what is not covered. |
| 5.3 "Example output" | No sample outputs are committed (`.gitignore` blocks result names by design). | Synthetic fixtures (contoso.com / documentation IP ranges), labelled "sample". |
| 5.9 "SYSTEM and RMM compatibility, where verified" | RMM mode exists on every script except A9. Real SYSTEM, root and RMM runs are **not yet done** (hand test 8). | Shown as "supported, not yet verified for real". |

---

## 2. Proposed architecture

```text
repo scripts + README + final-summary.md + git history     portal/catalog/supplement.yml
                 |  (read as text / AST, never executed)                 |
                 v                                                       |
  tools/Export-PortalCatalog.ps1  (pwsh 7, PowerShell AST)               |
                 |  raw-catalog.json + warnings                          |
                 v                                                       v
  portal/scripts/build-catalog.ts (Node): merge, validate, copy script files, emit
                 |  public/catalog.json, public/files/<repo path>, public/runbooks/*.md
                 v
  React + TypeScript + Vite app (static; no backend)
                 v
  .github/workflows/portal.yml  →  GitHub Pages
```

**Why the extractor is PowerShell:** only PowerShell's own parser
(`[System.Management.Automation.Language.Parser]::ParseFile` and `GetHelpContent()`) reads
`param()` blocks, parameter sets, attributes and comment-based help exactly. It reads the
**AST only and runs nothing**: no dot-sourcing and no `Get-Help`, which would load the
script. A regex parser in Node would get parameter sets and attributes wrong. pwsh 7 is
already needed for `Build-Release.ps1` and is preinstalled on GitHub runners. The bash headers
are parsed as text in the same script. The merge, validation and file copy steps are Node, next
to the app.

**Stack:** as specified (React, TypeScript, Vite, Tailwind, shadcn/ui, Lucide, Recharts,
Fuse.js). Additions:
- Router: React Router with **HashRouter** (`/#/tools/B5`). Direct links and refreshes then
  work on Pages with no 404.html workaround. Alternative: decision D6.
- Markdown: `markdown-it` with HTML disabled, then `DOMPurify`.
- Syntax highlighting: a small highlighter with only the PowerShell and Bash grammars.
- CSV: `papaparse`. YAML for the supplement file: `yaml` (build time only).
- Tests: Vitest + Testing Library. The extractor gets its own `.ps1` test in the repo's
  existing style.

**Runtime network policy:** a Content-Security-Policy `<meta>` tag:
`default-src 'self'; connect-src 'self'; img-src 'self' data:; script-src 'self'`.
It allows no third-party hosts, fonts, analytics or API calls. This also *enforces* that an
opened report cannot be sent anywhere. Fonts and icons are bundled.

---

## 3. Proposed directory structure

```text
portal/                         new; the only frontend folder
  package.json, package-lock.json, .nvmrc (Node 22 LTS)
  vite.config.ts, tsconfig*.json, tailwind config, components.json (shadcn)
  index.html                    CSP meta tag
  catalog/
    supplement.yml              hand-kept extras (section 4.3)
    schema.ts                   catalog types + validator
  scripts/build-catalog.ts      merge + validate + copy (build time)
  src/
    app/ (layout, sidebar, routes, command palette, theme)
    features/ overview, explorer, tool, builder, troubleshooting, reports, runbooks,
              compatibility, releases, settings
    lib/ (search, filters, command generation + escaping, report parsing)
    components/ui/ (shadcn)
  tests/ + tests/fixtures/      synthetic scripts and reports
  README.md                     local dev, maintenance, adding a script
  ARCHITECTURE.md               decisions and deviations
tools/Export-PortalCatalog.ps1  extractor (next to Build-Release.ps1; already outside the release zip)
tests/Test-PortalCatalog.ps1    extractor test, in the existing harness style
.github/workflows/portal.yml    build + deploy (separate from ci.yml)
docs/portal/portal-plan.md      this file
```

No operational script moves. Existing files that need small changes (all part of decision D2):
`tests/Invoke-ToolkitTests.ps1` and `Sync-MSPEmbeddedHelper.ps1` would skip `portal/` (otherwise
a local `portal/node_modules` gets scanned by ShellCheck, `bash -n` and the PowerShell parser).
`tools/Build-Release.ps1` would add `portal` to `$excludedTop`, plus a check in
`Test-BuildRelease.ps1`. The README would get a short "Portal" section.

---

## 4. Metadata extraction strategy

### 4.1 Discovery

- **Active scripts** = tracked `.ps1`/`.sh` files (`git ls-files`) that contain an
  `Initialize-MSPRun -CheckId` or `msp_init` call, outside `_archive/`, `tests/`, `tools/`,
  `portal/` and `endpoint-systems/utilities/`. Archived scripts drop out automatically.
  A new script appears automatically once it follows the standard.
- A tracked script without a catalog ID gives a **build warning** naming the file. It is not
  silently skipped.

### 4.2 What is read, per script

| Field | Source |
|---|---|
| id, name, purpose, use cases, scope, risk, prerequisites, version, limitations | `.NOTES` / bash header fields; ID and risk also from the `Initialize-MSPRun`/`msp_init` call (**cross-checked**; a mismatch is a warning) |
| description | `.SYNOPSIS`/`.DESCRIPTION`; the bash header's first paragraph |
| domain, function, category | Folder path |
| platform, shell | Extension + `-macos`/`-linux` suffix + `Prerequisites`; for `.ps1`, `#Requires` and whether the README says "same `.ps1` with `pwsh`" |
| parameters (PowerShell) | AST: name, type, default, mandatory, parameter set, ValidateSet, ValidatePattern, aliases; range from the `Test-MSPParameterRange` call; help text from `.PARAMETER` |
| parameters (bash) | `Options:` block; `Usage:` line for `[a \| b]` mutual exclusion; "(N-M, default D)" parsed **and flagged as from help text** |
| examples | `.EXAMPLE` / `Examples:` |
| privileges, dependencies | README Script Catalog row for the ID (Privileges, Dependencies) + `Prerequisites`; data files (`approved-remote-tools.txt`, `software-watchlist.txt`) |
| RMM, WhatIf, Force | Presence of `-Rmm`/`--rmm`, `SupportsShouldProcess`/`--what-if`, `-Force` |
| validation per platform | `final-summary.md` "Status by script and platform" table, normalized to `run` / `CI only` / `mocked` / `stubbed` / `not run`; the original cell text is kept and shown |
| tests | Test files that name the script or ID; harness runtime cases |
| last modified, recent changes | `git log` at build time (`fetch-depth: 0`); **author email is never emitted** |
| source, download | A byte-exact copy into `public/files/` (keeps BOM and line endings), with its SHA-256 |

Missing fields are carried as `undefined` + a `missing[]` list. The UI shows them as
"Not documented". Nothing is filled in.

### 4.3 Supplementary metadata (`portal/catalog/supplement.yml`)

Only for things the repository does not hold. The file is small, reviewed, and checked at build
time (an unknown ID is an error; an active ID with no entry is a warning):
- `displayName` per ID (e.g. B5 "Disk space report"), when the synopsis is too long for a card.
- `symptoms`: troubleshooting scenarios → ordered tool IDs, each with a "why this step" line
  (section 5.5). **This is new operational guidance, so it needs your review** (decision D5).
- `quickAccess`: the tools on the Overview.
- `constraints`: mutual exclusions documented in prose and not declared in code (e.g. the bundle's
  `-Passive` with `-ScanLan` "must stop with exit 2"), each with a README/final-summary reference.
- `networkTraffic`: which options send traffic (A2 sweep, A4 `-ScanLan`, A6 `-Online`, A7, B2
  full test, D2 pre-flight), taken from the README "Sends" column. The builder uses it for its warnings.

### 4.4 Build gates

The build fails on: a schema-invalid catalog, a duplicate ID/platform pair, a supplement
reference to a missing ID, a copied file whose hash differs from its source, or any path from
`_archive/`, `tests/` or `docs/` in `public/files/`.
Warnings (printed, and listed on a hidden "Catalog health" page): missing header fields, a Usage
and Options mismatch, an ID missing from `final-summary.md`, and a risk mismatch between header
and code.

---

## 5. Interface and navigation

```text
IT Operations & Automation         (Ctrl/⌘-K command palette: tools, parameters, symptoms, runbooks)
WORKSPACE      Overview · Script Explorer · Troubleshooting · Report Viewer
DOMAINS        Endpoint Systems (13) · Core Infrastructure (5) · Cloud Services (4) · Security Operations (8)
RESOURCES      Runbooks · Compatibility & Validation · Releases · Documentation (links to the README sections on GitHub)
SYSTEM         GitHub Repository · Settings (theme, default shell/context, toolkit path)
```

- **Overview:** counts by domain, function, risk and platform (all computed); "changes something"
  tools listed separately; recently updated (git); validation summary per platform taken from
  final-summary, labelled with its date; quick access; search.
- **Explorer:** cards and a compact list. Filters: domain, function, platform, language, risk,
  admin needed, validation level, RMM support, WhatIf support, network traffic. The card shows
  the display name + purpose (not the file name), with risk and platform badges.
- **Tool page:** a platform tab per variant. Every field in spec 5.3, with "Verified on…" vs
  "Not documented" kept visibly apart. Source preview with the generated helper region
  (~800 lines) collapsed as "shared helper (generated)". Download + SHA-256, a GitHub link at
  the deployed commit, and the command builder.
- **Command builder:** controls generated from the parameter record. A context picker:
  *PowerShell window* (`powershell.exe -NoProfile -ExecutionPolicy Bypass -File …`, as the README
  does), *pwsh on macOS/Linux*, *bash*, *RMM shell step* (the README's agent-procedure forms). It enforces
  mandatory parameters, parameter sets, ranges, ValidateSet and declared constraints. Change
  scripts default to `-WhatIf` and carry a warning. Options that send network traffic get a
  warning and the "client's own network, with approval" line. RMM mode explains what changes:
  network off without `-ActiveNetwork`, changes need `-Force`, D2 always refuses. Copy button.
  It never executes anything.
  - **Escaping:** values containing `"`, backticks, `$`, or a newline are *rejected* with a
    message rather than escaped. Windows PowerShell 5.1's argument passing to `powershell.exe`
    is not reliably escapable for those characters. Other values are quoted per context and
    covered by test vectors.
  - **Array parameters under `-File`:** `-File` passes `Spooler,BITS` as one string. B4, A8,
    C2 and the bundle split on commas in the body. B4's `[ValidateSet]` on a `string[]` may
    reject the joined string before that split runs. **I have not verified this**: it goes on
    the hand-test list, and the builder uses the README's documented forms until it is confirmed.
- **Troubleshooting:** a symptom search (Fuse over supplement symptoms + each tool's "Use Case"
  field). Each scenario shows an ordered sequence, why each step is there, and what is **not**
  covered (VPN-specific checks, on-prem AD lockouts).
- **Report Viewer:** drop one or more `.json` files (or a whole bundle folder), or `.csv`. For
  schema 2.0/1.0: header (host, platform, admin, time), status counts (chart), a findings table
  with status/severity filters, "What to do" ordering by severity, and `Data` tables. Several
  files from a bundle are shown side by side. Anything else goes to a generic tree/table
  viewer. Everything stays in memory: no storage and no network (CSP). A banner reminds you the
  data holds user and device names. Uploaded content is rendered as text only.
- **Runbooks:** README sections rendered and cross-linked to tool pages.
- **Compatibility & Validation:** the ID × platform matrix with the final-summary status, PS
  versions, modules (Graph/EXO), admin, interactive and RMM support, and the hand tests still
  open. **Mocked, stubbed or CI-only is never shown as "validated".**
- **Releases:** see D4.

Visual direction: dark first, with a neutral zinc/slate palette and one accent colour.
Status colours follow the toolkit's six statuses. Inter + JetBrains Mono, bundled.
Dense tables, 1px borders, small radii, no gradients or illustrations.

---

## 6. Limitations and security considerations

**Exposure review of what would be published** (repo is public; the deployed site is public):
- No credentials, tokens, tenant IDs or client names found. The GUIDs in C4 are Microsoft's
  documented built-in role template IDs. The emails are `contoso.com`/`example.net` or
  placeholders. The IPs are `192.168.1.x` help examples.
- The toolkit names an RMM product in its README examples and in the default `approved-remote-tools.txt` (see D7).
  It is already public in the README. Tell me if it should be hidden on the portal anyway.
- **Git author email** (in commit metadata) will not be emitted. Recent changes show the commit
  subject and date only.
- **Not published:** `_archive/` (includes two unsigned `.exe` files), `tests/`, raw
  `docs/toolkit-review/` (linked on GitHub instead of hosted), and CI logs.
- Hand-test text mentions "the MSP's own internal tenant" without naming it. That is fine.

**Other limits:**
- Validation status is only as current as `final-summary.md`. The portal shows its date and
  does not query live CI. The CI badge is linked, not loaded (CSP).
- Bash parameter metadata comes from help text. It is less exact than the PowerShell AST and
  is labelled that way.
- The deploy workflow needs network access (`npm ci`, Pages). It is a separate workflow and does
  not touch `ci.yml`'s guard. The guard protects the script tests, not the portal build.
- GitHub Pages sites are public even from a private repo on most plans. There is no real
  access control, and I won't add a fake one.
- `.gitignore` ignores `dist/` and result-style names (`*_yyyyMMdd-HHmmss.json`), so portal
  fixtures will use other names. `portal/dist` is ignored, which is correct.

---

## 7. Prioritized implementation plan

Each stop is committed on a local branch `portal`. I validate it, then report back to you
before the next stop.

| Stop | Contents | Validated by |
|---|---|---|
| **1 – Catalog** | `Export-PortalCatalog.ps1`, `build-catalog.ts`, schema, supplement skeleton, warnings; exclusions in harness/sync/release (D2) | Extractor test with fixture scripts; the real repo gives 30 IDs / 54 files, 0 errors; existing harness still passes on pwsh 7 here |
| **2 – Shell** | Vite app, design tokens, sidebar, routing on the `/IT-Ops-and-Automation/` base, theme, command palette, CSP | Type check, build, preview under the base path, axe checks |
| **3 – Core** | Overview, Explorer (search + filters, both views), tool pages, source preview, downloads | Vitest for filters/search/routing; page screenshots |
| **4 – Builder** | Parameter forms, contexts, escaping, sets/constraints, warnings | Unit tests: every real script's parameters, escaping vectors, required and exclusive rules |
| **5 – Extended** | Report viewer, troubleshooting, runbooks, compatibility, releases | Parser tests on synthetic schema 2.0/1.0, CSV, malformed and huge files |
| **6 – Ship prep** | `portal.yml` (pinned action SHAs like `ci.yml`), docs, security review, demo pass | Workflow lint; a full build from a clean clone; nothing deployed until you approve |

Deploy trigger (proposed): `workflow_run` after **CI succeeds on `main`**, plus `workflow_dispatch`.
A script change then only reaches the portal after the toolkit's own tests pass. Pages
permissions apply to that workflow only: `pages: write`, `id-token: write`, concurrency group
`pages`.

**Settings you must change by hand (after approval):** Settings → Pages → Source:
**GitHub Actions**. If branch protection or environment rules apply, allow the `github-pages`
environment to deploy from `main`.

---

## 8. Decisions needed

- **D1 – Handover.** This session can read the repo but not push. Also, your `CLAUDE.md` says
  "Do not push" and forbids any AI attribution in commits. Options: (a) you grant push access
  and approve pushing the `portal` branch (commits follow `CLAUDE.md`, no attribution lines),
  (b) I deliver a patch / bundle file for you to apply.
- **D2 – Touch existing tooling?** Exclude `portal/` in `Invoke-ToolkitTests.ps1`,
  `Sync-MSPEmbeddedHelper.ps1` and `Build-Release.ps1` (+ its test). Recommended: yes.
  Without it, a local `npm install` makes the harness scan `node_modules`, and any `.ps1` under
  `portal/` could end up in the technician zip.
- **D3 – Playbooks.** None exist. Recommended: a "Runbooks" section built from the README.
  Alternative: drop the section.
- **D4 – Releases.** Recommended: add one step to the existing tag job that publishes the
  zip + `.sha256` as a GitHub Release (that job gets `contents: write`). The portal then lists
  releases at build time. Alternative: no change to `ci.yml`, and the portal links the tag, the
  CI run and per-script downloads only. Note that `v0.9.0` is stale either way. Tagging `v1.0.0`
  is your call.
- **D5 – Troubleshooting content.** I'll draft the symptom → tool sequences from the headers
  for your review before they're published. OK?
- **D6 – URLs.** HashRouter (`…/#/tools/B5`, robust) or clean paths with a 404.html redirect
  (nicer URLs, but the first load of a deep link returns HTTP 404). Recommended: HashRouter.
- **D7 – RMM product name on the public portal.** Keep as in the README, or neutral wording ("your RMM")?
