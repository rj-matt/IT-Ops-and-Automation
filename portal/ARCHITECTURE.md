# Automation Hub: architecture and decisions

## Shape

```text
repository scripts, README.md, final-summary.md, git        portal/catalog/supplement.yml
            | read as AST / text, never executed                          |
            v                                                             |
tools/Export-PortalCatalog.ps1 (pwsh 7) -> raw-catalog.json               |
            v                                                             v
portal/scripts/build-catalog.ts (Node) -> public/catalog.json + public/files/<repo path>
            v
React + TypeScript + Vite static app (HashRouter) -> authenticated static host (to be approved)
```

Stack: React 19, TypeScript, Vite, Tailwind CSS 4, shadcn/ui patterns on Radix primitives
(dialog, popover, tabs, tooltip, switch) with `class-variance-authority`, Lucide, Fuse.js, cmdk,
Prism (PowerShell and Bash grammars only), markdown-it + DOMPurify (for runbooks, later).
Recharts and PapaParse were dropped from the prototype; they come back only with a page that
needs them.

## Decisions

> **Superseded as the list of record.** The current decisions are in
> `docs/portal/decision-register.md` (ADR-01 onward), which maps every ID below to its ADR.
> Kept for history. Rows A7, A11, A17 and A21 have been overtaken by ADR-35/37, ADR-17, ADR-19
> and ADR-31.

| # | Decision | Why |
|---|---|---|
| A1 | Catalog unit is the **catalog ID** (A1…E4, Bundle, RC4, IdleLock); each tool has Windows / macOS / Linux variants. | The repository is organized that way; one tool = one ID on every platform. |
| A2 | Extractor in **PowerShell** (AST), merge in Node. | Only PowerShell's parser reads param() blocks, parameter sets and attributes exactly. pwsh is already a dev dependency. |
| A3 | Number ranges are read from the `Test-MSPParameterRange` call. | The toolkit checks ranges in the body, not with `[ValidateRange]`. |
| A4 | Validation levels come only from `final-summary.md` and keep its wording; mocked / stubbed / CI-only is never shown as validated, and no readiness score exists. | Requirement 5.9; the repository records test levels, not production sign-off. |
| A5 | Scripts are published as byte-exact copies with SHA-256. | Downloads match the repository at the deployed commit. |
| A6 | **HashRouter** (D6). | Direct links and refresh work on GitHub Pages without a 404.html redirect. |
| A7 | Content-Security-Policy `<meta>` in the built site: `connect-src 'self'`, no third-party origins. | No analytics, no CDNs; a report opened later in the Results Analyzer cannot be sent anywhere. |
| A8 | Command builder **rejects** values a context cannot pass safely (double quotes and a trailing backslash with spaces for powershell.exe; `"` and `%` in an RMM shell step; line breaks and a leading `-` everywhere) instead of escaping them. | Windows PowerShell 5.1's native argument passing cannot be escaped reliably for those. |
| A9 | Lists through `powershell.exe -File` are joined with commas **only** for parameters the script itself splits on commas (detected in the script). B4 `-Services` (a `[ValidateSet]` `string[]`) is limited to one value there until verified by hand; a direct PowerShell session uses a real array. | "Restrict command generation to documented and verified execution forms." |
| A10 | Execution forms are the ones the README / final-summary document: PowerShell window (`-ExecutionPolicy Bypass -File`), an existing session (`.\script.ps1`), RMM shell step (Windows / macOS / Linux forms from "Running from an RMM"), `pwsh -File` on macOS/Linux, `bash script.sh` (optional `sudo`). | Same reason. |
| A11 | Change scripts open in plan-only mode (`-WhatIf` / `--what-if` on). | Safest default; the README's own advice. |
| A12 | Vendor-neutral UI wording (D7): "RMM", not a product name. Script help text is shown verbatim, so a script's own mention of an RMM product stays; the RMM shell-step forms come from the README's agent-procedure example because that is the documented form. | D7. |
| A13 | Brand artwork (masthead, domain cards) is drawn in SVG to the brand kit's art direction (navy planes, blue/teal light, ~40° diagonal bands, fine grain). | No photography was supplied; stock imagery is excluded by the kit. Replace the components in `src/components/art.tsx` with commissioned images later (same aspect ratios). |
| A14 | Navigation shows only built sections (Overview, Tool Library, Command Builder). | Brand kit 7 / approval checkpoint. Favorites and History are not in the approved scope. |

| A15 | **Delivery methods are data**, worked out per tool and platform at build time (`scripts/delivery.ts`) from code facts, the README catalog and README sentences quoted in `supplement.yml` (the build fails if a quote disappears). The UI only displays them. | No frontend change when a script is added or its capabilities change; no silent drift from the README. |
| A16 | **Raw paste is never offered**; the "copy configured script" method is a self-extracting block (Base64 / quoted heredoc, SHA-256 check before running, wrapped so it cannot end the session). | Every script ends with `exit`; parameters only bind when run as a file. |
| A17 | A delivery form that is not verified on a platform is **held back and shown with the reason** (paste blocks on Windows and macOS until hand tests D-1/D-2; RMM for D2/D3). Verification status lives in `supplement.yml`, changed by the owner after a hand test. | "Restrict to documented and verified execution forms." |
| A18 | **Validation outcome and validation method are separate fields** (passed / failed / skipped / untested / simulated vs real run / CI / mocked / stubbed), plus the recorded limitation. | A mocked or skipped run must never read as "passed on real systems". |
| A19 | **Release approval is separate from validation**: membership in a release is read from the git tags (script version at each tag); nothing about validation implies a release or the reverse. | Requirement 4. |
| A20 | **Per-tool packages** are built from the catalog (script, data files, `SHA256SUMS`; bundles include A1-A8 and A9 for that platform). | Delivery without GitHub; same files as the repository at the built commit. |
| A21 | **Host-agnostic, auth at the edge**: the app has no sign-in code and only relative URLs; access control is the host's job (see `docs/portal/hosting-options.md`). | Authenticated hosting or a different origin later needs no application change. |

### Sources of truth (nothing is entered twice)

| Fact | Lives in | Portal reads it from |
|---|---|---|
| Script purpose, options, version, risk, help | The script | AST / header (extractor) |
| Platforms, privileges, dependencies | README Script Catalog | Build |
| Validation status | `docs/toolkit-review/final-summary.md` | Build |
| RMM / remote-shell limits documented in prose | README | `supplement.yml` **quotes** them; the build verifies each quote |
| Releases | git tags | Build |
| Operational approval | `docs/operations/approvals.yml` (schema-checked) | Build; never derived from validation or releases |
| Dry-run verification | `final-summary.md` (a passing run with the switch) | Build |
| Archived scripts | `_archive/README.md` | Build |
| Card titles, domain descriptions, traffic notes, workflow drafts, paste verification, RMM platforms | `portal/catalog/supplement.yml` (portal-only facts) | Build; unknown IDs fail the build |

## Deviations from the brief

- **Playbooks → Runbooks** (D3): none exist; runbooks will be the README's own procedures.
- **Domains are not in the sidebar**: the brand kit's navigation has no domain group, and the
  homepage cards plus the Tool Library's domain grouping and filter cover them (avoids repeated
  navigation). Domain pages exist at `#/domains/<folder>`.
- **The tool page has no embedded builder**: the brand kit and checkpoint make the Command
  Builder its own split-pane workspace; tool pages link to it.
- **Gold** from the first design note is no longer used: the brand kit reserves gold/amber for
  warnings.

## Limitations (known)

- Bash parameter metadata comes from header text (marked "help-text"); the PowerShell AST is exact.
- Validation status is as current as `final-summary.md` (shown with its date); live CI is not queried.
- D1 and D3 help blocks (unreadable by `Get-Help`) were fixed on 2026-11-27; the extractor still
  names the cause if it recurs.
- **Hosting**: GitHub Pages (public) is no longer the plan; internal, Entra-authenticated hosting
  is proposed in `docs/portal/hosting-options.md` and awaits approval. Nothing is deployed.
- Paste blocks are verified automatically on Linux (bash) and for the PowerShell mechanics under
  pwsh 7; Windows PowerShell 5.1 and macOS bash 3.2 need hand tests D-1 and D-2.
- The sidebar version is the portal package version (`package.json`); the toolkit has no
  single version number other than release tags.
