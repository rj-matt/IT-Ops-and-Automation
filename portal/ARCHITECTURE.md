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
React + TypeScript + Vite static app (HashRouter) -> GitHub Pages (workflow: not added yet)
```

Stack: React 19, TypeScript, Vite, Tailwind CSS 4, shadcn/ui patterns on Radix primitives
(dialog, popover, tabs, tooltip, switch) with `class-variance-authority`, Lucide, Fuse.js, cmdk,
Prism (PowerShell and Bash grammars only), markdown-it + DOMPurify (for runbooks, later).
Recharts and PapaParse were dropped from the prototype; they come back only with a page that
needs them.

## Decisions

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
- Two scripts' help is invisible to `Get-Help` (a wrapped help line starts with `.old` / `.reg`):
  D1 `Clear-WindowsUpdateCache.ps1` and D3 `Reset-OutlookProfile.ps1`. The extractor reads the
  block anyway and warns. A one-line rewrap in each script fixes it (not changed here).
- **Public site**: GitHub Pages is public. The organization name ("Bay Computing", `src/brand.ts`)
  and everything in the catalog become public on deploy. Decide before enabling Pages.
- The sidebar version is the portal package version (`package.json`); the toolkit has no
  single version number other than release tags.
