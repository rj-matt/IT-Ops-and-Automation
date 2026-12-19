# Service Engine (portal)

A static web portal for this toolkit: find a tool, read what it does and how it was tested, and
build the command to run it. It is built from the repository at build time and runs entirely in
the browser. It never runs a script, has no backend and sends nothing anywhere.

Home searches tools, runbooks and included diagnostic workflows. Press Ctrl+K (⌘K on Mac)
or / to search. Find a Tool opens the filterable catalog. Guides switches between runbooks
and workflows. Existing hash routes and the published launcher filename remain compatible.

Graphite Utility tokens live in `src/index.css`. The sidebar, Home and browser tab use
`public/mark.png`. The app bundles Inter and IBM Plex Mono for offline use.

The portal runs from disk in a SharePoint-synchronized folder. See
`tools/Publish-Portal.ps1` and `docs/portal/sharepoint-distribution.md` for publishing,
`docs/portal/decision-register.md` for decisions and `docs/portal/delivery.md` for delivery.

## Local development

Needs Node 22 (`.nvmrc`), npm, PowerShell 7 (`pwsh`) and git.

```bash
cd portal
npm ci
npm run catalog        # extract (pwsh) + build public/catalog.json, public/files/, public/data/ (script chunks)
npm run dev            # http://localhost:5173/IT-Ops-and-Automation/
```

Checks, as the deploy workflow will run them:

```bash
npm run check          # catalog, type check, tests, production build
pwsh -NoProfile -File ../tests/Test-PortalCatalog.ps1   # extractor tests
```

The build uses relative paths (base `./`) and one classic script, so `dist/` opens from disk
(`file://`) and from any web host. `npm run check:offline` opens `dist/` from disk in headless
Chrome and checks it. `AH_BASE` overrides the base for a web host.

## How the catalog is made

1. `tools/Export-PortalCatalog.ps1` reads every tracked `.ps1` / `.sh` that starts a toolkit run
   (`Initialize-MSPRun -CheckId` / `msp_init`), outside `_archive/`, `tests/`, `tools/`, `portal/`
   and `endpoint-systems/utilities/`. PowerShell is read with PowerShell's own parser (AST); bash
   headers as text. **Nothing is executed.** Output: `catalog/.generated/raw-catalog.json`.
2. `scripts/build-catalog.ts` adds the README Script Catalog row (privileges, dependencies,
   platforms), the validation table in `docs/toolkit-review/final-summary.md`, git history and
   `catalog/supplement.yml`; validates the result; copies each script byte for byte into
   `public/files/` with its SHA-256. Errors stop the build; warnings are printed.

Generated files (`catalog/.generated/`, `public/catalog.json`, `public/files/`, `public/packages/`, `public/data/`) are not committed.

## Adding or changing a script

Nothing to do in the portal: follow the toolkit's script standards (header fields, comment-based
help or bash `Usage:` / `Options:`, a catalog ID in the run call, a row in the README Script
Catalog and in the final-summary status table). The next build picks it up. Then, optionally:

- add a short `displayName` for it in `catalog/supplement.yml` (otherwise the script name is used);
- if it sends network traffic, add it under `networkTraffic`;
- if a rule is documented only in prose, add it under `constraints`.

The build warns about anything missing; it never fills a gap with a guess.

## Layout

```text
catalog/supplement.yml   hand-kept extras (display names, domain descriptions, traffic, limits, symptoms)
scripts/build-catalog.ts catalog merge + validation + file copy
src/types/catalog.ts     catalog schema
src/lib/command.ts       command generation and quoting (no execution)
src/lib/helptext.ts      lays out script help text without changing words
src/index.css            design tokens (brand kit): colours, type, radii, motion
src/components/          shared UI (badges, sections, code, artwork)
src/features/            pages
tests/                   Vitest: catalog, command builder, search/filters, pages
```
