# Remaining surfaces: what the repository supports today (audit, 2026-11-27)

This audit checks what each unbuilt surface would have to show against what actually exists in the
repository, before any of them is designed. Nothing below has been built. Each surface gets a
verdict:

- **Ready**: the content exists and only needs presenting.
- **Partly**: some content exists; the gaps are named.
- **Needs content**: building the surface now would mean inventing material.

| Surface | Verdict | Exists in the repository | Missing | Needs a backend? |
|---|---|---|---|---|
| Results Analyzer | **Ready** (client-side) | One JSON schema for every script (2.0, documented in README "Output schema"); `tests/Test-MSPResultSchema.ps1` defines the validation rules; status meanings and the Tier 1 action per status (README "How to Read the Output"); CSV naming; RMM results are the same JSON; A9 reads 1.0 and 2.0 files | Real sample outputs (not committed, by design: they hold client data); column definitions for each script's `Data` tables (only the table names are documented) | No. Files are read in the browser only; the CSP blocks any upload |
| Diagnostic Workflows | **Needs content** | Each script's "Use Case" field; explicit cross-references between scripts (B5 sends the update cache to D1; B6 uses B5's disk thresholds; B2 is the check after D2; C3 before or after removing a remote-access tool); C5's own "What to do now" | Owner-approved symptom → tool sequences and escalation guidance. The 18 sequences in `portal/catalog/supplement.yml` are **drafts written for the portal** (`reviewed: false`), not repository content | No |
| Runbooks | **Ready** | README: Home Network Audit Runbook (Windows, Mac, Linux, combining computers), Running from an RMM, How to Read the Output; D1 backup-folder guidance; M365 tenant-wide consent guidance | Runbooks for remediation scenarios (e.g. an end-to-end Windows Update repair) exist only as script help and cross-references | No |
| Compatibility Matrix | **Partly** | Platforms per tool (README catalog row); validation outcome per platform (final-summary.md); privileges and dependencies (README); "What is Windows-only, and what only a manual checklist covers" table; `#Requires` and the header Prerequisites line; RMM support (code) | Machine-readable OS-version support: Prerequisites gives it as prose ("Windows 10/11 or Server 2016+", "macOS 12+"), not consistently. SYSTEM / RMM runs not verified for real (hand test 8) | No |
| Changelog | **Partly** | Git history with descriptive commit subjects; each script's version at every commit and tag (derivable); one tag, `v0.9.0`; narrative change records (batch summaries, audit fixes) | Release notes; GitHub Releases (D4 workflow not added yet); per-version notes inside the scripts | No |
| Favorites / History (brand kit) | Not in approved scope | — | Would be per-browser only (local storage) unless a backend is added | Only if they must follow a technician across devices |

## Proposed approach per surface (for approval)

1. **Results Analyzer.** Generic first: header, status counts, a findings table with
   status / severity filters, "What to do" ordered by severity, the `Data` tables, and several files
   (a bundle folder) side by side. All of it is schema-driven. A specialised view only where a
   table's columns are documented.
   - **Fixtures:** synthetic, clearly labelled, built from the schema. A portal test runs
     `Test-MSPResultSchema.ps1` on them, so the fixtures cannot drift from the toolkit's own
     validator.
   - **No second validator:** the TypeScript parser accepts what that script accepts. A test
     compares the two on the same fixtures.
2. **Runbooks.** Render the three README sections verbatim, linked to tool pages. No new
   procedures.
3. **Compatibility Matrix.** The tool × platform grid of availability, validation outcome and
   qualifier, privileges, dependencies, RMM support and release membership. OS versions quoted
   from Prerequisites as written, never normalised into claims. A "not yet verified" row for
   SYSTEM / RMM until hand test 8.
4. **Changelog.**
   - Per script: its version history from git (version, date, commit subject).
   - Per tag: which scripts and versions it contains.
   - What changed since the last tag (today: C4, C5, B5, B6 and RMM mode are not in any release).
   - Release notes only once D4 publishes GitHub Releases.
5. **Diagnostic Workflows.** Keep it out of the navigation until the owner approves content.
   Proposal: workflows become Markdown files in the repository (e.g. `docs/workflows/*.md` with
   front matter for title, keywords and ordered tool IDs, and a body for decision points and
   escalation), reviewed like code. The portal only renders files marked approved. The drafts in
   `supplement.yml` would move there as a starting point for review.

## Content the owner would need to provide or approve

- Diagnostic workflow content and escalation guidance (or approval of the drafts).
- Whether remediation runbooks beyond the README's are wanted (they would be new procedures).
- Optional: column descriptions for the most-used result tables (B5, B6, A1), if the analyzer
  should do more than list them.
