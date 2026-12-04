# Automation Hub: review stop 6 (2026-11-30): release packaging and the remaining surfaces

Branch `feature/automation-hub`, local only, commits `89cfdef` to the commit that adds this file.
Nothing has been pushed, published to SharePoint, deployed, provisioned or requested. The
existing SharePoint script library is untouched. Visibility, ownership, DNS and tenant settings
are unchanged. No approval was recorded; `approvals.yml` is still empty. No signing credentials
exist.

| Request | Done | Where |
|---|---|---|
| JS chunk loading: does content run before verification? | **Yes, it did:** every data chunk was a script and ran before its hash could be checked. Subresource Integrity cannot fix this from `file://` (Chrome blocks every integrity-checked script there, tested). Data is now carried in stylesheets: read as text, then checked, never run. Only the app bundle and the launcher run; the build fails if a data file is a script. The root-of-trust risk that remains is documented | `src/lib/data.ts`, ADR-49, `release-security.md` |
| Versioned release packaging, local validation | `Publish-Portal.ps1` 1.2.0, one command per release, never automatic. Per release: `release.json`, `RELEASE-NOTES.md` (script changes from the two catalogs, commit subjects), `MANIFEST.sha256`. `-Verify`. Refuses Git working copies, uncommitted builds, other commits, revoked ids and any build with draft workflows | `tools/Publish-Portal.ps1`, `tests/Test-PublishPortal.ps1` (34 checks) |
| Rollback, revocation, pruning; incomplete sync | `-Rollback <id>`; `-Revoke <id> -Reason` (not the current release); prune keeps `-Keep` (5) plus current and previous; launcher falls back to the previous release when the current one is incomplete; old releases show a stale banner, revoked ones only a notice | ADR-26, `sharepoint-distribution.md` |
| Keep the existing SharePoint library; scripts stay browsable | Publishing writes only inside `Automation Hub/`. `Automation Hub/Scripts/` mirrors the current release in the repository layout with `SHA256SUMS`; it never deletes files it did not write. Portal and mirror come from the same commit | ADR-50 |
| Integrity versus authenticity; offline limitations | Documented, including that neither revocation nor removing SharePoint access removes files already synchronized or copied elsewhere, and that old copies show the approvals of their build | `release-security.md` |
| Results Analyzer | Overall summary; severity grouping; per-file passed / failed / skipped / unknown; Partial marker; evidence and raw file as text; related tool and builder links, draft workflows labelled; before/after for the same tool on the same device: status changes by finding Id with stated limits, no inferred causes. One new synthetic fixture (passes the PowerShell validator) | `src/lib/results.ts`, `AnalyzerPage.tsx`, AC-34 |
| Runbooks | The three README sections as written, with tool links | `src/features/runbooks/` |
| Diagnostic workflows | The 19 drafts moved to `docs/workflows/*.md` (review by pull request, `README.md` there). All still drafts. Built only with `AH_INCLUDE_DRAFTS=1`, labelled Draft everywhere; published releases never contain them | ADR-39, 40 |
| Compatibility matrix | Tool × platform from repository data; prerequisites quoted as written; states that no RMM acceptance test is recorded | ADR-51 |
| Changelog | Version history of every script from git (167 entries), what changed since `v0.9.0`, the tags. `--follow` dropped after it paired B5 with an unrelated older script | ADR-51 |
| Consolidated technician testing guide | Every outstanding manual test by area, prioritized, with Demo / Pilot / Prod gates. Replaces the acceptance checklist | `technician-testing-guide.md`, ADR-52 |
| Register, criteria, roadmap | Register v4 (ADR-26, 39, 40, 43, 44 revised; 49 to 52). Criteria v4 (AC-34, 35, 48 added; none weakened) | `decision-register.md`, `mvp-acceptance-criteria.md` |

## Also fixed

- The command palette's workflow and runbook results had been switched off and pointed at
  routes that did not exist. They now open the new pages.
- Publish messages said `Scripts\` on every platform.

## Test results (Linux container, Node 22, PowerShell 7.4.6, headless Chrome)

- `npm run check`: catalog (0 warnings); typecheck; **187 tests**; build; **21 `file://` checks**
  (including the four reference pages, the analyzer summary and comparison, and that no data
  file is a script).
- `Test-PublishPortal.ps1`: 34 passed.
- Real local publishes (Publish-Portal 1.1.x) of `89cfdef` and `a8888de` into a test folder:
  323 files each verified, `Scripts` mirrored, `-Verify` OK. Launcher from disk: current,
  incomplete (catalog missing), altered catalog, `?previous=1` with the stale banner; rollback;
  revoking the current release refused; revoke; a leftover copy of the revoked release showed
  only the notice.
- Real local publish with 1.2.0: see the results recorded below.
- Toolkit harness: see below.

*Commit IDs were updated on 2026-12-02, after the branch was rebased and its history rewritten to remove product names (ADR-23). The local test publishes above ran on the same commits under their earlier IDs.*

## Not verified here

Everything in `technician-testing-guide.md`; none of it has been run. In particular: Windows
(PowerShell 5.1, managed Edge and Chrome, publishing from Windows), macOS and Linux endpoints,
any RMM product, any endpoint security product, the real SharePoint library, and CI on GitHub.

## Next, after review

Step 6: the internal demonstration walkthrough (AC-70) and the organizational deployment plan.
Recommended before the demo: P1 tests in the guide (RP-1, RP-2, BR-1, AN-1, AN-2, PS-1) on the
maintainer's Windows PC.
