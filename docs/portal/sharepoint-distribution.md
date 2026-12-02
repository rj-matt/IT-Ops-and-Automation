# Automation Hub through the SharePoint-synchronized folder

Updated 2026-11-30. Investigation and design. The build, publish and file:// parts are
implemented and tested on a development machine (see "Verified"). Nothing has been published
to SharePoint, and no permission, tenant setting or DNS record was changed.

## Roles

| Component | Role | Synchronization |
|---|---|---|
| **GitHub** | Source of truth: source control, history, development, CI, release archive | Git (push, pull, clone) |
| **Maintainer's Git working copy** | Where changes are made and committed | Git only (recommended: outside OneDrive; see below) |
| **Published folder** in the existing SharePoint library | Technician-facing: the generated portal and the scripts and packages of each release | OneDrive/SharePoint file sync, one way: published **from** Git, never back |
| **Automation Hub** | Generated interface over one release: catalog, tool pages, Command Builder, Results Analyzer | Opened from the synchronized folder (`file://`); no server |
| **RMM platforms** | Endpoint execution | Unchanged |

**Git and SharePoint are two separate synchronizations.**
- Git moves commits between the working copy and GitHub.
- OneDrive moves files between a folder and SharePoint.

Neither knows about the other. A file changed in SharePoint never becomes a commit, and a commit
never reaches SharePoint by itself. The only bridge is `tools/Publish-Portal.ps1`, run by a
maintainer, and it is one way: Git commit, then build, then the published folder.

## Findings

### Git working copies inside OneDrive

Keeping a Git working copy (its `.git` folder) in a OneDrive-synchronized folder is a known
source of trouble:
- Users report repositories corrupted after OneDrive synchronized the `.git` folder.
- A Microsoft forum answer states that source control systems inside OneDrive "have never been
  well-supported on any platform", because Git does many local file operations that conflict
  with sync.
- Reported symptoms include duplicated Git files (for example `FETCH_HEAD` copies), and
  everything showing as modified when Files On-Demand placeholders are involved.

The usual advice is to keep repositories outside the synchronized folder.

Specific risks for this repository:
1. **Concurrent changes:** two maintainers' machines synchronizing the same `.git` folder can
   leave references, the index or pack files inconsistent.
2. **Locking:** Git's `index.lock` and other lock files are synchronized and can block or
   duplicate.
3. **Files On-Demand:** online-only placeholders inside `.git` or `node_modules` make Git and
   Node slow or fail when offline.
4. **Unreviewed state:** anything synchronized from the working copy (half-edited scripts,
   untracked results) is visible to everyone who syncs the folder, whether or not it was
   committed or approved.

**Recommendation (ADR-45):** each maintainer keeps a Git clone **outside** OneDrive (for
example `C:\Dev\IT-Ops-and-Automation`) and works there. The SharePoint folder is no longer a
working copy. It holds published releases instead. This is a change on the maintainer's own
machine: no organizational permission and no new service are needed.
- **Migration:** clone from GitHub to a local folder, check that nothing uncommitted remains in
  the SharePoint copy, then retire the old copy.
- **Retiring the old copy:** rename it so nothing depends on it, and delete it once technicians
  use the published folder.

Until then, publishing **refuses** to write inside any Git working copy, so generated files
never mix with source.

### SharePoint-native hosting is not an option

SharePoint Online does not serve a static web application from a document library.
- Under the default (strict) file-open model, HTML files that may contain script are downloaded
  or shown as raw content, not run in the browser.
- The workarounds (renaming to `.aspx`, or allowing custom script on the site) need site or
  tenant administration.
- Custom-script permission now reverts automatically every 24 hours.

None of these is pursued. This design uses SharePoint only for **distribution**: OneDrive
copies the files to each technician's computer, and the browser opens them from disk.

### What a browser allows from disk (`file://`), checked here with Chrome

| Capability | From disk | Consequence for the build |
|---|---|---|
| Classic `<script src>`, also added later | Works | All code and data load this way |
| ES module scripts | Refused (CORS) | One classic script bundle, no modules |
| `fetch()` / XHR of local files | Refused | No fetch anywhere: data comes as script chunks |
| Web Crypto (`crypto.subtle`) | Available | SHA-256 checks of every chunk |
| Hash routes (`#/tools/B1`) | Work | HashRouter, already in use |
| Web fonts from the release folder | Loaded (current Chrome) | Fonts stay files; system fonts are the fallback |

The browser restrictions on modules and fetch are documented by browser vendors and MDN. The
other rows were checked in headless Chrome on this machine. Edge uses the same engine. Edge on
company-managed devices may carry browser policies that affect `file://`: hand test S-2.

## Design

### Published folder layout

```
Automation Hub\                       (a folder in the existing SharePoint library)
  Open Automation Hub.html            launcher (stable name: shortcut target)
  launcher.js                         the launcher's only script
  current.css                         which release is current, previous, revoked (written last)
  README.txt
  Scripts\                            the current release's scripts and data files in the
                                      repository layout, for browsing in Explorer, with
                                      SHA256SUMS and RELEASE.txt (written last)
  releases\
    2026.11.30-487abd7\               one complete, versioned release
      index.html                      portal; its release record (catalog SHA-256) is inside
      assets\                         the application (the only script) and fonts
      data\catalog.css                the catalog as Base64 text in a stylesheet (never runs)
      data\f\<sha256>.css             each script, data file and package, the same way
      files\...                       the same scripts and data files
      packages\<ID>-<platform>.zip    per-tool packages
      release.json                    id, commit, tag, catalog SHA-256, previous release
      RELEASE-NOTES.md                script changes since the previous release, commit subjects
      MANIFEST.sha256                 every file in the release
    2026.11.21-1a2b3c4\               earlier releases (newest 5 kept, plus current and previous)
```

**The existing SharePoint script library stays as it is.** Publishing writes only inside
`Automation Hub\`; it refuses any destination inside a Git working copy, so the synchronized
repository copy is never touched. Technicians who browse scripts in the library keep doing so:
`Automation Hub\Scripts\` is a second, generated way to browse the same files, and the portal is
the primary place to find and configure them. Both come from the same Git commit; neither is
maintained by hand.

**No duplicate sources.**
- The scripts in a release are byte-exact copies generated from the published Git commit (the
  build verifies each SHA-256).
- Nobody maintains them by hand, and there is no second catalog: the catalog is generated from
  the repository at build time.

### Publishing (maintainer; `tools/Publish-Portal.ps1`)

1. Commit and push to GitHub as usual.
2. Run `pwsh tools/Publish-Portal.ps1 -Destination "<synchronized folder>\Automation Hub" -Ref <tag or commit>`. The script:
   1. Builds that commit in a **temporary clean worktree**. It runs `npm ci` and the full
      check: catalog, typecheck, unit and delivery tests, build, and the `file://` check in
      headless Chrome.
   2. Copies the result to `releases\<id>.partial`, compares every file, then renames it.
   3. Mirrors the release's scripts into `Scripts\`. Files it put there earlier and no longer
      in the release are removed; files anyone else put there are left alone and reported.
   4. Writes `current.css` **last**.
   5. Updates the launcher and README if needed, and prunes old releases. The current and
      previous releases are never removed.

   Rollback: `-Rollback <release id>` makes an earlier published release current again (and
   remirrors `Scripts\`). Revocation: `-Revoke <release id> -Reason "..."` records the release as
   revoked in `current.css` and deletes its folder there; the current release cannot be revoked
   (roll back first). `-Verify` checks everything and changes nothing.

   Every commit is **not** published: a maintainer publishes a chosen tag or commit.
3. OneDrive uploads the new release. Technicians' computers download it in the background.

Refusals:
- A destination inside a Git working copy.
- A build from uncommitted changes (the build is always of the commit, in a clean worktree).
- A failed check.
- A build that contains draft (unreviewed) diagnostic workflows.
- A revoked release id.
- An existing release folder with different content.

Releases are **unsigned** (ADR-25 not provisioned). The portal shows "Unsigned build" and claims
no release authenticity.

### Opening it (technicians)

- Open `Open Automation Hub.html` from the synchronized folder, or from a shortcut or browser
  favorite pointing to it. There is no installation, no Node.js, no GitHub sign-in and no ZIP
  to extract.
- Creating the shortcut: right-click the file, then Send to > Desktop (create shortcut). Or open
  it once and add it to the browser's favorites.
- The path differs per user, so a shared link cannot be handed out. A one-line instruction can.
- The **launcher**:
  - reads `current.css`;
  - checks that the current release's catalog arrived complete (SHA-256);
  - opens the release.
  If the catalog is missing or does not match (still synchronizing, or changed by hand), it says
  so and offers the previous release. It never opens a revoked release.
- A release page opened directly (a bookmark, an old shortcut) reads `..\..\current.css`: if a
  newer release is current it shows a "stale" banner; if the release was revoked it shows only
  the revocation notice. This works only while the page is still inside the published folder
  (`release-security.md`).
- **Inside a release**, every chunk is verified before use: the catalog, script bytes for the
  source view, downloads and paste blocks. A missing or altered chunk is reported, never used.
  If the application script itself has not arrived yet, the page's static text says the release
  may still be synchronizing, and links to the previous release.
- **Version:** the release id (date and commit) is in the footer, in every paste block header
  and in the folder name.
- **Offline:** everything works offline once the files are on the computer. With Files
  On-Demand, files are downloaded on first use. For guaranteed offline use, right-click
  `Automation Hub`, then "Always keep on this device". That is a per-user setting, not a tenant
  change.
- **Updates** arrive automatically through OneDrive. The launcher always opens the newest
  complete release.

### Integrity, in plain terms

Each release can tell whether its own files are complete and unchanged: every data file is
checked against its release record before use. That protects against partial synchronization,
accidental edits and corruption. It does **not** prove who built the release: someone who can
write to the library could replace a whole release consistently. Release authenticity needs the
signed manifest (ADR-25), which waits for organizational key custody. Write access to the
published folder should be limited to maintainers. Details, and what revocation can and cannot
do for copies already synchronized: `release-security.md`.

### Permissions (organizational, not requested)

The published folder needs read access for technicians and write access for maintainers. Using
an existing library and its existing groups needs no tenant-wide change. A site owner can set
folder permissions. Which library, and who may change its permissions, is a deployment
dependency (`decision-register.md`).

## Verified

On 2026-11-30, on the development machine (Linux, headless Chrome), with `Publish-Portal.ps1`
1.1.1 into a local test folder:
- Two real releases (commits `50f8070` and `487abd7`) built in clean worktrees with every check
  passing, copied and verified (323 files each); `Scripts\` mirrored (56 files); `-Verify`
  reported both releases and `Scripts\` OK.
- The launcher, opened from disk: opened the current release; with its catalog removed, and
  again with its catalog altered, reported it incomplete and offered the previous release;
  `?previous=1` opened the previous release, which showed the "stale" banner.
- `-Rollback` to the earlier release; revoking the current release was refused; `-Revoke` of
  the other one deleted its folder and recorded it. A copy of the revoked release placed back in
  `releases\` showed only the revocation notice.
- `scripts/check-offline.ts`, from disk: 21 checks, including that no data file is a script and
  that altered or missing chunks are refused.
- `tests/Test-PublishPortal.ps1`: 34 checks with synthetic builds.

*Commit IDs were updated on 2026-12-02, after the branch was rebased and its history rewritten to remove product names (ADR-23). The local test publishes above ran on the same commits under their earlier IDs.*

## Hand tests (Windows, on a company device; not yet run)

All manual tests, prioritized and marked by gate, are in `technician-testing-guide.md`
(sections 1 and 11: S-1 to S-9, RP-1 to RP-6).

## Alternatives considered

| Option | Why not (now) |
|---|---|
| A localhost launcher (a small local web server) | Not needed: `file://` works with this build. It would need an executable on every technician PC and could be blocked by policy |
| A ZIP per release downloaded by hand | Manual and error-prone. Synchronization does the same without effort |
| SharePoint-native hosting (`.aspx` rename, custom script) | Needs tenant or site administration; custom script reverts every 24 hours |
| A hosted web app (Cloudflare, Azure Static Web Apps) | A possible later enhancement (`zero-cost-architecture.md`). The same build runs there unchanged |

Sources: see the conversation record of 2026-11-30.
- Microsoft Tech Community threads on OneDrive and Git corruption, and on Files On-Demand with
  source control.
- MathWorks guidance on Git and OneDrive.
- Microsoft Learn on the SharePoint strict file-open model.
- MDN on "CORS request not HTTP".
- Browser vendor bug reports on module scripts from `file://`.
