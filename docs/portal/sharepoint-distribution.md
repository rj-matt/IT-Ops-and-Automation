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
  launcher.js
  current.js                          which release to open (written last)
  README.txt
  releases\
    2026.11.30-ec999eb\               one complete, versioned release
      index.html                      portal; its release record (catalog SHA-256) is inside
      assets\                         the application (one script) and fonts
      data\catalog.js                 the catalog as a script chunk
      data\f\<sha256>.js              each script, data file and package as a chunk
      files\...                       the same scripts and data files, browsable in Explorer
      packages\<ID>-<platform>.zip    per-tool packages
    2026.11.21-1a2b3c4\               previous releases (newest 5 kept)
```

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
   3. Writes `current.js` **last**.
   4. Updates the launcher and README if needed, and prunes old releases. The current and
      previous releases are never removed.
3. OneDrive uploads the new release. Technicians' computers download it in the background.

Refusals:
- A destination inside a Git working copy.
- A build from uncommitted changes.
- A failed check.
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
  - reads `current.js`;
  - checks that the current release's catalog arrived complete (SHA-256);
  - opens the release.
  If the catalog is missing or does not match (still synchronizing, or changed by hand), it says
  so and offers the previous release.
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

Each release can tell whether its own files are complete and unchanged: every file is checked
against its release record. That protects against partial synchronization, accidental edits
and corruption. It does **not** prove who built the release. Someone who can write to the
library could replace a whole release consistently. Release authenticity needs the signed
manifest (ADR-25), which waits for organizational key custody. Write access to the published
folder should be limited to maintainers.

### Permissions (organizational, not requested)

The published folder needs read access for technicians and write access for maintainers. Using
an existing library and its existing groups needs no tenant-wide change. A site owner can set
folder permissions. Which library, and who may change its permissions, is a deployment
dependency (`decision-register.md`).

## Verified

On 2026-11-30, on the development machine (Linux, headless Chrome):
- `Publish-Portal.ps1`:
  - built commit `ec999eb` in a clean worktree, with all checks passing;
  - copied and verified 321 files, then wrote `current.js`;
  - refused a destination inside a Git working copy, and a `-dev` build.
- The launcher, opened from disk:
  - opened the current release;
  - with the current release's catalog removed, reported it as incomplete and offered the
    previous release;
  - with `?previous=1`, opened the previous release.
- `scripts/check-offline.ts`, opened from disk, 15 checks:
  - release record;
  - CSP;
  - no module scripts;
  - home, tool page and search;
  - source view (verified chunk);
  - Command Builder;
  - Results Analyzer with the synthetic samples;
  - hostile text shown as text;
  - an altered catalog, a missing catalog chunk and an altered script chunk, each refused.

## Hand tests (Windows, on a company device; not yet run)

| ID | Test | Pass when |
|---|---|---|
| S-1 | Publish to a test folder in the SharePoint library from a maintainer's Windows PC | The folder appears on a second PC; the launcher opens the release |
| S-2 | Open the launcher in Edge and in Chrome on a managed device | The portal works; no browser policy blocks `file://` scripts. If one does, record the policy |
| S-3 | Files On-Demand: open the launcher with the release still online-only | Files download on use and the portal opens; offline after "Always keep on this device" |
| S-4 | Publish a second release while a technician has the portal open | The open page keeps working; reopening the launcher gets the new release |
| S-5 | Partial sync: pause OneDrive on the second PC halfway through a new release | The launcher reports it incomplete and offers the previous one |
| S-6 | A file in `releases\` edited by hand | That release refuses the file with a message |
| S-7 | Downloads and paste blocks from the published portal | The SHA-256 matches the tool page; the block runs (hand tests D-1 to D-3) |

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
