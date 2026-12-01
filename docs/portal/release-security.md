# Release security and offline distribution: what is and is not protected

Version 1, 2026-11-30. Covers releases published by `tools/Publish-Portal.ps1` to the
SharePoint-synchronized folder (`sharepoint-distribution.md`) and opened from disk. ADR numbers
refer to `decision-register.md`.

## Two different guarantees

| | Transfer integrity | Release authenticity |
|---|---|---|
| Question it answers | Did this release arrive complete and unchanged, as published? | Was this release built and published by an authorized maintainer? |
| Protects against | Partial synchronization, accidental edits, corruption, a single file swapped by hand | Anyone with write access to the folder replacing a release with a consistent one of their own |
| Mechanism | SHA-256 of every data file, checked before use against the catalog, and the catalog against the release record in `index.html`. `MANIFEST.sha256` per release, checked by `-Verify` | A manifest signed with a key the portal trusts, verified before anything is used (ADR-25) |
| Status | **Implemented and tested** | **Not provided.** No signing key, no paid signing, no production signing credentials (by decision). Builds say "Unsigned build" |

Integrity is checked against the release's own record, which travels with the release. Whoever
can write the whole release can write a matching record. So integrity says nothing about who
built a release, and nothing in the portal claims it does.

**Until signing exists, the control is write access:** only maintainers may write to the
published folder (S-9 in `technician-testing-guide.md`), and publishing happens only from a
reviewed commit through `Publish-Portal.ps1`.

## What runs, and when it is checked

A browser opening a page from disk cannot use Subresource Integrity: Chrome refuses every
integrity-checked script loaded from `file://`, even one whose hash is correct (tested
2026-11-30). So scripts cannot be verified by the browser before they run.

The design therefore keeps the set of files that run as small as possible:

| File | Runs as code? | Checked before use? |
|---|---|---|
| `Open Automation Hub.html`, `launcher.js` | Yes (the launcher) | No |
| `releases/<id>/index.html` and `assets/index-*.js` (the application) | Yes | No |
| `current.css` | **No**: a stylesheet carrying Base64 text in a custom property | Parsed and validated by the launcher; malformed means "no release found" |
| `data/catalog.css` | **No** | SHA-256 against the record in `index.html` |
| `data/f/<sha256>.css` (each script, data file, package) | **No** | SHA-256 against the catalog |

Data files were script chunks until 2026-11-30. Any script chunk would have run with the page's
full privileges **before** its hash could be checked, so a single replaced chunk could have
changed what the portal showed or generated. They are now stylesheets: the browser applies them
and the page reads the text from the custom property, removes the stylesheet, decodes it and
checks the SHA-256 before using any of it. A stylesheet cannot run code. The loader accepts only
the two data path patterns above (plus the fixed `../../current.css`) and only matching property
names. `scripts/check-offline.ts`
fails the build if any data file is a script, or if any script other than the application bundle
is loaded; `tests/data.test.ts` checks that no data path creates a script element.

**Residual risk.** The application bundle, `index.html` and the launcher are the root of trust.
They run unchecked. Someone who can write to the published folder can replace them, and then
every check is theirs to rewrite. Integrity checks cannot fix this; only signing (ADR-25) plus
a verifier that is itself trusted would. The page's Content Security Policy limits what even a
replaced data path could do (no network connections, workers, frames or form submissions; the
Results Analyzer cannot send imported files anywhere), but it is set by the same `index.html`.

## Offline distribution: limitations

OneDrive copies the published folder to each technician's computer. From then on, what is on
that computer is outside the publisher's control.

**Revoking a release does not remove copies.**
- `-Revoke` records the release in `current.css` and deletes its folder from the published
  library. OneDrive then deletes the synchronized folder on each computer **when that computer
  next synchronizes**. Until then the copy is still there.
- SharePoint access revocation (removing a technician from the group) stops future
  synchronization. It does **not** guarantee that files already synchronized are removed from
  that computer. Whether OneDrive removes them depends on the client, its state and the
  organization's device management, none of which this project controls or has tested.
- Copies made outside the synchronized folder (a downloaded script, a package ZIP, a release
  folder copied to a USB drive or a desktop, a script pasted into an RMM procedure) are never
  removed by anything this project does.

**What a stale or revoked copy shows.**
- A release page still inside the synchronized folder reads `../../current.css`. It shows a
  "stale" banner when a newer release is current, and only the revocation notice when it was
  revoked, **as soon as that computer has the new `current.css`**.
- A copy moved out of the folder cannot find `current.css`. It opens as if current, with no
  banner. Nothing in it can tell that it was superseded or revoked.
- Disconnected computers keep whatever they last synchronized: an old release, and an old
  `current.css`, so even the stale banner reflects the last sync, not the present.

**Approvals in a copy are the approvals at build time.**
- Operational approvals (`docs/operations/approvals.yml`) are built into each release's catalog.
  A release shows the approvals as they were when it was built. A later revocation of an
  approval appears only in releases built afterwards, and on computers that have synchronized
  them.
- A technician working from an old copy can therefore see an approval that has since been
  withdrawn. The release id in the footer is the way to check: compare it with the current
  release.

**Scripts already used.** A script that was downloaded, packaged or pasted into an RMM procedure
keeps running from there. Withdrawing it means removing it from those places too (RMM
procedures, technicians' download folders): a procedure for this belongs in the operational
runbook (AC-62), not in the portal.

## What to tell technicians

- Open the portal from `Open Automation Hub.html` in the synchronized folder, not from a copy.
- Check the release id in the footer against the one announced for the current release when it
  matters (for example before using a tool on a customer system after an announcement).
- Do not copy releases or scripts out of the folder to keep them; download from the portal when
  needed, and delete downloads after use.
- A "stale" banner or a revocation notice means: close the page and reopen the launcher.
