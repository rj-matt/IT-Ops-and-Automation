# Automation Hub: readiness criteria (three gates)

Version 4, updated 2026-11-30 (stop 6). All manual tests referred to here are in
`technician-testing-guide.md`, with the gate each one blocks; none has been run. ADR numbers refer to `decision-register.md`.

| Gate | Meaning |
|---|---|
| **Demo**: demonstration-ready | Can be demonstrated locally with synthetic data and controlled test environments. No production infrastructure, no organizational resources |
| **Pilot**: pilot-ready | Organizational approval, controlled access, company ownership and the relevant delivery acceptance tests are complete. A small named group, company test devices, tools with pilot approval |
| **Prod**: production-ready | Every applicable security, approval, distribution and operational requirement is met |

The demonstration gate does not lower the pilot or production requirements (ADR-46). Even when
production-ready, a tool is used in a customer environment only with a production approval for
its version, platform and context (ADR-11). No approval is ever added just to populate the UI
(ADR-48).

Legend: ● required at that gate, – not required. A criterion is met only with recorded
evidence: a test name, a run log, a hand-test record, a permissions screenshot, or a sign-off.
In **Now**: ✓ met on `feature/automation-hub`, ◐ partly, ✗ not met.

## 0. Constraints

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-01 | $0 incremental cost. Every service used is in the cost inventory with its class, and nothing new is paid | ● | ● | ● | ✓ for the demo (local tools, existing SharePoint); org confirmation still due for the pilot |
| AC-02 | Nothing personally owned in use: repository, accounts, keys, payment methods (ADR-02) | – | ● | ● | ✗ repository under a personal account |
| AC-03 | GitHub billing prevents billable usage (ADR-29) | – | ● | ● | ✗ unconfirmed |
| AC-04 | The repository is private (ADR-30) | – | ● | ● | ✗ public (unchanged, by instruction) |
| AC-05 | Organizational approval to run the pilot, and named owners for the approvals file, the published folder and (later) the release key | – | ● | ● | ✗ |

## 1. Tool Library, tool pages, Command Builder

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-10 | Every active catalog ID appears once with its platform variants; archived scripts nowhere | ● | ● | ● | ✓ |
| AC-11 | The build fails on: a missing help block, a stale README quote, an unknown ID in metadata, or a malformed or inconsistent approvals file | ● | ● | ● | ✓ |
| AC-12 | Validation, release membership and approval are separate, labelled facts on every surface | ● | ● | ● | ✓ |
| AC-13 | Nothing without a production approval for the platform and context is shown as production-ready | ● | ● | ● | ✓ |
| AC-14 | Only verified delivery forms are offered; held-back forms are shown with the reason | ● | ● | ● | ✓ |
| AC-15 | Restart-CommonServices (B4) `-Services`: one value through `-File` until hand-tested | ● | ● | ● | ✓ |
| AC-16 | A dry-run switch is offered or defaulted only where a passing run with it is recorded (ADR-17) | ● | ● | ● | ✓ |
| AC-17 | Unsafe values are refused; quoting is fuzz-tested (bash, pwsh) | ● | ● | ● | ✓ |
| AC-18 | Quoting hand test Q-1 passed under Windows PowerShell 5.1 and `cmd` | – | ● | ● | ✗ |
| AC-19 | Keyboard navigation, visible focus, WCAG AA contrast; 1280 px and 390 px | ● | ● | ● | ◐ by eye; no audit |

## 2. Delivery

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-20 | Block hardening (ADR-20): private folder, exit code to the caller, size shown, no `-EncodedCommand`; tested for real | ● | ● | ● | ✓ automated (bash, pwsh); Windows ACL is a hand test |
| AC-21 | **Cleanup is best effort.** Verified after a normal end, a script error, TERM and Ctrl+C. What can remain after a killed process, reboot or power loss is recorded, not required | ● | ● | ● | ✓ automated; hand tests D-1 to D-3 open |
| AC-22 | The delivery checks (`technician-testing-guide.md`, section 9) have passed for each method offered, in each environment where it is offered. Untested methods or environments stay restricted | – | Pilot scope | All offered | ✗ (blocks held back on every platform) |
| AC-23 | The RMM platforms and endpoint security products in use are confirmed, with versions, and findings recorded. Product names are kept out of the public repository and site | – | Those used in the pilot | All in use | ✗ all unconfirmed |
| AC-24 | Endpoint security results recorded per method; **no exclusions added** (ADR-24) | – | ● | ● | ✗ |
| AC-25 | **Transfer integrity:** blocks and packages carry SHA-256 checks, labelled "transfer integrity only" | ● | ● | ● | ✓ |

## 3. Results Analyzer

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-30 | **No transmission of imported data, same-origin included:** app-wide CSP `connect-src 'none'` (plus worker, frame and form restrictions), no network API in the source (test), content-addressed chunk loading only. Checked once by hand in the browser's network panel | ● | ● | ● | ◐ automated checks pass; network-panel check by hand open |
| AC-31 | Malformed, empty, non-JSON, oversized, unsupported-schema, missing-field, unknown-field and partial-run files each give a clear message, no crash, and readable data is still shown | ● | ● | ● | ✓ |
| AC-32 | Imported strings are never rendered as HTML (hostile fixture; page test; `file://` check) | ● | ● | ● | ✓ |
| AC-33 | The PowerShell validator and the portal agree on every fixture (verdict and errors). Fixtures are synthetic and labelled | ● | ● | ● | ✓ 12 fixtures |
| AC-34 | Overall summary, findings grouped by severity, per-file passed / failed / skipped / unknown counts, partial results marked, evidence and raw file as text, copyable ticket summary, related tools (drafts labelled), before/after for two results of the same tool on the same device. **Only what the files contain:** counts and status changes by finding Id, with the comparison's limits stated; no cause or conclusion is inferred | ● | ● | ● | ✓ (unit, page and `file://` tests) |
| AC-35 | Analyzer checked on real-format results from test devices (AN-2) and, for production, from each RMM in use (AN-3) | ● AN-2 | ● | ● | ✗ hand tests |

## 4. Portable build, distribution and releases

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-40 | One build works from `file://` and on a web host. Navigation, search, catalog, source, downloads, Command Builder and Results Analyzer work offline; no external dependency (`check-offline.ts`) | ● | ● | ● | ✓ 21 checks, including all reference pages |
| AC-41 | Every chunk is verified before use, and **no data file runs as code** (ADR-49). A partly synchronized or altered release is refused with a message, and the launcher offers the previous release | ● | ● | ● | ✓ automated and on two real local releases; hand test S-5 open |
| AC-42 | Clear version identification: release id in the footer, paste blocks and the folder name; "Unsigned build" while unsigned | ● | ● | ● | ✓ |
| AC-43 | One documented command publishes a chosen commit: built in a clean worktree with all checks passing, never into a Git working copy, never with draft workflows, pointer written last; release metadata, notes and manifest; `-Verify` (`Publish-Portal.ps1`) | ● | ● | ● | ✓ local (34 tests; two real releases); RP-1 on Windows open |
| AC-44 | Published to the agreed SharePoint folder. Technicians can read it, only maintainers can write, and people outside the group cannot open it (ADR-34; S-1). Opens in Edge and Chrome on managed devices (S-2). Files On-Demand and offline work (S-3) | – | ● | ● | ✗ awaiting permission |
| AC-45 | **Release authenticity:** a signed manifest verified by the build (ADR-25). Not claimed by unsigned builds | – | – | ● | ✗ (no signing infrastructure, by decision) |
| AC-46 | Superseded releases stay available but are not the default, and say so when opened; rollback to a published release; a revoked release offers nothing and says why (ADR-26). Limits documented: revocation does not remove synchronized or copied files (`release-security.md`) | – | ● | ● | ✓ local (unsigned record); S-8 open |
| AC-48 | The existing SharePoint script library is not moved, renamed or changed; scripts stay browsable in `Automation Hub/Scripts`, generated from the same release (ADR-50) | – | ● | ● | ✓ local mirror; S-7 open |
| AC-47 | Maintainers' Git working copies are outside OneDrive (ADR-45) | – | ● | ● | ✗ the existing copy is in a synchronized folder |

## 5. CI and validation

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-50 | Change-aware CI has run on GitHub with one change of each kind; per-job reuse observed (ADR-28) | – | ● | ● | ◐ implemented and unit-tested; not run on GitHub |
| AC-51 | The classifier's fail-safe cases select every job (`Test-CIScope.ps1`) | ● | ● | ● | ✓ |
| AC-52 | Local validation has been run end to end on Windows, macOS and Linux; manual release packaging works without CI (ADR-29a) | ◐ Linux | ● | ● | ◐ Linux container only |

## 6. Operations

| ID | Criterion | Demo | Pilot | Prod | Now |
|---|---|---|---|---|---|
| AC-60 | Maintainers designated; each pilot tool has a **pilot** approval for its version, platform and context | – | ● | – | ✗ |
| AC-61 | Each tool offered for customer use has a **production** approval with an organizational reference | – | – | ● | ✗ |
| AC-62 | Procedures written for: <ul><li>publishing a release, rolling back (`-Rollback`) and revoking (`-Revoke`)</li><li>approving and revoking</li><li>adding and removing technicians (folder permissions)</li><li>signing-key custody (once it exists)</li></ul> | Publishing | + permissions, approvals | All | ◐ publishing, rollback, revocation and approvals written |
| AC-63 | Fallbacks written and one exercised: <ul><li>CI allowance exhausted: local validation</li><li>a release incomplete on a PC: the launcher offers the previous release</li><li>the published folder unavailable: open a release folder directly from a local copy</li></ul> | Written | Written + one exercised | Written + exercised | ◐ written; launcher fallback tested locally |
| AC-64 | A pilot of two weeks or more with 2–3 named technicians on real tickets, using approved tools. Issues logged, production blockers closed, owner sign-off | – | – | ● | ✗ |

## 7. Demonstration (the demo gate as a whole)

| ID | Criterion | Demo | Now |
|---|---|---|---|
| AC-70 | A scripted walkthrough with synthetic data only: <ul><li>find a tool</li><li>read its validation, release and approval</li><li>build a command</li><li>see why a method is held back</li><li>analyze sample results (`#/analyzer?samples=1`)</li><li>open the published copy from a test folder with its launcher</li></ul> | ● | ◐ every piece works; the walkthrough script is next (after review) |
| AC-71 | Demonstration material labels synthetic data and unsigned builds as such, and shows no production approval | ● | ✓ |
| AC-72 | Runbooks, Diagnostic Workflows, Compatibility Matrix and Changelog: built from repository data; drafts visibly marked and never shown as approved guidance (ADR-39, 51) | ● | ✓ |

## Dependencies on organizational decisions (ADR-47)

AC-02 to AC-05, AC-23, AC-24, AC-44, AC-45, AC-47, AC-48 and AC-60 to AC-64 need an organizational
decision, a permission, or company-owned resources. None of them blocks the demonstration gate.
