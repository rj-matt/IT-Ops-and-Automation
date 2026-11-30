# Automation Hub: MVP acceptance criteria (definition of readiness)

Version 2, updated 2026-11-30. ADR numbers refer to `decision-register.md`.

There are two gates:

- **Pilot-ready:** the limited internal pilot may start (step 6). It uses a small named group,
  company test devices, and tools approved for the pilot.
- **Production-ready:** technicians may rely on the portal in production customer environments.

Even once production-ready, a tool may be used in a customer environment only if it has a
**production approval for its version, platform and context** (ADR-11). Readiness of the portal
does not approve any script.

Each criterion is met only with recorded evidence: a test name, a run log, a hand-test record
under `docs/portal/acceptance-results/`, a configuration screenshot, or a sign-off. In the
**Now** column, ✓ = met on `feature/automation-hub`, ◐ = partly met, ✗ = not met.

## 0. Mandatory constraints (both gates)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-01 | The cost inventory (`zero-cost-architecture.md`) lists every service in use with its class (free / free with a payment method on file / already paid), and every incremental cost is $0. The organization has confirmed it | ● | ● | ◐ inventory written; not confirmed |
| AC-02 | Nothing in production is personally owned: repository, hosting account, DNS, signing key, tokens, payment method (ADR-02) | ● | ● | ✗ repository is under a personal account |
| AC-03 | The GitHub billing configuration prevents billable usage (no payment method, or a $0 stop-usage budget), with usage alerts on (ADR-29) | ● | ● | ✗ not confirmed |
| AC-04 | The repository is private (ADR-30) | ● | ● | ✗ public (not changed, by instruction) |
| AC-05 | Every paid feature of any free service is off. Where a payment method is on file, account owners get billing notifications | ● | ● | n/a until hosting exists |

## 1. Tool Library, tool pages, Command Builder (step 1)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-10 | Every active catalog ID appears once, with each platform variant. Archived scripts appear nowhere | ● | ● | ✓ catalog tests |
| AC-11 | The build fails on: a missing help block, a stale README quote, an unknown catalog ID in metadata, a malformed or inconsistent approvals file | ● | ● | ✓ build checks and tests |
| AC-12 | Validation, release membership and approval are shown as **separate, labelled facts** on every tool surface. No surface merges them or derives one from another (ADR-08, 42) | ● | ● | ✓ app tests |
| AC-13 | A tool without a production approval for the selected platform and context is never presented as production-ready: list, tool page, builder, Delivery tab (ADR-42) | ● | ● | ✓ app tests |
| AC-14 | The builder offers only verified delivery forms, and lists held-back forms with the reason (ADR-18, 19) | ● | ● | ✓ |
| AC-15 | Restart-CommonServices (B4) `-Services` takes a single value through `-File` until the hand test is recorded (ADR-16) | ● | ● | ✓ |
| AC-16 | **A dry-run switch is offered, or on by default, only where a passing run with that switch is recorded for that platform.** Otherwise it is refused with the evidence (ADR-17) | ● | ● | ✓ tests; all 5 change tools currently have that evidence |
| AC-17 | Unsafe values are refused, not escaped silently. Quoting has unit tests | ● | ● | ✓ |
| AC-18 | Quoting has fuzz tests (random strings, every context) | – | ● | ✗ step 2 |
| AC-19 | Keyboard navigation, visible focus, WCAG AA contrast. Usable at 1280 px and on a 390 px phone | ● | ● | ◐ checked by eye; no audit yet |

## 2. Delivery and acceptance tests (step 2)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-20 | Block hardening (ADR-20): <ul><li>Temp folder readable only by the running account</li><li>Exit code passed to the caller</li><li>Size shown, and package-only above the measured limit</li><li>No `-EncodedCommand`</li></ul> | ● if blocks are used in the pilot | ● | ✗ |
| AC-21 | **Cleanup is best effort.** It is verified after a normal run, a script error and Ctrl+C. When the process is killed, the machine reboots or loses power, the checklist records what can remain. No criterion requires cleanup in those cases | ● if blocks are used | ● | ✗ |
| AC-22 | The acceptance checklist (`acceptance-checklist.md`) has passed for each method offered, in each environment where it is offered: <ul><li>Windows PowerShell 5.1 and PowerShell 7</li><li>macOS bash 3.2</li><li>Linux</li><li>Standard user and administrator</li><li>SYSTEM / root</li><li>Each RMM platform in use</li></ul> Methods or environments not tested stay restricted | Pilot scope only | All offered | ✗ |
| AC-23 | Each RMM platform in use (the RMM platforms in use, all unconfirmed) is confirmed with its version. Its findings are recorded in `rmmPlatforms` | Platforms used in the pilot | All in use | ✗ |
| AC-24 | Endpoint security (the endpoint security in use): the result for each method is recorded. **No exclusions were added** for the portal. A blocked method stays restricted (ADR-24) | ● | ● | ✗ |
| AC-25 | **Transfer integrity:** every block and package carries SHA-256 hashes, labelled "transfer integrity only" | ● | ● | ◐ hashes yes; label not yet |

## 3. Results Analyzer (step 3)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-30 | **No transmission of imported data, same-origin included.** The analyzer runs in an isolated document with `connect-src 'none'`, `form-action 'none'` and `img-src data: blob:` only (ADR-37). An automated test loads fixtures and asserts zero network requests. The browser's network panel is checked once by hand | ● | ● | ✗ |
| AC-31 | Malformed JSON, an empty file, a non-JSON file, an oversized file, an unsupported schema version, missing required fields, unknown fields and partial results each give a clear message and no crash. Readable data is still shown | ● | ● | ✗ |
| AC-32 | Imported strings are never rendered as HTML. A test with script and markup payloads passes | ● | ● | ✗ |
| AC-33 | A shared fixture set gets the same verdict from `Test-MSPResultSchema.ps1` and the portal parser. Fixtures are synthetic and labelled | ● | ● | ✗ |

## 4. Releases (step 4)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-40 | **Release authenticity:** each release has a `manifest.json` signed with the Bay Computing release key (OpenSSH, ADR-25). The portal build verifies it and refuses unsigned or mismatched files | – (pilot may use an unsigned build, labelled as such) | ● | ✗ |
| AC-41 | Every download, package and block names its release version. Superseded releases stay at versioned paths, are labelled, and are never offered by default (ADR-26) | ● | ● | ✗ |
| AC-42 | **Revocation:** a revoked release (signed `revocations.json`) offers no downloads, commands or blocks. It states the reason, and approvals for its versions stop applying. Tested with a synthetic revoked release | – | ● | ✗ |
| AC-43 | A release is created only when the owner pushes a tag, after every CI job (or the documented local validation) has passed | ● | ● | ◐ tag-gated job exists |
| AC-44 | **Endpoint authenticity is not required for the MVP** (ADR-21). If it is required later, it is a new decision with its own deployment plan | – | – | Deferred |

## 5. Hosting and access (step 5)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-50 | The hosting option is chosen from ADR-31 and approved, and its cost class is confirmed. It is provisioned only after approval | ● | ● | ✗ awaiting answers |
| AC-51 | Access is limited to the Entra group (or, for Azure Static Web Apps Free, the approved invitation list). A user outside it is refused | ● | ● | ✗ |
| AC-52 | **Hosting verification HV-1 (ADR-34) passed and recorded.** No unauthenticated access to any path, including `catalog.json`, `files/**`, `packages/**`, `releases/**`, preview deployments and every alternate hostname | ● | ● | ✗ |
| AC-53 | The security headers (ADR-35) are present on every response type | ● | ● | ◐ CSP meta only |
| AC-54 | Customer endpoints never need to authenticate to, or contact, the portal | ● | ● | ✓ by design |
| AC-55 | Hostname: `automation.baymcp.com` if the DNS decision allows it, otherwise the provider hostname. Changes are made only with approval | – | ● | ✗ |
| AC-56 | Deployment uses company-owned credentials limited to deploying. A rollback (redeploy the previous release) has been done once | ● | ● | ✗ |

## 6. CI (both gates)

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-60 | Change-aware CI has run on GitHub. It was checked with one change of each kind (docs, portal, Windows script, bash script, helper), and with a draft PR. The deduplicated push was observed | ● | ● | ◐ implemented and unit-tested; not run on GitHub |
| AC-61 | The classifier's fail-safe cases (unknown path, missing base, tag, schedule, manual run) select every job: `Test-CIScope.ps1` | ● | ● | ✓ 30 checks |
| AC-62 | The local validation procedure (`ci-strategy.md`) has been run once on each platform, end to end | ● | ● | ✗ |

## 7. Operations

| ID | Criterion | Pilot | Prod | Now |
|---|---|---|---|---|
| AC-70 | Maintainers are designated in `approvals.yml`. Every tool used in the pilot has a **pilot** approval for its version, platform and context | ● | – | ✗ |
| AC-71 | Every tool offered for customer use has a **production** approval with an organizational approval reference | – | ● | ✗ |
| AC-72 | These procedures are written: <ul><li>Adding and removing users</li><li>Approving and revoking a script version</li><li>Cutting, signing and revoking a release</li><li>Rolling back a deployment</li><li>Rotating the signing key</li></ul> | Users, approvals | All | ◐ approvals procedure written |
| AC-73 | **Fallback procedures exist and one has been exercised:** <ul><li>CI allowance exhausted: local validation.</li><li>Free hosting withdrawn or down: the SharePoint offline build, published with every release.</li><li>Signing key lost or compromised.</li></ul> See `zero-cost-architecture.md`, section 4 | Written | Written and the offline build exercised | ◐ written |
| AC-74 | Owners are named for the approvals file, the release key, the access group and the hosting account | ● | ● | ✗ |
| AC-75 | The pilot is done: two or three named technicians, at least two weeks, real tickets, approved tools only. Issues are logged, every production-blocking defect is closed, and the owner signs off | – | ● | ✗ |

## Dependencies on organizational licensing or permissions

AC-02, AC-03, AC-04, AC-23, AC-24, AC-50 to AC-52, AC-55, AC-56, AC-70, AC-71 and AC-74 need an
organizational decision or permission before they can be met. The decision register lists the
dependency for each control, and the fallback when the permission is not given (section
"Controls that depend on organizational licensing or permissions").

## Out of scope for the MVP

- Compatibility Matrix, Runbooks, Workflows and Changelog (step 7). No draft guidance is
  published (ADR-39).
- Endpoint authenticity (ADR-21).
- RMM API integrations (ADR-23).
