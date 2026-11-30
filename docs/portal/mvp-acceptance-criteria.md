# Automation Hub: MVP acceptance criteria (definition of production readiness)

Updated 2026-11-30. Decision IDs refer to `decision-register.md`.

The MVP is **production-ready** when every criterion below is met and recorded with evidence
(a test name, a run log, a hand-test record or a sign-off). "Pilot-ready" (step 6) is the same
list minus the items marked *(production only)*.

Readiness says only that the **portal** may be used. Which scripts a technician may run in a
customer environment is still decided per tool by operational approval (A7).

## 1. Tool Library, tool pages and Command Builder (step 1)

- [ ] 1.1 Every non-archived catalog ID in the README appears once, with each platform variant. Archived scripts appear nowhere.
- [ ] 1.2 The catalog build fails on: a missing help block, a stale README quote, an unknown catalog ID in the supplement, or a script the README does not list.
- [ ] 1.3 Each tool page shows functional validation, release membership and operational approval as three separate, labelled facts. No page or badge merges them (A4, F4).
- [ ] 1.4 A tool with no approval entry reads "Not approved for production" wherever it appears, including in search results and the builder.
- [ ] 1.5 The builder offers only delivery forms whose status is supported (or conditional, with the condition shown). Restricted forms are listed with the reason.
- [ ] 1.6 B4 `-Services` stays single-value through `-File` until the hand test is recorded (B6).
- [ ] 1.7 Change scripts open with `-WhatIf` (or the dry-run equivalent) set.
- [ ] 1.8 Unsafe parameter values are refused, not escaped silently. Quoting is covered by unit and fuzz tests.
- [ ] 1.9 Every generated command matches a form verified by an automated test that runs it (bash, PowerShell 7) or by a recorded hand test (Windows PowerShell 5.1, RMM).
- [ ] 1.10 Keyboard navigation, visible focus and WCAG AA contrast on the main screens. Usable at 1280 px and on a 390 px phone.

## 2. Delivery and acceptance tests (step 2)

- [ ] 2.1 Block hardening (B5) implemented: cleanup on error and interrupt, exit code passed on, owner-only temp folder, size shown, no `-EncodedCommand`.
- [ ] 2.2 The technician acceptance checklist has been run and recorded for: Windows PowerShell 5.1, PowerShell 7, macOS (bash 3.2), Linux, SYSTEM context, interactive user, and each RMM platform in use.
- [ ] 2.3 Each RMM terminal's practical paste limit has been measured. Blocks above that limit are package-only.
- [ ] 2.4 Tested with the endpoint security in use: the result per method is recorded, and any required allow-rule is documented.
- [ ] 2.5 A delivery method becomes "supported" for a platform only when its checklist rows pass. Until then it stays restricted.
- [ ] 2.6 *(production only)* Endpoint authenticity verification (B4.2 / B4.3) is in place, or the owner has explicitly accepted transfer-integrity-only for the pilot and recorded that.

## 3. Results Analyzer (step 3)

- [ ] 3.1 No network request is made for imported data (checked in the browser network panel and by the CSP).
- [ ] 3.2 It handles, with a clear message and no crash: malformed JSON, an empty file, a non-JSON file, an oversized file, an unknown schema version, missing required fields, unknown fields and partial results.
- [ ] 3.3 Imported strings are never rendered as HTML. A test with script and markup payloads passes.
- [ ] 3.4 A shared fixture set gives the same verdict in `Test-MSPResultSchema.ps1` and in the portal parser (E3).
- [ ] 3.5 Every fixture is synthetic and labelled as a sample.

## 4. Versioned releases (step 4)

- [ ] 4.1 A tagged release produces the packages, `SHA256SUMS` and a CI-signed `manifest.json`, after the validation jobs pass.
- [ ] 4.2 The portal build verifies the manifest signature and refuses any file that does not match it.
- [ ] 4.3 Every download, package and paste block names its release version. Older releases stay reachable at versioned paths.
- [ ] 4.4 A release is created only when the owner pushes a tag.

## 5. Hosting and access (step 5)

- [ ] 5.1 SWA Standard provisioned with owner approval. The custom Entra provider is locked to the tenant.
- [ ] 5.2 Enterprise app set to "assignment required", with access granted to one security group (C3).
- [ ] 5.3 The C5 test passes and is recorded: no unauthenticated access to any path, including `catalog.json`, `files/**`, `packages/**`, `releases/**` and every pre-production environment. A user outside the group is refused.
- [ ] 5.4 Security headers (C6) are present on every response type.
- [ ] 5.5 `automation.baymcp.com` serves the site over HTTPS with a managed certificate (DNS changed only with approval).
- [ ] 5.6 The deploy job runs from a protected branch or tag. The deployment token is a repository secret.
- [ ] 5.7 The repository is private, with the approved CI changes and a spending limit in place *(production only)*.

## 6. Pilot (step 6)

- [ ] 6.1 Two or three named technicians use the portal for at least two weeks on real tickets, using only approved tools.
- [ ] 6.2 Issues are logged. Every defect that blocks production readiness is closed.
- [ ] 6.3 The owner signs off.

## 7. Operating basics (production only)

- [ ] 7.1 The approvals file (A7) exists. Each tool offered for customer use has an entry for its current version.
- [ ] 7.2 There is a written procedure for: adding a user to the group, approving a tool version, cutting a release, and rolling back a bad deploy (redeploy the previous tag).
- [ ] 7.3 An owner is named for the approvals file, the release key and the Entra group.

## Out of scope for the MVP

Compatibility Matrix, Runbooks, Workflows and Changelog (step 7). Until then, no draft guidance is published (D2).
