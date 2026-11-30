# Automation Hub: review stop 5 (2026-11-30): Step 2, SharePoint distribution, Step 3

Branch `feature/automation-hub`, local only. Nothing has been pushed, published to SharePoint,
deployed, provisioned or requested. Visibility, ownership, DNS and tenant settings are
unchanged.

| Request | Done | Where |
|---|---|---|
| Step 2: harden the self-extracting blocks | <ul><li>Private temporary folder (owner-only ACL on Windows, mode 700 elsewhere).</li><li>Cleanup in `finally` / EXIT trap, best effort.</li><li>Exit code passed to the caller (`$LASTEXITCODE`, `$?`).</li><li>Release id in the header; "transfer integrity only" label; block size.</li></ul> 10 real-execution tests. Blocks stay held back on every platform | `src/lib/paste.ts`, `tests/delivery-hardening.test.ts` |
| Parameter escaping | Fuzz test (~340 values) executed through bash and pwsh. **It found a real bug:** PowerShell ends single-quoted strings at typographic quotes (’), which broke generated commands. Fixed. Windows PowerShell 5.1 and `cmd` get a generated hand test (Q-1) | `tests/quoting-fuzz.test.ts`, `scripts/quoting-handtest.ts` |
| Acceptance-test preparation, with RMM platforms and endpoint security products as unconfirmed candidates (not named) | Metadata (no findings, limits null until measured), shown in the Delivery tab and the builder. Checklist and hand tests updated | `supplement.yml`, `acceptance-checklist.md`, `delivery.md` |
| Review tree-hash deduplication | Two flaws fixed: <ul><li>Reuse is now per job: the push reruns any job the pull request did not run.</li><li>Records from forks are ignored.</li></ul> Reasoning documented | `ci.yml`, `ci-strategy.md` |
| SharePoint's actual role | <ul><li>Investigated: Git inside OneDrive (risks), SharePoint-native hosting (not viable), and what browsers allow from `file://` (checked with Chrome here).</li><li>Built: one portable build (classic script, verified script-chunk data, no fetch, CSP `connect-src 'none'`), `Publish-Portal.ps1` (clean worktree, verified copy, pointer last), and a launcher with incomplete-release fallback.</li><li>Real publish to a scratch folder and launcher checks passed.</li></ul> | `sharepoint-distribution.md`, ADR-43–45, `tools/Publish-Portal.ps1`, `scripts/check-offline.ts` |
| Step 3: Results Analyzer | <ul><li>Client-side and untrusted-input safe; limits; text-only rendering.</li><li>Unsupported, malformed, partial and unknown-field files handled.</li><li>Synthetic samples (labelled); copy for ticket.</li><li>**Parity with `Test-MSPResultSchema.ps1` on 11 fixtures.** It found a validator bug: a one-element top-level array was accepted. Fixed in 1.0.1.</li></ul> | `src/lib/results.ts`, `src/features/analyzer/`, `tests/results*.test.ts` |
| Register, readiness gates, roadmap | Register v3 (ADR-43 to 48, hosting deferred, no DNS migration, deployment dependencies). Criteria v3 with Demo / Pilot / Prod gates, none weakened | `decision-register.md`, `mvp-acceptance-criteria.md` |

## Test results (Linux container, Node 22, PowerShell 7.4.6, headless Chrome)

- `npm run check`: catalog; typecheck; **170 tests**; build; **15 `file://` checks**.
  - The tests include block hardening, quoting fuzz, the data loader, the analyzer and parity.
  - The `file://` checks cover search, tool page, source, builder, analyzer and hostile text,
    plus refusal of an altered catalog, a missing catalog chunk and an altered script chunk.
- `Publish-Portal.ps1`: real publish of `ec999eb` from a clean worktree; 321 files verified;
  refusals checked. The launcher was checked from disk: current, incomplete, `?previous=1`.
- Toolkit harness 2.14.0: 148 steps, 48 passed, 9 failed, 91 not run. The 9 failures are the same known container failures as before (`sandbox-harness-run-2026-11-27.md`). Runtime result files still validate with `Test-MSPResultSchema.ps1` 1.0.1.
- The published preview, checked in a browser: Results Analyzer with the samples. No network request while filtering and copying for the ticket.

## Not verified here (hand tests on Windows/macOS devices)

- D-1 to D-3: blocks under Windows PowerShell 5.1, macOS bash 3.2 and a real Linux endpoint.
- Q-1: quoting under 5.1 and `cmd`.
- S-1 to S-7: the real SharePoint library, managed Edge and Chrome, Files On-Demand, partial
  sync, and editing in place.
- The Results Analyzer network-panel check by hand.
- CI on GitHub.

## Decisions needed (deployment dependencies, not blockers)

See "Open decisions" in `decision-register.md`. One local action is recommended now: move the
maintainer's Git working copy out of the OneDrive-synchronized folder (ADR-45), and use a
separate published folder.
