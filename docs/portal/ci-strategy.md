# CI strategy: change-aware validation within the free allowance

Updated 2026-11-30 (deduplication reviewed and narrowed the same day). Implemented in `.github/workflows/ci.yml` and `tools/Get-CIScope.ps1`
(tested by `tests/Test-CIScope.ps1`). **Not yet run on GitHub**: it takes effect when the branch
is pushed, which needs approval.

## Requirement

Once the repository is private, GitHub Actions minutes are metered. This project must incur
**no billable usage**. When the free allowance is used up, CI waits (or the maintainer validates
locally) rather than spending money.

## Enforcement of zero billable usage

The workflow cannot see the remaining allowance, so the stop is enforced by the account's
billing settings. GitHub's documentation states two relevant behaviours:

- An account **without a payment method** has its usage blocked once the included allowance is
  consumed.
- An account **with a payment method** is limited to $0 until a budget is set. A budget with
  "Stop usage when budget limit is reached" blocks further usage.

Required configuration (organizational permission, no cost):
1. No payment method, or a $0 Actions budget with "stop usage" turned on.
2. Included-usage alerts at 75%, 90% and 100%, sent to the maintainers.
3. Larger runners are never used: they are always billed and need a payment method.

When usage is blocked, use the **local validation procedure** (below) and record what was run.

Self-hosted runners are not part of the plan. GitHub announced a per-minute platform charge for
self-hosted runners on private repositories and then postponed it, so their cost is not settled.
A runner on a personal machine would also be personally owned infrastructure.

## Job selection

`tools/Get-CIScope.ps1` reads the changed paths: `base..head` for pull requests, `before..after`
for pushes. The first matching rule applies to each path, and the run is the union across paths.

| Changed path | Jobs |
|---|---|
| `.github/workflows/`, `tools/`, `tests/ci/`, `tests/Invoke-ToolkitTests.ps1`, shared helpers (`endpoint-systems/utilities/`), `.gitattributes`, `.gitignore` | all |
| `tests/Test-*.ps1` (the harness runs them on all three platforms) | all |
| `tests/bash/` | linux, macos, portal |
| Windows-only `.ps1`/`.psm1` (per the README catalog) | windows, linux, portal |
| `.ps1` that README lists for macOS/Linux, or does not list at all | windows, linux, macos, portal |
| `.sh` | linux, macos, portal |
| Data files (`.txt`) in the toolkit folders | all |
| `portal/` | portal |
| Files the portal build reads: `README.md`, `docs/operations/`, `final-summary.md`, `_archive/README.md` | portal |
| Other Markdown, `docs/`, `CLAUDE.md`, `_archive/`, `.gitkeep`, `.github/CODEOWNERS` | none |
| **Anything else** | **all** |

The Linux job runs the platform-independent checks (pwsh parse, PSScriptAnalyzer, ShellCheck,
bash syntax, helper sync, logic tests). That is why every PowerShell change also runs Linux. The
Windows job adds the Windows PowerShell 5.1 parse and the Windows runtime cases. The macOS job
adds bash 3.2 and the macOS runtime cases.

**Path filtering cannot skip relevant tests.** These cases always select every job:
- An unknown path.
- A missing, all-zero or unknown base commit (new branch, force push, shallow clone).
- A `v*` tag, the monthly schedule, or a manual run.
- A classifier error or empty output.

`tests/Test-CIScope.ps1` checks the rules and the fail-safe cases. It also checks that every
tracked toolkit script selects at least the platforms the README catalog lists it for.

## Redundant runs

- **Draft pull requests** run the Linux and portal jobs only (about $0.09). Marking the pull
  request ready for review runs its full scope.
- **Superseded pull-request runs** are cancelled. Runs on `main` and on tags are never cancelled.
- **PR then merge (per-job reuse).** A ready pull request run records, **for each job that
  passed**, an artifact `ci-validated-<tree>-<job>` (14 days). The push to `main` skips a job
  only if all of these hold:
  - The push needs that job.
  - A record exists for the **same tree and the same job**.
  - The record came from a run of **this repository**: a pull request from a fork can upload
    an artifact with any name, so its records are ignored.

  Why the reuse is sound:
  - The tree hash covers every file, the workflow and the tests included. A pull request run
    executes the workflow from its merge commit, so the record was written by this same
    workflow, with these same tests, on exactly the code being pushed.
  - Reuse is per job, so if `main` moved and the push needs a platform the pull request never
    ran, that job runs.
  - A push that changes the workflow or the classifier never reuses anything (`ciconfig`).
  - Any error reading the records means the job runs.

  Reviewed 2026-11-30. The first version recorded one "validated tree" for the whole run. It did
  not say which jobs had run, and it trusted records from forks. Both are fixed.
- **One result job** reports the whole run. A skipped job counts as "not needed"; a failed or
  cancelled job fails the run.

## Cost per run and per month

Rates (GitHub, private repositories): Linux $0.006, Windows $0.010 and macOS $0.062 per minute.
Each job is rounded up to whole minutes. Measured median billed minutes, from the 45 runs between
2026-10-28 and 2026-11-27: Windows 15, macOS 7, Linux 8. The portal job is **estimated** at
5 minutes (not yet measured). The scope, record and result jobs take 1 minute each.

| Run | Jobs | Cost |
|---|---|---|
| Full (CI, helpers, harness, tags, schedule) | all + overhead | $0.68 |
| Windows-only PowerShell script | windows, linux, portal | $0.25 |
| bash script | linux, macos, portal | $0.53 |
| Portal only | portal | $0.05 |
| Documentation only | scope, result | $0.01 |
| Draft pull request | linux, portal | $0.09 |
| Push to main already validated by its PR | scope, result | $0.01 |

**Allowance:** $12 a month on GitHub Free (Free for organizations included) and $18 on Pro or
Team. On Free that covers about 17 full runs.

| Month | Assumptions | Estimate |
|---|---|---|
| Last 30 days replayed (CI bring-up month) | 28 commits; 25 of them touched the harness, helpers or CI, so they are full runs. 23 PR runs, 22 pushes deduplicated, 1 scheduled run | **~$15.3: over $12** |
| Same month, iterations as drafts | Half the PR runs as drafts | ~$9.0 |
| Steady state, script work | 20 ready PR runs (6 full, 5 PowerShell, 4 bash, 5 portal/docs), 20 draft runs, 20 deduplicated pushes, 1 scheduled run | ~$10.4 |
| Portal development | 30 portal-only PR runs, 5 full, 20 drafts, 30 deduplicated pushes, 1 scheduled run | ~$7.7 |

macOS is still the largest cost: $0.43 of a $0.68 full run. In a month like the bring-up month,
the $12 allowance runs out around day 24. With the billing configuration above, CI is then
blocked, not billed, and the maintainer validates locally until the allowance resets.

## Local validation procedure (allowance exhausted, or before pushing)

| Platform | Command | Notes |
|---|---|---|
| Windows (5.1 and 7) | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Invoke-ToolkitTests.ps1` | On a company Windows device |
| macOS | `pwsh -NoProfile -File tests/Invoke-ToolkitTests.ps1` | bash 3.2 cases need macOS |
| Linux | `pwsh -NoProfile -File tests/Invoke-ToolkitTests.ps1` as a normal (non-root) account | Root changes five results (`docs/toolkit-review/sandbox-harness-run-2026-11-27.md`) |
| Portal | `cd portal && npm ci && npm run check` | Node 22 and PowerShell 7 |
| Scope check | `pwsh -NoProfile -File tools/Get-CIScope.ps1 -Base origin/main -Head HEAD` | Shows which platforms the change needs |

Record the run in the pull request: who ran it, on which machine, commit, the harness summary
line. A pull request validated only locally is marked so in its description.

## Releases

A `v*` tag always runs every job. The release job runs only after all of them pass. Publishing
is manual: the maintainer signs the release manifest (`docs/portal/zero-cost-architecture.md`,
"Signing") and publishes the release. Automated publication can be added later if it stays
within the allowance.
