# Harness run in a Linux container (2026-11-27): nine environment-specific failures

`pwsh -NoProfile -File tests/Invoke-ToolkitTests.ps1` (passive) was run during the Automation Hub
portal work in a disposable Linux container: Ubuntu 24.04, PowerShell 7.4.6, bash 5.2, **running as
root with no `SUDO_USER`**, no systemd as PID 1, no `iproute2`, no CUPS or systemd-resolved.

Result on `main` (f18a0df) and on `feature/automation-hub`: identical, **147 steps: 47 passed,
9 failed, 91 not run.** No test was changed or weakened to make them pass. Each failure was
re-checked: the four logic steps and the bash stub tests pass when run as a normal account (the
way CI runs them, as `msptest`); the four runtime cases depend on what this container lacks.

| # | Step | Why it failed here | Re-check | Same on a normal machine? |
|---|---|---|---|---|
| 1 | Logic: B1-B3 Windows (mocked) | Root with no `SUDO_USER` is detected as a service account (RMM mode design): B2's per-user proxy check says SKIPPED instead of the mocked value | As `msptest`: 54 passed, 0 failed | Passes (CI runs as `msptest`) |
| 2 | Logic: B5 Windows disk space (mocked) | Same detection: the profile scan is skipped ("root has no user profile"), so profile-folder and next-step checks differ | As `msptest`: 33 passed, 0 failed | Passes |
| 3 | Logic: C3 Windows (mocked) | Same detection (proxy, per-user Run keys); `Get-CimInstance` (CimCmdlets) does not exist in PowerShell on Linux, and the root path reaches a check the mocks do not cover | As `msptest`: 31 passed, 0 failed | Passes |
| 4 | Logic: E1-E4 Windows (mocked) | Same detection: E2 per-user programs and E3 File History / OneDrive are skipped; the root path reaches CIM | As `msptest`: 64 passed, 0 failed | Passes |
| 5 | Logic: bash stubbed tests | Real root without `SUDO_USER` turns on the RMM service-account behaviour in cases that expect a technician account (B5 summary line, results history) | As `msptest`: 609 passed, 0 failed | Passes |
| 6 | Runtime (Linux): A2 `--passive` | No `ip` command (no iproute2): A2 correctly reports SKIPPED "ip is not installed" and never prints "Passive: nothing is sent", which the case looks for | Console shows the designed SKIPPED path (audit fix P1-02) | Passes where iproute2 is installed |
| 7 | Runtime (Linux): E4 server health | No systemd as PID 1: `timedatectl` exists but gives no answer, which E4 reports as ERROR by design ("present but failing stays ERROR") | Designed behaviour | Passes on a systemd host |
| 8 | Runtime (Linux): B4 non-interactive, no `--force` | Neither CUPS nor systemd-resolved is installed, so there is nothing to change: B4 reports each as INFO "not present" and exits 0 (designed, audit fix P2-01) before it would refuse | Console shows "Not present on this computer, so there is nothing to restart" | Passes where an allow-listed service exists |
| 9 | Runtime (Linux): RMM B4 `--rmm`, no `--force` | Same: nothing to change, exit 0 instead of the RMM refusal (exit 3) | As 8 | Passes where an allow-listed service exists |

## Observation (no change made)

Steps 1-5 show that the harness gives misleading failures when started as real root without
`SUDO_USER`. The README already says the macOS harness "never uses sudo"; a harness guard that
stops early with "run as a normal account" in that situation would make this clear. Not changed:
it is a harness design decision for the owner.

## Commands used for the re-check

```bash
useradd -m msptest
su msptest -c "cd <copy of the repo> && pwsh -NoProfile -File tests/Test-BatchBWindowsLogic.ps1"
su msptest -c "cd <copy of the repo> && pwsh -NoProfile -File tests/Test-DiskSpaceReportWindowsLogic.ps1"
su msptest -c "cd <copy of the repo> && pwsh -NoProfile -File tests/Test-SuspiciousActivityWindowsLogic.ps1"
su msptest -c "cd <copy of the repo> && pwsh -NoProfile -File tests/Test-BatchEWindowsLogic.ps1"
su msptest -c "cd <copy of the repo> && bash tests/bash/test-scripts-mocked.sh"
```

No active-network commands were run.
