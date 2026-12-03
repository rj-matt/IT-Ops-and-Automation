# RMM product name removed from the toolkit (2026-12-02)

The repository is public and backs a public site, so it no longer names the MSP's own RMM.

| Change | Where |
|---|---|
| `approved-remote-tools.txt` is **empty by default** (it listed the MSP's RMM). Add your own RMM and remote-access tools there, one per line | A8, README "Data files" |
| Help text says "for RMM agents" without a product name | every script with `-Rmm` |
| Examples use ScreenConnect and TeamViewer | A8, A10 bundle, README |
| RMM instructions describe a generic "run a shell command and capture its output" step | README "Running from an RMM", `final-summary.md` hand test 8 |
| ID example in the helpers and their tests uses TeamViewer | `MSPToolkit.Common.psm1` 2.1.1, `msp-toolkit-common.sh` 1.4.1 (comments only), embedded copies resynchronised |

**Behaviour change:** with the default list empty, `Get-HomeDeviceInventory` and the home audit
bundle report the MSP's own RMM agent as an unapproved remote-access tool (WARN) until it is added
to `approved-remote-tools.txt` or passed with `-ApprovedRemoteTool` / `--approved-remote-tool`.

**Kept on purpose:** the remote-access detection lists in A8 (PowerShell and bash) still recognise
that RMM's agent, alongside about twenty other RMM and remote-access products. Removing it would
stop the inventory from reporting it on client devices, including when it was installed by someone
else.

The name is still in the repository's Git history.

## Versions (one patch each; helper comment change and help text)

| Script | Before | After |
|---|---|---|
| `cloud-services/m365/audit/Get-M365SecurityPosture.ps1` | 1.1.1 | 1.1.2 |
| `cloud-services/m365/diagnostics/Get-UserLicenseReport.ps1` | 2.2.1 | 2.2.2 |
| `cloud-services/m365/diagnostics/Get-UserMailboxStatus.ps1` | 2.2.1 | 2.2.2 |
| `cloud-services/m365/remediation/Reset-OutlookProfile.ps1` | 2.1.1 | 2.1.2 |
| `core-infrastructure/backups-dr/diagnostics/Get-BackupRecency.ps1` | 1.1.1 | 1.1.2 |
| `core-infrastructure/backups-dr/diagnostics/get-backup-recency.sh` | 1.1.1 | 1.1.2 |
| `core-infrastructure/networking/diagnostics/Get-HomeNetworkMap.ps1` | 1.3.1 | 1.3.2 |
| `core-infrastructure/networking/diagnostics/Get-RouterSecurityCheck.ps1` | 1.2.1 | 1.2.2 |
| `core-infrastructure/networking/diagnostics/Get-WiFiSecurityAudit.ps1` | 1.2.1 | 1.2.2 |
| `core-infrastructure/networking/diagnostics/get-home-network-map.sh` | 1.1.2 | 1.1.3 |
| `core-infrastructure/networking/diagnostics/get-router-security-check.sh` | 1.1.1 | 1.1.2 |
| `core-infrastructure/networking/diagnostics/get-wifi-security-audit-linux.sh` | 1.1.1 | 1.1.2 |
| `core-infrastructure/networking/diagnostics/get-wifi-security-audit-macos.sh` | 1.1.1 | 1.1.2 |
| `core-infrastructure/servers/linux/diagnostics/get-server-health-report.sh` | 1.1.2 | 1.1.3 |
| `core-infrastructure/servers/windows/diagnostics/Get-ServerHealthReport.ps1` | 1.1.1 | 1.1.2 |
| `endpoint-systems/audit/local-admins/Get-LocalAdminReport.ps1` | 1.1.1 | 1.1.2 |
| `endpoint-systems/audit/local-admins/get-local-admin-report.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/audit/software-inventory/Get-HomeDeviceInventory.ps1` | 1.3.1 | 1.3.2 |
| `endpoint-systems/audit/software-inventory/Get-InstalledSoftwareReport.ps1` | 1.1.1 | 1.1.2 |
| `endpoint-systems/audit/software-inventory/get-home-device-inventory.sh` | 1.2.1 | 1.2.2 |
| `endpoint-systems/audit/software-inventory/get-installed-software-report.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/event-logs/Get-RecentCriticalErrors.ps1` | 2.1.1 | 2.1.2 |
| `endpoint-systems/diagnostics/event-logs/get-recent-critical-errors.sh` | 1.2.1 | 1.2.2 |
| `endpoint-systems/diagnostics/networking/Get-NetworkConnectivityReport.ps1` | 2.1.1 | 2.1.2 |
| `endpoint-systems/diagnostics/networking/get-network-connectivity-report.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/performance/Get-PerformanceSnapshot.ps1` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/performance/get-performance-snapshot.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/storage/Get-DiskSpaceReport.ps1` | 1.2.1 | 1.2.2 |
| `endpoint-systems/diagnostics/storage/get-disk-space-report.sh` | 1.2.1 | 1.2.2 |
| `endpoint-systems/diagnostics/system-info/Get-BrowserSecurityCheck.ps1` | 1.2.1 | 1.2.2 |
| `endpoint-systems/diagnostics/system-info/Get-ClientHealthSnapshot.ps1` | 2.1.1 | 2.1.2 |
| `endpoint-systems/diagnostics/system-info/Get-WindowsUpdateCompliance.ps1` | 1.4.1 | 1.4.2 |
| `endpoint-systems/diagnostics/system-info/get-browser-security-check.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/system-info/get-client-health-snapshot.sh` | 1.1.1 | 1.1.2 |
| `endpoint-systems/diagnostics/system-info/get-update-compliance-linux.sh` | 1.3.1 | 1.3.2 |
| `endpoint-systems/diagnostics/system-info/get-update-compliance-macos.sh` | 1.3.1 | 1.3.2 |
| `endpoint-systems/remediation/elevated/network-resets/Reset-NetworkStack.ps1` | 2.2.1 | 2.2.2 |
| `endpoint-systems/remediation/safe/clear-caches/Clear-WindowsUpdateCache.ps1` | 2.2.1 | 2.2.2 |
| `endpoint-systems/remediation/safe/restart-services/Restart-CommonServices.ps1` | 2.1.1 | 2.1.2 |
| `endpoint-systems/remediation/safe/restart-services/restart-common-services.sh` | 1.1.2 | 1.1.3 |
| `security-operations/audit/Get-KerberosRC4Usage.ps1` | 3.1.1 | 3.1.2 |
| `security-operations/diagnostics/Export-SecurityAuditReport.ps1` | 1.3.1 | 1.3.2 |
| `security-operations/diagnostics/Get-AccountCompromiseTriage.ps1` | 1.2.2 | 1.2.3 |
| `security-operations/diagnostics/Invoke-HomeAuditBundle.ps1` | 1.4.1 | 1.4.2 |
| `security-operations/diagnostics/endpoint-posture/Get-EndpointSecurityStatus.ps1` | 2.3.1 | 2.3.2 |
| `security-operations/diagnostics/endpoint-posture/Get-OpenPortScan.ps1` | 2.3.1 | 2.3.2 |
| `security-operations/diagnostics/endpoint-posture/Get-SuspiciousActivityReport.ps1` | 1.1.1 | 1.1.2 |
| `security-operations/diagnostics/endpoint-posture/get-endpoint-security-status-linux.sh` | 1.1.1 | 1.1.2 |
| `security-operations/diagnostics/endpoint-posture/get-endpoint-security-status-macos.sh` | 1.1.1 | 1.1.2 |
| `security-operations/diagnostics/endpoint-posture/get-open-port-scan.sh` | 1.2.1 | 1.2.2 |
| `security-operations/diagnostics/endpoint-posture/get-suspicious-activity-report-linux.sh` | 1.1.2 | 1.1.3 |
| `security-operations/diagnostics/endpoint-posture/get-suspicious-activity-report-macos.sh` | 1.1.1 | 1.1.2 |
| `security-operations/diagnostics/run-home-audit-bundle.sh` | 1.2.1 | 1.2.2 |
| `security-operations/hardening/server-hardening/Set-InactivityTimeout.ps1` | 2.1.1 | 2.1.2 |

## Tests

- `Sync-MSPEmbeddedHelper.ps1 -Check`: 162 matching, 0 problems.
- Harness on Linux (container, running as root), passive: 147 steps, 47 passed, 9 failed, 91 not
  run. The bash helper unit tests and the embedded-helper check pass. The 9 failures come from
  running as root in a container (per-user proxy checks, the root profile, no `timedatectl`, B4
  not refusing as root): the same suites fail identically on unmodified `main` in this container
  (checked for the B1-B3 logic test and the bash stub suite). Windows, macOS and Linux runs are by
  CI on the pull request.
