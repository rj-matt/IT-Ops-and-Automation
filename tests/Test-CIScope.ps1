<#
.SYNOPSIS
    Tests tools/Get-CIScope.ps1: which CI jobs each kind of change selects, and that doubt always
    selects every job.

.DESCRIPTION
    Development-side check; never run on client machines. PowerShell 7 on any platform. Reads the
    repository (README.md and git); writes nothing.

      Path rules        documentation only selects nothing; the portal and the files its build
                        reads select the portal job; Windows-only scripts select windows and
                        linux; scripts README lists for macOS or Linux, and scripts it does not
                        list, also select macos; bash scripts select linux and macos; shared
                        helpers, the harness, tools/ and the workflow select everything.
      Doubt             an unknown path, a missing or unknown base commit and the tag, schedule
                        and manual events select every job.
      No bypass         every tracked toolkit script selects at least the jobs of the platforms
                        README lists it for; ciconfig is set when the workflow or the
                        classifier changes.

.EXAMPLE
    pwsh -NoProfile -File tests/Test-CIScope.ps1

.NOTES
    Risk Level    : Read-Only -- reads the repository; no network
    Prerequisites : PowerShell 7, git
    Exit code     : 0 all passed, 1 any failure
    Version       : 1.0.0
#>
#Requires -Version 7.0
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPositionalParameters', '', Justification = 'Assert-Scope (Name, Paths, Expected) is a one-line test assertion used throughout.')]
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$scope = Join-Path $repo 'tools/Get-CIScope.ps1'
$script:passed = 0
$script:failed = 0

function Get-Scope {
    param([string[]]$Paths, [hashtable]$Extra = @{})
    $json = & $scope -Path $Paths @Extra
    return ($json | ConvertFrom-Json)
}

function Get-Selected {
    param($Result)
    return (@('windows', 'linux', 'macos', 'portal') | Where-Object { $Result.$_ }) -join ','
}

function Assert-Scope {
    param([string]$Name, [string[]]$Paths, [string]$Expected, [hashtable]$Extra = @{})
    $r = if ($Paths) { Get-Scope -Paths $Paths -Extra $Extra } else { (& $scope @Extra) | ConvertFrom-Json }
    $got = Get-Selected $r
    if ($got -eq $Expected) { $script:passed++; Write-Host ('PASS  {0}' -f $Name) }
    else { $script:failed++; Write-Host ('FAIL  {0}: expected [{1}], got [{2}] ({3})' -f $Name, $Expected, $got, ($r.reasons -join '; ')) }
}

function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:passed++; Write-Host ('PASS  {0}' -f $Name) }
    else { $script:failed++; Write-Host ('FAIL  {0} {1}' -f $Name, $Detail) }
}

$all = 'windows,linux,macos,portal'

# --- Path rules ------------------------------------------------------------------------------
Assert-Scope 'documentation only selects nothing' @('docs/portal/delivery.md', 'CLAUDE.md', 'endpoint-systems/audit/.gitkeep', '_archive/old.ps1') ''
Assert-Scope 'portal source selects the portal job' @('portal/src/app/App.tsx') 'portal'
Assert-Scope 'files the portal build reads select the portal job' @('README.md', 'docs/operations/approvals.yml', 'docs/toolkit-review/final-summary.md', '_archive/README.md') 'portal'
Assert-Scope 'a Windows-only script selects windows and linux' @('endpoint-systems/diagnostics/storage/Get-DiskSpaceReport.ps1') 'windows,linux,portal'
Assert-Scope 'a .ps1 README lists for macOS and Linux also selects macos' @('security-operations/diagnostics/Export-SecurityAuditReport.ps1') $all
Assert-Scope 'a .ps1 README does not list selects macos too' @('endpoint-systems/diagnostics/storage/Get-NotInReadme.ps1') $all
Assert-Scope 'a bash script selects linux and macos' @('endpoint-systems/diagnostics/storage/get-disk-space-report.sh') 'linux,macos,portal'
Assert-Scope 'a data file selects every job' @('endpoint-systems/audit/software-inventory/software-watchlist.txt') $all
Assert-Scope 'a harness test runs on all three platforms' @('tests/Test-RmmMode.ps1') $all
Assert-Scope 'bash tests select linux and macos' @('tests/bash/test-msp-helper.sh') 'linux,macos,portal'
Assert-Scope 'a shared helper selects everything' @('endpoint-systems/utilities/MSPToolkit.Common.psm1') $all
Assert-Scope 'the harness selects everything' @('tests/Invoke-ToolkitTests.ps1') $all
Assert-Scope 'the network guard selects everything' @('tests/ci/network-guard.sh') $all
Assert-Scope 'tools/ selects everything' @('tools/Build-Release.ps1') $all
Assert-Scope 'the workflow selects everything' @('.github/workflows/ci.yml') $all
Assert-Scope 'CODEOWNERS alone selects nothing' @('.github/CODEOWNERS') ''
Assert-Scope 'an unknown path selects everything' @('somewhere/new-file.yml') $all
Assert-Scope 'Windows path separators are normalized' @('portal\src\main.tsx') 'portal'
Assert-Scope 'a comma-separated list (pwsh -File) is split' @('portal/src/main.tsx,tests/bash/test-msp-helper.sh') 'linux,macos,portal'
Assert-Scope 'documentation plus a script selects the script''s jobs' @('docs/x.md', 'endpoint-systems/diagnostics/storage/get-disk-space-report.sh') 'linux,macos,portal'

# --- Doubt selects everything ------------------------------------------------------------------
foreach ($e in 'tag', 'schedule', 'workflow_dispatch') {
    Assert-Scope ('event {0} selects everything' -f $e) @('docs/x.md') $all @{ EventName = $e }
}
Assert-Scope 'no base commit selects everything' $null $all @{ Base = '' }
Assert-Scope 'an all-zero base (new branch) selects everything' $null $all @{ Base = '0000000000000000000000000000000000000000' }
Assert-Scope 'an unknown base commit selects everything' $null $all @{ Base = '1234567890abcdef1234567890abcdef12345678' }

# --- ciconfig -----------------------------------------------------------------------------------
Assert-True 'ciconfig is set for the workflow' ((Get-Scope @('.github/workflows/ci.yml')).ciconfig -eq $true)
Assert-True 'ciconfig is set for the classifier' ((Get-Scope @('tools/Get-CIScope.ps1')).ciconfig -eq $true)
Assert-True 'ciconfig is not set for a script' ((Get-Scope @('endpoint-systems/diagnostics/storage/get-disk-space-report.sh')).ciconfig -eq $false)

# --- No bypass: every tracked toolkit script selects its README platforms ------------------------
$readme = [System.IO.File]::ReadAllLines((Join-Path $repo 'README.md'))
$start = [array]::FindIndex($readme, [Predicate[string]] { param($l) $l.StartsWith('| ID | Windows | macOS | Linux |') })
$rows = @()
for ($i = $start + 2; $i -lt $readme.Count -and $readme[$i].StartsWith('|'); $i++) { $rows += , ($readme[$i].Trim('|').Split('|') | ForEach-Object { $_.Trim() }) }
$tracked = @(& git -C $repo ls-files -- 'endpoint-systems' 'core-infrastructure' 'cloud-services' 'security-operations' | Where-Object { $_ -match '\.(ps1|sh)$' -and $_ -notmatch '^endpoint-systems/utilities/' })
$missed = New-Object System.Collections.Generic.List[string]
foreach ($f in $tracked) {
    $name = [System.IO.Path]::GetFileName($f)
    $need = New-Object System.Collections.Generic.HashSet[string]
    foreach ($r in $rows) {
        if ($r[1] -match [regex]::Escape($name)) { [void]$need.Add('windows'); if ($r[2] -match '^same\s*`\.ps1') { [void]$need.Add('macos') }; if ($r[3] -match '^same\s*`\.ps1') { [void]$need.Add('linux') } }
        if ($r[2] -match [regex]::Escape($name) -or ($r[2] -eq 'same' -and $r[3] -match [regex]::Escape($name))) { [void]$need.Add('macos') }
        if ($r[3] -match [regex]::Escape($name) -or ($r[3] -eq 'same' -and $r[2] -match [regex]::Escape($name))) { [void]$need.Add('linux') }
    }
    if ($need.Count -eq 0) { $need.UnionWith([string[]]@('windows', 'linux', 'macos')) }
    $got = Get-Scope @($f)
    foreach ($n in $need) { if (-not $got.$n) { $missed.Add(('{0} needs {1}' -f $f, $n)) } }
    if (-not $got.portal) { $missed.Add(('{0} needs portal' -f $f)) }
}
Assert-True ('every tracked toolkit script ({0}) selects its README platforms and the portal' -f $tracked.Count) ($missed.Count -eq 0) ($missed -join '; ')

Write-Host ''
Write-Host ('{0} passed, {1} failed' -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 }
exit 0
