<#
.SYNOPSIS
    Decides which CI jobs a change needs (windows, linux, macos, portal) from the paths it
    touches. Development side; runs on PowerShell 7 on any platform. Changes nothing.

.DESCRIPTION
    Used by .github/workflows/ci.yml so that a change runs the validation that covers it and
    nothing else. The rules are conservative: a path that no rule recognizes, a git error, a
    missing base commit, a release tag, a scheduled run or a manual run selects every job.

    Per path (first matching rule; deleted and renamed paths count with both names):
      Full run (all jobs)   .github/ (except CODEOWNERS: nothing), tools/, tests/ci/, tests/Invoke-ToolkitTests.ps1,
                            endpoint-systems/utilities/ (shared helpers), .gitattributes,
                            .gitignore, and anything not listed below
      tests/Test-*.ps1      windows, linux, macos, portal (the harness runs them on all three)
      tests/bash/           linux, macos, portal
      portal/               portal
      README.md, docs/operations/, docs/toolkit-review/final-summary.md, _archive/README.md
                            portal (the portal build reads them; no script changes)
      Other Markdown, docs/, CLAUDE.md, _archive/, .gitkeep
                            nothing (documentation only; never scanned or published)
      Toolkit .ps1/.psm1    windows and linux (5.1 parse and Windows runs; pwsh static and
                            logic checks), plus macos when README.md lists the script for macOS
                            or Linux, or does not list it at all; plus portal
      Toolkit .sh           linux and macos (bash 3.2), plus portal
      Toolkit .txt          windows, linux, macos, portal (data files read by both languages)

    "Toolkit" means the four domain folders: endpoint-systems, core-infrastructure,
    cloud-services, security-operations.

.PARAMETER Path
    Changed paths, relative to the repository root, as a list or comma-separated (pwsh -File
    passes a list as one string). When given, -Base and -Head are not used.

.PARAMETER Base
    Base commit. The changed paths are "git diff --name-only --no-renames Base Head".

.PARAMETER Head
    Head commit (default HEAD).

.PARAMETER EventName
    The GitHub event. tag, schedule and workflow_dispatch always select every job.

.PARAMETER GitHubOutput
    File to append "windows=true" style lines to (the step's $GITHUB_OUTPUT).

.EXAMPLE
    pwsh -NoProfile -File tools/Get-CIScope.ps1 -Base origin/main -Head HEAD

.EXAMPLE
    pwsh -NoProfile -File tools/Get-CIScope.ps1 -Path docs/portal/delivery.md, portal/src/main.tsx

.NOTES
    Risk Level    : Read-Only -- reads git history and README.md; writes only -GitHubOutput
    Output        : JSON with windows, linux, macos, portal, any, ciconfig (true when the change
                    touches .github/workflows/ or this script) and the reason for every path
    Exit code     : 0 always when a scope was decided (a full run on any doubt); 1 bad arguments
    Version       : 1.0.0
#>
#Requires -Version 7.0
[CmdletBinding()]
param(
    [string[]]$Path,
    [string]$Base = '',
    [string]$Head = 'HEAD',
    [ValidateSet('push', 'pull_request', 'tag', 'schedule', 'workflow_dispatch', 'local')]
    [string]$EventName = 'local',
    [string]$GitHubOutput = ''
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$jobs = @('windows', 'linux', 'macos', 'portal')
$domains = @('endpoint-systems', 'core-infrastructure', 'cloud-services', 'security-operations')
$selected = [ordered]@{ windows = $false; linux = $false; macos = $false; portal = $false }
$reasons = New-Object System.Collections.Generic.List[string]
$ciConfig = $false

function Select-Job {
    param([string[]]$Name, [string]$Why)
    foreach ($n in $Name) { $selected[$n] = $true }
    $reasons.Add(('{0} -> {1}' -f $Why, ($Name -join ', ')))
}

function Get-GitLine {
    <# Output lines of a git command, or $null when it fails. #>
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $out = & git -C $root @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    return @($out | Where-Object { $_ })
}

function Test-GitCommit {
    <# True when the commit exists in this clone. #>
    param([string]$Ref)
    $ErrorActionPreference = 'Continue'
    & git -C $root cat-file -e ('{0}^{{commit}}' -f $Ref) 2>$null
    return ($LASTEXITCODE -eq 0)
}

function Get-ReadmeCrossPlatform {
    <# File names of .ps1 scripts that README.md's Script Catalog lists for macOS or Linux, and every .ps1 it lists at all. #>
    $listed = New-Object System.Collections.Generic.HashSet[string]
    $cross = New-Object System.Collections.Generic.HashSet[string]
    $readme = Join-Path $root 'README.md'
    if (-not (Test-Path -LiteralPath $readme)) { return $null }
    $inTable = $false
    foreach ($line in [System.IO.File]::ReadAllLines($readme)) {
        if ($line.StartsWith('| ID | Windows | macOS | Linux |')) { $inTable = $true; continue }
        if ($inTable -and -not $line.StartsWith('|')) { break }
        if (-not $inTable -or $line -match '^\|\s*-') { continue }
        $cells = $line.Trim('|').Split('|') | ForEach-Object { $_.Trim() }
        if ($cells.Count -lt 4) { continue }
        $win = [regex]::Matches($cells[1], '`([^`]+\.ps1)`') | ForEach-Object { $_.Groups[1].Value }
        foreach ($n in $win) { [void]$listed.Add($n) }
        foreach ($cell in $cells[2], $cells[3]) {
            foreach ($m in [regex]::Matches($cell, '`([^`]+\.ps1)`')) { [void]$listed.Add($m.Groups[1].Value); [void]$cross.Add($m.Groups[1].Value) }
            if ($cell -match '^same\s*`\.ps1') { foreach ($n in $win) { [void]$cross.Add($n) } }
        }
    }
    return [pscustomobject]@{ Listed = $listed; Cross = $cross }
}

# --- Events that always run everything ------------------------------------------------------
$full = $false
if ($EventName -in @('tag', 'schedule', 'workflow_dispatch')) { $full = $true; Select-Job $jobs ('event {0}' -f $EventName) }

# --- Changed paths ----------------------------------------------------------------------------
if (-not $full -and -not $Path) {
    if (-not $Base -or $Base -match '^0+$') { $full = $true; Select-Job $jobs 'no base commit (new branch or first push)' }
    elseif (-not (Test-GitCommit $Base) -or -not (Test-GitCommit $Head)) { $full = $true; Select-Job $jobs ('{0} or {1} not in this clone (force push or shallow clone)' -f $Base, $Head) }
    else {
        $Path = Get-GitLine @('diff', '--name-only', '--no-renames', $Base, $Head)
        if ($null -eq $Path) { $full = $true; Select-Job $jobs 'git diff failed' }
    }
}

if (-not $full) {
    $readme = Get-ReadmeCrossPlatform
    # pwsh -File passes a list as one string: split on commas (no repository path contains one)
    foreach ($p in @($Path | ForEach-Object { $_ -split ',' } | ForEach-Object { ($_ -replace '\\', '/').Trim() } | Where-Object { $_ } | Sort-Object -Unique)) {
        $top = $p.Split('/')[0]
        $name = [System.IO.Path]::GetFileName($p)
        $ext = [System.IO.Path]::GetExtension($p).ToLowerInvariant()
        if ($p -match '^tools/Get-CIScope\.ps1$|^\.github/workflows/') { $ciConfig = $true }
        if ($p -eq '.github/CODEOWNERS') { $reasons.Add(('{0}: review routing only -> none' -f $p)) }
        elseif ($p -match '^(\.github|tools|tests/ci)/' -or $p -in @('tests/Invoke-ToolkitTests.ps1', '.gitattributes', '.gitignore') -or $p -match '^endpoint-systems/utilities/') {
            Select-Job $jobs ('{0}: CI, tooling or shared helper' -f $p)
        }
        elseif ($p -match '^tests/Test-[^/]+\.ps1$') { Select-Job @('windows', 'linux', 'macos', 'portal') ('{0}: harness test' -f $p) }
        elseif ($p -match '^tests/bash/') { Select-Job @('linux', 'macos', 'portal') ('{0}: bash test' -f $p) }
        elseif ($top -eq 'portal') { Select-Job @('portal') ('{0}: portal' -f $p) }
        elseif ($p -in @('README.md', 'docs/toolkit-review/final-summary.md', '_archive/README.md') -or $p -match '^docs/operations/') {
            Select-Job @('portal') ('{0}: read by the portal build' -f $p)
        }
        elseif ($ext -eq '.md' -or $top -in @('docs', '_archive') -or $p -eq 'CLAUDE.md' -or $name -eq '.gitkeep') {
            $reasons.Add(('{0}: documentation only -> none' -f $p))
        }
        elseif ($top -in $domains -and $ext -in @('.ps1', '.psm1')) {
            $platforms = @('windows', 'linux', 'portal')
            if ($null -eq $readme -or -not $readme.Listed.Contains($name) -or $readme.Cross.Contains($name)) { $platforms += 'macos' }
            Select-Job $platforms ('{0}: PowerShell script' -f $p)
        }
        elseif ($top -in $domains -and $ext -eq '.sh') { Select-Job @('linux', 'macos', 'portal') ('{0}: bash script' -f $p) }
        elseif ($top -in $domains -and $ext -eq '.txt') { Select-Job $jobs ('{0}: data file' -f $p) }
        else { Select-Job $jobs ('{0}: no rule (full run)' -f $p) }
    }
    if (-not $Path) { $reasons.Add('no changed paths -> none') }
}

$result = [pscustomobject]@{
    windows = $selected.windows; linux = $selected.linux; macos = $selected.macos; portal = $selected.portal
    any     = [bool]($selected.Values -contains $true)
    # the change touches the CI workflow or this script: never skip a run as "already validated"
    ciconfig = $ciConfig
    reasons = @($reasons)
}

if ($GitHubOutput) {
    $lines = foreach ($k in @($jobs + 'any' + 'ciconfig')) { '{0}={1}' -f $k, $result.$k.ToString().ToLowerInvariant() }
    Add-Content -LiteralPath $GitHubOutput -Value $lines -Encoding utf8
}
$result | ConvertTo-Json -Depth 3
exit 0
