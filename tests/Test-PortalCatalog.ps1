<#
.SYNOPSIS
    Tests tools/Export-PortalCatalog.ps1: what the Automation Hub catalog extractor reads from
    scripts, what it leaves out, and that it never runs a script.

.DESCRIPTION
    Development-side check; never run on client machines. PowerShell 7 on any platform. Builds a
    small fake repository in a temporary folder (no git, so the extractor's folder walk is used)
    with fixture scripts, runs the extractor on it, and checks the JSON:

      PowerShell    comment-based help and .NOTES fields; param() types, defaults, Mandatory,
                    parameter sets, ValidateSet, aliases; ranges from Test-MSPParameterRange;
                    "Cannot be combined with" and "RMM mode only" in parameter help; comma
                    splitting detected; SupportsShouldProcess; the generated helper region.
      Broken help   a help line starting with ".old" (PowerShell then drops the whole help
                    block): read anyway, with a warning that names the line.
      Bash          header description, Usage, Options (switch, N with range and default, LIST,
                    DIR), "[--a | --b]" exclusion, "With --x:" requirement, Examples, fields.
      Left out      scripts under _archive/, tests/, tools/, portal/ and utilities/; a script
                    with no run call (warned); a header/code risk mismatch (warned).
      Never run     every fixture writes a marker file if executed; no marker may exist.
      Real repo     the repository itself: every script is read with no parse errors.

.EXAMPLE
    pwsh -NoProfile -File tests/Test-PortalCatalog.ps1

.NOTES
    Risk Level    : Safe -- writes and removes files in a temporary folder only; no network
    Prerequisites : PowerShell 7
    Exit code     : 0 all passed, 1 any failure
    Version       : 1.1.0
#>
#Requires -Version 7.0
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPositionalParameters', '', Justification = 'Assert-True (Name, Condition, Detail) is a one-line test assertion used throughout.')]
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$exe = (Get-Process -Id $PID).Path
$extractor = Join-Path $repo 'tools/Export-PortalCatalog.ps1'
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('msp-portaltest-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $work -Force

$script:passed = 0
$script:failed = 0
function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:passed++ }
    else { $script:failed++; Write-Host ('FAIL: {0} {1}' -f $Name, $Detail) -ForegroundColor Red }
}

function Write-Fixture {
    param([string]$Root, [string]$Rel, [string]$Text)
    $p = Join-Path $Root $Rel
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force
    # The generated-region markers are assembled here so this test file itself never contains
    # them at the start of a line (Sync-MSPEmbeddedHelper.ps1 -Check would take it for a script).
    $t = $Text.Replace('MARKER', (Join-Path $Root 'EXECUTED').Replace('\', '/'))
    $t = $t.Replace('REGION-START', ('#' + 'region MSPToolkit (generated) Sections=Core')).Replace('REGION-END', ('#' + 'endregion MSPToolkit (generated)'))
    [System.IO.File]::WriteAllText($p, $t)
}

function Invoke-Extractor {
    param([string]$Root, [string]$Out)
    $ErrorActionPreference = 'Continue'
    $o = & $exe -NoProfile -NonInteractive -File $extractor -Root $Root -OutputPath $Out 2>&1
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = (@($o) -join "`n") }
}

$ps = @'
<#
.SYNOPSIS
    Fixture report: checks a thing.

.DESCRIPTION
    Longer description.

.PARAMETER Days
    How many days back (1-30, default 14).

.PARAMETER Services
    Which services.

.PARAMETER UserPrincipalName
    One or more users.

.PARAMETER All
    Every user.

.PARAMETER Passive
    Send nothing. Cannot be combined with -ScanLan.

.PARAMETER ScanLan
    Scan the local network.

.PARAMETER ActiveNetwork
    RMM mode only: allow network traffic.

.PARAMETER Rmm
    RMM mode.

.EXAMPLE
    .\Get-Fixture.ps1 -Days 7

.NOTES
    Purpose       : Test the extractor.
    Use Case      : Tests.
    Scope         : Nothing.
    Risk Level    : Read-Only -- changes nothing.
    Prerequisites : PowerShell 7
    Version       : 1.2.3
    Limitations   : None.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Users')]
param(
    [int]$Days = 14,
    [ValidateSet('Spooler', 'BITS', 'All')][string[]]$Services = @('All'),
    [Parameter(Mandatory, ParameterSetName = 'Users')][Alias('Upn')][string[]]$UserPrincipalName,
    [Parameter(Mandatory, ParameterSetName = 'All')][switch]$All,
    [switch]$Passive,
    [switch]$ScanLan,
    [switch]$ActiveNetwork,
    [switch]$Rmm
)
REGION-START
# helper would be here
REGION-END
Set-Content -LiteralPath 'MARKER' -Value 'ran'
$ScriptVersion = '1.2.3'
$UserPrincipalName = @($UserPrincipalName | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if (-not (Test-MSPParameterRange -Bound $PSBoundParameters -Range ([ordered]@{ Days = 1, 30 }))) { exit 1 }
Initialize-MSPRun -ScriptName 'Get-Fixture' -ScriptVersion $ScriptVersion -CheckId 'Z1' -RiskLevel 'Read-Only' -Title 'Fixture'
'@

$psBroken = @'
<#
.SYNOPSIS
    Fixture change script.

.DESCRIPTION
    It renames folders and lists
    .old folders from earlier runs.

.PARAMETER Force
    Do not ask.

.NOTES
    Purpose       : Broken help block.
    Scope         : Nothing.
    Risk Level    : Elevated -- would change things.
    Prerequisites : PowerShell 7
    Version       : 2.0.0
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Force)
Set-Content -LiteralPath 'MARKER' -Value 'ran'
Initialize-MSPRun -ScriptName 'Set-Fixture' -ScriptVersion '2.0.0' -CheckId 'Z2' -RiskLevel 'Safe'
'@

$sh = @'
#!/usr/bin/env bash
# get-fixture.sh - fixture report for a Mac or Linux computer. Changes nothing.
#
# Usage:  bash get-fixture.sh [--passive | --skip-ping] [--days N] [--names LIST]
#                             [--scan-lan [--target IP[,IP...]]] [--output DIR] [--help]
#
# Options:
#   --passive             Send nothing on the network.
#   --skip-ping           No ping sweep.
#   --days N              How many days back, 1-90 (default 14).
#   --names LIST          Comma-separated names.
#   --scan-lan            Also check the local network.
#   --target IP,...       With --scan-lan: only these addresses.
#   --output DIR          Also save results.
#   --active-network  RMM mode only: allow traffic.
#   --rmm         RMM mode.
#   --help                Show this help.
#
# Examples:
#   bash get-fixture.sh --days 7
#
# Purpose       : Test the extractor.
# Scope         : Nothing.
# Risk Level    : Read-Only -- changes nothing.
# Prerequisites : bash 3.2+
# Version       : 1.0.1

set -u
echo ran > 'MARKER'
SCRIPT_VERSION='1.0.1'
msp_init 'get-fixture' "$SCRIPT_VERSION" 'Z1' 'Read-Only' 'Fixture'
'@

$mismatch = @'
<#
.SYNOPSIS
    Mismatched risk.
.NOTES
    Purpose       : Mismatch.
    Scope         : Nothing.
    Risk Level    : Read-Only -- says read-only.
    Prerequisites : PowerShell 7
    Version       : 1.1.0
#>
[CmdletBinding()]
param()
Set-Content -LiteralPath 'MARKER' -Value 'ran'
Initialize-MSPRun -ScriptName 'Get-Mismatch' -ScriptVersion '1.0.0' -CheckId 'Z3' -RiskLevel 'Elevated'
'@

try {
    $root = Join-Path $work 'repo'
    Write-Fixture $root 'endpoint-systems/diagnostics/demo/Get-Fixture.ps1' $ps
    Write-Fixture $root 'endpoint-systems/diagnostics/demo/get-fixture.sh' $sh
    Write-Fixture $root 'endpoint-systems/remediation/safe/demo/Set-Fixture.ps1' $psBroken
    Write-Fixture $root 'security-operations/audit/Get-Mismatch.ps1' $mismatch
    Write-Fixture $root 'security-operations/audit/Get-NotesWord.ps1' ($mismatch.Replace('    Mismatched risk.', "    Mismatched risk, read from the`n    .NOTES fields below.").Replace("'Z3' -RiskLevel 'Elevated'", "'Z4' -RiskLevel 'Read-Only'"))
    Write-Fixture $root 'security-operations/audit/Get-RequiresFirst.ps1' ("#Requires -Version 7.0`n" + $mismatch.Replace("'Z3' -RiskLevel 'Elevated'", "'Z5' -RiskLevel 'Read-Only'"))
    Write-Fixture $root 'security-operations/audit/Get-NoRun.ps1' "param()`nSet-Content -LiteralPath 'MARKER' -Value 'ran'`n"
    foreach ($skip in '_archive/old/Get-Fixture.ps1', 'tests/Test-Fixture.ps1', 'tools/Build-Fixture.ps1', 'portal/scripts/x.ps1', 'portal/node_modules/p/install.sh', 'endpoint-systems/utilities/helper.sh') {
        Write-Fixture $root $skip $ps
    }
    $out = Join-Path $work 'raw.json'
    $r = Invoke-Extractor $root $out
    Assert-True 'extractor: exit 0' ($r.Code -eq 0) $r.Output
    Assert-True 'never run: no marker file' (-not (Test-Path -LiteralPath (Join-Path $root 'EXECUTED')))
    $j = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json -Depth 30
    $paths = @($j.scripts | ForEach-Object { $_.path })
    Assert-True 'discovery: six active scripts' ($paths.Count -eq 6) ($paths -join ', ')
    Assert-True 'discovery: excluded folders left out' (@($paths | Where-Object { $_ -match '^(_archive|tests|tools|portal)/|utilities/' }).Count -eq 0) ($paths -join ', ')
    Assert-True 'discovery: folder walk is warned (no git)' (@($j.warnings | Where-Object { $_.message -match 'git ls-files failed' }).Count -eq 1)
    Assert-True 'discovery: script without a run call warned' (@($j.warnings | Where-Object { $_.file -eq 'security-operations/audit/Get-NoRun.ps1' -and $_.message -match 'no Initialize-MSPRun' }).Count -eq 1)

    $p = $j.scripts | Where-Object { $_.path -like '*Get-Fixture.ps1' }
    $param = { param($n) $p.parameters | Where-Object { $_.name -eq $n } }
    Assert-True 'ps: catalog ID and risk from the run call' ($p.checkId -eq 'Z1' -and $p.riskFromCode -eq 'Read-Only')
    Assert-True 'ps: synopsis' ($p.synopsis -eq 'Fixture report: checks a thing.') $p.synopsis
    Assert-True 'ps: notes fields' ($p.notes.Purpose -eq 'Test the extractor.' -and $p.notes.Version -eq '1.2.3' -and $p.notes.'Risk Level' -like 'Read-Only*')
    Assert-True 'ps: code version' ($p.versionFromCode -eq '1.2.3')
    Assert-True 'ps: SupportsShouldProcess and default set' ($p.supportsShouldProcess -and $p.defaultParameterSet -eq 'Users')
    Assert-True 'ps: example' ($p.examples.Count -eq 1 -and $p.examples[0] -like '*-Days 7*')
    $d = & $param 'Days'
    Assert-True 'ps: int with range from Test-MSPParameterRange' ($d.kind -eq 'int' -and $d.range.min -eq 1 -and $d.range.max -eq 30 -and $d.default.value -eq 14)
    $s = & $param 'Services'
    Assert-True 'ps: ValidateSet and array default' ($s.kind -eq 'array' -and (@($s.validateSet) -join ',') -eq 'Spooler,BITS,All' -and (@($s.default.value) -join ',') -eq 'All')
    Assert-True 'ps: array without a comma split in the body' ($s.splitsCommas -eq $false)
    $u = & $param 'UserPrincipalName'
    Assert-True 'ps: mandatory in a parameter set, alias, comma split' ((@($u.mandatoryIn) -join ',') -eq 'Users' -and -not $u.mandatory -and (@($u.aliases) -join ',') -eq 'Upn' -and $u.splitsCommas)
    Assert-True 'ps: parameter sets' ((@($p.parameterSets) | Sort-Object) -join ',' -eq 'All,Users')
    Assert-True 'ps: "Cannot be combined with" read' ((@((& $param 'Passive').excludes) -join ',') -eq 'ScanLan')
    Assert-True 'ps: "RMM mode only" read' ((@((& $param 'ActiveNetwork').requires) -join ',') -eq 'rmm')
    Assert-True 'ps: generated region found' ($p.generatedRegion.startLine -gt 0 -and $p.generatedRegion.endLine -gt $p.generatedRegion.startLine)

    $b = $j.scripts | Where-Object { $_.path -like '*Set-Fixture.ps1' }
    Assert-True 'broken help: still read' ($b.synopsis -eq 'Fixture change script.' -and $b.notes.Version -eq '2.0.0' -and (($b.parameters | Where-Object { $_.name -eq 'Force' }).help -eq 'Do not ask.'))
    Assert-True 'broken help: warning names the line' (@($j.warnings | Where-Object { $_.file -like '*Set-Fixture.ps1' -and $_.message -match 'Get-Help shows no help' -and $_.message -match '"\.old"' }).Count -eq 1)
    Assert-True 'broken help: an indented valid keyword (.NOTES) is caught too' (@($j.warnings | Where-Object { $_.file -like '*Get-NotesWord.ps1' -and $_.message -match '"\.NOTES"' }).Count -eq 1)
    Assert-True 'broken help: #Requires before the help is named' (@($j.warnings | Where-Object { $_.file -like '*Get-RequiresFirst.ps1' -and $_.message -match '#Requires -Version 7.0' }).Count -eq 1)
    Assert-True 'risk mismatch header/code warned' (@($j.warnings | Where-Object { $_.file -like '*Set-Fixture.ps1' -and $_.message -match 'Risk Level Elevated differs from the run call Safe' }).Count -eq 1)
    Assert-True 'risk mismatch (second fixture) warned' (@($j.warnings | Where-Object { $_.file -like '*Get-Mismatch.ps1' -and $_.message -match 'differs from the run call' }).Count -eq 1)

    $h = $j.scripts | Where-Object { $_.path -like '*get-fixture.sh' }
    $hp = { param($n) $h.parameters | Where-Object { $_.name -eq $n } }
    Assert-True 'sh: ID, version, synopsis' ($h.checkId -eq 'Z1' -and $h.versionFromCode -eq '1.0.1' -and $h.synopsis -like 'fixture report for a Mac or Linux computer*') $h.synopsis
    Assert-True 'sh: --help is not a parameter' (-not (& $hp 'help'))
    $days = & $hp 'days'
    Assert-True 'sh: N with range and default from help text' ($days.kind -eq 'int' -and $days.range.min -eq 1 -and $days.range.max -eq 90 -and $days.default.value -eq '14' -and $days.source -eq 'help-text')
    Assert-True 'sh: LIST is an array, DIR a path, no argument a switch' ((& $hp 'names').kind -eq 'array' -and (& $hp 'output').kind -eq 'path' -and (& $hp 'passive').kind -eq 'switch')
    Assert-True 'sh: [--a | --b] exclusion' ((@((& $hp 'passive').excludes) -join ',') -eq 'skip-ping' -and (@((& $hp 'skip-ping').excludes) -join ',') -eq 'passive')
    Assert-True 'sh: "With --scan-lan:" requirement' ((@((& $hp 'target').requires) -join ',') -eq 'scan-lan')
    Assert-True 'sh: "RMM mode only" requirement' ((@((& $hp 'active-network').requires) -join ',') -eq 'rmm')
    Assert-True 'sh: example and fields' ($h.examples.Count -eq 1 -and $h.notes.'Risk Level' -like 'Read-Only*' -and $h.notes.Version -eq '1.0.1')
    Assert-True 'sh: no Usage/Options mismatch warnings' (@($j.warnings | Where-Object { $_.file -like '*get-fixture.sh' }).Count -eq 0) ((@($j.warnings | Where-Object { $_.file -like '*get-fixture.sh' }) | ForEach-Object { $_.message }) -join '; ')

    # --- The repository itself ---------------------------------------------------------------
    $out2 = Join-Path $work 'repo-raw.json'
    $r = Invoke-Extractor $repo $out2
    Assert-True 'repository: exit 0' ($r.Code -eq 0) $r.Output
    $k = Get-Content -LiteralPath $out2 -Raw | ConvertFrom-Json -Depth 30
    Assert-True 'repository: no parse errors' (@($k.warnings | Where-Object { $_.message -match 'parse error|could not be read' }).Count -eq 0)
    Assert-True 'repository: Get-Help reads every active script (D1 and D3 fixed)' (@($k.warnings | Where-Object { $_.message -match 'Get-Help shows no help' }).Count -eq 0) ((@($k.warnings) | ForEach-Object { $_.message }) -join '; ')
    Assert-True 'repository: every script has a catalog ID' (@($k.scripts | Where-Object { -not $_.checkId }).Count -eq 0)
    Assert-True 'repository: no archived script' (@($k.scripts | Where-Object { $_.path -like '_archive/*' }).Count -eq 0)
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ('{0} passed, {1} failed (PowerShell {2})' -f $script:passed, $script:failed, $PSVersionTable.PSVersion)
if ($script:failed -gt 0) { exit 1 }
exit 0
