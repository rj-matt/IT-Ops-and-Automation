<#
.SYNOPSIS
    Unit tests for MSPToolkit.Common.psm1 (development side only).

.DESCRIPTION
    Imports the module and checks schema 2.0 output, finding IDs, SKIPPED/ERROR handling and
    the local-subnet picker. Network cmdlets are replaced with fakes (global functions take
    precedence over cmdlets), so no traffic is sent and no real adapter is needed - this is how
    the "only a VPN has a gateway" case is tested.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-MSPToolkitCommon.ps1
    pwsh -NoProfile -File tests/Test-MSPToolkitCommon.ps1          (macOS / Linux)

.NOTES
    Risk Level    : Safe -- writes a log under the toolkit log folder and a temporary export folder
    Prerequisites : Windows PowerShell 5.1, or PowerShell 7 on Windows, macOS or Linux | Admin: No
                    (the network cmdlets are faked, so the subnet tests also run off Windows)
    Exit code     : 0 all passed, 1 any failure
    Version       : 1.0.0
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPositionalParameters', '', Justification = 'Assert-True (Name, Condition, Detail) is a one-line test assertion used throughout.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Fake network cmdlets must be global functions to shadow the real cmdlets; they are removed at the end.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fake cmdlets declare the real cmdlets'' parameters so calls bind; most are deliberately ignored.')]
[CmdletBinding()]
param()

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Path $MyInvocation.MyCommand.Path -Parent }
# Load the helpers the way scripts embed them: in this script's own scope. Dynamic scoping of
# $ErrorActionPreference inside Invoke-MSPCheck depends on that, as it does in real scripts.
$modulePath = (Resolve-Path -LiteralPath (Join-Path $here '../endpoint-systems/utilities/MSPToolkit.Common.psm1')).ProviderPath
$moduleText = [System.IO.File]::ReadAllText($modulePath)
# Export-ModuleMember only works inside a real module; scripts never contain it.
. ([scriptblock]::Create(($moduleText -replace '(?m)^Export-ModuleMember.*$', '')))

$script:passed = 0
$script:failed = 0
function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:passed++ }
    else { $script:failed++; Write-Host ('FAIL: {0} {1}' -f $Name, $Detail) -ForegroundColor Red }
}



function Get-Run { return $script:MSPRun }
# Child sessions use the same PowerShell as this test (powershell.exe on 5.1, pwsh on 7).
$psExe = (Get-Process -Id $PID).Path
$onWindows = ($PSVersionTable.PSEdition -ne 'Core') -or $IsWindows

# --- Run setup and result object ---------------------------------------------------------
$null = Initialize-MSPRun -ScriptName 'Test-MSPToolkitCommon' -ScriptVersion '1.0.0' -CheckId 'T2' -RiskLevel 'Read-Only' `
    -Parameters @{ Switch = [switch]$true; List = @('a', 'b') } -AdminSections 'TPM' 6>$null
$run = Get-Run
if ($onWindows) {
    Assert-True 'platform is Windows' ($run.Platform -eq 'Windows') $run.Platform
    Assert-True 'OS version mentions Windows' ($run.OSVersion -like 'Windows*') $run.OSVersion
    Assert-True 'log under %TEMP%\MSP-Toolkit' ($run.LogPath -like (Join-Path $env:TEMP 'MSP-Toolkit\Test-MSPToolkitCommon_*')) $run.LogPath
}
elseif ($IsMacOS) {
    Assert-True 'platform is macOS' ($run.Platform -eq 'macOS') $run.Platform
    Assert-True 'OS version like the bash helper (macOS x.y)' ($run.OSVersion -match '^macOS \d+(\.\d+)*$') $run.OSVersion
}
else {
    Assert-True 'platform is Linux' ($run.Platform -eq 'Linux') $run.Platform
}
if (-not $onWindows) {
    $base = $env:TMPDIR
    if (-not $base) { $base = '/tmp' }
    Assert-True 'log under ${TMPDIR:-/tmp}/msp-toolkit (same as bash)' ($run.LogPath -like (Join-Path $base 'msp-toolkit/Test-MSPToolkitCommon_*')) $run.LogPath
}
Assert-True 'shell names PowerShell' ($run.Shell -like '*PowerShell*') $run.Shell
Assert-True 'host is short name' ($run.Host -notmatch '\.') $run.Host
Assert-True 'switch parameter stored as text' ($run.Parameters['Switch'] -eq 'True') $run.Parameters['Switch']
Assert-True 'array parameter joined' ($run.Parameters['List'] -eq 'a, b') $run.Parameters['List']

Add-MSPFinding -Check 'Remote-access tool: TeamViewer' -Category 'Software' -Status INFO -NoConsole
Add-MSPFinding -Check 'Explicit' -Category 'X' -Status WARN -Id 'T2.Custom.Key' -NoConsole
$ids = @((Get-Run).Findings.ToArray() | ForEach-Object { $_.Id })
Assert-True 'generated ID format' ($ids -contains 'T2.Software.Remote-access-tool-TeamViewer') ($ids -join ', ')
Assert-True 'explicit ID kept' ($ids -contains 'T2.Custom.Key')
Assert-True 'WARN default severity Medium' (((Get-Run).Findings | Where-Object Check -eq 'Explicit').Severity -eq 'Medium')
Assert-True 'ID part: empty becomes General' ((ConvertTo-MSPIdPart -Text '!!') -eq 'General')

# --- Invoke-MSPCheck: ERROR vs SKIPPED ---------------------------------------------------
Invoke-MSPCheck -Name 'Throws' -Category 'C' -ScriptBlock { throw 'boom' } 6>$null
Invoke-MSPCheck -Name 'Skips' -Category 'C' -ScriptBlock { Skip-MSPCheck -Reason 'Not here' -Recommendation 'Do X' } 6>$null
Invoke-MSPCheck -Name 'Cmdlet error' -Category 'C' -ScriptBlock { Get-Item -LiteralPath 'C:\definitely\not\here' } 6>$null
$f = (Get-Run).Findings.ToArray()
$throws = $f | Where-Object Check -eq 'Throws'
$skips = $f | Where-Object Check -eq 'Skips'
$cmdlet = $f | Where-Object Check -eq 'Cmdlet error'
Assert-True 'thrown error -> ERROR' ($throws.Status -eq 'ERROR') $throws.Status
Assert-True 'Skip-MSPCheck -> SKIPPED' ($skips.Status -eq 'SKIPPED' -and $skips.Detail -eq 'Not here' -and $skips.Recommendation -eq 'Do X') ('{0} {1}' -f $skips.Status, $skips.Detail)
Assert-True 'non-terminating cmdlet error -> ERROR' ($cmdlet.Status -eq 'ERROR') $cmdlet.Status

# --- Test-MSPParameterRange: plain message instead of a binding error ----------------------
$before = (Get-Run).Findings.Count
$inRange = Test-MSPParameterRange -Bound @{ Days = 30; Other = 'x' } -Range ([ordered]@{ Days = 1, 30; Hours = 1, 48 }) 6>$null
Assert-True 'range: in range and unbound names pass, no finding' ($inRange -and (Get-Run).Findings.Count -eq $before)
$outRange = Test-MSPParameterRange -Bound @{ Days = 31; Hours = 0 } -Range ([ordered]@{ Days = 1, 30; Hours = 1, 48 }) 6>$null
$pf = @((Get-Run).Findings.ToArray() | Where-Object { $_.Check -eq 'Parameters' })
Assert-True 'range: out of range returns false' (-not $outRange)
function Test-RangeCaller { [CmdletBinding()] param([int]$Days = 14, [int]$Hours = 24) Test-MSPParameterRange -Bound $PSBoundParameters -Range ([ordered]@{ Days = 1, 30; Hours = 1, 48 }) }
$before2 = (Get-Run).Findings.Count
$viaBound = Test-RangeCaller -Days 31 6>$null
$new = @((Get-Run).Findings.ToArray() | Select-Object -Skip $before2)
Assert-True 'range: through $PSBoundParameters only the given parameter is checked' ((-not $viaBound) -and $new.Count -eq 1 -and $new[0].Detail -like '-Days must be between 1 and 30 (you gave 31).*') (($new | ForEach-Object { $_.Detail }) -join ' | ')
Assert-True 'range: one Setup ERROR per bad value, in plain English' ($pf.Count -eq 2 -and $pf[0].Status -eq 'ERROR' -and $pf[0].Category -eq 'Setup' -and $pf[0].Detail -eq '-Days must be between 1 and 30 (you gave 31). Nothing was checked or changed.' -and $pf[1].Detail -like '-Hours must be between 1 and 48 (you gave 0).*') (($pf | ForEach-Object { $_.Detail }) -join ' | ')

# --- Result object and export ------------------------------------------------------------
$result = Get-MSPResultObject
$keys = @($result.Keys)
$expected = @('SchemaVersion', 'CheckId', 'ScriptName', 'Version', 'Platform', 'OSVersion', 'Shell', 'Host', 'User', 'IsAdmin', 'RiskLevel', 'Parameters', 'Timestamp', 'EndTime', 'Summary', 'Findings', 'Data')
Assert-True 'result fields and order' (($keys -join ',') -eq ($expected -join ',')) ($keys -join ',')
Assert-True 'schema 2.0' ($result.SchemaVersion -eq '2.0')
Assert-True 'timestamp ISO with offset' ($result.Timestamp -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$') $result.Timestamp
Add-MSPData -Name 'Rows' -Rows @([pscustomobject]@{ A = 1; B = 'x' })
$out = Join-Path ([System.IO.Path]::GetTempPath()) ('msp-common-test-{0}' -f $PID)
$null = Export-MSPResult -OutputPath $out 6>$null
$json = @(Get-ChildItem -LiteralPath $out -Filter '*.json')
Assert-True 'export wrote JSON' ($json.Count -eq 1)
$csvHeader = (Get-Content -LiteralPath (Get-ChildItem -LiteralPath $out -Filter '*_findings.csv').FullName -TotalCount 1)
Assert-True 'findings CSV header matches bash' ($csvHeader -eq '"CheckId","ScriptName","Platform","Host","Timestamp","Id","Category","Check","Status","Severity","Target","Detail","Recommendation"') $csvHeader
$validator = Join-Path $here 'Test-MSPResultSchema.ps1'
$null = & $psExe -NoProfile -ExecutionPolicy Bypass -File $validator -Path $out
Assert-True 'export passes schema validation' ($LASTEXITCODE -eq 0)
Remove-Item -LiteralPath $out -Recurse -Force

# --- Log folder planted in advance (C:\Windows\Temp for SYSTEM, the shared /tmp) -----------
# A test cannot create a folder another account owns, so MSP_TEST_FOREIGN_OWNER marks one as such.
function Get-ModeText { param([string]$Path) return ([string](& /bin/ls -ld $Path)).Substring(0, 10) }
function Test-PrivateAcl {
    <# Windows: inheritance off and access for only Administrators, SYSTEM and this account. #>
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } | Select-Object -Unique)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    return ($acl.AreAccessRulesProtected -and @($sids | Where-Object { $_ -notin @('S-1-5-32-544', 'S-1-5-18', $me) }).Count -eq 0)
}
$savedTemp = $env:TEMP
$savedTmpdir = $env:TMPDIR
$logTest = Join-Path ([System.IO.Path]::GetTempPath()) ('msp-logtest-{0}' -f $PID)
$logName = 'msp-toolkit'
if ($onWindows) { $logName = 'MSP-Toolkit' }
try {
    foreach ($case in 'own', 'foreign', 'link') {
        $base = Join-Path $logTest $case
        $planted = Join-Path $base $logName
        $elsewhere = Join-Path $base 'elsewhere'
        $null = New-Item -ItemType Directory -Path $base, $elsewhere -Force
        $env:TEMP = $base
        $env:TMPDIR = $base
        $env:MSP_TEST_FOREIGN_OWNER = ''
        if ($case -eq 'foreign') {
            $null = New-Item -ItemType Directory -Path $planted -Force
            if (-not $onWindows) { & chmod 777 $planted }
            $env:MSP_TEST_FOREIGN_OWNER = $planted
        }
        if ($case -eq 'link') {
            try {
                if ($onWindows) { $null = New-Item -ItemType Junction -Path $planted -Target $elsewhere -ErrorAction Stop }
                else { $null = New-Item -ItemType SymbolicLink -Path $planted -Target $elsewhere -ErrorAction Stop }
            }
            catch { Write-Host ('  (link not created here: {0})' -f $_.Exception.Message); continue }
        }
        $null = Initialize-MSPRun -ScriptName 'Test-LogFolder' -ScriptVersion '1.0.0' -CheckId 'T4' -RiskLevel 'Read-Only' 6>$null
        Write-MSPLog -Message 'secret line'
        $lr = Get-Run
        if ($case -eq 'own') {
            Assert-True 'log folder: the standard folder is used when it is this account''s' ($lr.LogFolder -eq $planted -and (Split-Path $lr.LogPath -Parent) -eq $planted) ('{0} | {1}' -f $lr.LogFolder, $lr.LogPath)
            Assert-True 'log folder: Get-MSPLogFolder returns the folder in use' ((Get-MSPLogFolder) -eq $lr.LogFolder) (Get-MSPLogFolder)
        }
        else {
            Assert-True ('planted {0} folder: nothing written into it' -f $case) (@(Get-ChildItem -LiteralPath $elsewhere -Force).Count -eq 0 -and ($case -ne 'foreign' -or @(Get-ChildItem -LiteralPath $planted -Force).Count -eq 0)) ''
            $leaf = ''
            if ($lr.LogFolder) { $leaf = Split-Path $lr.LogFolder -Leaf }
            Assert-True ('planted {0} folder: a new folder with a random name is used instead' -f $case) ($lr.LogPath -and (Split-Path $lr.LogFolder -Parent) -eq $base -and $leaf -ne $logName -and $leaf -like ($logName + '?*') -and (Split-Path $lr.LogPath -Parent) -eq $lr.LogFolder) ('{0} | {1}' -f $lr.LogFolder, $lr.LogPath)
            Assert-True ('planted {0} folder: the log is written there' -f $case) ($lr.LogPath -and ([System.IO.File]::ReadAllText($lr.LogPath) -match 'secret line')) ''
            Assert-True ('planted {0} folder: Get-MSPLogFolder returns the fallback (D2 backups go there too)' -f $case) ((Get-MSPLogFolder) -eq $lr.LogFolder) (Get-MSPLogFolder)
        }
        if ($lr.LogPath) {
            if ($onWindows) { Assert-True ('{0}: log folder private (inheritance off; Administrators, SYSTEM, this account)' -f $case) (Test-PrivateAcl $lr.LogFolder) '' }
            else {
                Assert-True ('{0}: log folder mode 700' -f $case) ((Get-ModeText $lr.LogFolder) -eq 'drwx------') (Get-ModeText $lr.LogFolder)
                Assert-True ('{0}: log file mode 600' -f $case) ((Get-ModeText $lr.LogPath) -eq '-rw-------') (Get-ModeText $lr.LogPath)
            }
        }
    }
    # A file or a link already at the log file's name is never opened.
    $target = Join-Path $logTest 'target.txt'
    [System.IO.File]::WriteAllText($target, '')
    $existing = Join-Path $logTest 'existing.log'
    [System.IO.File]::WriteAllText($existing, 'old')
    $refused = $false
    try { Add-MSPLogFile -Path $existing } catch { $refused = $true }
    Assert-True 'log file: an existing file at the name is refused' ($refused -and [System.IO.File]::ReadAllText($existing) -eq 'old') ''
    $linkPath = Join-Path $logTest 'link.log'
    $linkMade = $true
    try { $null = New-Item -ItemType SymbolicLink -Path $linkPath -Target $target -ErrorAction Stop } catch { $linkMade = $false }
    if ($linkMade) {
        $refused = $false
        try { Add-MSPLogFile -Path $linkPath } catch { $refused = $true }
        Assert-True 'log file: a link at the name is refused' $refused ''
    }
    # A results folder another account created in advance is refused, not taken over.
    $env:MSP_TEST_FOREIGN_OWNER = ''
    $plantedResults = Join-Path $logTest 'results'
    $null = New-Item -ItemType Directory -Path $plantedResults -Force
    if (-not $onWindows) { & chmod 777 $plantedResults }
    $before = $null
    if ($onWindows) { $before = (Get-Acl -LiteralPath $plantedResults).Sddl }
    $env:MSP_TEST_FOREIGN_OWNER = $plantedResults
    $message = ''
    try { Protect-MSPResultFolder -Path $plantedResults } catch { $message = $_.Exception.Message }
    Assert-True 'results folder of another account: refused with the reason' ($message -like '*belongs to another account; it was not used.') $message
    if ($onWindows) { Assert-True 'results folder of another account: permissions not changed' ((Get-Acl -LiteralPath $plantedResults).Sddl -eq $before) '' }
    else { Assert-True 'results folder of another account: permissions not changed' ((Get-ModeText $plantedResults) -eq 'drwxrwxrwx') (Get-ModeText $plantedResults) }
    $env:MSP_TEST_FOREIGN_OWNER = ''
    $ownResults = Join-Path $logTest 'own-results'
    $null = New-Item -ItemType Directory -Path $ownResults -Force
    Protect-MSPResultFolder -Path $ownResults
    if ($onWindows) { Assert-True 'results folder of this account: restricted' (Test-PrivateAcl $ownResults) '' }
    else { Assert-True 'results folder of this account: restricted' ((Get-ModeText $ownResults) -eq 'drwx------') (Get-ModeText $ownResults) }
}
finally {
    $env:TEMP = $savedTemp
    $env:TMPDIR = $savedTmpdir
    Remove-Item -Path Env:\MSP_TEST_FOREIGN_OWNER -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $logTest -Recurse -Force -ErrorAction SilentlyContinue
}

# --- The folder checks never load Microsoft.PowerShell.Security -----------------------------
# Get-Acl / Set-Acl would load it, and its Cert: drive makes Windows check certificate revocation
# over the network in every run. A child session of the same PowerShell compares the module list
# before and after a run with a log folder and a restricted results folder.
$secTest = Join-Path ([System.IO.Path]::GetTempPath()) ('msp-sectest-{0}' -f $PID)
$secChild = @'
$t = [System.IO.File]::ReadAllText('{0}') -replace '(?m)^Export-ModuleMember.*$', ''
. ([scriptblock]::Create($t))
$env:TEMP = '{1}'; $env:TMPDIR = '{1}'
$before = [bool](Get-Module -Name Microsoft.PowerShell.Security)
$null = Initialize-MSPRun -ScriptName 'sec-test' -ScriptVersion '1.0.0' -CheckId 'T5' -RiskLevel 'Read-Only' 6>$null
$folder = Join-Path '{1}' 'results'
$null = New-Item -ItemType Directory -Path $folder -Force
Protect-MSPResultFolder -Path $folder
'RESULT={{0}}|{{1}}|{{2}}' -f $before, [bool](Get-Module -Name Microsoft.PowerShell.Security), [bool]$MSPRun.LogPath
'@
$null = New-Item -ItemType Directory -Path $secTest -Force
try {
    $secOut = & $psExe -NoProfile -NonInteractive -Command ($secChild -f ($modulePath -replace "'", "''"), ($secTest -replace "'", "''")) 2>&1 | Where-Object { "$_" -like 'RESULT=*' }
    $parts = ([string]$secOut -replace '^RESULT=', '') -split '\|'
    Assert-True 'folder checks: a log file was made' ($parts.Count -eq 3 -and $parts[2] -eq 'True') "$secOut"
    Assert-True 'folder checks: Microsoft.PowerShell.Security not loaded by the helpers (no certificate revocation traffic)' ($parts.Count -eq 3 -and ($parts[0] -eq 'True' -or $parts[1] -eq 'False')) "$secOut"
}
finally { Remove-Item -LiteralPath $secTest -Recurse -Force -ErrorAction SilentlyContinue }

# --- Local subnet picker with fake network cmdlets ---------------------------------------
function global:Get-NetIPInterface { param($InterfaceIndex, $AddressFamily, $ErrorAction) [pscustomobject]@{ InterfaceMetric = 10 } }
function global:Get-DnsClientServerAddress { param($InterfaceIndex, $ErrorAction) [pscustomobject]@{ ServerAddresses = @('192.168.1.1') } }
function global:Get-NetIPAddress {
    param($InterfaceIndex, $AddressFamily, $ErrorAction)
    switch ($InterfaceIndex) {
        1 { [pscustomobject]@{ IPAddress = '192.168.1.50'; PrefixLength = 24 } }
        2 { [pscustomobject]@{ IPAddress = '10.8.0.5'; PrefixLength = 24 } }
    }
}
function global:Get-NetAdapter {
    param($InterfaceIndex, $ErrorAction)
    switch ($InterfaceIndex) {
        1 { [pscustomobject]@{ Name = 'Wi-Fi'; InterfaceDescription = 'Intel Wi-Fi 6'; Status = 'Up'; ifIndex = 1; MacAddress = 'AA-BB-CC-DD-EE-01' } }
        2 { [pscustomobject]@{ Name = 'VPN'; InterfaceDescription = 'WireGuard Tunnel'; Status = 'Up'; ifIndex = 2; MacAddress = '' } }
    }
}
# Both adapters have a default route; the VPN's metric is lower (it would win on metric alone).
$global:FakeRoutes = @(
    [pscustomobject]@{ NextHop = '10.8.0.1'; InterfaceIndex = 2; RouteMetric = 0 },
    [pscustomobject]@{ NextHop = '192.168.1.1'; InterfaceIndex = 1; RouteMetric = 25 }
)
function global:Get-NetRoute { param($AddressFamily, $DestinationPrefix, $ErrorAction) $global:FakeRoutes }

$subnet = Get-MSPLocalSubnet
Assert-True 'physical adapter chosen over lower-metric VPN' ($subnet.InterfaceAlias -eq 'Wi-Fi' -and $subnet.Cidr -eq '192.168.1.0/24') ('{0} {1}' -f $subnet.InterfaceAlias, $subnet.Cidr)
Assert-True 'host count /24' ($subnet.HostCount -eq 254)

$global:FakeRoutes = @([pscustomobject]@{ NextHop = '10.8.0.1'; InterfaceIndex = 2; RouteMetric = 0 })
$before = (Get-Run).Findings.ToArray().Count
Invoke-MSPCheck -Name 'Local subnet' -Category 'Scope' -ScriptBlock { $script:vpnSubnet = Get-MSPLocalSubnet } 6>$null
$last = (Get-Run).Findings.ToArray()[-1]
Assert-True 'VPN-only -> SKIPPED, nothing scanned' ($last.Status -eq 'SKIPPED' -and $last.Detail -like '*VPN or virtual adapter*' -and (Get-Run).Findings.ToArray().Count -eq $before + 1) ('{0}: {1}' -f $last.Status, $last.Detail)

$global:FakeRoutes = @()
Invoke-MSPCheck -Name 'No gateway' -Category 'Scope' -ScriptBlock { $null = Get-MSPLocalSubnet } 6>$null
$last = (Get-Run).Findings.ToArray()[-1]
Assert-True 'no gateway -> ERROR with plain reason' ($last.Status -eq 'ERROR' -and $last.Detail -like '*default gateway*') ('{0}: {1}' -f $last.Status, $last.Detail)

foreach ($name in 'Get-NetRoute', 'Get-NetAdapter', 'Get-NetIPAddress', 'Get-NetIPInterface', 'Get-DnsClientServerAddress') { Remove-Item -Path ('function:global:{0}' -f $name) }

# --- Confirmation for state changes (Change section) -------------------------------------
# Each case runs in a child PowerShell of the same version so the session type is controlled exactly.
$childTemplate = @'
$t = [System.IO.File]::ReadAllText('{0}') -replace '(?m)^Export-ModuleMember.*$', ''
. ([scriptblock]::Create($t))
$null = Initialize-MSPRun -ScriptName 'confirm-test' -ScriptVersion '1.0.0' -CheckId 'T3' -RiskLevel 'Safe' 6>$null
$ok = Confirm-MSPChange -Question 'Test?' {1} 6>$null
$f = $MSPRun.Findings.ToArray()[-1]
'RESULT={{0}}|{{1}}|{{2}}' -f $ok, $f.Status, (Test-MSPInteractive)
'@
$nonInteractive = & $psExe -NoProfile -NonInteractive -Command ($childTemplate -f $modulePath, '') 2>&1 | Where-Object { "$_" -like 'RESULT=*' }
Assert-True 'confirm refuses a -NonInteractive session' ($nonInteractive -eq 'RESULT=False|SKIPPED|False') "$nonInteractive"
$piped = 'YES' | & $psExe -NoProfile -Command ($childTemplate -f $modulePath, '') 2>&1 | Where-Object { "$_" -like 'RESULT=*' }
Assert-True 'confirm ignores YES piped into the session' ($piped -eq 'RESULT=False|SKIPPED|False') "$piped"
$forced = & $psExe -NoProfile -NonInteractive -Command ($childTemplate -f $modulePath, '-Force') 2>&1 | Where-Object { "$_" -like 'RESULT=*' }
Assert-True 'confirm with -Force proceeds and is recorded' ($forced -eq 'RESULT=True|INFO|False') "$forced"

# --- Runspace pool cap -------------------------------------------------------------------
$capped = $false
try { $null = Invoke-MSPRunspacePool -InputObject @(1) -ScriptBlock { $args[0] } -ThrottleLimit 33 }
catch { $capped = $true }
Assert-True 'runspace pool refuses more than 32' $capped
$items = Invoke-MSPRunspacePool -InputObject @(1..10) -ScriptBlock { param($n) $n * 2 } -ThrottleLimit 4 -Activity 'test'
Assert-True 'runspace pool returns all results' (@($items).Count -eq 10 -and (($items | Measure-Object -Sum).Sum -eq 110))

Write-Host ''
Write-Host ('{0} passed, {1} failed (PowerShell {2})' -f $script:passed, $script:failed, $PSVersionTable.PSVersion)
if ($script:failed -gt 0) { exit 1 }
exit 0
