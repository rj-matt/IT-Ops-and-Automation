<#
.SYNOPSIS
    Runs E5 (Get-ADHealthReport.ps1) against mocked Windows and Active Directory commands, so its
    logic is tested without a domain controller.

.DESCRIPTION
    Development-side check; never run on client machines. Every command E5 calls is replaced by a
    stand-in function defined in a wrapper script (functions are found before cmdlets and
    programs): Get-CimInstance, Get-Service, the registry, dcdiag, repadmin, Resolve-DnsName and
    the ActiveDirectory cmdlets. Runs on whichever PowerShell runs it (Windows PowerShell 5.1 or
    PowerShell 7) on any platform, and checks the JSON results.

      Healthy DC        PDC emulator of a two-DC domain: every check PASS or INFO, exit 0.
      Unhealthy DC      DFS Replication stopped, AD Web Services manual; dcdiag Replications and
                        SystemLog failed; one replication link failing for three days; SYSVOL on
                        FRS; NETLOGON not shared; RID master on a removed server; NTP on a
                        non-PDC; this server as its own preferred DNS; its record not resolving;
                        Recycle Bin off; 2008 R2 levels. Each with its status and severity.
      Not a DC          Member server: SKIPPED, exit 0, dcdiag and repadmin never run.
      dcdiag            Non-English output: SKIPPED, not ERROR. -SkipDcDiag: SKIPPED, not run.
      Read-only         No mocked command that changes anything is ever called.

.EXAMPLE
    pwsh -NoProfile -File tests/Test-ADHealthReportLogic.ps1

.NOTES
    Risk Level    : Safe -- writes and removes files in a temporary folder only; no network
    Prerequisites : Windows PowerShell 5.1 or PowerShell 7 | Admin: No
    Exit code     : 0 all passed, 1 any failure
    Version       : 1.0.0
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPositionalParameters', '', Justification = 'Assert-Equal / Assert-True / Assert-Finding are one-line test assertions used throughout.')]
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Path $MyInvocation.MyCommand.Path -Parent }
$repo = (Resolve-Path -LiteralPath (Join-Path $here '..')).ProviderPath
$exe = (Get-Process -Id $PID).Path
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('msp-e5-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $work -Force
$e5 = 'core-infrastructure/servers/windows/diagnostics/Get-ADHealthReport.ps1'

$script:passed = 0
$script:failed = 0
function Assert-Equal {
    param([string]$Name, $Expected, $Actual)
    if ("$Expected" -ceq "$Actual") { $script:passed++ }
    else { $script:failed++; Write-Host ("FAIL: {0}`n  expected: [{1}]`n  actual:   [{2}]" -f $Name, $Expected, $Actual) -ForegroundColor Red }
}
function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:passed++ }
    else { $script:failed++; Write-Host ('FAIL: {0} {1}' -f $Name, $Detail) -ForegroundColor Red }
}

function Invoke-Mocked {
    <# Runs E5 with MOCKS defined first; returns exit code, console, JSON result and the call log. #>
    param([string]$Name, [string]$Mocks, [string[]]$ScriptArgs = @())
    $dir = Join-Path $work $Name
    $out = Join-Path $dir 'out'
    $null = New-Item -ItemType Directory -Path $out -Force
    $calls = Join-Path $dir 'calls.txt'
    $argText = ($ScriptArgs | ForEach-Object { if ($_ -like '-*') { $_ } else { "'{0}'" -f ($_ -replace "'", "''") } }) -join ' '
    $wrapper = Join-Path $dir 'run.ps1'
    $text = "`$env:MSP_TEST_CALLS = '{0}'`n`$env:MSP_TEST_SERVICE_ACCOUNT = '1'`n{1}`n& '{2}' -OutputPath '{3}' {4}`nexit `$LASTEXITCODE`n" -f `
    ($calls -replace "'", "''"), $Mocks, ((Join-Path $repo $e5) -replace "'", "''"), ($out -replace "'", "''"), $argText
    [System.IO.File]::WriteAllText($wrapper, $text, (New-Object System.Text.UTF8Encoding($true)))
    $console = & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $wrapper 2>&1 | Out-String
    $code = $LASTEXITCODE
    $json = @(Get-ChildItem -LiteralPath $out -Filter '*.json' -File)
    $result = $null
    if ($json.Count -gt 0) { $result = Get-Content -LiteralPath $json[0].FullName -Raw | ConvertFrom-Json }
    $log = @()
    if (Test-Path -LiteralPath $calls) { $log = @(Get-Content -LiteralPath $calls) }
    return [pscustomobject]@{ Code = $code; Console = $console; Result = $result; Calls = $log }
}
function Assert-Finding {
    <# The finding exists with STATUS (and SEVERITY) and its detail matches PATTERN. #>
    param($Run, [string]$Label, [string]$Check, [string]$Status, [string]$Pattern = '', [string]$Severity = '')
    $f = $null
    if ($Run.Result) { $f = @($Run.Result.Findings | Where-Object { $_.Check -eq $Check }) | Select-Object -First 1 }
    $ok = $f -and $f.Status -eq $Status -and (-not $Pattern -or [string]$f.Detail -match $Pattern) -and (-not $Severity -or $f.Severity -eq $Severity)
    $got = 'missing'
    if ($f) { $got = '[{0}/{1}] {2}' -f $f.Status, $f.Severity, $f.Detail }
    Assert-True $Label $ok $got
}
function Assert-Clean {
    <# Exit code, JSON written, no ERROR finding, nothing that changes AD or services called. #>
    param($Run, [string]$Label, [int]$ExitCode)
    Assert-Equal ('{0}: exit {1}' -f $Label, $ExitCode) $ExitCode $Run.Code
    Assert-True ('{0}: JSON written' -f $Label) ($null -ne $Run.Result) $Run.Console
    $errors = @($Run.Result.Findings | Where-Object { $_.Status -eq 'ERROR' })
    Assert-True ('{0}: no ERROR findings' -f $Label) ($errors.Count -eq 0) (($errors | ForEach-Object { '{0}: {1}' -f $_.Check, $_.Detail }) -join '; ')
    $changes = @($Run.Calls | Where-Object { $_ -match '^(CHANGE|Set-|Start-Service|Stop-Service|Move-AD|Enable-AD)' })
    Assert-True ('{0}: nothing changed' -f $Label) ($changes.Count -eq 0) ($changes -join ', ')
}

# --- Static check: no syntax newer than Windows PowerShell 5.1 ------------------------------
if (Get-Command -Name Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue) {
    $compat = @{ Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1', '7.0') } } }
    foreach ($s in $e5, 'tests/Test-ADHealthReportLogic.ps1') {
        $issues = @(Invoke-ScriptAnalyzer -Path (Join-Path $repo $s) -Settings $compat -IncludeRule PSUseCompatibleSyntax)
        Assert-True ('{0}: Windows PowerShell 5.1 syntax' -f $s) ($issues.Count -eq 0) (($issues | ForEach-Object { 'line {0}: {1}' -f $_.Line, $_.Message }) -join '; ')
    }
}

# --- Stand-ins --------------------------------------------------------------------------------
# $global:Dc describes the scene; every stand-in reads it and logs its call to MSP_TEST_CALLS.
$mocks = @'
function Write-Call { param([string]$Text) Add-Content -LiteralPath $env:MSP_TEST_CALLS -Value $Text }
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName, [string]$Filter)
    switch ($ClassName) {
        'Win32_ComputerSystem' { return [pscustomobject]@{ Name = $global:Dc.Name; DomainRole = $global:Dc.Role; Domain = 'contoso.local'; PartOfDomain = $true } }
        'Win32_Share' { return @($global:Dc.Shares | ForEach-Object { [pscustomobject]@{ Name = $_ } }) }
        'Win32_NetworkAdapterConfiguration' { return @([pscustomobject]@{ IPEnabled = $true; IPAddress = @('10.0.0.10'); DNSServerSearchOrder = $global:Dc.Dns }) }
    }
    CimCmdlets\Get-CimInstance @PSBoundParameters
}
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    $s = $global:Dc.Services[$Name]
    if (-not $s) { return $null }
    return [pscustomobject]@{ Name = $Name; Status = $s[0]; StartType = $s[1] }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath, [string]$Path)
    $key = $LiteralPath
    if (-not $key) { $key = $Path }
    if ($global:Dc.Registry.ContainsKey($key)) { return $global:Dc.Registry[$key] }
    if ($key -like 'HKLM:*') { if ($PSBoundParameters['ErrorAction'] -eq 'Stop') { throw ('Cannot find path {0}' -f $key) }; return $null }
    Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters
}
function Test-Path {
    [CmdletBinding()] param([string]$LiteralPath, [string]$Path, [string]$PathType)
    if ($LiteralPath -eq 'D:\NTDS\ntds.dit') { return $true }
    Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}
function Get-Item {
    [CmdletBinding()] param([string]$LiteralPath, [switch]$Force)
    if ($LiteralPath -eq 'D:\NTDS\ntds.dit') { return [pscustomobject]@{ Length = 2147483648 } }
    Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
}
function dcdiag { Write-Call ('dcdiag {0}' -f ($args -join ' ')); $global:LASTEXITCODE = 0; return $global:Dc.DcDiag }
function repadmin { Write-Call ('repadmin {0}' -f ($args -join ' ')); $global:LASTEXITCODE = 0; return $global:Dc.Repadmin }
function Resolve-DnsName {
    [CmdletBinding()] param([string]$Name, [string]$Type, [switch]$DnsOnly)
    if (-not $global:Dc.Resolves) { throw ('{0} : DNS name does not exist' -f $Name) }
    return [pscustomobject]@{ Name = $Name; IPAddress = '10.0.0.10' }
}
function Get-ADDomain { [CmdletBinding()] param([string]$Server) return $global:Dc.Domain }
function Get-ADForest { [CmdletBinding()] param([string]$Server) return $global:Dc.Forest }
function Get-ADDomainController { [CmdletBinding()] param([string]$Filter, [string]$Server) return @($global:Dc.Dcs | ForEach-Object { [pscustomobject]@{ HostName = $_ } }) }
function Get-ADOptionalFeature { [CmdletBinding()] param([string]$Filter, [string]$Server) return [pscustomobject]@{ Name = 'Recycle Bin Feature'; EnabledScopes = $global:Dc.RecycleBin } }
function Set-Service { Write-Call 'CHANGE Set-Service' }
function Start-Service { Write-Call 'CHANGE Start-Service' }
function Move-ADDirectoryServerOperationMasterRole { Write-Call 'CHANGE Move-AD' }
function Enable-ADOptionalFeature { Write-Call 'CHANGE Enable-AD' }
$ntds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$dfsr = 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating SysVols'
$w32 = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
'@

$dcdiagGood = @'
$global:DcDiagGood = @(
    'Directory Server Diagnosis', '',
    '   Starting test: Connectivity', '      ......................... DC1 passed test Connectivity',
    '   Starting test: Advertising', '      ......................... DC1 passed test Advertising',
    '   Starting test: Replications', '      ......................... DC1 passed test Replications',
    '   Starting test: SystemLog', '      ......................... DC1 passed test SystemLog',
    '      ......................... contoso.local passed test FsmoCheck')
$recent = (Get-Date).AddMinutes(-20).ToString('yyyy-MM-dd HH:mm:ss')
$global:RepGood = @(
    'showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,Last Failure Status',
    ('showrepl_INFO,Default-First-Site-Name,DC1,"DC=contoso,DC=local",Default-First-Site-Name,DC2,RPC,0,0,{0},0' -f $recent),
    ('showrepl_INFO,Default-First-Site-Name,DC1,"CN=Configuration,DC=contoso,DC=local",Default-First-Site-Name,DC2,RPC,0,0,{0},0' -f $recent))
'@

$healthy = $dcdiagGood + "`n" + @'
$global:Dc = @{
    Name = 'DC1'; Role = 5; Shares = @('ADMIN$', 'C$', 'NETLOGON', 'SYSVOL'); Dns = @('10.0.0.11', '127.0.0.1'); Resolves = $true
    Services = @{ NTDS = @('Running', 'Automatic'); Netlogon = @('Running', 'Automatic'); Kdc = @('Running', 'Automatic'); ADWS = @('Running', 'Automatic'); DFSR = @('Running', 'Automatic'); W32Time = @('Running', 'Automatic'); DNS = @('Running', 'Automatic') }
    Registry = @{ $ntds = [pscustomobject]@{ 'DSA Database File' = 'D:\NTDS\ntds.dit' }; $dfsr = [pscustomobject]@{ LocalState = 3 }; $w32 = [pscustomobject]@{ Type = 'NTP' } }
    DcDiag = $global:DcDiagGood; Repadmin = $global:RepGood
    Domain = [pscustomobject]@{ PDCEmulator = 'DC1.contoso.local'; RIDMaster = 'DC1.contoso.local'; InfrastructureMaster = 'DC1.contoso.local'; DomainMode = 'Windows2016Domain' }
    Forest = [pscustomobject]@{ Name = 'contoso.local'; SchemaMaster = 'DC1.contoso.local'; DomainNamingMaster = 'DC1.contoso.local'; ForestMode = 'Windows2016Forest' }
    Dcs = @('DC1.contoso.local', 'DC2.contoso.local'); RecycleBin = @('CN=Partitions,CN=Configuration,DC=contoso,DC=local')
}
'@

$unhealthy = @'
$old = (Get-Date).AddDays(-3).ToString('yyyy-MM-dd HH:mm:ss')
$recent = (Get-Date).AddMinutes(-20).ToString('yyyy-MM-dd HH:mm:ss')
$global:Dc = @{
    Name = 'DC2'; Role = 4; Shares = @('ADMIN$', 'C$', 'SYSVOL'); Dns = @('127.0.0.1', '10.0.0.10'); Resolves = $false
    Services = @{ NTDS = @('Running', 'Automatic'); Netlogon = @('Running', 'Automatic'); Kdc = @('Running', 'Automatic'); ADWS = @('Running', 'Manual'); DFSR = @('Stopped', 'Automatic'); W32Time = @('Running', 'Automatic'); NtFrs = @('Running', 'Automatic') }
    Registry = @{ $ntds = [pscustomobject]@{ 'DSA Database File' = 'D:\NTDS\ntds.dit' }; $w32 = [pscustomobject]@{ Type = 'NTP' } }
    DcDiag = @('      ......................... DC2 passed test Connectivity', '      ......................... DC2 failed test Replications', '      ......................... DC2 failed test SystemLog', '      ......................... DC2 passed test Advertising')
    Repadmin = @(
        'showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,Last Failure Status',
        ('showrepl_INFO,Branch,DC2,"DC=contoso,DC=local",HQ,DC1,RPC,14,{0},{1},1722' -f $recent, $old),
        ('showrepl_INFO,Branch,DC2,"CN=Schema,CN=Configuration,DC=contoso,DC=local",HQ,DC1,RPC,0,0,{0},0' -f $recent))
    Domain = [pscustomobject]@{ PDCEmulator = 'DC1.contoso.local'; RIDMaster = 'OLDDC.contoso.local'; InfrastructureMaster = 'DC1.contoso.local'; DomainMode = 'Windows2008R2Domain' }
    Forest = [pscustomobject]@{ Name = 'contoso.local'; SchemaMaster = 'DC1.contoso.local'; DomainNamingMaster = 'DC1.contoso.local'; ForestMode = 'Windows2008R2Forest' }
    Dcs = @('DC1.contoso.local', 'DC2.contoso.local'); RecycleBin = @()
}
'@

# --- Healthy domain controller ---------------------------------------------------------------
$r = Invoke-Mocked 'healthy' ($mocks + "`n" + $healthy)
Assert-Clean $r 'healthy' 0
Assert-Finding $r 'healthy: PDC recognized' 'Domain controller' 'INFO' 'Primary domain controller \(PDC emulator\) of contoso\.local'
Assert-Finding $r 'healthy: services' 'Domain controller services' 'PASS' 'All 7 running'
Assert-Finding $r 'healthy: dcdiag' 'dcdiag' 'PASS' 'All 5 tests passed'
Assert-Finding $r 'healthy: replication' 'Inbound replication' 'PASS' '2 link\(s\) from 1 partner'
Assert-Finding $r 'healthy: DFSR' 'SYSVOL replication' 'PASS' 'DFS Replication'
Assert-Finding $r 'healthy: shares' 'SYSVOL and NETLOGON shares' 'PASS'
Assert-Finding $r 'healthy: FSMO' 'FSMO roles' 'INFO' 'PDC emulator: DC1\.contoso\.local'
Assert-Finding $r 'healthy: PDC uses NTP' 'PDC emulator time source' 'PASS' 'outside source \(NTP\)'
Assert-Finding $r 'healthy: DNS' 'DNS client settings' 'PASS' '10\.0\.0\.11, 127\.0\.0\.1'
Assert-Finding $r 'healthy: database size' 'AD database' 'INFO' 'D:\\NTDS\\ntds\.dit, 2048 MB'
Assert-Finding $r 'healthy: recycle bin' 'AD Recycle Bin' 'PASS'
Assert-Finding $r 'healthy: levels' 'Functional levels' 'INFO' 'Domain Windows Server 2016, forest Windows Server 2016'
$issues = @($r.Result.Findings | Where-Object { $_.Status -in 'WARN', 'FAIL' })
Assert-True 'healthy: no WARN or FAIL' ($issues.Count -eq 0) (($issues | ForEach-Object { '{0}: {1}' -f $_.Check, $_.Detail }) -join '; ')
Assert-True 'healthy: repadmin reads only this DC, as CSV' (@($r.Calls) -contains 'repadmin /showrepl DC1 /csv') ($r.Calls -join ', ')
Assert-True 'healthy: dcdiag targets this DC' (@($r.Calls) -contains 'dcdiag /s:DC1') ($r.Calls -join ', ')
$tables = @($r.Result.Data.PSObject.Properties | ForEach-Object { $_.Name })
Assert-True 'healthy: tables' ((@('Services', 'DcDiag', 'Replication', 'Fsmo') | Where-Object { $tables -notcontains $_ }).Count -eq 0) ($tables -join ', ')

# --- Unhealthy domain controller --------------------------------------------------------------
$r = Invoke-Mocked 'unhealthy' ($mocks + "`n" + $unhealthy)
Assert-Clean $r 'unhealthy' 0
Assert-Finding $r 'unhealthy: DFSR stopped' 'Domain controller services' 'FAIL' 'DFS Replication \(SYSVOL\) \(Stopped\)' 'High'
Assert-Finding $r 'unhealthy: ADWS manual' 'Service start type' 'WARN' 'Active Directory Web Services \(Manual\)' 'Medium'
Assert-Finding $r 'unhealthy: dcdiag Replications' 'dcdiag' 'FAIL' '1 of 4 test\(s\) failed: Replications \(DC2\)' 'High'
Assert-Finding $r 'unhealthy: dcdiag SystemLog' 'dcdiag event-log tests' 'WARN' 'SystemLog' 'Medium'
Assert-Finding $r 'unhealthy: replication link' 'Inbound replication' 'FAIL' '1 of 2 replication link\(s\).*DC=contoso,DC=local from DC1 \(14 failure\(s\).*status 1722' 'High'
Assert-Finding $r 'unhealthy: FRS' 'SYSVOL replication' 'FAIL' 'still replicated with FRS' 'High'
Assert-Finding $r 'unhealthy: NETLOGON missing' 'SYSVOL and NETLOGON shares' 'FAIL' 'Not shared: NETLOGON' 'High'
Assert-Finding $r 'unhealthy: orphaned RID master' 'FSMO roles' 'FAIL' 'RID master \(OLDDC\.contoso\.local\)' 'High'
Assert-Finding $r 'unhealthy: NTP on a non-PDC' 'PDC emulator time source' 'WARN' 'not the PDC emulator' 'Low'
Assert-Finding $r 'unhealthy: own DNS first' 'DNS client settings' 'WARN' 'this server itself \(127\.0\.0\.1\)' 'Low'
Assert-Finding $r 'unhealthy: record missing' 'DNS record' 'FAIL' 'DC2\.contoso\.local does not resolve' 'High'
Assert-Finding $r 'unhealthy: recycle bin off' 'AD Recycle Bin' 'WARN' 'off' 'Low'
Assert-Finding $r 'unhealthy: old levels' 'Functional levels' 'WARN' 'Domain Windows Server 2008 R2, forest Windows Server 2008 R2' 'Low'
$rows = @($r.Result.Data.Replication)
Assert-Equal 'unhealthy: Replication table rows' 2 $rows.Count

# --- Not a domain controller ------------------------------------------------------------------
$r = Invoke-Mocked 'member' ($mocks + "`n" + $healthy + "`n`$global:Dc.Role = 3`n")
Assert-Clean $r 'member' 0
Assert-Finding $r 'member: SKIPPED' 'Domain controller' 'SKIPPED' 'not a domain controller'
Assert-Equal 'member: no other checks' 1 @($r.Result.Findings).Count
Assert-True 'member: dcdiag and repadmin never run' (@($r.Calls | Where-Object { $_ -match '^(dcdiag|repadmin)' }).Count -eq 0) ($r.Calls -join ', ')

# --- dcdiag in another language, and -SkipDcDiag ---------------------------------------------
$r = Invoke-Mocked 'german' ($mocks + "`n" + $healthy + "`n`$global:Dc.DcDiag = @('      ......................... DC1 hat den Test Connectivity bestanden')`n")
Assert-Clean $r 'german' 0
Assert-Finding $r 'german: dcdiag SKIPPED' 'dcdiag' 'SKIPPED' 'could not be read'
$r = Invoke-Mocked 'skip' ($mocks + "`n" + $healthy) @('-SkipDcDiag')
Assert-Clean $r 'skip' 0
Assert-Finding $r 'skip: dcdiag SKIPPED' 'dcdiag' 'SKIPPED' '-SkipDcDiag'
Assert-True 'skip: dcdiag not run' (@($r.Calls | Where-Object { $_ -match '^dcdiag' }).Count -eq 0) ($r.Calls -join ', ')

Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ('{0} passed, {1} failed' -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 }
exit 0
