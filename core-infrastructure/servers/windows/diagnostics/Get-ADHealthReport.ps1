<#
.SYNOPSIS
    Read-only Active Directory health check of this domain controller: domain controller
    services, dcdiag, inbound replication, SYSVOL, FSMO roles, the PDC emulator's time source,
    DNS client settings, the AD database, the Recycle Bin and functional levels.

.DESCRIPTION
    Complements E4 (Get-ServerHealthReport.ps1), which covers uptime, updates, disks, memory,
    events, certificates and the main service of each role. This script checks what makes a
    domain controller healthy as a domain controller. Run it on each domain controller.

    Checks
      Domain controller          The script only reads data on a domain controller (SKIPPED
                                 elsewhere, exit 0).
      Domain controller services NTDS, Netlogon, KDC, AD Web Services, DFS Replication,
                                 Windows Time and (when installed) DNS Server: not running =
                                 FAIL High; not set to start automatically = WARN Medium.
      dcdiag                     dcdiag's own tests against this domain controller. A failed
                                 test = FAIL High, except the event-log tests (SystemLog,
                                 DFSREvent, KccEvent, FrsEvent), which fail on any recent error
                                 and are WARN Medium. Each test in the DcDiag table. Skip with
                                 -SkipDcDiag (it takes one to two minutes).
      Inbound replication        repadmin /showrepl (CSV) for this domain controller's partners
                                 and naming contexts: any failure, or no successful replication
                                 for -MaxReplicationHours (default 24), = FAIL High.
      SYSVOL replication         DFS Replication = PASS; FRS still in use = FAIL High (FRS is
                                 not supported on Windows Server 2019 and later).
      SYSVOL and NETLOGON shares Missing = FAIL High: Group Policy and logon scripts stop working.
      FSMO roles                 Holders of the five roles (Fsmo table). A holder that is not a
                                 current domain controller (removed without seizing) = FAIL High.
      PDC emulator time source   The PDC emulator must take its time from an outside source (NTP);
                                 other domain controllers from the domain (NT5DS). Otherwise WARN.
      DNS client settings        With more than one domain controller, this one's preferred DNS
                                 server should be another domain controller, not itself or the
                                 loopback address (WARN Low). A DNS record for this server that
                                 does not resolve = FAIL High.
      AD database                Location and size of ntds.dit (INFO).
      AD Recycle Bin             Off = WARN Low: deleted users and groups cannot be restored with
                                 their memberships.
      Functional levels          Domain and forest levels (INFO); 2008 R2 or older = WARN Low.

.PARAMETER MaxReplicationHours
    No successful inbound replication for this many hours is a failure (1-168, default 24).

.PARAMETER SkipDcDiag
    Do not run dcdiag (saves one to two minutes).

.PARAMETER Rmm
    RMM mode, for RMM agents: no colours or prompts, the JSON result always saved
    to %ProgramData%\MSP-Toolkit\results (macOS/Linux: /var/tmp/msp-toolkit/results; the newest
    10 per script are kept), a one-line summary on stdout and an exit code to alert on: 0 OK,
    1 WARN, 2 FAIL, 3 ERROR or not run. See the README, "Running from an RMM".

.PARAMETER OutputPath
    Optional folder for JSON/CSV results (toolkit schema 2.0) with Services, DcDiag,
    Replication and Fsmo tables.

.EXAMPLE
    .\Get-ADHealthReport.ps1

.EXAMPLE
    .\Get-ADHealthReport.ps1 -MaxReplicationHours 6 -OutputPath D:\Reports\DC1

.NOTES
    Purpose       : "Is Active Directory healthy on this domain controller?" in one read-only run.
    Use Case      : Monthly server checks, sign-in or Group Policy problems, before and after
                    adding or removing a domain controller.
    Scope         : This domain controller: its services, registry, shares, dcdiag tests and
                    inbound replication, and the domain and forest settings it holds. No
                    traffic to other servers of its own (dcdiag and repadmin query this DC).
    Risk Level    : Read-Only -- reads services, the registry and the directory; runs dcdiag
                    and repadmin in their read-only modes; changes nothing.
    Prerequisites : Windows PowerShell 5.1 on a domain controller (Windows Server 2016 or later)
                    | Admin: Yes (dcdiag, repadmin and the NTDS registry key) | Modules:
                    ActiveDirectory (installed with the AD DS role); dcdiag.exe and repadmin.exe
                    (installed with the role)
    Version       : 1.0.0
    Limitations   : One domain controller per run: run it on each. dcdiag is read in English; on
                    other display languages its check is SKIPPED (repadmin's CSV columns are not
                    translated). FSMO holders are compared with the domain controller list, not
                    contacted. Does not check DHCP, DNS zones or Group Policy content.

    The list of checks follows ADHealtCheck.ps1 from LazyAdmin
    (https://github.com/ruudmens/LazyAdmin, R. Mens, lazyadmin.nl); the code here is new.
    LazyAdmin is published under the MIT License:

        MIT License

        Copyright (c) 2022 R. Mens - LazyAdmin.nl

        Permission is hereby granted, free of charge, to any person obtaining a copy
        of this software and associated documentation files (the "Software"), to deal
        in the Software without restriction, including without limitation the rights
        to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
        copies of the Software, and to permit persons to whom the Software is
        furnished to do so, subject to the following conditions:

        The above copyright notice and this permission notice shall be included in all
        copies or substantial portions of the Software.

        THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
        IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
        FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
        AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
        LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
        OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
        SOFTWARE.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [int]$MaxReplicationHours = 24,
    [switch]$SkipDcDiag,
    [switch]$Rmm,
    [string]$OutputPath
)

#region MSPToolkit (generated) Sections=Core
# DO NOT EDIT — regenerate with Sync-MSPEmbeddedHelper.ps1
# Source: endpoint-systems/utilities/MSPToolkit.Common.psm1 | Sections: Core | SHA256: 9e0b63ff1d1235033dde6fd5c904e9e6b707979ab7fa3453cb62aaa07fc03eb7
#region MSPHelper:Core
# --- Run state ---------------------------------------------------------------------------
# One toolkit script = one "run": one log file, one findings list, one optional export.
$script:MSPRun = $null
$script:MSPSchemaVersion = '2.0'
$script:MSPStatusOrder = @('PASS', 'WARN', 'FAIL', 'INFO', 'SKIPPED', 'ERROR')
$script:MSPSeverityRank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }

function Get-MSPPlatform {
    <# 'Windows', 'macOS' or 'Linux'. Windows PowerShell 5.1 has no $IsWindows; its edition is 'Desktop'. #>
    if ($PSVersionTable.PSEdition -ne 'Core') { return 'Windows' }
    if (Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue) { return 'Windows' }
    if (Get-Variable -Name IsMacOS -ValueOnly -ErrorAction SilentlyContinue) { return 'macOS' }
    return 'Linux'
}

function Get-MSPOSVersion {
    <# Short OS description, matching what the bash helper reports ("macOS 15.1", PRETTY_NAME on Linux). #>
    param([string]$Platform = (Get-MSPPlatform))
    try {
        if ($Platform -eq 'Windows') {
            $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
            $build = [int]$cv.CurrentBuildNumber
            # ProductName still says "Windows 10" on Windows 11; the build number decides.
            $name = [string]$cv.ProductName
            if ($build -ge 22000) { $name = $name -replace 'Windows 10', 'Windows 11' }
            $release = [string]$cv.DisplayVersion
            if (-not $release) { $release = [string]$cv.ReleaseId }
            return (('{0} {1} (build {2}.{3})' -f $name, $release, $build, $cv.UBR) -replace '\s+', ' ')
        }
        if ($Platform -eq 'macOS') {
            return ('macOS {0}' -f ([string](& sw_vers -productVersion 2>$null)).Trim())
        }
        $line = Get-Content -LiteralPath '/etc/os-release' -ErrorAction Stop | Where-Object { $_ -like 'PRETTY_NAME=*' } | Select-Object -First 1
        if ($line) { return ($line -replace '^PRETTY_NAME=', '').Trim('"') }
    }
    catch {
        Write-Verbose ('OS version lookup failed: {0}' -f $_.Exception.Message)
    }
    return $Platform
}

function Get-MSPLogFolder {
    <#
        The folder this run's log is in (Initialize-MSPLogFolder chose it). Before a run has one:
        Windows %TEMP%\MSP-Toolkit, macOS/Linux ${TMPDIR:-/tmp}/msp-toolkit (same folder the bash
        scripts use).
    #>
    if ($script:MSPRun -and $script:MSPRun.LogFolder) { return $script:MSPRun.LogFolder }
    if ((Get-MSPPlatform) -eq 'Windows') { return (Join-Path -Path $env:TEMP -ChildPath 'MSP-Toolkit') }
    $base = $env:TMPDIR
    if (-not $base) { $base = '/tmp' }
    return (Join-Path -Path $base -ChildPath 'msp-toolkit')
}

function Test-MSPTestForeignOwner {
    <#
        Development tests only: MSP_TEST_FOREIGN_OWNER lists folders ('|' between them) to treat as
        owned by another account, because a test cannot create a folder that someone else owns. It
        can only make a folder be refused, never accepted.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not $env:MSP_TEST_FOREIGN_OWNER) { return $false }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    foreach ($p in ($env:MSP_TEST_FOREIGN_OWNER -split '\|')) {
        if ($p -and [System.IO.Path]::GetFullPath($p).TrimEnd('\', '/') -eq $full) { return $true }
    }
    return $false
}

function Get-MSPFolderAcl {
    <#
        PATH's DirectorySecurity, read with .NET rather than Get-Acl: Get-Acl and Set-Acl load the
        Microsoft.PowerShell.Security module, whose Cert: drive makes Windows check certificate
        revocation over the network (port 80) in every run.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $dir = New-Object System.IO.DirectoryInfo($Path)
    if ($PSVersionTable.PSEdition -eq 'Core') { return [System.IO.FileSystemAclExtensions]::GetAccessControl($dir) }
    return $dir.GetAccessControl()
}

function Test-MSPOwnedFolder {
    <#
        True when PATH is a real folder (not a link, junction or other reparse point) owned by the
        running account (Windows: or by Administrators or SYSTEM). A folder that another account
        created in advance in a shared place (C:\Windows\Temp, %ProgramData%, /tmp, /var/tmp)
        fails, so the toolkit never writes logs or results into it.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { return $false }
    if (Test-MSPTestForeignOwner -Path $Path) { return $false }
    if ((Get-MSPPlatform) -ne 'Windows') {
        & /bin/sh -c 'test -d "$1" && test ! -L "$1" && test -O "$1"' sh $Path
        return ($LASTEXITCODE -eq 0)
    }
    try { $owner = (Get-MSPFolderAcl -Path $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $false }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    return ($owner -in @('S-1-5-32-544', 'S-1-5-18', $me))
}

function Protect-MSPPrivateFolder {
    <#
        Windows: access only for Administrators, SYSTEM and the running account, inheritance off
        (as SYSTEM, owner Administrators). macOS/Linux: mode 700. Throws if it cannot.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if ((Get-MSPPlatform) -ne 'Windows') {
        & chmod 700 $Path
        if ($LASTEXITCODE -ne 0) { throw ('Could not restrict {0}.' -f $Path) }
        return
    }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $sids = @('S-1-5-32-544', 'S-1-5-18')
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($sids -notcontains $me) { $sids += $me }
    foreach ($sid in $sids) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    # Owner Administrators, so an account that created the folder in advance cannot change it back.
    if ($sids.Count -eq 2) { $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))) }
    # .NET rather than Set-Acl (see Get-MSPFolderAcl).
    $dir = New-Object System.IO.DirectoryInfo($Path)
    if ($PSVersionTable.PSEdition -eq 'Core') { [System.IO.FileSystemAclExtensions]::SetAccessControl($dir, $acl) }
    else { $dir.SetAccessControl($acl) }
}

function Add-MSPPrivateFolder {
    <# Creates PATH (fails if anything is already there): mode 700 on macOS/Linux; restricted by Protect-MSPPrivateFolder. #>
    param([Parameter(Mandatory)][string]$Path)
    if ((Get-MSPPlatform) -eq 'Windows') { $null = New-Item -ItemType Directory -Path $Path -ErrorAction Stop -WhatIf:$false }
    else { & /bin/sh -c 'umask 077 && mkdir "$1"' sh $Path 2>$null; if ($LASTEXITCODE -ne 0) { throw ('Could not create {0}.' -f $Path) } }
}

function Initialize-MSPLogFolder {
    <#
        Returns a private folder for the run's log, or $null if there is none. The standard folder
        (Get-MSPLogFolder) is created if missing and used only if Test-MSPOwnedFolder accepts it,
        then restricted (Protect-MSPPrivateFolder). If it is a link, a junction or a folder another
        account created in advance, a new folder with a random name is made next to it
        (MSP-Toolkit-<random> / msp-toolkit.XXXXXX) and restricted the same way. If that fails
        too, $null: the run has no log file and the console output is still complete.
    #>
    $preferred = Get-MSPLogFolder
    try {
        if (-not (Get-Item -LiteralPath $preferred -Force -ErrorAction SilentlyContinue)) { Add-MSPPrivateFolder -Path $preferred }
        if (Test-MSPOwnedFolder -Path $preferred) {
            Protect-MSPPrivateFolder -Path $preferred
            return $preferred
        }
    }
    catch { Write-Verbose ('Log folder {0} not used: {1}' -f $preferred, $_.Exception.Message) }
    try {
        $parent = Split-Path -Path $preferred -Parent
        if ((Get-MSPPlatform) -eq 'Windows') {
            $dir = Join-Path -Path $parent -ChildPath ('MSP-Toolkit-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 12))
            Add-MSPPrivateFolder -Path $dir
        }
        else {
            $dir = [string](& /bin/sh -c 'umask 077 && mktemp -d "$1/msp-toolkit.XXXXXX"' sh $parent 2>$null)
            if ($LASTEXITCODE -ne 0 -or -not $dir) { return $null }
        }
        if (-not (Test-MSPOwnedFolder -Path $dir)) { return $null }
        Protect-MSPPrivateFolder -Path $dir
        return $dir
    }
    catch {
        Write-Verbose ('No private log folder: {0}' -f $_.Exception.Message)
        return $null
    }
}

function Add-MSPLogFile {
    <#
        Creates PATH as a new, empty log file. Fails if anything is already there (a file, a link
        or a hard link planted at the expected name), so the log is never written through it.
        Mode 600 on macOS/Linux.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    $fs.Dispose()
    if ((Get-MSPPlatform) -ne 'Windows') {
        & chmod 600 $Path
        if ($LASTEXITCODE -ne 0) { throw ('Could not restrict {0}.' -f $Path) }
    }
}

function Test-MSPIsAdmin {
    <# True when elevated: "Run as administrator" on Windows, root (sudo) on macOS/Linux. #>
    if ($env:MSP_TEST_SERVICE_ACCOUNT -eq '1') { return $true }
    try {
        if ((Get-MSPPlatform) -ne 'Windows') { return ([string](& id -u) -eq '0') }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        # If the OS cannot tell us, assume not elevated: admin-only checks are SKIPPED, nothing breaks.
        return $false
    }
}

function Test-MSPServiceAccount {
    <#
        True when running the way RMM agents run scripts: as SYSTEM (or LocalService /
        NetworkService) on Windows, or as root with no signed-in technician (no SUDO_USER) on
        macOS/Linux. Such an account has no user profile of its own, so per-user checks must cover
        every user profile or say SKIPPED. MSP_TEST_SERVICE_ACCOUNT=1 (development tests only)
        simulates it.
    #>
    if ($env:MSP_TEST_SERVICE_ACCOUNT -eq '1') { return $true }
    try {
        if ((Get-MSPPlatform) -ne 'Windows') { return ([string](& id -u) -eq '0' -and -not $env:SUDO_USER) }
        return ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20'))
    }
    catch { return $false }
}

function Test-MSPRmmMode {
    <# True in RMM mode (-Rmm, or MSP_TOOLKIT_RMM=1 in the environment). #>
    return [bool]($script:MSPRun -and $script:MSPRun.Rmm)
}

function Get-MSPResultFolder {
    <#
        Where RMM mode saves results: %ProgramData%\MSP-Toolkit\results on Windows,
        /var/tmp/msp-toolkit/results on macOS/Linux. MSP_TEST_RESULTS_ROOT (development tests
        only) moves it.
    #>
    if ($env:MSP_TEST_RESULTS_ROOT) { return (Join-Path -Path $env:MSP_TEST_RESULTS_ROOT -ChildPath 'results') }
    if ((Get-MSPPlatform) -eq 'Windows') { return (Join-Path -Path (Join-Path -Path $env:ProgramData -ChildPath 'MSP-Toolkit') -ChildPath 'results') }
    return '/var/tmp/msp-toolkit/results'
}

function Protect-MSPResultFolder {
    <#
        Results hold device and user details: Windows - access for only Administrators and SYSTEM
        (plus the running account when it is neither, so it can keep writing its own results),
        inheritance off, owner Administrators when run as SYSTEM; macOS/Linux - mode 700 (the
        running account, normally root). Throws, without changing anything, if the folder is a
        link or belongs to another account (Windows: an owner other than Administrators, SYSTEM or
        the running account), so a folder planted by someone else in advance is never used or
        taken over.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw ('{0} is a link or not a folder; it was not used.' -f $Path)
    }
    if (-not (Test-MSPOwnedFolder -Path $Path)) { throw ('{0} belongs to another account; it was not used.' -f $Path) }
    Protect-MSPPrivateFolder -Path $Path
}

function Initialize-MSPResultFolder {
    <#
        Creates the RMM results folder and its parent (MSP-Toolkit / msp-toolkit) as needed and
        restricts both (Protect-MSPResultFolder). Returns the results folder; throws if either
        folder cannot be used safely.
    #>
    $folder = Get-MSPResultFolder
    $parent = Split-Path -Path $folder -Parent
    foreach ($f in @($parent, $folder)) {
        if (-not (Test-Path -LiteralPath $f)) {
            if ((Get-MSPPlatform) -eq 'Windows') { $null = New-Item -ItemType Directory -Path $f -ErrorAction Stop -WhatIf:$false }
            else { & /bin/sh -c 'umask 077 && mkdir "$1"' sh $f; if ($LASTEXITCODE -ne 0) { throw ('Could not create {0}.' -f $f) } }
        }
        Protect-MSPResultFolder -Path $f
    }
    return $folder
}

function Limit-MSPResultHistory {
    <# Keeps the newest KEEP results of SCRIPT in FOLDER (RMM mode) and deletes the older ones. #>
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$ScriptName, [int]$Keep = 10)
    $files = @(Get-ChildItem -LiteralPath $Folder -Filter ('{0}_*.json' -f $ScriptName) -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime, Name -Descending)
    foreach ($f in @($files | Select-Object -Skip $Keep)) {
        Remove-Item -LiteralPath $f.FullName -Force -WhatIf:$false
        Write-MSPLog -Message ('Removed old result {0} (keeping the newest {1})' -f $f.Name, $Keep)
    }
}

function Get-MSPUserProfile {
    <#
        Windows: the real user profiles on this PC (no system or service profiles), with the folder
        and whether the user's registry is loaded (signed in). Used by per-user checks when running
        as SYSTEM, which has no profile of its own.
    #>
    $out = foreach ($p in @(Get-CimInstance -ClassName Win32_UserProfile -Filter 'Special = FALSE' -ErrorAction Stop)) {
        if (-not $p.LocalPath) { continue }
        $name = Split-Path -Path $p.LocalPath -Leaf
        try { $name = (New-Object System.Security.Principal.SecurityIdentifier($p.SID)).Translate([System.Security.Principal.NTAccount]).Value } catch { $name = Split-Path -Path $p.LocalPath -Leaf }
        [pscustomobject]@{ User = $name; Path = [string]$p.LocalPath; Sid = [string]$p.SID; Loaded = [bool]$p.Loaded }
    }
    return @($out)
}

function Get-MSPAdminTerm {
    <# The word technicians see for elevation on this platform. #>
    if ((Get-MSPPlatform) -eq 'Windows') { return 'administrator' }
    return 'root (sudo)'
}

function Write-MSPLog {
    <# Appends one line to the run log. Never throws: a full or locked disk must not stop a diagnostic. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    if (-not $script:MSPRun -or -not $script:MSPRun.LogPath -or $script:MSPRun.LogFailed) { return }
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        Add-Content -LiteralPath $script:MSPRun.LogPath -Value $line -Encoding UTF8 -ErrorAction Stop -WhatIf:$false
    }
    catch {
        # Stop retrying after the first failure; the console output is still complete.
        $script:MSPRun.LogFailed = $true
    }
}

function Format-MSPParameter {
    <# Turns a parameter dictionary into "Name=Value; Name=Value" for the log. #>
    param([System.Collections.IDictionary]$Parameters)
    if (-not $Parameters -or $Parameters.Count -eq 0) { return '(none)' }
    $parts = foreach ($key in $Parameters.Keys) { '{0}={1}' -f $key, $Parameters[$key] }
    return ($parts -join '; ')
}

function Initialize-MSPRun {
    <#
        Starts a run: creates the log (see Get-MSPLogFolder), records start time, host, user,
        version and parameters, and prints the banner. Call once at the top of every script.
        -CheckId is the catalog ID (A1, B2, ...), identical for the Windows, macOS and Linux
        versions of a script so reports can line their results up.
        -AdminSections names the parts that need elevation, so the banner says so up front.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScriptName,
        [Parameter(Mandatory)][string]$ScriptVersion,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z][A-Za-z0-9-]*$')][string]$CheckId,
        [Parameter(Mandatory)][ValidateSet('Read-Only', 'Safe', 'Elevated', 'Destructive')][string]$RiskLevel,
        [System.Collections.IDictionary]$Parameters = @{},
        [string]$Description = '',
        [string[]]$AdminSections = @()
    )
    $start = Get-Date
    $platform = Get-MSPPlatform
    # Short host name on every platform (macOS can report "name.local").
    $hostName = ([Environment]::MachineName -split '\.')[0]
    # A previous run in the same session must not decide this run's log folder.
    $script:MSPRun = $null
    $logDir = $null
    $logPath = $null
    try {
        $logDir = Initialize-MSPLogFolder
        if ($logDir) {
            $candidate = Join-Path -Path $logDir -ChildPath ('{0}_{1}_{2}.log' -f $ScriptName, $hostName, $start.ToString('yyyyMMdd-HHmmss'))
            Add-MSPLogFile -Path $candidate
            $logPath = $candidate
        }
    }
    catch {
        $logPath = $null
    }

    # Copy parameters to plain strings so the log and JSON never hold live objects.
    $paramCopy = [ordered]@{}
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($value -is [System.Management.Automation.SwitchParameter]) { $value = $value.IsPresent }
        elseif ($value -is [array]) { $value = ($value -join ', ') }
        $paramCopy[$key] = [string]$value
    }

    $user = [Environment]::UserName
    if ($platform -eq 'Windows') { $user = '{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME }
    # RMM mode: -Rmm on the script, or MSP_TOOLKIT_RMM=1 set by the RMM procedure.
    $rmm = (@($Parameters.Keys) -contains 'Rmm' -and [bool]$Parameters['Rmm']) -or $env:MSP_TOOLKIT_RMM -eq '1'
    if ($rmm -and (Get-Variable -Name PSStyle -ErrorAction SilentlyContinue)) { $PSStyle.OutputRendering = 'PlainText' }
    $shell = 'PowerShell {0}' -f $PSVersionTable.PSVersion
    if ($PSVersionTable.PSEdition -ne 'Core') { $shell = 'Windows PowerShell {0}' -f $PSVersionTable.PSVersion }

    $script:MSPRun = [pscustomobject]@{
        CheckId       = $CheckId
        ScriptName    = $ScriptName
        ScriptVersion = $ScriptVersion
        RiskLevel     = $RiskLevel
        Platform      = $platform
        OSVersion     = (Get-MSPOSVersion -Platform $platform)
        Shell         = $shell
        Host          = $hostName
        User          = $user
        IsAdmin       = (Test-MSPIsAdmin)
        IsServiceAccount = (Test-MSPServiceAccount)
        Rmm           = [bool]$rmm
        StartTime     = $start
        EndTime       = $null
        Parameters    = $paramCopy
        LogFolder     = $logDir
        LogPath       = $logPath
        LogFailed     = $false
        Findings      = New-Object System.Collections.Generic.List[object]
        Data          = [ordered]@{}
    }
    $run = $script:MSPRun

    Write-MSPLog -Message ('===== START {0} v{1} ({2}) =====' -f $ScriptName, $ScriptVersion, $CheckId)
    Write-MSPLog -Message ('Host={0}; User={1}; Elevated={2}; Platform={3}; OS={4}; Shell={5}; Risk={6}' -f `
            $run.Host, $run.User, $run.IsAdmin, $run.Platform, $run.OSVersion, $run.Shell, $RiskLevel)
    Write-MSPLog -Message ('Parameters: {0}' -f (Format-MSPParameter -Parameters $paramCopy))
    if ($run.Rmm) { Write-MSPLog -Message ('RMM mode; service account (no user profile): {0}' -f $run.IsServiceAccount) }

    $adminTerm = Get-MSPAdminTerm
    $adminText = 'No'
    if ($run.IsAdmin) { $adminText = 'Yes' }
    $bar = '=' * 72
    Write-Host ''
    Write-Host $bar -ForegroundColor Cyan
    Write-Host (' {0} v{1}   [{2}]   [Risk: {3}]' -f $ScriptName, $ScriptVersion, $CheckId, $RiskLevel) -ForegroundColor Cyan
    if ($Description) { Write-Host (' {0}' -f $Description) -ForegroundColor Gray }
    Write-Host (' Computer: {0} ({1})' -f $run.Host, $run.OSVersion) -ForegroundColor Gray
    Write-Host (' User    : {0}   Elevated ({1}): {2}' -f $run.User, $adminTerm, $adminText) -ForegroundColor Gray
    Write-Host (' Started : {0}' -f $start.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Gray
    if ($logPath) { Write-Host (' Log     : {0}' -f $logPath) -ForegroundColor Gray }
    if ($run.Rmm) { Write-Host (' Mode    : RMM (no prompts; result saved to {0}; exit 0 OK, 1 WARN, 2 FAIL, 3 ERROR or not run)' -f (Get-MSPResultFolder)) -ForegroundColor Gray }
    if ($run.IsServiceAccount) { Write-Host ' Account : SYSTEM / root with no signed-in user: per-user checks cover every user profile or say SKIPPED.' -ForegroundColor Gray }
    Write-Host $bar -ForegroundColor Cyan
    if (-not $run.IsAdmin) {
        Write-Host (' Not running as {0}. Checks that need it will show SKIPPED;' -f $adminTerm) -ForegroundColor DarkGray
        Write-Host ' everything else still runs.' -ForegroundColor DarkGray
        if ($AdminSections.Count -gt 0) {
            Write-Host (' Needs {0}: {1}' -f $adminTerm, ($AdminSections -join ', ')) -ForegroundColor DarkGray
        }
        if ($platform -eq 'Windows') { Write-Host ' For full results, use "Run as administrator".' -ForegroundColor DarkGray }
    }
}

function Write-MSPSection {
    <# Prints a section heading so long output is easy to follow on a screen share. #>
    param([Parameter(Mandatory)][string]$Title)
    Write-Host ''
    Write-Host ('--- {0} ' -f $Title).PadRight(72, '-') -ForegroundColor Cyan
    Write-MSPLog -Message ('--- {0}' -f $Title)
}

function Get-MSPStatusColor {
    param([string]$Status)
    switch ($Status) {
        'PASS' { return 'Green' }
        'WARN' { return 'Yellow' }
        'FAIL' { return 'Red' }
        'INFO' { return 'Cyan' }
        'SKIPPED' { return 'DarkGray' }
        'ERROR' { return 'Magenta' }
        default { return 'White' }
    }
}

function ConvertTo-MSPIdPart {
    <# "Remote-access tool: TeamViewer" -> "Remote-access-tool-TeamViewer". Must match msp_id_part in the bash helper. #>
    param([AllowEmptyString()][string]$Text)
    $part = ($Text -replace '[^A-Za-z0-9]+', '-').Trim('-')
    if (-not $part) { $part = 'General' }
    return $part
}

function Add-MSPFinding {
    <#
        Records one finding and prints it as a colored line.
        Status   = what the check found (PASS/WARN/FAIL/INFO) or why it has no answer (SKIPPED/ERROR).
        Severity = how much it matters if it is not a PASS. Drives remediation priority in reports.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO', 'SKIPPED', 'ERROR')][string]$Status,
        [AllowEmptyString()][string]$Detail = '',
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [AllowEmptyString()][string]$Recommendation = '',
        [string]$Category = 'General',
        [string]$Id,
        [string]$Target,
        [System.Collections.IDictionary]$Evidence,
        [switch]$NoConsole
    )
    if (-not $script:MSPRun) { throw 'Initialize-MSPRun must be called before Add-MSPFinding.' }

    if (-not $Severity) {
        switch ($Status) {
            'FAIL' { $Severity = 'High' }
            'WARN' { $Severity = 'Medium' }
            default { $Severity = 'Info' }
        }
    }
    if (-not $Target) { $Target = $script:MSPRun.Host }
    if (-not $Id) {
        # Stable, platform-neutral ID (<CheckId>.<Category>.<Check>) so reports can line up the
        # same check across runs and across Windows/macOS/Linux. The bash helper builds it the same way.
        $Id = '{0}.{1}.{2}' -f $script:MSPRun.CheckId, (ConvertTo-MSPIdPart -Text $Category), (ConvertTo-MSPIdPart -Text $Check)
    }

    $finding = [pscustomobject]@{
        Id             = $Id
        Category       = $Category
        Check          = $Check
        Status         = $Status
        Severity       = $Severity
        Target         = $Target
        Detail         = $Detail
        Recommendation = $Recommendation
        Evidence       = $Evidence
    }
    $script:MSPRun.Findings.Add($finding)
    Write-MSPLog -Message ('[{0}/{1}] {2} | {3} | {4}' -f $Status, $Severity, $Check, $Target, $Detail)

    if (-not $NoConsole) {
        $tag = ('[{0}]' -f $Status).PadRight(10)
        Write-Host ('  {0}' -f $tag) -ForegroundColor (Get-MSPStatusColor -Status $Status) -NoNewline
        if ($Detail) { Write-Host ('{0} - {1}' -f $Check, $Detail) }
        else { Write-Host $Check }
        if ($Recommendation -and $Status -in @('WARN', 'FAIL')) {
            Write-Host ('            -> {0}' -f $Recommendation) -ForegroundColor DarkGray
        }
    }
}

function ConvertTo-MSPFriendlyError {
    <# Turns an exception into one plain-English sentence a Tier 1 tech can paste into a ticket. #>
    param([Parameter(Mandatory)]$ErrorRecord)
    $exception = $ErrorRecord.Exception
    # .NET method errors wrap the useful exception one level down.
    if ($exception -is [System.Management.Automation.MethodInvocationException] -and $exception.InnerException) {
        $exception = $exception.InnerException
    }
    $message = $exception.Message
    $os = 'Windows'
    if ((Get-MSPPlatform) -ne 'Windows') { $os = 'The operating system' }
    if ($exception -is [System.UnauthorizedAccessException] -or $message -match 'Access is denied|access denied|Unauthorized|Permission denied') {
        return ('{0} denied access to this information for the current account. Running as {1} may allow it.' -f $os, (Get-MSPAdminTerm))
    }
    if ($exception -is [System.Management.Automation.CommandNotFoundException]) {
        return ('A command this check needs ({0}) is not available on this computer. This is normal on some editions or versions.' -f $ErrorRecord.CategoryInfo.TargetName)
    }
    if ($message -match 'Invalid namespace|Invalid class|Not supported|not supported') {
        return 'This component is not present on this computer (common on Windows Server or older/limited editions).'
    }
    if ($message -match 'timed out|timeout') {
        return 'The check took too long to answer and was stopped.'
    }
    if ($exception -is [System.Runtime.InteropServices.COMException]) {
        return ('A Windows component did not respond (error 0x{0:X8}). {1}' -f $exception.HResult, $message.Trim())
    }
    return ('The check could not complete: {0}' -f $message.Trim())
}

function Test-MSPParameterRange {
    <#
        Checks number parameters against their allowed ranges. Scripts do this in the body instead
        of with [ValidateRange], so a wrong value gets a plain-English Setup finding, the usual
        summary, log and export, and a clean exit (the caller exits 1), on Windows PowerShell 5.1
        and PowerShell 7 alike. Only values given on the command line are checked (defaults are
        always in range). Returns $true when every value is in range.
        Example: Test-MSPParameterRange -Bound $PSBoundParameters -Range ([ordered]@{ Days = 1, 30 })
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Range
    )
    $ok = $true
    # Keys, not .Contains(): on $PSBoundParameters .Contains() is the key/value-pair overload.
    $given = @($Bound.Keys)
    foreach ($name in @($Range.Keys)) {
        if ($given -notcontains $name) { continue }
        $min = $Range[$name][0]
        $max = $Range[$name][1]
        $value = $Bound[$name]
        if ($value -ge $min -and $value -le $max) { continue }
        $ok = $false
        Add-MSPFinding -Check 'Parameters' -Category 'Setup' -Status ERROR `
            -Detail ('-{0} must be between {1} and {2} (you gave {3}). Nothing was checked or changed.' -f $name, $min, $max, $value) `
            -Recommendation ('Run it again with -{0} set to a number from {1} to {2}, or leave it out to use the default.' -f $name, $min, $max)
    }
    return $ok
}

function Skip-MSPCheck {
    <#
        Ends the current Invoke-MSPCheck with SKIPPED instead of ERROR, for "could not be checked
        here, and that is expected" cases (for example: only a VPN adapter has a gateway).
    #>
    param(
        [Parameter(Mandatory)][string]$Reason,
        [string]$Recommendation = ''
    )
    $exception = New-Object System.OperationCanceledException($Reason)
    $marker = @{ MSPSkip = $true; Reason = $Reason; Recommendation = $Recommendation }
    $record = New-Object System.Management.Automation.ErrorRecord($exception, 'MSPCheckSkipped', [System.Management.Automation.ErrorCategory]::NotEnabled, $marker)
    throw $record
}

function Invoke-MSPCheck {
    <#
        Runs one check safely:
          - If -RequiresAdmin and not elevated: records SKIPPED with a plain-language note instead of failing.
          - Skip-MSPCheck inside the check records SKIPPED with its reason.
          - Any other error inside the check becomes an ERROR finding; the script keeps going.
        Anything the script block outputs is passed back to the caller.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [string]$Category = 'General',
        [switch]$RequiresAdmin,
        [string]$AdminReason = ''
    )
    if ($RequiresAdmin -and -not $script:MSPRun.IsAdmin) {
        $detail = 'Skipped: requires {0}.' -f (Get-MSPAdminTerm)
        if ($AdminReason) { $detail = '{0} {1}' -f $detail, $AdminReason }
        $how = 'Re-run with sudo to include this check.'
        if ($script:MSPRun.Platform -eq 'Windows') { $how = 'Re-run from PowerShell opened with "Run as administrator" to include this check.' }
        Add-MSPFinding -Check $Name -Category $Category -Status SKIPPED -Severity Info -Detail $detail -Recommendation $how
        return
    }
    Write-MSPLog -Message ('Check start: {0}' -f $Name)
    # Make every error inside the check catchable, including non-terminating cmdlet errors.
    $ErrorActionPreference = 'Stop'
    try {
        & $ScriptBlock
    }
    catch {
        $marker = $_.TargetObject
        if ($marker -is [System.Collections.IDictionary] -and $marker['MSPSkip']) {
            Write-MSPLog -Message ('Check skipped "{0}": {1}' -f $Name, $marker['Reason'])
            Add-MSPFinding -Check $Name -Category $Category -Status SKIPPED -Severity Info -Detail $marker['Reason'] -Recommendation $marker['Recommendation']
            return
        }
        $friendly = ConvertTo-MSPFriendlyError -ErrorRecord $_
        Write-MSPLog -Level ERROR -Message ('Check error in "{0}": {1}: {2} | {3}' -f $Name, $_.Exception.GetType().FullName, $_.Exception.Message, $_.InvocationInfo.PositionMessage)
        Add-MSPFinding -Check $Name -Category $Category -Status ERROR -Severity Info -Detail $friendly `
            -Recommendation 'This check could not run; the other results are still valid. If it matters for this ticket, re-run as administrator or escalate with the log file.'
    }
}

function Add-MSPData {
    <# Attaches a table (for example a device or software list) to the run for JSON/CSV export. #>
    param(
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyCollection()][object[]]$Rows = @()
    )
    $script:MSPRun.Data[$Name] = @($Rows)
}

function Get-MSPSummaryCount {
    $counts = [ordered]@{}
    foreach ($status in $script:MSPStatusOrder) {
        $counts[$status] = @($script:MSPRun.Findings | Where-Object { $_.Status -eq $status }).Count
    }
    return $counts
}

function Get-MSPSortedIssue {
    <# FAIL/WARN findings, most severe first (FAIL before WARN at equal severity). #>
    $issues = @($script:MSPRun.Findings | Where-Object { $_.Status -in @('FAIL', 'WARN') })
    return @($issues | Sort-Object -Property @{ Expression = { $script:MSPSeverityRank[$_.Severity] } }, @{ Expression = { if ($_.Status -eq 'FAIL') { 0 } else { 1 } } })
}

function Get-MSPTicketText {
    <# Plain-text block (no colors, no special characters) for pasting into a ticket. #>
    param([int]$MaxIssueLines = 40)
    $run = $script:MSPRun
    $end = $run.EndTime
    if (-not $end) { $end = Get-Date }
    $duration = [int]($end - $run.StartTime).TotalSeconds
    $counts = Get-MSPSummaryCount
    $adminText = 'No'
    if ($run.IsAdmin) { $adminText = 'Yes' }

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(('[MSP Toolkit] {0} {1} v{2} | Risk: {3}' -f $run.CheckId, $run.ScriptName, $run.ScriptVersion, $run.RiskLevel))
    $lines.Add(('Computer: {0} ({1}) | User: {2} | Elevated: {3} | Run: {4} ({5}s)' -f $run.Host, $run.OSVersion, $run.User, $adminText, $run.StartTime.ToString('yyyy-MM-dd HH:mm'), $duration))
    $lines.Add(('Result: PASS {0} | WARN {1} | FAIL {2} | INFO {3} | SKIPPED {4} | ERROR {5}' -f `
                $counts['PASS'], $counts['WARN'], $counts['FAIL'], $counts['INFO'], $counts['SKIPPED'], $counts['ERROR']))

    $issues = @(Get-MSPSortedIssue)
    if ($issues.Count -gt 0) {
        $lines.Add('Issues (most severe first):')
        $shown = 0
        foreach ($f in $issues) {
            if ($shown -ge $MaxIssueLines) {
                $lines.Add(('  ... {0} more issue(s) - see the exported CSV/JSON or the log.' -f ($issues.Count - $shown)))
                break
            }
            $target = ''
            if ($f.Target -and $f.Target -ne $run.Host) { $target = ' [{0}]' -f $f.Target }
            $text = '  - [{0}/{1}] {2}{3}: {4}' -f $f.Status, $f.Severity, $f.Check, $target, $f.Detail
            if ($f.Recommendation) { $text = '{0} Action: {1}' -f $text, $f.Recommendation }
            $lines.Add($text)
            $shown++
        }
    }
    else {
        $lines.Add('Issues: none found by the checks that ran.')
    }

    $errors = @($run.Findings | Where-Object { $_.Status -eq 'ERROR' })
    if ($errors.Count -gt 0) {
        $lines.Add('Could not run (ERROR - not the same as a failed check):')
        foreach ($f in $errors) { $lines.Add(('  - {0}: {1}' -f $f.Check, $f.Detail)) }
    }
    $skipped = @($run.Findings | Where-Object { $_.Status -eq 'SKIPPED' })
    if ($skipped.Count -gt 0) {
        $lines.Add('Skipped:')
        foreach ($f in $skipped) { $lines.Add(('  - {0}: {1}' -f $f.Check, $f.Detail)) }
    }
    if ($run.LogPath -and -not $run.LogFailed) { $lines.Add(('Log: {0}' -f $run.LogPath)) }
    return ($lines -join [Environment]::NewLine)
}

function Write-MSPSummary {
    <# Prints the colored summary, the top issues, and the plain-text ticket block. #>
    $counts = Get-MSPSummaryCount
    $bar = '=' * 72
    Write-Host ''
    Write-Host $bar -ForegroundColor Cyan
    Write-Host ' SUMMARY  ' -ForegroundColor Cyan -NoNewline
    foreach ($status in $script:MSPStatusOrder) {
        $color = 'DarkGray'
        if ($counts[$status] -gt 0) { $color = Get-MSPStatusColor -Status $status }
        Write-Host ('{0}: {1}   ' -f $status, $counts[$status]) -ForegroundColor $color -NoNewline
    }
    Write-Host ''
    Write-Host $bar -ForegroundColor Cyan

    $issues = @(Get-MSPSortedIssue)
    if ($issues.Count -gt 0) {
        Write-Host ' Most important items:' -ForegroundColor White
        foreach ($f in ($issues | Select-Object -First 10)) {
            Write-Host ('  [{0}/{1}] ' -f $f.Status, $f.Severity) -ForegroundColor (Get-MSPStatusColor -Status $f.Status) -NoNewline
            Write-Host ('{0}: {1}' -f $f.Check, $f.Detail)
        }
        if ($issues.Count -gt 10) { Write-Host ('  ... and {0} more (see ticket block below).' -f ($issues.Count - 10)) -ForegroundColor DarkGray }
    }
    else {
        Write-Host ' No WARN or FAIL items from the checks that ran.' -ForegroundColor Green
    }
    if ($counts['ERROR'] -gt 0) {
        Write-Host (' {0} check(s) could not run (ERROR). That is not a failed check - see details above.' -f $counts['ERROR']) -ForegroundColor Magenta
    }

    $ticket = Get-MSPTicketText
    Write-Host ''
    Write-Host '----- COPY FOR TICKET (plain text) ' -ForegroundColor White -NoNewline
    Write-Host ('-' * 37) -ForegroundColor White
    Write-Host $ticket
    Write-Host ('-' * 72) -ForegroundColor White
    Write-MSPLog -Message ('Ticket block:{0}{1}' -f [Environment]::NewLine, $ticket)
}

function Get-MSPResultObject {
    <# Builds the shared-schema result (see README "Output schema"). #>
    $run = $script:MSPRun
    $endTime = $run.EndTime
    if (-not $endTime) { $endTime = Get-Date }
    $findings = foreach ($f in $run.Findings) {
        [ordered]@{
            Id             = $f.Id
            Category       = $f.Category
            Check          = $f.Check
            Status         = $f.Status
            Severity       = $f.Severity
            Target         = $f.Target
            Detail         = $f.Detail
            Recommendation = $f.Recommendation
            Evidence       = $f.Evidence
        }
    }
    # Field order and names are shared with the bash helper (msp_json_result).
    return [ordered]@{
        SchemaVersion = $script:MSPSchemaVersion
        CheckId       = $run.CheckId
        ScriptName    = $run.ScriptName
        Version       = $run.ScriptVersion
        Platform      = $run.Platform
        OSVersion     = $run.OSVersion
        Shell         = $run.Shell
        Host          = $run.Host
        User          = $run.User
        IsAdmin       = $run.IsAdmin
        RiskLevel     = $run.RiskLevel
        Parameters    = $run.Parameters
        Timestamp     = (ConvertTo-MSPIsoTime -Time $run.StartTime)
        EndTime       = (ConvertTo-MSPIsoTime -Time $endTime)
        Summary       = (Get-MSPSummaryCount)
        Findings      = @($findings)
        Data          = $run.Data
    }
}

function ConvertTo-MSPIsoTime {
    <# ISO 8601 local time with offset, to the second (2026-10-16T14:05:09+02:00), as the bash helper writes it. #>
    param([Parameter(Mandatory)][datetime]$Time)
    return $Time.ToString('yyyy-MM-ddTHH:mm:sszzz')
}

function Export-MSPResult {
    <#
        Writes <Script>_<Host>_<yyyyMMdd-HHmmss>.json (full result), ..._findings.csv
        (one row per finding) and ..._<Table>.csv for each attached data table.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputPath, [switch]$JsonOnly)
    $run = $script:MSPRun
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop -WhatIf:$false
    }
    $folder = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
    $base = '{0}_{1}_{2}' -f $run.ScriptName, $run.Host, $run.StartTime.ToString('yyyyMMdd-HHmmss')

    $jsonPath = Join-Path -Path $folder -ChildPath ('{0}.json' -f $base)
    $json = Get-MSPResultObject | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    if ($JsonOnly) {
        Write-Host (' Result saved: {0}' -f $jsonPath) -ForegroundColor Gray
        Write-MSPLog -Message ('Exported: {0}' -f $jsonPath)
        return [pscustomobject]@{ Json = $jsonPath; FindingsCsv = $null; DataCsv = @() }
    }

    # Same columns, in the same order, as the bash helper's findings CSV.
    $csvPath = Join-Path -Path $folder -ChildPath ('{0}_findings.csv' -f $base)
    $timestamp = ConvertTo-MSPIsoTime -Time $run.StartTime
    $run.Findings | Select-Object @{ n = 'CheckId'; e = { $run.CheckId } }, @{ n = 'ScriptName'; e = { $run.ScriptName } },
    @{ n = 'Platform'; e = { $run.Platform } }, @{ n = 'Host'; e = { $run.Host } }, @{ n = 'Timestamp'; e = { $timestamp } },
    Id, Category, Check, Status, Severity, Target, Detail, Recommendation |
        Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false

    $dataPaths = @()
    foreach ($name in $run.Data.Keys) {
        $rows = @($run.Data[$name])
        if ($rows.Count -eq 0) { continue }
        $dataPath = Join-Path -Path $folder -ChildPath ('{0}_{1}.csv' -f $base, ($name -replace '[^A-Za-z0-9]+', ''))
        $rows | Export-Csv -LiteralPath $dataPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        $dataPaths += $dataPath
    }

    Write-Host ''
    Write-Host ' Results saved:' -ForegroundColor Green
    Write-Host ('   {0}' -f $jsonPath) -ForegroundColor Gray
    Write-Host ('   {0}' -f $csvPath) -ForegroundColor Gray
    foreach ($p in $dataPaths) { Write-Host ('   {0}' -f $p) -ForegroundColor Gray }
    Write-MSPLog -Message ('Exported: {0}; {1}; {2}' -f $jsonPath, $csvPath, ($dataPaths -join '; '))
    return [pscustomobject]@{ Json = $jsonPath; FindingsCsv = $csvPath; DataCsv = $dataPaths }
}

function Get-MSPRmmExitCode {
    <#
        RMM exit code: 3 could not run, 2 any FAIL, 1 any WARN, 3 any ERROR (with no FAIL or WARN),
        0 only PASS / INFO / SKIPPED. A FAIL outranks an ERROR so a confirmed problem is never
        reported as "check broken"; the summary line still shows the ERROR count.
    #>
    param([switch]$CouldNotRun)
    $c = Get-MSPSummaryCount
    if ($CouldNotRun) { return 3 }
    if ($c['FAIL'] -gt 0) { return 2 }
    if ($c['WARN'] -gt 0) { return 1 }
    if ($c['ERROR'] -gt 0) { return 3 }
    return 0
}

function Complete-MSPRun {
    <#
        Ends the run: prints the summary and ticket block, exports if -OutputPath was given,
        and writes the end time to the log. Findings never change the exit code; the exit
        code only says whether the script itself ran.
        RMM mode: also saves the JSON result to the results folder (Get-MSPResultFolder; the
        newest 10 per script are kept), prints the one-line summary "<CheckId> WARN=n FAIL=n
        ERROR=n" as the last line on stdout, and ENDS THE SCRIPT with the RMM exit code
        (Get-MSPRmmExitCode). -CouldNotRun marks a run that stopped before its checks.
    #>
    [CmdletBinding()]
    param(
        [string]$OutputPath,
        [switch]$PassThru,
        [switch]$CouldNotRun
    )
    $run = $script:MSPRun
    $run.EndTime = Get-Date
    Write-MSPSummary
    if ($OutputPath) {
        try {
            $null = Export-MSPResult -OutputPath $OutputPath
        }
        catch {
            Write-Host (' Could not save results to "{0}": {1}' -f $OutputPath, $_.Exception.Message) -ForegroundColor Red
            Write-Host ' The console output and log above are still complete.' -ForegroundColor Red
            Write-MSPLog -Level ERROR -Message ('Export failed: {0}' -f $_.Exception.Message)
        }
    }
    $counts = Get-MSPSummaryCount
    $duration = [int]($run.EndTime - $run.StartTime).TotalSeconds
    Write-MSPLog -Message ('===== END {0} | duration {1}s | PASS {2} WARN {3} FAIL {4} INFO {5} SKIPPED {6} ERROR {7} =====' -f `
            $run.EndTime.ToString('yyyy-MM-dd HH:mm:ss'), $duration, $counts['PASS'], $counts['WARN'], $counts['FAIL'], $counts['INFO'], $counts['SKIPPED'], $counts['ERROR'])
    if ($run.LogPath -and -not $run.LogFailed) {
        Write-Host (' Log file: {0}' -f $run.LogPath) -ForegroundColor DarkGray
    }
    Write-Host ''
    if ($run.Rmm) {
        $code = Get-MSPRmmExitCode -CouldNotRun:$CouldNotRun
        try {
            $folder = Initialize-MSPResultFolder
            $saved = Export-MSPResult -OutputPath $folder -JsonOnly
            if ((Get-MSPPlatform) -ne 'Windows') { & chmod 600 $saved.Json }
            Limit-MSPResultHistory -Folder $folder -ScriptName $run.ScriptName
        }
        catch {
            Write-Host (' Could not save the RMM result to "{0}": {1}' -f (Get-MSPResultFolder), $_.Exception.Message)
            Write-MSPLog -Level ERROR -Message ('RMM result not saved: {0}' -f $_.Exception.Message)
            $code = 3
        }
        Write-MSPLog -Message ('RMM exit code {0}' -f $code)
        [Console]::Out.WriteLine(('{0} WARN={1} FAIL={2} ERROR={3}' -f $run.CheckId, $counts['WARN'], $counts['FAIL'], $counts['ERROR']))
        exit $code
    }
    if ($PassThru) { return (Get-MSPResultObject) }
}
#endregion MSPHelper:Core
#endregion MSPToolkit (generated)

$ScriptVersion = '1.0.0'
Initialize-MSPRun -ScriptName 'Get-ADHealthReport' -ScriptVersion $ScriptVersion -CheckId 'E5' -RiskLevel 'Read-Only' `
    -Parameters $PSBoundParameters -Description 'Active Directory health of this domain controller (read-only)' `
    -AdminSections @('dcdiag', 'repadmin', 'the NTDS registry key')
# Number ranges are checked here, not with [ValidateRange], so a wrong value gets a plain message
# and a clean exit 1 instead of a parameter-binding error.
if (-not (Test-MSPParameterRange -Bound $PSBoundParameters -Range ([ordered]@{ MaxReplicationHours = 1, 168 }))) {
    Complete-MSPRun -OutputPath $OutputPath -CouldNotRun
    exit 1
}

$now = Get-Date
# dcdiag tests that fail on any recent error in an event log: real problems, but not an outage.
$eventTests = @('SystemLog', 'DFSREvent', 'KccEvent', 'FrsEvent')
# Domain controller services: name, display name, needed only when installed.
$dcServices = @(
    @{ Name = 'NTDS'; Label = 'Active Directory Domain Services'; Optional = $false }
    @{ Name = 'Netlogon'; Label = 'Netlogon'; Optional = $false }
    @{ Name = 'Kdc'; Label = 'Kerberos Key Distribution Center'; Optional = $false }
    @{ Name = 'ADWS'; Label = 'Active Directory Web Services'; Optional = $false }
    @{ Name = 'DFSR'; Label = 'DFS Replication (SYSVOL)'; Optional = $false }
    @{ Name = 'W32Time'; Label = 'Windows Time'; Optional = $false }
    @{ Name = 'DNS'; Label = 'DNS Server'; Optional = $true }
)
$levelNames = @{
    '0' = 'Windows 2000'; '1' = 'Windows Server 2003 interim'; '2' = 'Windows Server 2003'; '3' = 'Windows Server 2008'
    '4' = 'Windows Server 2008 R2'; '5' = 'Windows Server 2012'; '6' = 'Windows Server 2012 R2'; '7' = 'Windows Server 2016'; '10' = 'Windows Server 2025'
}

function Get-LevelNumber {
    <# Functional level as a number from the AD module's text value (Windows2016Domain, Windows2008R2Forest, ...) or a number. #>
    param($Value)
    $text = [string]$Value
    $n = 0
    if ([int]::TryParse($text, [ref]$n)) { return $n }
    $map = [ordered]@{ '2025' = 10; '2016' = 7; '2012R2' = 6; '2012' = 5; '2008R2' = 4; '2008' = 3; '2003Interim' = 1; '2003' = 2; '2000' = 0 }
    foreach ($k in $map.Keys) { if ($text -match ('Windows{0}(Domain|Forest)' -f $k)) { return $map[$k] } }
    return -1
}

function ConvertTo-DateOrNull {
    <# repadmin writes "yyyy-MM-dd HH:mm:ss" (or "0" for never); anything else is $null. #>
    param([string]$Text)
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($Text.Trim(), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeLocal, [ref]$d)) { return $d }
    return $null
}

# =========================================================================================
Write-MSPSection -Title 'Domain controller'
# =========================================================================================
$isDc = $false
$computer = $env:COMPUTERNAME
$domainName = ''
Invoke-MSPCheck -Name 'Domain controller' -Category 'Setup' -ScriptBlock {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    if ([int]$cs.DomainRole -lt 4) {
        Skip-MSPCheck -Reason 'This computer is not a domain controller; Active Directory health is read on the domain controllers.' `
            -Recommendation 'Run this script on each domain controller.'
    }
    $script:isDc = $true
    $script:computer = [string]$cs.Name
    $script:domainName = [string]$cs.Domain
    $role = 'Domain controller'
    if ([int]$cs.DomainRole -eq 5) { $role = 'Primary domain controller (PDC emulator)' }
    Add-MSPFinding -Check 'Domain controller' -Category 'Setup' -Status INFO -Target $script:computer `
        -Detail ('{0} of {1}.' -f $role, $cs.Domain)
}
if (-not $isDc) {
    Complete-MSPRun -OutputPath $OutputPath
    exit 0
}

# =========================================================================================
Write-MSPSection -Title 'Services'
# =========================================================================================
Invoke-MSPCheck -Name 'Domain controller services' -Category 'Services' -ScriptBlock {
    $rows = foreach ($s in $dcServices) {
        $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
        if (-not $svc) {
            if ($s.Optional) { continue }
            [pscustomobject]@{ Service = $s.Name; DisplayName = $s.Label; Status = 'Not installed'; StartType = '' }
            continue
        }
        [pscustomobject]@{ Service = $s.Name; DisplayName = $s.Label; Status = [string]$svc.Status; StartType = [string]$svc.StartType }
    }
    $rows = @($rows)
    Add-MSPData -Name 'Services' -Rows $rows
    $down = @($rows | Where-Object { $_.Status -ne 'Running' })
    $manual = @($rows | Where-Object { $_.Status -eq 'Running' -and $_.StartType -notmatch '^Automatic' })
    if ($down.Count -gt 0) {
        Add-MSPFinding -Check 'Domain controller services' -Category 'Services' -Target $computer -Status FAIL -Severity High `
            -Detail ('Not running: {0}.' -f ((@($down | ForEach-Object { '{0} ({1})' -f $_.DisplayName, $_.Status })) -join ', ')) `
            -Recommendation 'Start the service (Services console or Start-Service) and check the System and Directory Service logs for why it stopped. A domain controller without these services fails sign-ins, Group Policy or replication.'
    }
    else {
        Add-MSPFinding -Check 'Domain controller services' -Category 'Services' -Target $computer -Status PASS `
            -Detail ('All {0} running: {1}.' -f $rows.Count, ((@($rows | ForEach-Object { $_.Service })) -join ', '))
    }
    if ($manual.Count -gt 0) {
        Add-MSPFinding -Check 'Service start type' -Category 'Services' -Target $computer -Status WARN -Severity Medium `
            -Detail ('Running but not set to start automatically: {0}.' -f ((@($manual | ForEach-Object { '{0} ({1})' -f $_.DisplayName, $_.StartType })) -join ', ')) `
            -Recommendation 'Set them to Automatic, or they will not come back after the next restart.'
    }
}

# =========================================================================================
Write-MSPSection -Title 'dcdiag'
# =========================================================================================
if ($SkipDcDiag) {
    Add-MSPFinding -Check 'dcdiag' -Category 'Diagnostics' -Target $computer -Status SKIPPED -Detail 'Not run: -SkipDcDiag was given.'
}
else {
    Invoke-MSPCheck -Name 'dcdiag' -Category 'Diagnostics' -RequiresAdmin -AdminReason 'dcdiag needs administrator rights on a domain controller.' -ScriptBlock {
        if (-not (Get-Command -Name dcdiag -ErrorAction SilentlyContinue)) {
            Skip-MSPCheck -Reason 'dcdiag is not installed on this server.' -Recommendation 'It comes with the AD DS role and RSAT; run it by hand from a computer that has it.'
        }
        Write-Host '  Running dcdiag (one to two minutes)...' -ForegroundColor Cyan
        $dcdiagArgs = @(('/s:{0}' -f $computer))
        $out = @(& dcdiag @dcdiagArgs 2>&1 | ForEach-Object { [string]$_ })
        $rows = foreach ($line in $out) {
            if ($line -match '\.\.\.+\s*(?<target>\S+)\s+(?<result>passed|failed)\s+test\s+(?<test>\S+)') {
                [pscustomobject]@{ Target = $Matches['target']; Test = $Matches['test']; Result = $Matches['result'] }
            }
        }
        $rows = @($rows)
        if ($rows.Count -eq 0) {
            Skip-MSPCheck -Reason 'The dcdiag result could not be read (non-English display language, or dcdiag stopped early).' `
                -Recommendation ('Run dcdiag /s:{0} by hand and read the "failed test" lines.' -f $computer)
        }
        Add-MSPData -Name 'DcDiag' -Rows $rows
        $failed = @($rows | Where-Object { $_.Result -eq 'failed' })
        $serious = @($failed | Where-Object { $eventTests -notcontains $_.Test })
        $events = @($failed | Where-Object { $eventTests -contains $_.Test })
        $evidence = @{ Tests = $rows.Count; Failed = $failed.Count }
        if ($serious.Count -gt 0) {
            Add-MSPFinding -Check 'dcdiag' -Category 'Diagnostics' -Target $computer -Status FAIL -Severity High -Evidence $evidence `
                -Detail ('{0} of {1} test(s) failed: {2}.' -f $serious.Count, $rows.Count, ((@($serious | ForEach-Object { '{0} ({1})' -f $_.Test, $_.Target })) -join ', ')) `
                -Recommendation ('Run dcdiag /s:{0} /test:<name> /v for each failed test and fix the cause it reports. Connectivity, Replications, Advertising, NetLogons, MachineAccount and Services failures affect sign-ins.' -f $computer)
        }
        elseif ($events.Count -eq 0) {
            Add-MSPFinding -Check 'dcdiag' -Category 'Diagnostics' -Target $computer -Status PASS -Evidence $evidence -Detail ('All {0} tests passed.' -f $rows.Count)
        }
        if ($events.Count -gt 0) {
            Add-MSPFinding -Check 'dcdiag event-log tests' -Category 'Diagnostics' -Target $computer -Status WARN -Severity Medium -Evidence $evidence `
                -Detail ('Failed: {0}. These tests fail when the log holds any recent error, which is often an old or one-off problem.' -f ((@($events | ForEach-Object { $_.Test })) -join ', ')) `
                -Recommendation 'Read the errors from the last 24 hours in those logs (System, DFS Replication, Directory Service). Errors that keep repeating need fixing; a single old one does not.'
        }
    }
}

# =========================================================================================
Write-MSPSection -Title 'Replication'
# =========================================================================================
Invoke-MSPCheck -Name 'Inbound replication' -Category 'Replication' -RequiresAdmin -AdminReason 'repadmin needs administrator rights on a domain controller.' -ScriptBlock {
    if (-not (Get-Command -Name repadmin -ErrorAction SilentlyContinue)) {
        Skip-MSPCheck -Reason 'repadmin is not installed on this server.' -Recommendation 'It comes with the AD DS role and RSAT.'
    }
    $repadminArgs = @('/showrepl', $computer, '/csv')
    $out = @(& repadmin @repadminArgs 2>&1 | ForEach-Object { [string]$_ })
    $csv = @($out | Where-Object { $_ -match '^showrepl_(COLUMNS|INFO),' })
    if ($csv.Count -eq 0) {
        $first = ($out | Where-Object { $_.Trim() } | Select-Object -First 1)
        throw ('repadmin returned no replication data: {0}' -f $first)
    }
    $items = @($csv | ConvertFrom-Csv | Where-Object { $_.'showrepl_COLUMNS' -eq 'showrepl_INFO' })
    if ($items.Count -eq 0) {
        Add-MSPFinding -Check 'Inbound replication' -Category 'Replication' -Target $computer -Status INFO `
            -Detail 'No inbound replication partners: this is the only domain controller of the forest.'
        return
    }
    $limit = $now.AddHours(-$MaxReplicationHours)
    $rows = foreach ($i in $items) {
        $fails = 0
        $null = [int]::TryParse([string]$i.'Number of Failures', [ref]$fails)
        $success = ConvertTo-DateOrNull ([string]$i.'Last Success Time')
        [pscustomobject]@{
            NamingContext = [string]$i.'Naming Context'; SourceDsa = [string]$i.'Source DSA'; SourceSite = [string]$i.'Source DSA Site'
            Failures = $fails; LastSuccess = $(if ($success) { $success.ToString('yyyy-MM-dd HH:mm') } else { 'never' })
            LastFailureStatus = [string]$i.'Last Failure Status'
            Problem = [bool]($fails -gt 0 -or -not $success -or $success -lt $limit)
        }
    }
    $rows = @($rows)
    Add-MSPData -Name 'Replication' -Rows $rows
    $bad = @($rows | Where-Object { $_.Problem })
    $partners = @($rows | ForEach-Object { $_.SourceDsa } | Sort-Object -Unique)
    $evidence = @{ Links = $rows.Count; Partners = $partners.Count; Problems = $bad.Count; MaxReplicationHours = $MaxReplicationHours }
    if ($bad.Count -gt 0) {
        $text = @($bad | Select-Object -First 5 | ForEach-Object { '{0} from {1} ({2} failure(s), last success {3}, status {4})' -f $_.NamingContext, $_.SourceDsa, $_.Failures, $_.LastSuccess, $_.LastFailureStatus })
        Add-MSPFinding -Check 'Inbound replication' -Category 'Replication' -Target $computer -Status FAIL -Severity High -Evidence $evidence `
            -Detail ('{0} of {1} replication link(s) failing or not replicated in {2} h: {3}.' -f $bad.Count, $rows.Count, $MaxReplicationHours, ($text -join '; ')) `
            -Recommendation ('Run repadmin /showrepl {0} and repadmin /replsummary for the error text, check that the partners are online and resolve in DNS, then repadmin /syncall /AdeP once fixed. Replication stopped for longer than the tombstone lifetime (usually 180 days) needs the partner rebuilt.' -f $computer)
    }
    else {
        Add-MSPFinding -Check 'Inbound replication' -Category 'Replication' -Target $computer -Status PASS -Evidence $evidence `
            -Detail ('{0} link(s) from {1} partner(s), all replicated within {2} h without failures.' -f $rows.Count, $partners.Count, $MaxReplicationHours)
    }
}

# =========================================================================================
Write-MSPSection -Title 'SYSVOL'
# =========================================================================================
Invoke-MSPCheck -Name 'SYSVOL replication' -Category 'SYSVOL' -ScriptBlock {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating SysVols'
    $state = $null
    $item = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    if ($item) { $state = $item.LocalState }
    $frs = Get-Service -Name 'NtFrs' -ErrorAction SilentlyContinue
    if ([string]$state -eq '3' -or ($null -eq $state -and -not ($frs -and [string]$frs.Status -eq 'Running'))) {
        Add-MSPFinding -Check 'SYSVOL replication' -Category 'SYSVOL' -Target $computer -Status PASS -Detail 'SYSVOL is replicated with DFS Replication.'
        return
    }
    Add-MSPFinding -Check 'SYSVOL replication' -Category 'SYSVOL' -Target $computer -Status FAIL -Severity High `
        -Evidence @{ MigrationState = [string]$state } `
        -Detail ('SYSVOL is still replicated with FRS (migration state {0}). FRS is not supported on Windows Server 2019 and later, which cannot join this domain until it is migrated.' -f $(if ($null -eq $state) { 'not started' } else { $state })) `
        -Recommendation 'Migrate SYSVOL to DFS Replication with dfsrmig (/setglobalstate 1, 2, then 3, checking /getmigrationstate between steps), after confirming replication is healthy.'
}
Invoke-MSPCheck -Name 'SYSVOL and NETLOGON shares' -Category 'SYSVOL' -ScriptBlock {
    $shares = @(Get-CimInstance -ClassName Win32_Share -ErrorAction Stop | ForEach-Object { ([string]$_.Name).ToUpperInvariant() })
    $missing = @('SYSVOL', 'NETLOGON' | Where-Object { $shares -notcontains $_ })
    if ($missing.Count -gt 0) {
        Add-MSPFinding -Check 'SYSVOL and NETLOGON shares' -Category 'SYSVOL' -Target $computer -Status FAIL -Severity High `
            -Detail ('Not shared: {0}. Computers that use this domain controller get no Group Policy or logon scripts.' -f ($missing -join ', ')) `
            -Recommendation 'Usually SYSVOL has not finished its first replication (DFS Replication event 4614 without 4604) or Netlogon is stopped. Check the DFS Replication log; do not create the shares by hand.'
    }
    else {
        Add-MSPFinding -Check 'SYSVOL and NETLOGON shares' -Category 'SYSVOL' -Target $computer -Status PASS -Detail 'SYSVOL and NETLOGON are shared.'
    }
}

# =========================================================================================
Write-MSPSection -Title 'Domain and forest'
# =========================================================================================
$adModule = $false
$domain = $null
$forest = $null
$dcNames = @()
Invoke-MSPCheck -Name 'ActiveDirectory module' -Category 'Setup' -ScriptBlock {
    if (-not (Get-Command -Name Get-ADDomain -ErrorAction SilentlyContinue)) {
        Skip-MSPCheck -Reason 'The ActiveDirectory PowerShell module is not available, so FSMO roles, the Recycle Bin and functional levels could not be read.' `
            -Recommendation 'Add it with Install-WindowsFeature RSAT-AD-PowerShell (it comes with the AD DS role).'
    }
    $script:domain = Get-ADDomain -Server $computer -ErrorAction Stop
    $script:forest = Get-ADForest -Server $computer -ErrorAction Stop
    $script:dcNames = @(Get-ADDomainController -Filter * -Server $computer -ErrorAction Stop | ForEach-Object { ([string]$_.HostName).ToLowerInvariant() })
    $script:adModule = $true
}
function Assert-AdModule { if (-not $script:adModule) { Skip-MSPCheck -Reason 'The domain could not be read (see "ActiveDirectory module").' -Recommendation 'Run on a domain controller with the ActiveDirectory module.' } }

Invoke-MSPCheck -Name 'FSMO roles' -Category 'Domain' -ScriptBlock {
    Assert-AdModule
    $roles = [ordered]@{
        'Schema master' = [string]$forest.SchemaMaster; 'Domain naming master' = [string]$forest.DomainNamingMaster
        'PDC emulator' = [string]$domain.PDCEmulator; 'RID master' = [string]$domain.RIDMaster; 'Infrastructure master' = [string]$domain.InfrastructureMaster
    }
    $rows = foreach ($r in $roles.Keys) { [pscustomobject]@{ Role = $r; Holder = $roles[$r] } }
    Add-MSPData -Name 'Fsmo' -Rows @($rows)
    # Forest-wide roles may sit in another domain of the forest; only this domain's holders are checked against its DCs.
    $domainRoles = @('PDC emulator', 'RID master', 'Infrastructure master')
    $orphans = @($rows | Where-Object { $domainRoles -contains $_.Role -and $dcNames -notcontains $_.Holder.ToLowerInvariant() })
    $text = (@($rows | ForEach-Object { '{0}: {1}' -f $_.Role, $_.Holder })) -join '; '
    if ($orphans.Count -gt 0) {
        Add-MSPFinding -Check 'FSMO roles' -Category 'Domain' -Target $domainName -Status FAIL -Severity High `
            -Detail ('Held by a server that is not a current domain controller: {0}. All roles: {1}.' -f ((@($orphans | ForEach-Object { '{0} ({1})' -f $_.Role, $_.Holder })) -join ', '), $text) `
            -Recommendation 'The holder was probably removed without moving its roles. If it is gone for good, seize the roles onto a healthy domain controller (Move-ADDirectoryServerOperationMasterRole -Force) and clean up its metadata.'
    }
    else {
        Add-MSPFinding -Check 'FSMO roles' -Category 'Domain' -Target $domainName -Status INFO -Detail $text
    }
}

Invoke-MSPCheck -Name 'PDC emulator time source' -Category 'Time' -ScriptBlock {
    Assert-AdModule
    $type = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction Stop).Type
    $isPdc = ([string]$domain.PDCEmulator).ToLowerInvariant().Split('.')[0] -eq $computer.ToLowerInvariant()
    $evidence = @{ Type = $type; PdcEmulator = [string]$domain.PDCEmulator }
    if ($isPdc) {
        if ($type -eq 'NTP' -or $type -eq 'AllSync') {
            Add-MSPFinding -Check 'PDC emulator time source' -Category 'Time' -Target $computer -Status PASS -Evidence $evidence -Detail ('This is the PDC emulator and takes its time from an outside source ({0}).' -f $type)
        }
        else {
            Add-MSPFinding -Check 'PDC emulator time source' -Category 'Time' -Target $computer -Status WARN -Severity Medium -Evidence $evidence `
                -Detail ('This is the PDC emulator but its time type is {0}, not an outside NTP source; the whole domain takes its time from it.' -f $type) `
                -Recommendation 'w32tm /config /manualpeerlist:"pool.ntp.org" /syncfromflags:manual /reliable:yes /update, then w32tm /resync. On a virtual machine, also turn off the host time synchronization for it.'
        }
    }
    elseif ($type -eq 'NT5DS') {
        Add-MSPFinding -Check 'PDC emulator time source' -Category 'Time' -Target $computer -Status PASS -Evidence $evidence -Detail 'This domain controller takes its time from the domain hierarchy (NT5DS), as it should.'
    }
    else {
        Add-MSPFinding -Check 'PDC emulator time source' -Category 'Time' -Target $computer -Status WARN -Severity Low -Evidence $evidence `
            -Detail ('This domain controller is not the PDC emulator ({0}) but its time type is {1}, not the domain hierarchy (NT5DS).' -f $domain.PDCEmulator, $type) `
            -Recommendation 'w32tm /config /syncfromflags:domhier /update, then w32tm /resync. Only the PDC emulator should use an outside source.'
    }
}

Invoke-MSPCheck -Name 'DNS client settings' -Category 'DNS' -ScriptBlock {
    $configs = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction Stop | Where-Object { @($_.DNSServerSearchOrder).Count -gt 0 })
    if ($configs.Count -eq 0) {
        Add-MSPFinding -Check 'DNS client settings' -Category 'DNS' -Target $computer -Status WARN -Severity Medium -Detail 'No network adapter has DNS servers set.' `
            -Recommendation 'Set a domain controller running DNS as the preferred DNS server, and this server''s own address or 127.0.0.1 as the alternate.'
        return
    }
    $own = @($configs | ForEach-Object { @($_.IPAddress) } | Where-Object { $_ })
    $first = [string]@($configs[0].DNSServerSearchOrder)[0]
    $servers = (@($configs | ForEach-Object { @($_.DNSServerSearchOrder) }) -join ', ')
    $evidence = @{ DnsServers = $servers; DomainControllers = $dcNames.Count }
    $self = ($first -eq '127.0.0.1' -or $first -eq '::1' -or $own -contains $first)
    if ($dcNames.Count -gt 1 -and $self) {
        Add-MSPFinding -Check 'DNS client settings' -Category 'DNS' -Target $computer -Status WARN -Severity Low -Evidence $evidence `
            -Detail ('The preferred DNS server is this server itself ({0}); DNS servers in order: {1}.' -f $first, $servers) `
            -Recommendation 'With more than one domain controller, point the preferred DNS server at another domain controller and use this one (or 127.0.0.1) as the alternate, so it can find its partners after a restart.'
    }
    else {
        Add-MSPFinding -Check 'DNS client settings' -Category 'DNS' -Target $computer -Status PASS -Evidence $evidence -Detail ('DNS servers in order: {0}.' -f $servers)
    }
    $fqdn = '{0}.{1}' -f $computer, $domainName
    try { $null = Resolve-DnsName -Name $fqdn -Type A -DnsOnly -ErrorAction Stop }
    catch {
        Add-MSPFinding -Check 'DNS record' -Category 'DNS' -Target $computer -Status FAIL -Severity High `
            -Detail ('{0} does not resolve: {1}' -f $fqdn, $_.Exception.Message) `
            -Recommendation 'Run ipconfig /registerdns and restart Netlogon (which registers the domain controller records), then check the zone in DNS Manager.'
    }
}

Invoke-MSPCheck -Name 'AD database' -Category 'Database' -RequiresAdmin -AdminReason 'The NTDS settings can only be read as administrator.' -ScriptBlock {
    $params = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop
    $file = [string]$params.'DSA Database File'
    $sizeText = 'size unknown'
    $evidence = @{ File = $file }
    if ($file -and (Test-Path -LiteralPath $file)) {
        $mb = [math]::Round((Get-Item -LiteralPath $file -ErrorAction Stop).Length / 1MB)
        $sizeText = '{0} MB' -f $mb
        $evidence['SizeMB'] = $mb
    }
    Add-MSPFinding -Check 'AD database' -Category 'Database' -Target $computer -Status INFO -Evidence $evidence -Detail ('{0}, {1}.' -f $file, $sizeText)
}

Invoke-MSPCheck -Name 'AD Recycle Bin' -Category 'Domain' -ScriptBlock {
    Assert-AdModule
    $feature = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -Server $computer -ErrorAction Stop
    if ($feature -and @($feature.EnabledScopes).Count -gt 0) {
        Add-MSPFinding -Check 'AD Recycle Bin' -Category 'Domain' -Target $forest.Name -Status PASS -Detail 'The AD Recycle Bin is on.'
    }
    else {
        Add-MSPFinding -Check 'AD Recycle Bin' -Category 'Domain' -Target $forest.Name -Status WARN -Severity Low `
            -Detail 'The AD Recycle Bin is off: a deleted user, group or computer can only be restored from a backup, without its group memberships.' `
            -Recommendation ('Turn it on once (it cannot be turned off again): Enable-ADOptionalFeature "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target {0}. Needs the forest at Windows Server 2008 R2 level or later.' -f $forest.Name)
    }
}

Invoke-MSPCheck -Name 'Functional levels' -Category 'Domain' -ScriptBlock {
    Assert-AdModule
    $d = Get-LevelNumber $domain.DomainMode
    $f = Get-LevelNumber $forest.ForestMode
    $dName = $levelNames[[string]$d]; if (-not $dName) { $dName = [string]$domain.DomainMode }
    $fName = $levelNames[[string]$f]; if (-not $fName) { $fName = [string]$forest.ForestMode }
    $text = 'Domain {0}, forest {1}.' -f $dName, $fName
    $evidence = @{ DomainMode = [string]$domain.DomainMode; ForestMode = [string]$forest.ForestMode }
    if (($d -ge 0 -and $d -le 4) -or ($f -ge 0 -and $f -le 4)) {
        Add-MSPFinding -Check 'Functional levels' -Category 'Domain' -Target $domainName -Status WARN -Severity Low -Evidence $evidence `
            -Detail ('{0} Levels of Windows Server 2008 R2 or older keep older protocols in use and block newer features.' -f $text) `
            -Recommendation 'Once every domain controller runs Windows Server 2016 or later and SYSVOL uses DFS Replication, raise the domain and then the forest level (Active Directory Domains and Trusts).'
    }
    else {
        Add-MSPFinding -Check 'Functional levels' -Category 'Domain' -Target $domainName -Status INFO -Evidence $evidence -Detail $text
    }
}

Complete-MSPRun -OutputPath $OutputPath
