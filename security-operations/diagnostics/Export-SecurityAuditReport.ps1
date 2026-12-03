<#
.SYNOPSIS
    Builds one self-contained HTML security audit report from the JSON results of the home
    network audit scripts: executive summary, prioritized remediation, per-device findings.

.DESCRIPTION
    Reads every toolkit JSON file (schema 1.0 or 2.0) in -InputPath, for example the folder written by
    Invoke-HomeAuditBundle.ps1 or run-home-audit-bundle.sh, and writes a single HTML file with no
    external links, scripts or images, so it can be emailed, printed or saved as PDF from the
    browser. Windows, macOS and Linux results can be mixed: scripts are matched by their catalog
    ID (A1-A8), so get-endpoint-security-status-macos.sh and Get-EndpointSecurityStatus.ps1 fill
    the same row.

    Report sections
      Executive summary     Overall rating, issue counts by priority, the most important items.
      Coverage              Which checks (A1-A8) ran on which device, as administrator or not,
                            and any script that failed to run (from the bundle's own results).
      Remediation plan      Every FAIL/WARN item grouped Critical / High / Medium / Low, with the
                            recommended action and every device/target it affects.
      Router checklist      Answers from the router check's (A7) guided checklist, any platform.
      Other devices         A checklist to work through by hand for phones, tablets, TVs,
                            consoles and smart-home devices, which the scripts cannot check,
                            with the devices the network map (A2) found on the network.
      Per-device findings   Issues first, then all results per script (collapsed).
      Could not check       ERROR (the check itself failed to run) and SKIPPED (for example
                            needs administrator) are listed separately from FAIL: they are gaps
                            in coverage, not problems found.

    When the same script ran more than once on the same computer, only the newest result is used.

    Results from older script versions are matched to the current check names, so the same
    check is one remediation item whatever version or platform produced it: schema 1.0 IDs
    (Get-EndpointSecurityStatus:Encryption:...) become 2.0 IDs (A1.Encryption....), and checks
    renamed since (A1 2.2.0: "Windows drive encryption" -> "System drive encryption", "Windows
    Update last scan" -> "Last update scan"; A6 1.2.0: "Windows version (support)" -> "OS version
    (support)") are reported under the new name.

.PARAMETER InputPath
    Folder containing the JSON result files.

.PARAMETER TechnicianName
    Name shown on the report as the technician who performed the audit.

.PARAMETER ClientName
    Optional client/household name for the report title.

.PARAMETER ReportPath
    Optional full path of the HTML file. Default: SecurityAuditReport_<yyyyMMdd-HHmm>.html in -InputPath.

.PARAMETER Recurse
    Also read JSON files in sub-folders of -InputPath (for example one folder per PC).

.EXAMPLE
    .\Export-SecurityAuditReport.ps1 -InputPath C:\Temp\HomeAudit_PC1_20261016-1900 -TechnicianName "J. Smith"

.EXAMPLE
    .\Export-SecurityAuditReport.ps1 -InputPath D:\Audits\Smith -Recurse -ClientName "Smith household" -TechnicianName "J. Smith"
    Combines several PCs' result folders into one report.

.NOTES
    Purpose       : Turn raw audit results into a client-ready report with a prioritized fix list.
    Use Case      : Final step of a home network security audit.
    Scope         : Reads JSON files in -InputPath; writes one HTML file. No system or network access.
    Risk Level    : Read-Only -- reads result files and writes the report file only.
    Prerequisites : Windows PowerShell 5.1 or PowerShell 7 (Windows, macOS, Linux) | Admin: No |
                    Modules: none
    Version       : 1.3.2
    Limitations   : Reports only what the scripts found at the time they ran; it is not a
                    penetration test. Files that are not toolkit schema 1.0 or 2.0 are skipped (listed
                    in the console and log). Router settings marked "Not verified" were not seen.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TechnicianName,
    [string]$ClientName = '',
    [string]$ReportPath,
    [switch]$Recurse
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

$ScriptVersion = '1.3.2'
Initialize-MSPRun -ScriptName 'Export-SecurityAuditReport' -ScriptVersion $ScriptVersion -CheckId 'A9' -RiskLevel 'Read-Only' `
    -Parameters $PSBoundParameters -Description 'HTML security audit report from toolkit JSON results'

# The audit checks in run order (catalog ID), with a plain-English name for the report. The
# same ID covers the Windows, macOS and Linux script.
$auditScripts = [ordered]@{
    'A1' = 'Computer security settings'
    'A2' = 'Devices on the network'
    'A3' = 'Wi-Fi security'
    'A4' = 'Open ports'
    'A5' = 'Web browsers'
    'A6' = 'Updates and end of support'
    'A7' = 'Router'
    'A8' = 'Device and software inventory'
}
$severityRank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }

# Catalog IDs by script name: for schema 1.0 files (Windows only, no CheckId recorded) and for
# the per-script lines in the bundle results (Invoke-HomeAuditBundle, run-home-audit-bundle.sh).
$scriptCheckIds = @{
    'Get-EndpointSecurityStatus'          = 'A1'
    'Get-HomeNetworkMap'                  = 'A2'
    'Get-WiFiSecurityAudit'               = 'A3'
    'Get-OpenPortScan'                    = 'A4'
    'Get-BrowserSecurityCheck'            = 'A5'
    'Get-WindowsUpdateCompliance'         = 'A6'
    'Get-RouterSecurityCheck'             = 'A7'
    'Get-HomeDeviceInventory'             = 'A8'
    'get-endpoint-security-status-macos'  = 'A1'
    'get-endpoint-security-status-linux'  = 'A1'
    'get-home-network-map'                = 'A2'
    'get-wifi-security-audit-macos'       = 'A3'
    'get-wifi-security-audit-linux'       = 'A3'
    'get-open-port-scan'                  = 'A4'
    'get-browser-security-check'          = 'A5'
    'get-update-compliance-macos'         = 'A6'
    'get-update-compliance-linux'         = 'A6'
    'get-router-security-check'           = 'A7'
    'get-home-device-inventory'           = 'A8'
}

function Get-AreaName {
    <# Plain-English name for a catalog ID, or the script name for anything else. #>
    param([string]$CheckId, [string]$ScriptName)
    if ($CheckId -and $auditScripts.Contains($CheckId)) { return $auditScripts[$CheckId] }
    if ($scriptCheckIds.ContainsKey($ScriptName)) { return $auditScripts[$scriptCheckIds[$ScriptName]] }
    return $ScriptName
}

# Manual checklist for devices the scripts cannot run on. Group = the heading in the report;
# Types = the A2 DeviceType values that belong to it.
$deviceChecklist = @(
    [pscustomobject]@{
        Group = 'Phones and tablets (iPhone, iPad, Android)'
        Types = @('Phone / tablet', 'Phone / tablet / laptop (private MAC)')
        Items = @(
            @('Software is up to date and automatic updates are on', 'iOS/iPadOS: Settings > General > Software Update. Android: Settings > System > Software update, and Google Play system update. A device that no longer gets updates should be replaced or kept off sensitive accounts.'),
            @('Screen lock with a passcode (not swipe only)', 'iOS: Settings > Face ID/Touch ID & Passcode. Android: Settings > Security > Screen lock.'),
            @('Find My / Find My Device is on', 'iOS: Settings > [name] > Find My. Android: Settings > Security > Find My Device.'),
            @('Apple ID / Google account uses two-factor authentication', 'iOS: Settings > [name] > Sign-In & Security. Android: myaccount.google.com > Security.'),
            @('Apps come only from the App Store / Google Play', 'Android: Settings > Apps > Special app access > Install unknown apps: off for every app. Remove apps the client does not recognize.'),
            @('No unknown management or VPN profiles', 'iOS: Settings > General > VPN & Device Management. Android: Settings > Security > Device admin apps. Remove anything the client (or their employer) did not set up.')
        )
    }
    [pscustomobject]@{
        Group = 'Smart TVs and streaming boxes'
        Types = @('TV / streaming')
        Items = @(
            @('Automatic software updates are on', 'Settings > Support / System > Software update. TVs the maker no longer updates should not be used for banking or shopping apps.'),
            @('Viewing-data sharing (ACR) is off if the client prefers', 'Samsung: Viewing Information Services; LG: Live Plus; Vizio: Viewing Data; Roku: Smart TV experience.'),
            @('Unused apps and signed-in accounts removed', 'Sign out of services the household no longer uses.')
        )
    }
    [pscustomobject]@{
        Group = 'Game consoles'
        Types = @('Game console')
        Items = @(
            @('System updates install automatically', 'Xbox: Settings > System > Updates. PlayStation: Settings > System > System Software. Switch: System Settings > System.'),
            @('Account uses two-factor authentication', 'Microsoft, PlayStation Network and Nintendo accounts all support it.'),
            @('Purchases need a PIN or password; parental controls set for children', 'Each console''s family / parental settings.')
        )
    }
    [pscustomobject]@{
        Group = 'Smart-home devices (cameras, doorbells, speakers, plugs, thermostats)'
        Types = @('Camera / recorder', 'Smart speaker', 'Single-board computer')
        Items = @(
            @('Default password changed; the maker''s app account uses two-factor authentication', 'Cameras and video recorders with a default password are a common way in.'),
            @('Firmware updates automatically and the maker still supports the device', 'In the maker''s app. Devices past end of support should be replaced.'),
            @('Not reachable from the internet', 'No port forwards to the device on the router; UPnP off (see the Router checklist). Prefer the maker''s app over opening ports.'),
            @('On the guest or IoT network, if the router has one', 'Keeps a compromised gadget away from the household''s computers.')
        )
    }
    [pscustomobject]@{
        Group = 'Printers and network storage (NAS)'
        Types = @('Printer', 'NAS / file server')
        Items = @(
            @('Admin password changed from the default', 'Printer or NAS web page (open it from a computer on the same network).'),
            @('Firmware is current', 'The maker''s web page or app.'),
            @('Remote / cloud access off unless it is used', 'NAS: QuickConnect, myQNAPcloud, WD My Cloud remote access. Printers: Wi-Fi Direct with the default password.')
        )
    }
)

# Checks renamed in a later script version: '<CheckId>|<Category>|<old Check>' = new Check.
# Older results are reported under the new name so a report mixing versions (or platforms)
# shows each check once. Add a line here whenever a check is renamed.
$renamedChecks = @{
    'A1|Encryption|Windows drive encryption' = 'System drive encryption'   # A1 2.2.0, matches macOS/Linux
    'A1|Updates|Windows Update last scan'    = 'Last update scan'          # A1 2.2.0, matches macOS/Linux
    'A6|Lifecycle|Windows version'           = 'OS version'                # A6 1.2.0, matches macOS/Linux
    'A6|Lifecycle|Windows version support'   = 'OS version support'        # A6 1.2.0, matches macOS/Linux
}

function Get-NormalizedFinding {
    <#
        Current ID and check name for a finding from any result version. Generated IDs
        (schema 1.0 "<Script>:<Category>:<Check>", schema 2.0 "<CheckId>.<Category>.<Check>") are
        rebuilt in the 2.0 form from the current check name; IDs a script set on purpose (for
        example A2.Unidentified.<MAC>) are kept as they are.
    #>
    param([string]$Id, [string]$Category, [string]$Check, [string]$ScriptName, [string]$CheckId)
    if (-not $CheckId -and $scriptCheckIds.ContainsKey($ScriptName)) { $CheckId = $scriptCheckIds[$ScriptName] }
    $legacyId = ('{0}:{1}:{2}' -f $ScriptName, $Category, $Check) -replace '[^A-Za-z0-9:]+', '-'
    $generated = ($Id -eq $legacyId)
    if ($CheckId) { $generated = $generated -or ($Id -eq ('{0}.{1}.{2}' -f $CheckId, (ConvertTo-MSPIdPart -Text $Category), (ConvertTo-MSPIdPart -Text $Check))) }
    $newCheck = $Check
    $key = '{0}|{1}|{2}' -f $CheckId, $Category, $Check
    if ($renamedChecks.ContainsKey($key)) { $newCheck = $renamedChecks[$key] }
    $newId = $Id
    if ($generated -and $CheckId) { $newId = '{0}.{1}.{2}' -f $CheckId, (ConvertTo-MSPIdPart -Text $Category), (ConvertTo-MSPIdPart -Text $newCheck) }
    return [pscustomobject]@{ Id = $newId; Check = $newCheck; Changed = ($newId -ne $Id -or $newCheck -ne $Check) }
}

function ConvertTo-Html5Text {
    <# HTML-encodes any value. Every piece of data from the JSON files goes through this. #>
    param($Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-IssuePriority {
    <# FAIL/WARN items marked "Info" severity still need doing; list them as Low. #>
    param($Finding)
    if ($Finding.Severity -and $Finding.Severity -ne 'Info') { return [string]$Finding.Severity }
    return 'Low'
}

# =========================================================================================
Write-MSPSection -Title 'Reading results'
# =========================================================================================
$results = New-Object System.Collections.Generic.List[object]
$bundleRuns = New-Object System.Collections.Generic.List[object]
Invoke-MSPCheck -Name 'Read result files' -Category 'Input' -ScriptBlock {
    if (-not (Test-Path -LiteralPath $InputPath -PathType Container)) {
        throw ('The folder "{0}" does not exist.' -f $InputPath)
    }
    $files = @(Get-ChildItem -LiteralPath $InputPath -Filter '*.json' -File -Recurse:$Recurse -ErrorAction Stop)
    $skipped = New-Object System.Collections.Generic.List[string]
    foreach ($file in $files) {
        $data = $null
        try {
            $data = [System.IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json
        }
        catch {
            $skipped.Add(('{0} (not valid JSON)' -f $file.Name))
            continue
        }
        if (-not $data.SchemaVersion -or -not $data.ScriptName -or $null -eq $data.Findings) {
            $skipped.Add(('{0} (not a toolkit result file)' -f $file.Name))
            continue
        }
        if ($data.ScriptName -eq 'Export-SecurityAuditReport') { continue }
        $data | Add-Member -NotePropertyName SourceFile -NotePropertyValue $file.FullName -Force
        # Schema 2.0 renamed Computer/StartTime/ScriptVersion to Host/Timestamp/Version. Map 2.0
        # files onto the names used below; 1.0 files only ever came from Windows.
        if ([string]$data.SchemaVersion -like '2.*') {
            $data | Add-Member -NotePropertyName Computer -NotePropertyValue $data.Host -Force
            $data | Add-Member -NotePropertyName StartTime -NotePropertyValue $data.Timestamp -Force
            $data | Add-Member -NotePropertyName ScriptVersion -NotePropertyValue $data.Version -Force
        }
        else {
            $data | Add-Member -NotePropertyName Platform -NotePropertyValue 'Windows' -Force
        }
        if (-not $data.CheckId -and $scriptCheckIds.ContainsKey([string]$data.ScriptName)) {
            $data | Add-Member -NotePropertyName CheckId -NotePropertyValue $scriptCheckIds[[string]$data.ScriptName] -Force
        }
        if ($data.ScriptName -in @('Invoke-HomeAuditBundle', 'run-home-audit-bundle')) { $script:bundleRuns.Add($data) }
        else { $script:results.Add($data) }
    }
    if ($skipped.Count -gt 0) {
        Add-MSPFinding -Check 'Files skipped' -Category 'Input' -Status WARN -Severity Low `
            -Detail ('{0} file(s) ignored: {1}' -f $skipped.Count, ($skipped -join '; ')) -Recommendation 'Only toolkit result files (schema 1.0 or 2.0) are included in the report.'
    }
}

# Keep only the newest run of each script per computer.
$latest = @{}
foreach ($r in $results) {
    $key = '{0}|{1}' -f $r.Computer, $r.ScriptName
    if (-not $latest.ContainsKey($key) -or [datetime]$r.StartTime -gt [datetime]$latest[$key].StartTime) { $latest[$key] = $r }
}
$superseded = $results.Count - $latest.Count
$runs = @($latest.Values | Sort-Object -Property Computer, @{ Expression = { $i = [array]::IndexOf(@($auditScripts.Keys), [string]$_.CheckId); if ($i -lt 0) { 99 } else { $i } } }, ScriptName)

if ($runs.Count -eq 0) {
    Add-MSPFinding -Check 'Audit results' -Category 'Input' -Status FAIL -Severity High `
        -Detail ('No toolkit result files were found in "{0}".' -f $InputPath) `
        -Recommendation 'Run Invoke-HomeAuditBundle.ps1 or run-home-audit-bundle.sh (or the individual scripts with -OutputPath / --output) first, then point -InputPath at that folder.'
    Complete-MSPRun
    exit 1
}
Add-MSPFinding -Check 'Audit results' -Category 'Input' -Status INFO `
    -Detail ('{0} result file(s) from {1} computer(s) will be reported.' -f $runs.Count, @($runs | ForEach-Object { $_.Computer } | Select-Object -Unique).Count)
if ($superseded -gt 0) {
    Add-MSPFinding -Check 'Older results' -Category 'Input' -Status INFO -Detail ('{0} older duplicate result(s) were ignored; the newest run of each script per computer is used.' -f $superseded)
}

# --- Flatten findings ----------------------------------------------------------------------
$allFindings = New-Object System.Collections.Generic.List[object]
$normalizedCount = 0
foreach ($run in $runs) {
    foreach ($f in @($run.Findings)) {
        $current = Get-NormalizedFinding -Id ([string]$f.Id) -Category ([string]$f.Category) -Check ([string]$f.Check) -ScriptName ([string]$run.ScriptName) -CheckId ([string]$run.CheckId)
        if ($current.Changed) { $normalizedCount++ }
        $allFindings.Add([pscustomobject]@{
                Computer       = [string]$run.Computer
                ScriptName     = [string]$run.ScriptName
                CheckId        = [string]$run.CheckId
                Id             = $current.Id
                Category       = [string]$f.Category
                Check          = $current.Check
                Status         = [string]$f.Status
                Severity       = [string]$f.Severity
                Target         = [string]$f.Target
                Detail         = [string]$f.Detail
                Recommendation = [string]$f.Recommendation
            })
    }
}
$computers = @($runs | ForEach-Object { $_.Computer } | Select-Object -Unique | Sort-Object)
if ($normalizedCount -gt 0) {
    Add-MSPFinding -Check 'Older result formats' -Category 'Input' -Status INFO `
        -Detail ('{0} finding(s) from older script versions were matched to the current check names and IDs.' -f $normalizedCount)
}
$issues = @($allFindings | Where-Object { $_.Status -in @('FAIL', 'WARN') })

# Remediation items: the same check (Id) on several devices/targets becomes one item.
$remediation = foreach ($group in ($issues | Group-Object -Property Id)) {
    $items = @($group.Group)
    $priority = ($items | ForEach-Object { Get-IssuePriority -Finding $_ } | Sort-Object -Property { $severityRank[$_] } | Select-Object -First 1)
    $affected = @($items | ForEach-Object {
            if ($_.Target -and $_.Target -ne $_.Computer) { '{0} ({1})' -f $_.Target, $_.Computer } else { $_.Computer }
        } | Select-Object -Unique)
    $hasFail = @($items | Where-Object { $_.Status -eq 'FAIL' }).Count -gt 0
    [pscustomobject]@{
        Priority       = $priority
        Rank           = $severityRank[$priority]
        Status         = $(if ($hasFail) { 'FAIL' } else { 'WARN' })
        Check          = $items[0].Check
        Area           = (Get-AreaName -CheckId $items[0].CheckId -ScriptName $items[0].ScriptName)
        Detail         = $items[0].Detail
        Recommendation = ($items | ForEach-Object { $_.Recommendation } | Where-Object { $_ } | Select-Object -First 1)
        Affected       = $affected
    }
}
$remediation = @($remediation | Sort-Object -Property Rank, @{ Expression = { if ($_.Status -eq 'FAIL') { 0 } else { 1 } } }, @{ Expression = { -$_.Affected.Count } })
$priorityCounts = [ordered]@{}
foreach ($p in @('Critical', 'High', 'Medium', 'Low')) { $priorityCounts[$p] = @($remediation | Where-Object { $_.Priority -eq $p }).Count }
$statusCounts = [ordered]@{}
foreach ($s in @('PASS', 'WARN', 'FAIL', 'INFO', 'SKIPPED', 'ERROR')) { $statusCounts[$s] = @($allFindings | Where-Object { $_.Status -eq $s }).Count }

$rating = @{ Label = 'Good'; Css = 'good'; Text = 'No significant security problems were found by the checks that ran.' }
if ($priorityCounts['Critical'] -gt 0) { $rating = @{ Label = 'Action needed now'; Css = 'critical'; Text = 'At least one critical problem leaves this network or a device open to attack. Fix the Critical items first.' } }
elseif ($priorityCounts['High'] -gt 0) { $rating = @{ Label = 'Needs attention'; Css = 'high'; Text = 'There are important gaps that should be fixed soon. Start with the High items.' } }
elseif ($priorityCounts['Medium'] -gt 0 -or $priorityCounts['Low'] -gt 0) { $rating = @{ Label = 'Fair'; Css = 'medium'; Text = 'No urgent problems, but some improvements are recommended.' } }

# Audit scripts the bundle could not run (crash, timeout, file missing). Reported next to ERROR:
# a gap in coverage, never a failed check.
$scriptFailures = @(foreach ($b in $bundleRuns) {
        foreach ($f in @($b.Findings | Where-Object { $_.Category -eq 'Run' -and $_.Status -eq 'ERROR' })) {
            [pscustomobject]@{ Computer = [string]$b.Computer; ScriptName = [string]$f.Check; Detail = [string]$f.Detail }
        }
    })
if ($scriptFailures.Count -gt 0 -and $rating.Css -eq 'good') {
    $rating = @{ Label = 'Incomplete'; Css = 'medium'; Text = 'No problems were found in the areas that were checked, but some audit scripts did not run, so parts of the network were not reviewed.' }
}

# =========================================================================================
Write-MSPSection -Title 'Building report'
# =========================================================================================
$auditStart = ($runs | ForEach-Object { [datetime]$_.StartTime } | Sort-Object | Select-Object -First 1)
$auditEnd = ($runs | ForEach-Object { [datetime]$_.EndTime } | Sort-Object | Select-Object -Last 1)
$title = 'Home Network Security Audit'
if ($ClientName) { $title = '{0} - {1}' -f $title, $ClientName }

$html = New-Object System.Text.StringBuilder
function Add-Html { param([string]$Text) $null = $html.AppendLine($Text) }
function Get-StatusBadge { param([string]$Status) return ('<span class="badge s-{0}">{1}</span>' -f $Status.ToLower(), (ConvertTo-Html5Text $Status)) }
function Get-PriorityBadge { param([string]$Priority) return ('<span class="badge p-{0}">{1}</span>' -f $Priority.ToLower(), (ConvertTo-Html5Text $Priority)) }

Add-Html '<!DOCTYPE html>'
Add-Html '<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
Add-Html ('<title>{0}</title>' -f (ConvertTo-Html5Text $title))
Add-Html @'
<style>
:root { --ink:#1f2933; --muted:#5f6b7a; --line:#d9dee5; --bg:#ffffff; --panel:#f5f7fa;
  --pass:#1e7b34; --warn:#9a6700; --fail:#b42318; --info:#1d5fa8; --skip:#5f6b7a; --error:#7a2e9e;
  --critical:#b42318; --high:#c4520f; --medium:#9a6700; --low:#1d5fa8; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 "Segoe UI", Arial, sans-serif; }
main { max-width:1100px; margin:0 auto; padding:24px 16px 48px; }
h1 { font-size:26px; margin:0 0 4px; } h2 { font-size:20px; margin:36px 0 10px; padding-bottom:4px; border-bottom:2px solid var(--line); }
h3 { font-size:16px; margin:22px 0 8px; } .muted { color:var(--muted); } .small { font-size:13px; }
.meta { display:flex; flex-wrap:wrap; gap:6px 24px; color:var(--muted); font-size:14px; margin-bottom:8px; }
.rating { border-radius:8px; padding:16px 18px; margin:16px 0; border-left:8px solid; background:var(--panel); }
.rating.good { border-color:var(--pass); } .rating.medium { border-color:var(--medium); } .rating.high { border-color:var(--high); } .rating.critical { border-color:var(--critical); }
.rating strong { font-size:20px; display:block; }
.tiles { display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:10px; margin:12px 0; }
.tile { background:var(--panel); border-radius:8px; padding:10px 12px; border-top:4px solid var(--line); }
.tile b { display:block; font-size:24px; } .tile span { font-size:13px; color:var(--muted); }
.tile.critical { border-top-color:var(--critical); } .tile.high { border-top-color:var(--high); } .tile.medium { border-top-color:var(--medium); } .tile.low { border-top-color:var(--low); } .tile.error { border-top-color:var(--error); } .tile.skipped { border-top-color:var(--skip); }
table { width:100%; border-collapse:collapse; margin:8px 0 16px; font-size:14px; }
th, td { text-align:left; vertical-align:top; padding:6px 8px; border-bottom:1px solid var(--line); }
th { background:var(--panel); font-weight:600; } td.num { text-align:right; white-space:nowrap; }
.badge { display:inline-block; min-width:62px; text-align:center; padding:1px 6px; border-radius:4px; font-size:12px; font-weight:600; color:#fff; white-space:nowrap; }
.s-pass { background:var(--pass); } .s-warn { background:var(--warn); } .s-fail { background:var(--fail); } .s-info { background:var(--info); } .s-skipped { background:var(--skip); } .s-error { background:var(--error); }
.p-critical { background:var(--critical); } .p-high { background:var(--high); } .p-medium { background:var(--medium); } .p-low { background:var(--low); }
.item { border:1px solid var(--line); border-left:6px solid var(--line); border-radius:6px; padding:10px 12px; margin:8px 0; break-inside:avoid; }
.item.critical { border-left-color:var(--critical); } .item.high { border-left-color:var(--high); } .item.medium { border-left-color:var(--medium); } .item.low { border-left-color:var(--low); }
.item .fix { margin-top:6px; } .item .fix b { color:var(--ink); }
details { margin:6px 0 14px; } summary { cursor:pointer; color:var(--info); }
.note { background:var(--panel); border-radius:6px; padding:10px 12px; font-size:14px; }
.toc a { margin-right:14px; color:var(--info); }
@media (max-width:640px) { th:nth-child(n+4), td:nth-child(n+4) { display:none; } }
@media print { details { display:block; } details > summary { display:none; } details:not([open]) > * { display:block; } h2 { break-after:avoid; } .item, tr { break-inside:avoid; } .toc { display:none; } }
</style></head><body><main>
'@
Add-Html ('<h1>{0}</h1>' -f (ConvertTo-Html5Text $title))
Add-Html ('<div class="meta"><span>Technician: <b>{0}</b></span><span>Audit performed: {1}</span><span>Report created: {2}</span><span>Devices: {3}</span></div>' -f `
        (ConvertTo-Html5Text $TechnicianName), (ConvertTo-Html5Text ($auditStart.ToString('yyyy-MM-dd HH:mm') + ' to ' + $auditEnd.ToString('yyyy-MM-dd HH:mm'))), (Get-Date).ToString('yyyy-MM-dd HH:mm'), (ConvertTo-Html5Text ($computers -join ', ')))
Add-Html '<div class="toc small"><a href="#summary">Summary</a><a href="#plan">Remediation plan</a><a href="#coverage">Coverage</a><a href="#router">Router checklist</a><a href="#other-devices">Other devices</a><a href="#devices">Per-device results</a><a href="#gaps">Could not check</a></div>'

# --- Executive summary -------------------------------------------------------------------
Add-Html '<h2 id="summary">Executive summary</h2>'
Add-Html ('<div class="rating {0}"><strong>{1}</strong>{2}</div>' -f $rating.Css, (ConvertTo-Html5Text $rating.Label), (ConvertTo-Html5Text $rating.Text))
Add-Html '<div class="tiles">'
foreach ($p in $priorityCounts.Keys) { Add-Html ('<div class="tile {0}"><b>{1}</b><span>{2} priority item(s)</span></div>' -f $p.ToLower(), $priorityCounts[$p], $p) }
Add-Html ('<div class="tile error"><b>{0}</b><span>checks could not run (ERROR)</span></div>' -f $statusCounts['ERROR'])
Add-Html ('<div class="tile skipped"><b>{0}</b><span>checks skipped</span></div>' -f $statusCounts['SKIPPED'])
Add-Html '</div>'
if ($scriptFailures.Count -gt 0) {
    Add-Html ('<p class="note"><b>{0} audit script(s) did not run</b> ({1}), so those areas were not checked. See Coverage and Could not check below.</p>' -f `
            $scriptFailures.Count, (ConvertTo-Html5Text (($scriptFailures | ForEach-Object { '{0} on {1}' -f (Get-AreaName -ScriptName $_.ScriptName), $_.Computer }) -join '; ')))
}
Add-Html ('<p class="small muted">All results: {0} passed, {1} warnings, {2} failed, {3} informational, {4} skipped, {5} could not run. ERROR means the check itself could not run (not that something failed); SKIPPED usually means it needs administrator rights.</p>' -f `
        $statusCounts['PASS'], $statusCounts['WARN'], $statusCounts['FAIL'], $statusCounts['INFO'], $statusCounts['SKIPPED'], $statusCounts['ERROR'])
if ($remediation.Count -gt 0) {
    Add-Html '<h3>Most important items</h3><ol>'
    foreach ($r in ($remediation | Select-Object -First 5)) {
        Add-Html ('<li>{0} <b>{1}</b> - {2}</li>' -f (Get-PriorityBadge $r.Priority), (ConvertTo-Html5Text $r.Check), (ConvertTo-Html5Text $r.Recommendation))
    }
    Add-Html '</ol>'
}

# --- Remediation plan ----------------------------------------------------------------------
Add-Html '<h2 id="plan">Remediation plan</h2>'
if ($remediation.Count -eq 0) {
    Add-Html '<p>No items need fixing based on the checks that ran.</p>'
}
foreach ($p in @('Critical', 'High', 'Medium', 'Low')) {
    $items = @($remediation | Where-Object { $_.Priority -eq $p })
    if ($items.Count -eq 0) { continue }
    $when = @{ Critical = 'Fix now.'; High = 'Fix within a week.'; Medium = 'Fix within a month.'; Low = 'Fix when convenient.' }[$p]
    Add-Html ('<h3>{0} {1} item(s) <span class="muted small">{2}</span></h3>' -f (Get-PriorityBadge $p), $items.Count, $when)
    foreach ($r in $items) {
        Add-Html ('<div class="item {0}">' -f $p.ToLower())
        Add-Html ('<div>{0} <b>{1}</b> <span class="muted small">({2})</span></div>' -f (Get-StatusBadge $r.Status), (ConvertTo-Html5Text $r.Check), (ConvertTo-Html5Text $r.Area))
        Add-Html ('<div class="small">{0}</div>' -f (ConvertTo-Html5Text $r.Detail))
        if ($r.Recommendation) { Add-Html ('<div class="fix"><b>What to do:</b> {0}</div>' -f (ConvertTo-Html5Text $r.Recommendation)) }
        Add-Html ('<div class="small muted">Affects: {0}</div>' -f (ConvertTo-Html5Text ($r.Affected -join ', ')))
        Add-Html '</div>'
    }
}

# --- Coverage ----------------------------------------------------------------------------
Add-Html '<h2 id="coverage">Coverage</h2>'
Add-Html '<table><tr><th>Device</th><th>Check</th><th>Ran</th><th>Admin</th><th class="num">Pass</th><th class="num">Warn</th><th class="num">Fail</th><th class="num">Could not run</th><th class="num">Skipped</th></tr>'
# Bundle lines are keyed by catalog ID, so the Windows and the macOS/Linux bundle both match.
$bundleStatus = @{}
foreach ($b in $bundleRuns) {
    foreach ($f in @($b.Findings | Where-Object { $_.Category -eq 'Run' })) {
        $id = [string]$f.Check
        if ($scriptCheckIds.ContainsKey($id)) { $id = $scriptCheckIds[$id] }
        $bundleStatus[('{0}|{1}' -f $b.Computer, $id)] = $f
    }
}
foreach ($computer in $computers) {
    foreach ($name in $auditScripts.Keys) {
        $run = $runs | Where-Object { $_.Computer -eq $computer -and $_.CheckId -eq $name } | Select-Object -First 1
        if ($run) {
            $admin = 'No'
            if ($run.IsAdmin) { $admin = 'Yes' }
            Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td class="num">{4}</td><td class="num">{5}</td><td class="num">{6}</td><td class="num">{7}</td><td class="num">{8}</td></tr>' -f `
                    (ConvertTo-Html5Text $computer), (ConvertTo-Html5Text $auditScripts[$name]), ([datetime]$run.StartTime).ToString('yyyy-MM-dd HH:mm'), $admin,
                $run.Summary.PASS, $run.Summary.WARN, $run.Summary.FAIL, $run.Summary.ERROR, $run.Summary.SKIPPED)
        }
        else {
            $reason = 'Not run'
            $b = $bundleStatus[('{0}|{1}' -f $computer, $name)]
            if ($b -and $b.Status -eq 'ERROR') { $reason = 'Failed to run: {0}' -f $b.Detail }
            elseif ($b -and $b.Status -eq 'SKIPPED') { $reason = 'Not run: {0}' -f $b.Detail }
            Add-Html ('<tr><td>{0}</td><td>{1}</td><td colspan="7" class="muted">{2}</td></tr>' -f (ConvertTo-Html5Text $computer), (ConvertTo-Html5Text $auditScripts[$name]), (ConvertTo-Html5Text $reason))
        }
    }
}
Add-Html '</table>'

# --- Router checklist ----------------------------------------------------------------------
Add-Html '<h2 id="router">Router checklist</h2>'
$checklist = @($allFindings | Where-Object { $_.CheckId -eq 'A7' -and $_.Category -eq 'Checklist' })
if ($checklist.Count -eq 0) {
    Add-Html '<p class="muted">The router check (A7: Get-RouterSecurityCheck.ps1 or get-router-security-check.sh) was not run, so router settings were not reviewed.</p>'
}
else {
    Add-Html '<table><tr><th>Result</th><th>Setting</th><th>Notes</th></tr>'
    foreach ($c in $checklist) {
        $label = $c.Status
        if ($c.Status -eq 'INFO') { $label = 'INFO' }
        $text = $c.Detail
        if ($c.Status -eq 'INFO') { $text = 'Not verified. ' + ($c.Detail -replace '^(Not verified\.|Could not be checked\.)\s*', '') }
        Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (Get-StatusBadge $label), (ConvertTo-Html5Text ($c.Check -replace '^Checklist:\s*', '')), (ConvertTo-Html5Text $text))
    }
    Add-Html '</table>'
}

# --- Other devices (manual checklist) --------------------------------------------------------
Add-Html '<h2 id="other-devices">Other devices checklist</h2>'
Add-Html '<p class="note">The audit scripts run on computers only. Go through these items with the client on each phone, tablet, TV, console and smart-home device, and tick them off on a printed copy. Anything that cannot be ticked goes on the remediation plan.</p>'
# Devices the network map (A2) found, newest run per computer, once per MAC (or IP) address.
# The computers in this report, the router and the computer that ran A2 are left out: they
# have their own sections.
$foundDevices = @{}
foreach ($run in @($runs | Where-Object { $_.CheckId -eq 'A2' })) {
    if (-not $run.Data -or -not $run.Data.Devices) { continue }
    foreach ($d in @($run.Data.Devices)) {
        if ("$($d.IsSelf)" -eq 'True' -or "$($d.IsGateway)" -eq 'True') { continue }
        $name = [string]$d.Hostname
        if ($name -and ($computers -contains ($name -replace '\..*$', ''))) { continue }
        # Windows writes AA-BB-..., macOS/Linux AA:BB:...
        $key = ([string]$d.MacAddress).ToUpperInvariant() -replace ':', '-'
        if (-not $key) { $key = [string]$d.IPAddress }
        if ($key -and -not $foundDevices.ContainsKey($key)) { $foundDevices[$key] = $d }
    }
}
$grouped = @{}
foreach ($d in $foundDevices.Values) {
    $type = [string]$d.DeviceType
    $groupName = 'Other / not identified'
    foreach ($g in $deviceChecklist) { if ($g.Types -contains $type) { $groupName = $g.Group; break } }
    if ($type -eq 'Computer') { $groupName = 'Computers (run the audit scripts on them)' }
    if (-not $grouped.ContainsKey($groupName)) { $grouped[$groupName] = New-Object System.Collections.Generic.List[object] }
    $grouped[$groupName].Add($d)
}
foreach ($g in $deviceChecklist) {
    Add-Html ('<h3>{0}</h3>' -f (ConvertTo-Html5Text $g.Group))
    Add-Html '<table><tr><th style="width:2em">Done</th><th>Check</th><th>How</th></tr>'
    foreach ($item in $g.Items) {
        Add-Html ('<tr><td>&#9744;</td><td>{0}</td><td class="small">{1}</td></tr>' -f (ConvertTo-Html5Text $item[0]), (ConvertTo-Html5Text $item[1]))
    }
    Add-Html '</table>'
}
Add-Html '<h3>Devices found on the network</h3>'
if (@($runs | Where-Object { $_.CheckId -eq 'A2' }).Count -eq 0) {
    Add-Html '<p class="muted">The network map (A2) was not run, so there is no list of devices. Ask the client which phones, tablets, TVs, consoles and smart-home devices are in the home.</p>'
}
elseif ($foundDevices.Count -eq 0) {
    Add-Html '<p class="muted">The network map found no devices other than the computers in this report and the router. Ask the client which other devices are in the home; some only join the network when in use.</p>'
}
else {
    Add-Html '<p class="small muted">From the network map (A2). Types are guesses from the maker and name; phones with a private (randomized) address cannot be told apart. Note which device each one is and tick it when its checklist is done.</p>'
    Add-Html '<table><tr><th style="width:2em">Done</th><th>Checklist</th><th>Name</th><th>Maker (guess)</th><th>Address</th></tr>'
    $order = @($deviceChecklist | ForEach-Object { $_.Group }) + @('Computers (run the audit scripts on them)', 'Other / not identified')
    foreach ($groupName in $order) {
        if (-not $grouped.ContainsKey($groupName)) { continue }
        foreach ($d in @($grouped[$groupName] | Sort-Object -Property { [string]$_.Hostname }, { [string]$_.IPAddress })) {
            $name = [string]$d.Hostname
            if (-not $name) { $name = '(no name) ' + [string]$d.DeviceType }
            Add-Html ('<tr><td>&#9744;</td><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (ConvertTo-Html5Text $groupName), (ConvertTo-Html5Text $name), (ConvertTo-Html5Text $d.Vendor), (ConvertTo-Html5Text $d.IPAddress))
        }
    }
    Add-Html '</table>'
}

# --- Per-device results ----------------------------------------------------------------------
Add-Html '<h2 id="devices">Per-device results</h2>'
foreach ($computer in $computers) {
    $platform = @($runs | Where-Object { $_.Computer -eq $computer -and $_.OSVersion } | ForEach-Object { [string]$_.OSVersion } | Select-Object -First 1)
    if ($platform.Count -eq 0) { $platform = @($runs | Where-Object { $_.Computer -eq $computer } | ForEach-Object { [string]$_.Platform } | Select-Object -First 1) }
    Add-Html ('<h3>{0} <span class="muted small">{1}</span></h3>' -f (ConvertTo-Html5Text $computer), (ConvertTo-Html5Text ($platform -join '')))
    foreach ($run in @($runs | Where-Object { $_.Computer -eq $computer })) {
        $label = $run.ScriptName
        if ($run.CheckId -and $auditScripts.Contains([string]$run.CheckId)) { $label = '{0} ({1})' -f $auditScripts[[string]$run.CheckId], $run.ScriptName }
        $findings = @($allFindings | Where-Object { $_.Computer -eq $computer -and $_.ScriptName -eq $run.ScriptName })
        $runIssues = @($findings | Where-Object { $_.Status -in @('FAIL', 'WARN') } | Sort-Object -Property @{ Expression = { $severityRank[(Get-IssuePriority -Finding $_)] } })
        Add-Html ('<p><b>{0}</b> <span class="muted small">v{1}, {2}, administrator: {3}</span></p>' -f (ConvertTo-Html5Text $label), (ConvertTo-Html5Text $run.ScriptVersion), ([datetime]$run.StartTime).ToString('yyyy-MM-dd HH:mm'), $(if ($run.IsAdmin) { 'yes' } else { 'no' }))
        if ($runIssues.Count -gt 0) {
            Add-Html '<table><tr><th>Status</th><th>Priority</th><th>Check</th><th>Detail</th></tr>'
            foreach ($f in $runIssues) {
                $target = ''
                if ($f.Target -and $f.Target -ne $computer) { $target = ' [{0}]' -f $f.Target }
                Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (Get-StatusBadge $f.Status), (Get-PriorityBadge (Get-IssuePriority -Finding $f)), (ConvertTo-Html5Text ($f.Check + $target)), (ConvertTo-Html5Text $f.Detail))
            }
            Add-Html '</table>'
        }
        else {
            Add-Html '<p class="small">No issues found.</p>'
        }
        Add-Html ('<details><summary>All {0} result(s)</summary><table><tr><th>Status</th><th>Check</th><th>Detail</th></tr>' -f $findings.Count)
        foreach ($f in $findings) {
            $target = ''
            if ($f.Target -and $f.Target -ne $computer) { $target = ' [{0}]' -f $f.Target }
            Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (Get-StatusBadge $f.Status), (ConvertTo-Html5Text ($f.Check + $target)), (ConvertTo-Html5Text $f.Detail))
        }
        Add-Html '</table></details>'
    }
}

# --- Could not check ----------------------------------------------------------------------
Add-Html '<h2 id="gaps">Could not check</h2>'
$errors = @($allFindings | Where-Object { $_.Status -eq 'ERROR' })
$skippedItems = @($allFindings | Where-Object { $_.Status -eq 'SKIPPED' })
Add-Html '<p class="note">These are gaps in what was checked, not problems found. <b>ERROR</b> means the check itself could not run on that device. <b>SKIPPED</b> usually means it needs to be run as administrator.</p>'
if ($errors.Count -eq 0 -and $skippedItems.Count -eq 0 -and $scriptFailures.Count -eq 0) { Add-Html '<p>Every check ran.</p>' }
else {
    Add-Html '<table><tr><th>Status</th><th>Device</th><th>Check</th><th>Reason</th></tr>'
    foreach ($s in $scriptFailures) {
        Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2} (whole script)</td><td>{3}</td></tr>' -f (Get-StatusBadge 'ERROR'), (ConvertTo-Html5Text $s.Computer), (ConvertTo-Html5Text $s.ScriptName), (ConvertTo-Html5Text $s.Detail))
    }
    foreach ($f in @($errors) + @($skippedItems)) {
        Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (Get-StatusBadge $f.Status), (ConvertTo-Html5Text $f.Computer), (ConvertTo-Html5Text $f.Check), (ConvertTo-Html5Text $f.Detail))
    }
    Add-Html '</table>'
}

Add-Html ('<p class="small muted">This report reflects what the MSP Toolkit scripts found when they ran. It is a point-in-time review, not a penetration test, and cannot see settings the scripts could not access. Generated by Export-SecurityAuditReport.ps1 v{0} from {1} result file(s).</p>' -f $ScriptVersion, $runs.Count)
Add-Html '</main></body></html>'

Invoke-MSPCheck -Name 'Write report' -Category 'Output' -ScriptBlock {
    $path = $ReportPath
    if (-not $path) { $path = Join-Path -Path $InputPath -ChildPath ('SecurityAuditReport_{0}.html' -f (Get-Date).ToString('yyyyMMdd-HHmm')) }
    $folder = Split-Path -Path $path -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    [System.IO.File]::WriteAllText($path, $html.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    $resolved = (Resolve-Path -LiteralPath $path).ProviderPath
    Add-MSPFinding -Check 'Report written' -Category 'Output' -Status PASS -Detail $resolved
    Add-MSPFinding -Check 'Report contents' -Category 'Output' -Status INFO `
        -Detail ('{0}: {1} Critical, {2} High, {3} Medium, {4} Low item(s); {5} check(s) and {6} whole script(s) could not run.' -f $rating.Label, $priorityCounts['Critical'], $priorityCounts['High'], $priorityCounts['Medium'], $priorityCounts['Low'], $statusCounts['ERROR'], $scriptFailures.Count)
}

Complete-MSPRun
