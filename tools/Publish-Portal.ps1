<#
.SYNOPSIS
    Publishes, rolls back, revokes or verifies Automation Hub releases in the folder that
    SharePoint/OneDrive synchronizes to technicians. Development side; PowerShell 7.

.DESCRIPTION
    Workflow: develop -> commit -> validate -> publish -> SharePoint sync. Git stays the only
    source of truth; the published folder receives generated, versioned releases only, and
    nothing in it flows back into Git. Nothing is published automatically.

    Publish (default)
      1. Builds -Ref (default HEAD) in a temporary clean Git worktree, never the working copy,
         with "npm ci" and "npm run check" (catalog, typecheck, tests, build, file:// check).
         -FromDist uses a build that already passed those checks for exactly that commit.
         Draft (unreviewed) diagnostic workflows are never published: AH_INCLUDE_DRAFTS is
         cleared for the build, and a build whose catalog contains drafts is refused.
      2. Copies it to releases\<release>.partial, compares every file with the build, adds
         release.json, RELEASE-NOTES.md (changes since the current release, from the catalogs
         and Git) and MANIFEST.sha256 (every file), then renames it to releases\<release>.
      3. Mirrors the release's scripts and data files into Scripts\ (repository layout) for
         browsing in Explorer: changed files are replaced, files this script put there earlier
         and no longer in the release are removed, anything else is left alone and reported.
         Scripts\SHA256SUMS and Scripts\RELEASE.txt are written last.
      4. Writes current.css LAST (temporary file, then rename): current and previous release,
         the list of published releases, revocations.
      5. Refreshes the launcher and README, then prunes: keeps the newest -Keep releases, the
         current and the previous one; removes the rest.

    -Rollback <release>   Points current.css (and Scripts\) at an earlier published release
                          after verifying it is complete and not revoked. No build.
    -Revoke <release>     Records the release as revoked (with -Reason) in current.css and
                          deletes its folder. The launcher never opens it; a copy of it opened
                          directly shows a revocation notice when it can read current.css.
                          Refuses the current release: roll back first. Previously downloaded
                          or offline copies are NOT removed by this (see release-security.md).
    -Verify               Checks the published folder: every release against its manifest and
                          its own catalog, current.css, leftovers, and Scripts\ against the
                          current release. Changes nothing. Exit 1 if the current release or
                          Scripts\ is not intact.

    Refuses: a destination inside a Git working copy (published output must not mix with
    source; the existing SharePoint repository copy is never touched), a build from uncommitted
    changes, a failed check, an existing release folder with different content. Releases are
    UNSIGNED (decision register ADR-25): integrity checks only, no release authenticity.

.PARAMETER Destination
    The published folder in the synchronized library, e.g.
    "C:\Users\<you>\Bay Computing\IT - Documents\Automation Hub". Created on first publish.

.PARAMETER Ref
    Commit, tag or branch to publish. Default: HEAD.

.PARAMETER Keep
    How many releases to keep besides the current and previous one (3-20). Default: 5.

.PARAMETER FromDist
    A portal build folder that already passed "npm run check" for -Ref.

.PARAMETER NoScriptsMirror
    Do not create or update Scripts\.

.PARAMETER Rollback
    Release id (YYYY.MM.DD-abc1234) to make current again.

.PARAMETER Revoke
    Release id to revoke. Needs -Reason.

.PARAMETER Reason
    Why the release is revoked (shown to technicians).

.PARAMETER Verify
    Check the published folder; change nothing.

.EXAMPLE
    pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination "<library>\Automation Hub" -Ref v1.3.0

.EXAMPLE
    pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination "<library>\Automation Hub" -Rollback 2026.11.21-1a2b3c4

.EXAMPLE
    pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination "<library>\Automation Hub" -Verify

.NOTES
    Risk Level    : Safe -- writes only inside -Destination (releases\, Scripts\, current.css, launcher, README.txt) and a temporary worktree; -Revoke and pruning delete release folders there (regenerable from Git)
    Prerequisites : PowerShell 7, git; Node.js 22 unless -FromDist or not publishing
    Exit code     : 0 done (or nothing to change), 1 refused, failed or (with -Verify) not intact
    Version       : 1.2.1
#>
#Requires -Version 7.0
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Verify', Justification = 'Selects the Verify parameter set; read through $PSCmdlet.ParameterSetName.')]
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Publish')]
param(
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(ParameterSetName = 'Publish')][string]$Ref = 'HEAD',
    [ValidateRange(3, 20)][int]$Keep = 5,
    [Parameter(ParameterSetName = 'Publish')][string]$FromDist = '',
    [switch]$NoScriptsMirror,
    [Parameter(Mandatory, ParameterSetName = 'Rollback')][string]$Rollback,
    [Parameter(Mandatory, ParameterSetName = 'Revoke')][string]$Revoke,
    [Parameter(Mandatory, ParameterSetName = 'Revoke')][string]$Reason,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$Verify
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$idPattern = '^\d{4}\.\d{2}\.\d{2}-[0-9a-f]{7}$'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Exit-Publish {
    param([string]$Message)
    Write-Host ('Refused: {0}' -f $Message) -ForegroundColor Red
    exit 1
}

function Invoke-Git {
    <# git in the repository; returns output lines (possibly none), or $null on failure. Test with $null -eq. #>
    param([string[]]$Arguments, [string]$In = $root)
    $ErrorActionPreference = 'Continue'
    $out = & git -C $In @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    # the comma keeps an empty result an (empty) array instead of $null
    return , @($out)
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-TextSha256 {
    param([string]$Text)
    return [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($utf8.GetBytes($Text))).Replace('-', '').ToLowerInvariant()
}

function Get-FileTable {
    <# Relative path -> SHA-256 for every file under a folder. #>
    param([string]$Folder)
    $t = @{}
    foreach ($f in Get-ChildItem -LiteralPath $Folder -Recurse -File) {
        $t[[System.IO.Path]::GetRelativePath($Folder, $f.FullName) -replace '\\', '/'] = Get-Sha256 $f.FullName
    }
    return $t
}

function Write-TextFile {
    <# UTF-8 without BOM, LF line ends, through a temporary file and a rename. #>
    param([string]$Path, [string]$Text)
    $tmp = '{0}.tmp' -f $Path
    [System.IO.File]::WriteAllText($tmp, ($Text -replace "`r`n", "`n"), $utf8)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Test-Release {
    <#
    Checks a build or release folder on its own terms. Returns an object with Ok, Problems,
    Record, CatalogSha and Catalog (hashtable). Checks: release record, catalog chunk against
    it, every file chunk's payload and raw copy against the catalog, and (when present)
    MANIFEST.sha256 against every file in the folder.
    #>
    param([string]$Folder)
    $problems = New-Object System.Collections.Generic.List[string]
    $result = [pscustomobject]@{ Ok = $false; Problems = $problems; Record = $null; CatalogSha = $null; Catalog = $null }
    $index = Join-Path $Folder 'index.html'
    if (-not (Test-Path -LiteralPath $index)) { $problems.Add('no index.html'); return $result }
    $m = [regex]::Match([System.IO.File]::ReadAllText($index), '<script id="ah-release" type="application/json">(.*?)</script>')
    if (-not $m.Success) { $problems.Add('index.html has no release record'); return $result }
    $result.Record = $m.Groups[1].Value | ConvertFrom-Json
    $catalogFile = Join-Path $Folder 'data/catalog.css'
    if (-not (Test-Path -LiteralPath $catalogFile)) { $problems.Add('data/catalog.css is missing'); return $result }
    $cm = [regex]::Match([System.IO.File]::ReadAllText($catalogFile), '^:root\{--ah-catalog:"([A-Za-z0-9+/=]*)"\}\s*$')
    if (-not $cm.Success) { $problems.Add('data/catalog.css is not a catalog chunk'); return $result }
    $catalogBytes = [Convert]::FromBase64String($cm.Groups[1].Value)
    $catalogText = $utf8.GetString($catalogBytes)
    $result.CatalogSha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($catalogBytes)).Replace('-', '').ToLowerInvariant()
    if ($result.CatalogSha -ne $result.Record.catalog.sha256) { $problems.Add('the catalog does not match the release record'); return $result }
    $result.Catalog = $catalogText | ConvertFrom-Json -AsHashtable
    foreach ($entry in $result.Catalog.files.GetEnumerator()) {
        $chunk = Join-Path $Folder ('data/f/{0}.css' -f $entry.Value.sha256)
        if (-not (Test-Path -LiteralPath $chunk)) { $problems.Add(('no chunk for {0}' -f $entry.Key)); continue }
        $pm = [regex]::Match([System.IO.File]::ReadAllText($chunk), '^:root\{--ah-f-([0-9a-f]{64}):"([A-Za-z0-9+/=]*)"\}\s*$')
        if (-not $pm.Success -or $pm.Groups[1].Value -ne $entry.Value.sha256) { $problems.Add(('the chunk for {0} is malformed' -f $entry.Key)); continue }
        $bytes = [Convert]::FromBase64String($pm.Groups[2].Value)
        $h = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($bytes)).Replace('-', '').ToLowerInvariant()
        if ($h -ne $entry.Value.sha256) { $problems.Add(('the chunk for {0} does not match the catalog' -f $entry.Key)) }
        $raw = Join-Path $Folder $entry.Key
        if (-not (Test-Path -LiteralPath $raw) -or (Get-Sha256 $raw) -ne $entry.Value.sha256) { $problems.Add(('{0} does not match the catalog' -f $entry.Key)) }
    }
    $manifest = Join-Path $Folder 'MANIFEST.sha256'
    if (Test-Path -LiteralPath $manifest) {
        $listed = @{}
        foreach ($line in [System.IO.File]::ReadAllLines($manifest)) {
            $lm = [regex]::Match($line, '^([0-9a-f]{64})  (.+)$')
            if ($lm.Success) { $listed[$lm.Groups[2].Value] = $lm.Groups[1].Value }
        }
        $actual = Get-FileTable $Folder
        $actual.Remove('MANIFEST.sha256')
        foreach ($k in $listed.Keys) {
            if (-not $actual.ContainsKey($k)) { $problems.Add(('missing: {0}' -f $k)) }
            elseif ($actual[$k] -ne $listed[$k]) { $problems.Add(('changed: {0}' -f $k)) }
        }
        foreach ($k in $actual.Keys) { if (-not $listed.ContainsKey($k)) { $problems.Add(('not in the manifest: {0}' -f $k)) } }
    }
    $result.Ok = ($problems.Count -eq 0)
    return $result
}

function Read-State {
    <# current.css (the launcher pointer) as an ordered object, or a new empty state. #>
    param([string]$Path)
    $state = [ordered]@{ release = $null; previous = $null; catalogSha256 = $null; commit = $null; publishedAt = $null; signed = $false; releases = @(); revoked = @() }
    if (Test-Path -LiteralPath $Path) {
        $sm = [regex]::Match([System.IO.File]::ReadAllText($Path), '--ah-current:"([A-Za-z0-9+/=]*)"')
        if (-not $sm.Success) { Exit-Publish ('{0} is not a launcher pointer; refusing to overwrite it' -f $Path) }
        $old = $utf8.GetString([Convert]::FromBase64String($sm.Groups[1].Value)) | ConvertFrom-Json -AsHashtable
        foreach ($k in @($state.Keys)) { if ($old.ContainsKey($k) -and $null -ne $old[$k]) { $state[$k] = $old[$k] } }
        $state.releases = @($state.releases)
        $state.revoked = @($state.revoked)
    }
    return $state
}

function Write-State {
    param([string]$Path, $State)
    # Data only (a stylesheet cannot run code): one custom property holding the state as Base64 JSON.
    $json = $State | ConvertTo-Json -Compress -Depth 5
    $text = "/* Written by tools/Publish-Portal.ps1. Do not edit: the launcher opens the release named here. */`n:root{--ah-current:`"" + [Convert]::ToBase64String($utf8.GetBytes($json)) + "`"}`n"
    Write-TextFile -Path $Path -Text $text
}

function Sync-ScriptsMirror {
    <#
    Mirrors <release>\files into Scripts\ in place: replaces changed files, removes files that an
    earlier mirror listed in Scripts\SHA256SUMS and the release no longer has, leaves anything
    else alone (reported). SHA256SUMS and RELEASE.txt are written last.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ReleaseFolder, [string]$Mirror, [string]$Id, [string]$Commit)
    if (-not $PSCmdlet.ShouldProcess($Mirror, ('Mirror the scripts of {0}' -f $Id))) { return }
    $src = Join-Path $ReleaseFolder 'files'
    $want = Get-FileTable $src
    $sums = Join-Path $Mirror 'SHA256SUMS'
    $managed = @{}
    if (Test-Path -LiteralPath $sums) {
        foreach ($line in [System.IO.File]::ReadAllLines($sums)) { $lm = [regex]::Match($line, '^([0-9a-f]{64})  (.+)$'); if ($lm.Success) { $managed[$lm.Groups[2].Value] = $true } }
    }
    if (-not (Test-Path -LiteralPath $Mirror)) { $null = New-Item -ItemType Directory -Path $Mirror }
    $have = Get-FileTable $Mirror
    $changed = 0; $removed = 0
    foreach ($k in $want.Keys) {
        if ($have[$k] -ne $want[$k]) {
            $target = Join-Path $Mirror $k
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
            Copy-Item -LiteralPath (Join-Path $src $k) -Destination $target -Force
            $changed++
        }
    }
    $unknown = @()
    foreach ($k in $have.Keys) {
        if ($want.ContainsKey($k) -or $k -in @('SHA256SUMS', 'RELEASE.txt')) { continue }
        if ($managed.ContainsKey($k)) { Remove-Item -LiteralPath (Join-Path $Mirror $k) -Force; $removed++ }
        else { $unknown += $k }
    }
    Get-ChildItem -LiteralPath $Mirror -Recurse -Directory | Sort-Object { $_.FullName.Length } -Descending | Where-Object { -not (Get-ChildItem -LiteralPath $_.FullName -Force) } | Remove-Item -Force
    $lines = foreach ($k in ($want.Keys | Sort-Object)) { '{0}  {1}' -f $want[$k], $k }
    Write-TextFile -Path $sums -Text (($lines -join "`n") + "`n")
    $readme = @"
Automation Hub scripts: release $Id (commit $Commit)

These are the scripts and data files of the CURRENT published release, in the repository's
folder layout, for browsing and copying. They are generated by tools/Publish-Portal.ps1 from
the Git release; do not edit them here (changes are overwritten and never reach Git).

Check a file: compare its SHA-256 with SHA256SUMS (Get-FileHash / shasum -a 256). If a file is
missing or different, OneDrive may still be synchronizing. Release $Id is UNSIGNED: the sums
show that files are complete and unchanged, not who produced them.

Operational approval for customer use is shown in Automation Hub (Not approved for production
unless stated there).
"@
    Write-TextFile -Path (Join-Path $Mirror 'RELEASE.txt') -Text $readme
    Write-Host ('Scripts folder: {0} file(s) updated, {1} removed{2}' -f $changed, $removed, $(if ($unknown.Count) { '; not managed by this script, left alone: ' + ($unknown -join ', ') } else { '' }))
}

function Write-Launcher {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Folder)
    $launcherHtml = @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>Automation Hub</title>
<style>body{background:#0b1119;color:#c9d3e0;font:15px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0}main{max-width:620px;padding:32px}h1{font-size:20px;color:#fff;margin:0 0 12px}a{color:#4aa3f0}.m{color:#8a96a8;font-size:13px}li{margin:4px 0}</style>
</head>
<body>
<main>
<h1>Automation Hub</h1>
<p id="msg">Opening the current release...</p>
<p class="m" id="detail">If nothing happens, JavaScript is off or the files are still synchronizing.</p>
<p id="links"></p>
<ul class="m" id="list"></ul>
</main>
<script src="launcher.js"></script>
</body>
</html>
'@
    $launcherJs = @'
// Opens the release named in current.css after checking that its catalog arrived complete
// (SHA-256). If it did not (still synchronizing, or changed), offers the previous release.
// Revoked releases are never opened. Data (current.css, the catalog) is read from stylesheets,
// which cannot run code; this file is the launcher's only script.
(function () {
  var msg = document.getElementById('msg'), detail = document.getElementById('detail'), links = document.getElementById('links'), list = document.getElementById('list');
  var ok = /^\d{4}\.\d{2}\.\d{2}-[0-9a-f]{7}$/;
  function readCss(href, prop, cb) {
    var l = document.createElement('link'); l.rel = 'stylesheet'; l.href = href;
    l.onload = function () { var v = getComputedStyle(document.documentElement).getPropertyValue(prop).trim(); l.remove(); var m = /^"([A-Za-z0-9+/=]*)"$/.exec(v); cb(m ? m[1] : null); };
    l.onerror = function () { l.remove(); cb(null); };
    document.head.appendChild(l);
  }
  function bytes(b64) { var s = atob(b64), a = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; }
  readCss('current.css', '--ah-current', function (b64) {
    var cur = null;
    try { cur = b64 ? JSON.parse(new TextDecoder().decode(bytes(b64))) : null; } catch (e) { cur = null; }
    if (!cur || !ok.test(cur.release)) { msg.textContent = 'No published release found yet.'; detail.textContent = 'current.css is missing or still synchronizing. Wait for OneDrive, then open this page again.'; return; }
    function revoked(id) { return !!(cur.revoked || []).filter(function (r) { return r.release === id; }).length; }
    function link(id, text) { var a = document.createElement('a'); a.href = 'releases/' + id + '/index.html'; a.textContent = text; links.appendChild(a); links.appendChild(document.createTextNode('  ')); }
    (cur.releases || []).forEach(function (r) {
      var li = document.createElement('li');
      li.textContent = r.release + (r.tag ? ' (' + r.tag + ')' : '') + (r.release === cur.release ? ': current' : r.release === cur.previous ? ': previous' : '') + (revoked(r.release) ? ': REVOKED' : '');
      list.appendChild(li);
    });
    var hasPrevious = cur.previous && ok.test(cur.previous) && !revoked(cur.previous);
    if (/[?&]previous=1/.test(location.search) && hasPrevious) { location.replace('releases/' + cur.previous + '/index.html'); return; }
    var done = false;
    function fail(why) {
      if (done) return; done = true;
      msg.textContent = 'Release ' + cur.release + ' is not complete on this computer yet.';
      detail.textContent = why + ' Wait for OneDrive to finish synchronizing and open this page again.';
      if (hasPrevious) link(cur.previous, 'Open the previous release (' + cur.previous + ')');
    }
    if (revoked(cur.release)) { msg.textContent = 'The current release is revoked and no replacement is published yet.'; detail.textContent = 'Ask a maintainer.'; return; }
    setTimeout(function () { fail('Its catalog did not load.'); }, 20000);
    readCss('releases/' + cur.release + '/data/catalog.css', '--ah-catalog', function (c64) {
      if (done) return;
      if (!c64) { fail('Its catalog file is missing.'); return; }
      crypto.subtle.digest('SHA-256', bytes(c64)).then(function (h) {
        var hex = Array.prototype.map.call(new Uint8Array(h), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
        if (hex !== cur.catalogSha256) { fail('Its catalog does not match the published record.'); return; }
        done = true;
        location.replace('releases/' + cur.release + '/index.html');
      });
    });
  });
})();
'@
    $readme = @'
Automation Hub (published releases)

Open "Open Automation Hub.html" (or a shortcut to it). It opens the current release in your
browser, from this folder, with no web server and no internet connection.

  releases\<date>-<commit>\   one complete, versioned release each (release.json,
                              RELEASE-NOTES.md, MANIFEST.sha256 inside)
  Scripts\                    the current release's scripts in the repository layout, for
                              browsing and copying (SHA256SUMS, RELEASE.txt inside)
  current.css                  which release the launcher opens (written last)

Do not edit anything here. Everything is generated from the Git repository by
tools/Publish-Portal.ps1; changes made here are overwritten, never reach Git, and make a
release fail its integrity checks. Releases are unsigned: the checks show that files are
complete and unchanged, not who produced them.

For offline use, right-click this folder > "Always keep on this device". Files that were
synchronized to a computer stay there until OneDrive removes them; losing access to this
folder does not by itself delete copies already on a computer.
'@
    $files = [ordered]@{ 'Open Automation Hub.html' = $launcherHtml; 'launcher.js' = $launcherJs; 'README.txt' = $readme }
    foreach ($name in $files.Keys) {
        $path = Join-Path $Folder $name
        $text = ($files[$name] -replace "`r`n", "`n")
        if ((Test-Path -LiteralPath $path) -and ([System.IO.File]::ReadAllText($path) -eq $text)) { continue }
        if ($PSCmdlet.ShouldProcess($path, 'Write')) { Write-TextFile -Path $path -Text $text }
    }
}

function Invoke-Prune {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Releases, $State, [int]$KeepCount)
    if (-not (Test-Path -LiteralPath $Releases)) { return }
    $all = @(Get-ChildItem -LiteralPath $Releases -Directory | Where-Object { $_.Name -match $idPattern } | Sort-Object Name -Descending)
    $keepSet = @($all | Select-Object -First $KeepCount | ForEach-Object Name) + @($State.release, $State.previous | Where-Object { $_ })
    foreach ($d in $all | Where-Object { $keepSet -notcontains $_.Name }) {
        if ($PSCmdlet.ShouldProcess($d.FullName, 'Remove old release (pruning)')) { Remove-Item -LiteralPath $d.FullName -Recurse -Force }
    }
    $present = @(Get-ChildItem -LiteralPath $Releases -Directory | ForEach-Object Name)
    $State.releases = @($State.releases | Where-Object { $present -contains $_.release })
}

function Get-ReleaseNote {
    <# Changes between two catalogs, plus the Git subjects between the two commits. Only facts from the catalogs and Git. #>
    param($Catalog, $PreviousCatalog, [string]$Id, [string]$Commit, [string]$PreviousId, [string]$PreviousCommit, [string]$Tag)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(('# Automation Hub release {0}' -f $Id))
    $lines.Add('')
    $lines.Add(('Commit `{0}`{1}. Unsigned build: no release authenticity is claimed.' -f $Commit, $(if ($Tag) { ', tag `' + $Tag + '`' } else { '' })))
    $lines.Add('')
    $scriptsNow = @{}
    foreach ($t in $Catalog.tools) { foreach ($v in $t.variants) { $scriptsNow[$v.path] = @{ tool = $t.id; version = $v.version; sha = $v.sha256 } } }
    if (-not $PreviousCatalog) {
        $lines.Add(('First published release: {0} tools, {1} scripts.' -f @($Catalog.tools).Count, $scriptsNow.Count))
        return ($lines -join "`n") + "`n"
    }
    $lines.Add(('## Changes since {0}' -f $PreviousId))
    $lines.Add('')
    $scriptsThen = @{}
    foreach ($t in $PreviousCatalog.tools) { foreach ($v in $t.variants) { $scriptsThen[$v.path] = @{ tool = $t.id; version = $v.version; sha = $v.sha256 } } }
    $rows = New-Object System.Collections.Generic.List[string]
    foreach ($p in ($scriptsNow.Keys | Sort-Object)) {
        $n = $scriptsNow[$p]
        if (-not $scriptsThen.ContainsKey($p)) { $rows.Add(('| {0} | `{1}` | added | {2} |' -f $n.tool, $p, $n.version)) }
        elseif ($scriptsThen[$p].sha -ne $n.sha) {
            $o = $scriptsThen[$p]
            $what = if ($o.version -ne $n.version) { '{0} -> {1}' -f $o.version, $n.version } else { 'changed without a version bump ({0})' -f $n.version }
            $rows.Add(('| {0} | `{1}` | changed | {2} |' -f $n.tool, $p, $what))
        }
    }
    foreach ($p in ($scriptsThen.Keys | Sort-Object)) { if (-not $scriptsNow.ContainsKey($p)) { $rows.Add(('| {0} | `{1}` | removed | was {2} |' -f $scriptsThen[$p].tool, $p, $scriptsThen[$p].version)) } }
    if ($rows.Count) { $lines.Add('| Tool | Script | Change | Version |'); $lines.Add('|---|---|---|---|'); $lines.AddRange($rows) } else { $lines.Add('No script changed.') }
    $lines.Add('')
    $subjects = if ($PreviousCommit) { Invoke-Git @('log', '--first-parent', '--format=- %s (%h)', ('{0}..{1}' -f $PreviousCommit, $Commit)) } else { $null }
    if ($null -ne $subjects -and $subjects.Count) { $lines.Add('### Commits'); $lines.Add(''); $lines.AddRange([string[]]$subjects) }
    elseif ($PreviousCommit) { $lines.Add(('Commits: not listed ({0} is not an ancestor in this clone).' -f $PreviousCommit.Substring(0, 7))) }
    return ($lines -join "`n") + "`n"
}

# --- Destination ------------------------------------------------------------------------------
$Destination = [System.IO.Path]::GetFullPath($Destination)
if ((Test-Path -LiteralPath $Destination) -and (Invoke-Git @('rev-parse', '--is-inside-work-tree') $Destination) -contains 'true') {
    Exit-Publish ('{0} is inside a Git working copy. Publish to a separate folder: generated releases must not mix with source, and an existing repository copy is never changed.' -f $Destination)
}
$releases = Join-Path $Destination 'releases'
$current = Join-Path $Destination 'current.css'
$mirror = Join-Path $Destination 'Scripts'

# --- Verify -------------------------------------------------------------------------------------
if ($PSCmdlet.ParameterSetName -eq 'Verify') {
    if (-not (Test-Path -LiteralPath $current)) { Exit-Publish ('{0} has no current.css: nothing published there' -f $Destination) }
    $state = Read-State $current
    $bad = $false
    Write-Host ('Current release: {0} (previous: {1})' -f $state.release, $(if ($state.previous) { $state.previous } else { 'none' }))
    foreach ($d in @(Get-ChildItem -LiteralPath $releases -Directory | Sort-Object Name -Descending)) {
        if ($d.Name -notmatch $idPattern) { Write-Host ('  LEFTOVER   {0} (an interrupted publish; remove it)' -f $d.Name) -ForegroundColor Yellow; continue }
        $t = Test-Release $d.FullName
        $label = if ($d.Name -eq $state.release) { 'current' } elseif ($d.Name -eq $state.previous) { 'previous' } else { 'kept' }
        if (-not (Test-Path -LiteralPath (Join-Path $d.FullName 'MANIFEST.sha256'))) { $t.Problems.Add('no MANIFEST.sha256'); $t.Ok = $false }
        if ($t.Ok) { Write-Host ('  OK         {0} ({1})' -f $d.Name, $label) -ForegroundColor Green }
        else {
            Write-Host ('  INCOMPLETE {0} ({1}): {2}' -f $d.Name, $label, (($t.Problems | Select-Object -First 5) -join '; ')) -ForegroundColor Red
            if ($label -eq 'current') { $bad = $true }
        }
        if ($d.Name -eq $state.release -and $t.CatalogSha -and $t.CatalogSha -ne $state.catalogSha256) { Write-Host '  current.css does not match the current release catalog' -ForegroundColor Red; $bad = $true }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $releases $state.release))) { Write-Host ('  current release folder {0} is missing' -f $state.release) -ForegroundColor Red; $bad = $true }
    foreach ($r in $state.revoked) { if (Test-Path -LiteralPath (Join-Path $releases $r.release)) { Write-Host ('  revoked release {0} is still present' -f $r.release) -ForegroundColor Yellow } }
    if (Test-Path -LiteralPath $mirror) {
        $cur = Join-Path $releases ('{0}/files' -f $state.release)
        $want = if (Test-Path -LiteralPath $cur) { Get-FileTable $cur } else { @{} }
        $have = Get-FileTable $mirror
        $diff = @($want.Keys | Where-Object { $have[$_] -ne $want[$_] })
        $rel = if (Test-Path -LiteralPath (Join-Path $mirror 'RELEASE.txt')) { [regex]::Match([System.IO.File]::ReadAllText((Join-Path $mirror 'RELEASE.txt')), 'release (\S+)').Groups[1].Value } else { '' }
        if ($diff.Count -or $rel -ne $state.release) { Write-Host ('  Scripts folder does not match the current release ({0} file(s) differ; RELEASE.txt names {1})' -f $diff.Count, $rel) -ForegroundColor Red; $bad = $true }
        else { Write-Host ('  OK         Scripts folder matches {0}' -f $state.release) -ForegroundColor Green }
    }
    if ($bad) { exit 1 }
    exit 0
}

# --- Rollback and revoke --------------------------------------------------------------------------
if ($PSCmdlet.ParameterSetName -in @('Rollback', 'Revoke')) {
    if (-not (Test-Path -LiteralPath $current)) { Exit-Publish ('{0} has no current.css: nothing published there' -f $Destination) }
    $state = Read-State $current
    $target = if ($Rollback) { $Rollback } else { $Revoke }
    if ($target -notmatch $idPattern) { Exit-Publish ('"{0}" is not a release id (YYYY.MM.DD-abc1234)' -f $target) }
    $folder = Join-Path $releases $target
    if ($Rollback) {
        if ($state.revoked | Where-Object { $_.release -eq $target }) { Exit-Publish ('{0} is revoked' -f $target) }
        if ($target -eq $state.release) { Write-Host ('{0} is already current.' -f $target); exit 0 }
        $t = Test-Release $folder
        if (-not (Test-Path -LiteralPath (Join-Path $folder 'MANIFEST.sha256'))) { $t.Ok = $false; $t.Problems.Add('no MANIFEST.sha256') }
        if (-not $t.Ok) { Exit-Publish ('{0} is not complete here: {1}' -f $target, (($t.Problems | Select-Object -First 3) -join '; ')) }
        if ($PSCmdlet.ShouldProcess($current, ('Make {0} current again' -f $target))) {
            if (-not $NoScriptsMirror) { Sync-ScriptsMirror -ReleaseFolder $folder -Mirror $mirror -Id $target -Commit $t.Record.commit }
            $state.previous = $state.release
            $state.release = $target
            $state.catalogSha256 = $t.CatalogSha
            $state.commit = $t.Record.commit
            $state.publishedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            Write-State $current $state
            Write-Host ('Rolled back: {0} is current, {1} is previous.' -f $target, $state.previous)
        }
        exit 0
    }
    if ($target -eq $state.release) { Exit-Publish ('{0} is the current release: roll back to another release first, then revoke it' -f $target) }
    if ($PSCmdlet.ShouldProcess($folder, ('Revoke {0} and delete its folder' -f $target))) {
        $state.revoked = @($state.revoked | Where-Object { $_.release -ne $target }) + @([ordered]@{ release = $target; date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'); reason = $Reason })
        if ($state.previous -eq $target) { $state.previous = $null }
        Write-State $current $state
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
        $state.releases = @($state.releases | Where-Object { $_.release -ne $target })
        Write-State $current $state
        Write-Host ('Revoked {0}: recorded in current.css and its folder deleted here. Copies already synchronized or downloaded elsewhere are not removed by this.' -f $target)
    }
    exit 0
}

# --- Publish ----------------------------------------------------------------------------------------
$commit = Invoke-Git @('rev-parse', '--verify', ('{0}^{{commit}}' -f $Ref))
if (-not $commit) { Exit-Publish ('"{0}" is not a commit in this repository' -f $Ref) }
$commit = [string]$commit[0]
$tagOut = Invoke-Git @('describe', '--tags', '--exact-match', $commit)
$tag = if ($tagOut -and $tagOut.Count) { [string]$tagOut[0] } else { '' }

$work = $null
try {
    if ($FromDist) { $dist = (Resolve-Path -LiteralPath $FromDist).ProviderPath }
    else {
        $work = Join-Path ([System.IO.Path]::GetTempPath()) ('ah-publish-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        if ($null -eq (Invoke-Git @('worktree', 'add', '--detach', $work, $commit))) { Exit-Publish 'could not create a temporary worktree' }
        Push-Location (Join-Path $work 'portal')
        try {
            $npmCi = @('ci', '--no-audit', '--no-fund'); & npm @npmCi
            if ($LASTEXITCODE -ne 0) { Exit-Publish 'npm ci failed' }
            # published releases never carry unreviewed workflows, whatever this shell has set
            Remove-Item -Path Env:AH_INCLUDE_DRAFTS -ErrorAction SilentlyContinue
            $npmCheck = @('run', 'check'); & npm @npmCheck
            if ($LASTEXITCODE -ne 0) { Exit-Publish 'npm run check failed: nothing was published' }
        }
        finally { Pop-Location }
        $dist = Join-Path $work 'portal/dist'
    }

    $built = Test-Release $dist
    if (-not $built.Ok) { Exit-Publish ('the build is not intact: {0}' -f (($built.Problems | Select-Object -First 3) -join '; ')) }
    $id = [string]$built.Record.id
    if ($id -notmatch $idPattern) { Exit-Publish ('release "{0}" was built from uncommitted changes or has an unexpected name' -f $id) }
    if ($built.Record.commit -ne $commit) { Exit-Publish ('the build is of commit {0}, not {1}' -f $built.Record.commit, $commit) }
    $drafts = @($built.Catalog['symptoms'] | Where-Object { $_ -and -not $_['reviewed'] })
    if ($drafts.Count) { Exit-Publish ('the build includes {0} unreviewed (draft) workflow(s); build without AH_INCLUDE_DRAFTS' -f $drafts.Count) }

    $state = Read-State $current
    if ($state.revoked | Where-Object { $_.release -eq $id }) { Exit-Publish ('{0} was revoked; publish a new commit instead' -f $id) }
    $final = Join-Path $releases $id
    $source = Get-FileTable $dist

    if (Test-Path -LiteralPath $final) {
        $t = Test-Release $final
        if (-not $t.Ok -or $t.CatalogSha -ne $built.CatalogSha) { Exit-Publish ('{0} already exists and is not the same complete release. It may still be synchronizing, or was changed by hand: run -Verify, then remove it to publish again.' -f $final) }
        Write-Host ('Release {0} is already published and complete.' -f $id)
    }
    elseif ($PSCmdlet.ShouldProcess($final, 'Publish release')) {
        $partial = '{0}.partial' -f $final
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Recurse -Force }
        $null = New-Item -ItemType Directory -Path $partial -Force
        Copy-Item -Path (Join-Path $dist '*') -Destination $partial -Recurse -Force
        $copied = Get-FileTable $partial
        $bad = @($source.Keys | Where-Object { $copied[$_] -ne $source[$_] })
        if ($bad.Count -or $copied.Count -ne $source.Count) { Exit-Publish ('the copy in {0} does not match the build; it was left for inspection' -f $partial) }

        # release metadata, notes and the manifest of every file
        $prevCatalog = $null
        if ($state.release -and (Test-Path -LiteralPath (Join-Path $releases $state.release))) { $prevCatalog = (Test-Release (Join-Path $releases $state.release)).Catalog }
        $catalog = $built.Catalog
        $meta = [ordered]@{
            release = $id; commit = $commit; tag = $tag; previous = $state.release; signed = $false
            publishedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            tools = @($catalog.tools).Count
            scripts = @(foreach ($t in $catalog.tools) { foreach ($v in $t.variants) { [ordered]@{ tool = $t.id; path = $v.path; version = $v.version; sha256 = $v.sha256 } } })
            note = 'Unsigned: integrity checks show that files are complete and unchanged, not who produced them.'
        }
        Write-TextFile -Path (Join-Path $partial 'release.json') -Text (($meta | ConvertTo-Json -Depth 5) + "`n")
        Write-TextFile -Path (Join-Path $partial 'RELEASE-NOTES.md') -Text (Get-ReleaseNote -Catalog $catalog -PreviousCatalog $prevCatalog -Id $id -Commit $commit -PreviousId $state.release -PreviousCommit $state.commit -Tag $tag)
        $all = Get-FileTable $partial
        $lines = foreach ($k in ($all.Keys | Sort-Object)) { '{0}  {1}' -f $all[$k], $k }
        Write-TextFile -Path (Join-Path $partial 'MANIFEST.sha256') -Text (($lines -join "`n") + "`n")
        $check = Test-Release $partial
        if (-not $check.Ok) { Exit-Publish ('the release in {0} failed its own check: {1}' -f $partial, (($check.Problems | Select-Object -First 3) -join '; ')) }
        Rename-Item -LiteralPath $partial -NewName $id
        Write-Host ('Copied and verified {0} files to {1}' -f $all.Count, $final)
    }

    if (-not $NoScriptsMirror) {
        Sync-ScriptsMirror -ReleaseFolder $final -Mirror $mirror -Id $id -Commit $commit
    }

    if ($PSCmdlet.ShouldProcess($current, ('Point the launcher at {0}' -f $id))) {
        if ($state.release -ne $id) { $state.previous = $state.release }
        $state.release = $id
        $state.catalogSha256 = $built.CatalogSha
        $state.commit = $commit
        $state.publishedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $state.releases = @(@([ordered]@{ release = $id; commit = $commit; tag = $tag; publishedAt = $state.publishedAt }) + @($state.releases | Where-Object { $_.release -ne $id }))
        Invoke-Prune -Releases $releases -State $state -KeepCount $Keep
        Write-State $current $state
        Write-Launcher -Folder $Destination
    }
    Write-Host ('Published release {0} (previous: {1}). Unsigned: no release authenticity is claimed.' -f $id, $(if ($state.previous) { $state.previous } else { 'none' }))
}
finally {
    if ($work) { $null = Invoke-Git @('worktree', 'remove', '--force', $work); $null = Invoke-Git @('worktree', 'prune') }
}
exit 0
