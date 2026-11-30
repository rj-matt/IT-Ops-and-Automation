<#
.SYNOPSIS
    Publishes one version of the Automation Hub portal into a folder that SharePoint/OneDrive
    synchronizes to technicians (Git -> build -> published folder). Development side; PowerShell 7.

.DESCRIPTION
    Git stays the source of truth. The published folder only ever receives generated, versioned
    releases; nothing in it is edited by hand and nothing in it flows back into Git.

    1. Builds from a clean, temporary Git worktree at -Ref (default HEAD), never from the
       maintainer's working copy, so uncommitted or half-finished changes cannot be published.
       Runs "npm ci" and "npm run check" there (catalog, typecheck, tests, build, file:// check).
       With -FromDist, uses a build that already passed those checks instead; its release must be
       the -Ref commit and not built from uncommitted changes.
    2. Copies the build to <Destination>\releases\<release>.partial, compares every file with the
       build (SHA-256), then renames it to <Destination>\releases\<release>.
    3. Writes <Destination>\current.js LAST (through a temporary file and a rename): the release,
       the previous release and the catalog hash the launcher checks before opening a release.
    4. Writes the launcher "Open Automation Hub.html" (+ launcher.js) and README.txt when they
       are missing or different.
    5. Keeps the newest -Keep releases, never removing the current or previous one.

    Refuses a destination inside a Git working copy (published output must not mix with source)
    and a release built from uncommitted changes. Releases are UNSIGNED until signing exists
    (decision register ADR-25): the portal says so and claims no release authenticity.

.PARAMETER Destination
    The published folder in the synchronized SharePoint library, for example
    "C:\Users\<you>\Bay Computing\IT - Documents\Automation Hub". Created if missing.

.PARAMETER Ref
    Commit, tag or branch to publish. Default: HEAD.

.PARAMETER Keep
    How many releases to keep (3-20). Default: 5.

.PARAMETER FromDist
    A portal build folder (portal/dist) that already passed "npm run check" for -Ref.

.EXAMPLE
    pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination "$env:OneDriveCommercial\..\Bay Computing\IT - Documents\Automation Hub" -Ref v1.3.0

.EXAMPLE
    pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination D:\Test\Published -WhatIf

.NOTES
    Risk Level    : Safe -- writes only inside -Destination (releases\, current.js, the launcher, README.txt) and a temporary worktree
    Prerequisites : PowerShell 7, git; Node.js 22 unless -FromDist
    Exit code     : 0 published (or nothing to change), 1 refused or failed
    Version       : 1.0.0
#>
#Requires -Version 7.0
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$Ref = 'HEAD',
    [ValidateRange(3, 20)][int]$Keep = 5,
    [string]$FromDist = ''
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath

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

function Get-FileTable {
    <# Relative path -> SHA-256 for every file under a folder. #>
    param([string]$Folder)
    $t = @{}
    foreach ($f in Get-ChildItem -LiteralPath $Folder -Recurse -File) {
        $t[[System.IO.Path]::GetRelativePath($Folder, $f.FullName) -replace '\\', '/'] = Get-Sha256 $f.FullName
    }
    return $t
}

function Test-Build {
    <# Checks a build folder on its own terms: release record, catalog chunk, every file chunk. Returns the release record. #>
    param([string]$Dist)
    $index = Join-Path $Dist 'index.html'
    if (-not (Test-Path -LiteralPath $index)) { Exit-Publish ('{0} has no index.html' -f $Dist) }
    $m = [regex]::Match([System.IO.File]::ReadAllText($index), '<script id="ah-release" type="application/json">(.*?)</script>')
    if (-not $m.Success) { Exit-Publish 'index.html has no release record' }
    $rec = $m.Groups[1].Value | ConvertFrom-Json
    $chunk = [System.IO.File]::ReadAllText((Join-Path $Dist 'data/catalog.js'))
    $cm = [regex]::Match($chunk, '^window\.__AH_DATA\("catalog",(".*")\);\s*$', 'Singleline')
    if (-not $cm.Success) { Exit-Publish 'data/catalog.js is not a catalog chunk' }
    $catalogText = $cm.Groups[1].Value | ConvertFrom-Json
    $sha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($catalogText))).Replace('-', '').ToLowerInvariant()
    if ($sha -ne $rec.catalog.sha256) { Exit-Publish 'the catalog chunk does not match the release record' }
    $catalog = $catalogText | ConvertFrom-Json -AsHashtable
    foreach ($entry in $catalog.files.GetEnumerator()) {
        $f = Join-Path $Dist ('data/f/{0}.js' -f $entry.Value.sha256)
        if (-not (Test-Path -LiteralPath $f)) { Exit-Publish ('no chunk for {0}' -f $entry.Key) }
        $raw = Join-Path $Dist $entry.Key
        if (-not (Test-Path -LiteralPath $raw) -or (Get-Sha256 $raw) -ne $entry.Value.sha256) { Exit-Publish ('{0} does not match the catalog' -f $entry.Key) }
    }
    return [pscustomobject]@{ Record = $rec; CatalogSha = $sha }
}

# --- What to publish -------------------------------------------------------------------------
$commit = Invoke-Git @('rev-parse', '--verify', ('{0}^{{commit}}' -f $Ref))
if (-not $commit) { Exit-Publish ('"{0}" is not a commit in this repository' -f $Ref) }
$commit = [string]$commit[0]

$Destination = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $Destination) {
    if ((Invoke-Git @('rev-parse', '--is-inside-work-tree') $Destination) -contains 'true') {
        Exit-Publish ('{0} is inside a Git working copy. Publish to a folder next to it, not inside it: generated releases must not mix with source.' -f $Destination)
    }
}

$work = $null
try {
    if ($FromDist) {
        $dist = (Resolve-Path -LiteralPath $FromDist).ProviderPath
    }
    else {
        $work = Join-Path ([System.IO.Path]::GetTempPath()) ('ah-publish-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        if ($null -eq (Invoke-Git @('worktree', 'add', '--detach', $work, $commit))) { Exit-Publish 'could not create a temporary worktree' }
        Push-Location (Join-Path $work 'portal')
        try {
            & npm ci --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { Exit-Publish 'npm ci failed' }
            & npm run check
            if ($LASTEXITCODE -ne 0) { Exit-Publish 'npm run check failed: nothing was published' }
        }
        finally { Pop-Location }
        $dist = Join-Path $work 'portal/dist'
    }

    $built = Test-Build $dist
    $id = [string]$built.Record.id
    if ($id -notmatch '^\d{4}\.\d{2}\.\d{2}-[0-9a-f]{7}$') { Exit-Publish ('release "{0}" was built from uncommitted changes or has an unexpected name' -f $id) }
    if ($built.Record.commit -ne $commit) { Exit-Publish ('the build is of commit {0}, not {1}' -f $built.Record.commit, $commit) }

    # --- Copy, verify, rename -----------------------------------------------------------------
    $releases = Join-Path $Destination 'releases'
    $final = Join-Path $releases $id
    $source = Get-FileTable $dist
    $current = Join-Path $Destination 'current.js'
    $previous = $null
    if (Test-Path -LiteralPath $current) {
        $pm = [regex]::Match([System.IO.File]::ReadAllText($current), '"release":"([^"]+)"')
        if ($pm.Success -and $pm.Groups[1].Value -ne $id) { $previous = $pm.Groups[1].Value }
        elseif ($pm.Success) { $pp = [regex]::Match([System.IO.File]::ReadAllText($current), '"previous":"([^"]+)"'); if ($pp.Success) { $previous = $pp.Groups[1].Value } }
    }

    if (Test-Path -LiteralPath $final) {
        $existing = Get-FileTable $final
        $same = ($existing.Count -eq $source.Count) -and -not ($source.Keys | Where-Object { $existing[$_] -ne $source[$_] })
        if (-not $same) { Exit-Publish ('{0} already exists with different content. It may be still synchronizing, or was changed by hand: check it, then remove it to publish again.' -f $final) }
        Write-Host ('Release {0} is already published and complete.' -f $id)
    }
    elseif ($PSCmdlet.ShouldProcess($final, 'Publish release')) {
        $partial = '{0}.partial' -f $final
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Recurse -Force }
        $null = New-Item -ItemType Directory -Path $partial -Force
        Copy-Item -Path (Join-Path $dist '*') -Destination $partial -Recurse -Force
        $copied = Get-FileTable $partial
        $bad = @($source.Keys | Where-Object { $copied[$_] -ne $source[$_] })
        if ($bad.Count -or $copied.Count -ne $source.Count) { Exit-Publish ('the copy in {0} does not match the build ({1} file(s)); it was left for inspection' -f $partial, [Math]::Max($bad.Count, 1)) }
        Rename-Item -LiteralPath $partial -NewName $id
        Write-Host ('Copied and verified {0} files to {1}' -f $source.Count, $final)
    }

    # --- Pointer last, then the launcher ---------------------------------------------------------
    $pointer = [ordered]@{ release = $id; previous = $previous; catalogSha256 = $built.CatalogSha; commit = $commit; publishedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); signed = $false }
    $pointerText = '// Written by tools/Publish-Portal.ps1. Do not edit: the launcher opens this release.' + "`n" + 'window.__AH_CURRENT = ' + ($pointer | ConvertTo-Json -Compress) + ";`n"
    if ($PSCmdlet.ShouldProcess($current, ('Point the launcher at {0}' -f $id))) {
        $tmp = '{0}.tmp' -f $current
        [System.IO.File]::WriteAllText($tmp, $pointerText, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmp -Destination $current -Force
    }

    $launcherHtml = @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>Automation Hub</title>
<style>body{background:#0b1119;color:#c9d3e0;font:15px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0}main{max-width:560px;padding:32px}h1{font-size:20px;color:#fff;margin:0 0 12px}a{color:#4aa3f0}.m{color:#8a96a8;font-size:13px}</style>
</head>
<body>
<main>
<h1>Automation Hub</h1>
<p id="msg">Opening the current release...</p>
<p class="m" id="detail">If nothing happens, JavaScript is off or the files are still synchronizing.</p>
<p id="links"></p>
</main>
<script src="current.js"></script>
<script src="launcher.js"></script>
</body>
</html>
'@
    $launcherJs = @'
// Opens the published release named in current.js, after checking that its catalog arrived
// complete (SHA-256). If it did not (still synchronizing, or changed), offers the previous release.
(function () {
  var msg = document.getElementById('msg'), detail = document.getElementById('detail'), links = document.getElementById('links');
  var cur = window.__AH_CURRENT;
  var ok = /^\d{4}\.\d{2}\.\d{2}-[0-9a-f]{7}$/;
  function link(id, text) { var a = document.createElement('a'); a.href = 'releases/' + id + '/index.html'; a.textContent = text; links.appendChild(a); links.appendChild(document.createTextNode('  ')); }
  if (!cur || !ok.test(cur.release)) { msg.textContent = 'No published release found yet.'; detail.textContent = 'current.js is missing or still synchronizing. Wait for OneDrive, then open this page again.'; return; }
  var wantPrevious = /[?&]previous=1/.test(location.search);
  if (wantPrevious && cur.previous && ok.test(cur.previous)) { location.replace('releases/' + cur.previous + '/index.html'); return; }
  var done = false;
  function fail(why) {
    if (done) return; done = true;
    msg.textContent = 'Release ' + cur.release + ' is not complete on this computer yet.';
    detail.textContent = why + ' Wait for OneDrive to finish synchronizing and open this page again.';
    if (cur.previous && ok.test(cur.previous)) link(cur.previous, 'Open the previous release (' + cur.previous + ')');
  }
  window.__AH_DATA = function (key, payload) {
    if (done || key !== 'catalog') return;
    crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload)).then(function (h) {
      var hex = Array.prototype.map.call(new Uint8Array(h), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
      if (hex !== cur.catalogSha256) { fail('Its catalog does not match the published record.'); return; }
      done = true;
      location.replace('releases/' + cur.release + '/index.html');
    });
  };
  var s = document.createElement('script');
  s.src = 'releases/' + cur.release + '/data/catalog.js';
  s.onerror = function () { fail('Its catalog file is missing.'); };
  document.head.appendChild(s);
  setTimeout(function () { fail('Its catalog did not load.'); }, 20000);
})();
'@
    $readme = @'
Automation Hub (published releases)

Open "Open Automation Hub.html" (or a shortcut to it). It opens the current release in your
browser, from this folder, with no web server and no internet connection.

Do not edit anything here. Releases are generated from the Git repository by
tools/Publish-Portal.ps1; changes made here are not kept, never reach Git, and make a release
fail its integrity check.

For offline use, right-click this folder > "Always keep on this device".

  releases\<date>-<commit>\   one complete, versioned release each
  current.js                  which release the launcher opens (written last)
'@
    $files = [ordered]@{ 'Open Automation Hub.html' = $launcherHtml; 'launcher.js' = $launcherJs; 'README.txt' = $readme }
    foreach ($name in $files.Keys) {
        $path = Join-Path $Destination $name
        $text = ($files[$name] -replace "`r`n", "`n")
        if ((Test-Path -LiteralPath $path) -and ([System.IO.File]::ReadAllText($path) -eq $text)) { continue }
        if ($PSCmdlet.ShouldProcess($path, 'Write')) { [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false))) }
    }

    # --- Prune ---------------------------------------------------------------------------------
    if (Test-Path -LiteralPath $releases) {
        $all = @(Get-ChildItem -LiteralPath $releases -Directory | Where-Object { $_.Name -match '^\d{4}\.\d{2}\.\d{2}-[0-9a-f]{7}$' } | Sort-Object Name -Descending)
        $protect = @($id, $previous) | Where-Object { $_ }
        $keepSet = @($all | Select-Object -First $Keep | ForEach-Object Name) + $protect
        foreach ($d in $all | Where-Object { $keepSet -notcontains $_.Name }) {
            if ($PSCmdlet.ShouldProcess($d.FullName, 'Remove old release')) { Remove-Item -LiteralPath $d.FullName -Recurse -Force }
        }
    }
    Write-Host ('Published release {0} (previous: {1}). Unsigned: no release authenticity is claimed.' -f $id, $(if ($previous) { $previous } else { 'none' }))
}
finally {
    if ($work) { $null = Invoke-Git @('worktree', 'remove', '--force', $work); $null = Invoke-Git @('worktree', 'prune') }
}
exit 0
