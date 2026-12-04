<#
.SYNOPSIS
    Tests tools/Publish-Portal.ps1 against small synthetic builds in a temporary folder:
    publishing, release metadata and notes, the Scripts mirror, verification, rollback,
    revocation, pruning and every refusal.

.DESCRIPTION
    Development-side check; never run on client machines. PowerShell 7 on any platform. Builds
    synthetic portal builds (a release record, a catalog chunk, file chunks; invented content)
    for commits of a throwaway Git repository it creates, and publishes them with -FromDist into
    a temporary destination. No Node.js, no network, nothing outside the temporary folder.

.EXAMPLE
    pwsh -NoProfile -File tests/Test-PublishPortal.ps1

.NOTES
    Risk Level    : Read-Only -- writes only to a temporary folder it removes
    Prerequisites : PowerShell 7, git (the test makes its own throwaway repository)
    Exit code     : 0 all passed, 1 any failure
    Version       : 1.1.1
#>
#Requires -Version 7.0
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPositionalParameters', '', Justification = 'Assert-True (Name, Condition, Detail) is a one-line test assertion used throughout.')]
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('ah-pubtest-{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
# a throwaway repository with its own history, so the test does not depend on this clone's depth
$fake = Join-Path $work 'repo'
$publish = Join-Path $fake 'tools/Publish-Portal.ps1'
$dest = Join-Path $work 'Published/Automation Hub'
$script:passed = 0
$script:failed = 0
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:passed++; Write-Host ('PASS  {0}' -f $Name) }
    else { $script:failed++; Write-Host ('FAIL  {0} {1}' -f $Name, $Detail) }
}

function Get-Hex { param([byte[]]$Bytes) return [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($Bytes)).Replace('-', '').ToLowerInvariant() }

function Initialize-SyntheticDist {
    <# A minimal build of the shape the portal produces. Files: path -> text. #>
    param([string]$Commit, [hashtable]$Files, [string]$IdSuffix = '', [object[]]$Symptoms = @(), [string]$DirSuffix = '')
    $dir = Join-Path $work ('dist-{0}{1}{2}' -f $Commit.Substring(0, 7), $IdSuffix, $DirSuffix)
    $null = New-Item -ItemType Directory -Path (Join-Path $dir 'data/f') -Force
    $id = '2026.11.30-{0}{1}' -f $Commit.Substring(0, 7), $IdSuffix
    $index = @{}
    $variants = @()
    foreach ($p in ($Files.Keys | Sort-Object)) {
        $bytes = $utf8.GetBytes($Files[$p])
        $sha = Get-Hex $bytes
        $raw = Join-Path $dir ('files/{0}' -f $p)
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $raw) -Force
        [System.IO.File]::WriteAllBytes($raw, $bytes)
        [System.IO.File]::WriteAllText((Join-Path $dir ('data/f/{0}.css' -f $sha)), (':root{{--ah-f-{0}:"{1}"}}' -f $sha, [Convert]::ToBase64String($bytes)) + "`n", $utf8)
        $index['files/' + $p] = [ordered]@{ sha256 = $sha; bytes = $bytes.Length }
        $ver = [regex]::Match($Files[$p], 'Version (\d+\.\d+\.\d+)').Groups[1].Value
        $variants += [ordered]@{ path = $p; version = $ver; sha256 = $sha }
    }
    $catalog = [ordered]@{ schemaVersion = 1; release = [ordered]@{ id = $id; commit = $Commit; dirty = $false; signed = $false }; files = $index; tools = @([ordered]@{ id = 'T1'; variants = $variants }); symptoms = @($Symptoms) }
    $catalogText = $catalog | ConvertTo-Json -Depth 8 -Compress
    [System.IO.File]::WriteAllText((Join-Path $dir 'data/catalog.css'), ':root{--ah-catalog:"' + [Convert]::ToBase64String($utf8.GetBytes($catalogText)) + "`"}`n", $utf8)
    $record = [ordered]@{ id = $id; commit = $Commit; dirty = $false; signed = $false; catalog = [ordered]@{ file = 'data/catalog.css'; sha256 = (Get-Hex $utf8.GetBytes($catalogText)) } } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText((Join-Path $dir 'index.html'), ('<!doctype html><html><head><script id="ah-release" type="application/json">{0}</script></head><body></body></html>' -f $record), $utf8)
    [System.IO.File]::WriteAllText((Join-Path $dir 'app.js'), "/* synthetic */`n", $utf8)
    return [pscustomobject]@{ Dir = $dir; Id = $id }
}

function Invoke-Publish {
    <# Runs the publish script in a child pwsh; returns exit code and output. #>
    param([string[]]$Arguments)
    $out = & pwsh -NoProfile -NonInteractive -File $publish -Destination $dest @Arguments 2>&1
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = (@($out) -join "`n") }
}

function Read-State { $t = [System.IO.File]::ReadAllText((Join-Path $dest 'current.css')); return ($utf8.GetString([Convert]::FromBase64String([regex]::Match($t, '--ah-current:"([A-Za-z0-9+/=]*)"').Groups[1].Value)) | ConvertFrom-Json) }

try {
    $null = New-Item -ItemType Directory -Path (Join-Path $fake 'tools') -Force
    Copy-Item -LiteralPath (Join-Path $repo 'tools/Publish-Portal.ps1') -Destination $publish
    $null = & git -C $fake init -q 2>&1
    foreach ($i in 1..8) {
        [System.IO.File]::WriteAllText((Join-Path $fake 'change.txt'), "change $i")
        $null = & git -C $fake add -A 2>&1
        $null = & git -C $fake -c user.name=test -c user.email=test@example.invalid commit -q -m ("Synthetic change {0}" -f $i) 2>&1
    }
    $commits = @(& git -C $fake rev-list --first-parent HEAD)
    if ($commits.Count -lt 8) { throw 'could not create the test repository' }
    $c = $commits[1..7]
    $a = Initialize-SyntheticDist -Commit $c[1] -Files @{ 'endpoint-systems/x/Get-X.ps1' = "# Version 1.0.0`n'x'`n"; 'endpoint-systems/x/list.txt' = "a`n"; 'endpoint-systems/y/get-y.sh' = "# Version 1.0.0`necho y`n" }
    $b = Initialize-SyntheticDist -Commit $c[0] -Files @{ 'endpoint-systems/x/Get-X.ps1' = "# Version 1.1.0`n'x2'`n"; 'endpoint-systems/y/get-y.sh' = "# Version 1.0.0`necho y`n"; 'endpoint-systems/z/Get-Z.ps1' = "# Version 0.1.0`n'z'`n" }

    # --- publish A, then B -------------------------------------------------------------------
    $r = Invoke-Publish @('-Ref', $c[1], '-FromDist', $a.Dir)
    Assert-True 'publishes a first release' ($r.Code -eq 0 -and (Test-Path (Join-Path $dest ('releases/{0}/index.html' -f $a.Id)))) $r.Out
    $s = Read-State
    Assert-True 'current.css names it, with no previous' ($s.release -eq $a.Id -and $null -eq $s.previous)
    Assert-True 'nothing that holds data is a script: chunks and the pointer are stylesheets' (-not (Get-ChildItem -LiteralPath $dest -Recurse -File -Filter '*.js' | Where-Object { $_.Name -notin @('launcher.js', 'app.js') }) -and (Test-Path (Join-Path $dest 'current.css')))
    $rel = Join-Path $dest ('releases/{0}' -f $a.Id)
    Assert-True 'writes release.json, RELEASE-NOTES.md and MANIFEST.sha256' ((Test-Path (Join-Path $rel 'release.json')) -and (Test-Path (Join-Path $rel 'RELEASE-NOTES.md')) -and (Test-Path (Join-Path $rel 'MANIFEST.sha256')))
    Assert-True 'release.json says unsigned' ((Get-Content -Raw (Join-Path $rel 'release.json') | ConvertFrom-Json).signed -eq $false)
    Assert-True 'writes the launcher and README' ((Test-Path (Join-Path $dest 'Open Automation Hub.html')) -and (Test-Path (Join-Path $dest 'launcher.js')) -and (Test-Path (Join-Path $dest 'README.txt')))
    Assert-True 'mirrors the scripts into Scripts\ in the repository layout' ((Get-Content -Raw (Join-Path $dest 'Scripts/endpoint-systems/x/Get-X.ps1')) -match "'x'")
    Assert-True 'Scripts\RELEASE.txt names the release' ((Get-Content -Raw (Join-Path $dest 'Scripts/RELEASE.txt')) -match [regex]::Escape($a.Id))
    $r = Invoke-Publish @('-Verify')
    Assert-True '-Verify: all intact' ($r.Code -eq 0 -and $r.Out -match 'OK\s+Scripts') $r.Out

    [System.IO.File]::WriteAllText((Join-Path $dest 'Scripts/my-notes.txt'), 'a technician note')
    $r = Invoke-Publish @('-Ref', $c[0], '-FromDist', $b.Dir)
    Assert-True 'publishes a second release' ($r.Code -eq 0) $r.Out
    $s = Read-State
    Assert-True 'the first becomes previous' ($s.release -eq $b.Id -and $s.previous -eq $a.Id)
    $notes = Get-Content -Raw (Join-Path $dest ('releases/{0}/RELEASE-NOTES.md' -f $b.Id))
    Assert-True 'release notes list the script changes from the catalogs' (($notes -match 'Get-X\.ps1` \| changed \| 1\.0\.0 -> 1\.1\.0') -and ($notes -match 'Get-Z\.ps1` \| added') -and ($notes -match 'list\.txt` \| removed')) $notes
    Assert-True 'release notes list the commits between the releases' ($notes -match '### Commits')
    Assert-True 'Scripts\: updated, removed and added files follow the release' (((Get-Content -Raw (Join-Path $dest 'Scripts/endpoint-systems/x/Get-X.ps1')) -match "'x2'") -and -not (Test-Path (Join-Path $dest 'Scripts/endpoint-systems/x/list.txt')) -and (Test-Path (Join-Path $dest 'Scripts/endpoint-systems/z/Get-Z.ps1')))
    Assert-True 'Scripts\: files it did not put there are left alone and reported' ((Test-Path (Join-Path $dest 'Scripts/my-notes.txt')) -and $r.Out -match 'left alone: my-notes\.txt')
    $r = Invoke-Publish @('-Ref', $c[0], '-FromDist', $b.Dir)
    Assert-True 'publishing the same release again changes nothing' ($r.Code -eq 0 -and $r.Out -match 'already published and complete' -and (Read-State).previous -eq $a.Id) $r.Out

    # --- verify detects damage -----------------------------------------------------------------
    $victim = Join-Path $dest ('releases/{0}/app.js' -f $b.Id)
    $orig = [System.IO.File]::ReadAllText($victim)
    [System.IO.File]::WriteAllText($victim, '/* changed by hand */')
    $r = Invoke-Publish @('-Verify')
    Assert-True '-Verify: a changed file in the current release fails' ($r.Code -eq 1 -and $r.Out -match 'changed: app\.js') $r.Out
    [System.IO.File]::WriteAllText($victim, $orig, $utf8)
    $sumsFile = Join-Path $dest 'Scripts/endpoint-systems/z/Get-Z.ps1'
    [System.IO.File]::WriteAllText($sumsFile, 'edited')
    $r = Invoke-Publish @('-Verify')
    Assert-True '-Verify: a changed file in Scripts\ fails' ($r.Code -eq 1 -and $r.Out -match 'Scripts folder does not match') $r.Out
    Copy-Item (Join-Path $dest ('releases/{0}/files/endpoint-systems/z/Get-Z.ps1' -f $b.Id)) $sumsFile -Force
    $null = New-Item -ItemType Directory -Path (Join-Path $dest 'releases/2026.11.30-abcdef0.partial') -Force
    $r = Invoke-Publish @('-Verify')
    Assert-True '-Verify: reports an interrupted publish, still intact' ($r.Code -eq 0 -and $r.Out -match 'LEFTOVER') $r.Out
    Remove-Item (Join-Path $dest 'releases/2026.11.30-abcdef0.partial') -Recurse -Force

    # --- rollback and revoke ---------------------------------------------------------------------
    $r = Invoke-Publish @('-Rollback', $a.Id)
    $s = Read-State
    Assert-True '-Rollback makes the earlier release current again' ($r.Code -eq 0 -and $s.release -eq $a.Id -and $s.previous -eq $b.Id) $r.Out
    Assert-True '-Rollback mirrors the earlier scripts' (((Get-Content -Raw (Join-Path $dest 'Scripts/endpoint-systems/x/Get-X.ps1')) -match "^# Version 1\.0\.0") -and -not (Test-Path (Join-Path $dest 'Scripts/endpoint-systems/z/Get-Z.ps1')))
    $r = Invoke-Publish @('-Revoke', $a.Id, '-Reason', 'test')
    Assert-True '-Revoke refuses the current release' ($r.Code -eq 1 -and $r.Out -match 'roll back to another release first') $r.Out
    $r = Invoke-Publish @('-Revoke', $b.Id, '-Reason', 'Synthetic: wrong data file')
    $s = Read-State
    Assert-True '-Revoke records the revocation and deletes the folder' ($r.Code -eq 0 -and ($s.revoked | Where-Object release -eq $b.Id).reason -eq 'Synthetic: wrong data file' -and -not (Test-Path (Join-Path $dest ('releases/{0}' -f $b.Id))) -and $null -eq $s.previous) $r.Out
    Assert-True '-Revoke says copies elsewhere are not removed' ($r.Out -match 'not removed')
    $r = Invoke-Publish @('-Rollback', $b.Id)
    Assert-True '-Rollback refuses a revoked release' ($r.Code -eq 1 -and $r.Out -match 'revoked') $r.Out
    $r = Invoke-Publish @('-Ref', $c[0], '-FromDist', $b.Dir)
    Assert-True 'publishing a revoked release again is refused' ($r.Code -eq 1 -and $r.Out -match 'was revoked') $r.Out
    $r = Invoke-Publish @('-Rollback', '2026.11.30-0000000')
    Assert-True '-Rollback refuses a release that is not there' ($r.Code -eq 1) $r.Out

    # --- pruning -------------------------------------------------------------------------------------
    foreach ($i in 2..6) {
        $d = Initialize-SyntheticDist -Commit $c[$i] -Files @{ 'endpoint-systems/x/Get-X.ps1' = ("# Version 1.0.{0}`n'x'`n" -f $i) }
        $null = Invoke-Publish @('-Ref', $c[$i], '-FromDist', $d.Dir, '-Keep', '3')
    }
    $left = @(Get-ChildItem -LiteralPath (Join-Path $dest 'releases') -Directory).Count
    $s = Read-State
    Assert-True 'prunes to the newest -Keep plus current and previous' ($left -le 5 -and (Test-Path (Join-Path $dest ('releases/{0}' -f $s.release))) -and (Test-Path (Join-Path $dest ('releases/{0}' -f $s.previous)))) ('{0} left' -f $left)
    Assert-True 'the release list in current.css matches what is there' (@($s.releases).Count -eq $left)

    # --- refusals -------------------------------------------------------------------------------------
    $dev = Initialize-SyntheticDist -Commit $c[0] -Files @{ 'a/A.ps1' = "# Version 1.0.0`n" } -IdSuffix '-dev'
    $r = Invoke-Publish @('-Ref', $c[0], '-FromDist', $dev.Dir)
    Assert-True 'refuses a build from uncommitted changes' ($r.Code -eq 1 -and $r.Out -match 'uncommitted') $r.Out
    $r = Invoke-Publish @('-Ref', $c[1], '-FromDist', $b.Dir)
    Assert-True 'refuses a build of another commit' ($r.Code -eq 1 -and $r.Out -match 'the build is of commit') $r.Out
    $dr = Initialize-SyntheticDist -Commit $c[0] -Files @{ 'a/A.ps1' = "# Version 1.0.0`n" } -DirSuffix '-drafts' -Symptoms @([ordered]@{ id = 'w'; reviewed = $false })
    $r = Invoke-Publish @('-Ref', $c[0], '-FromDist', $dr.Dir)
    Assert-True 'refuses a build that includes draft workflows' ($r.Code -eq 1 -and $r.Out -match 'unreviewed \(draft\) workflow') $r.Out
    $r = & pwsh -NoProfile -NonInteractive -File $publish -Destination (Join-Path $fake 'tools') -Verify 2>&1
    Assert-True 'refuses a destination inside a Git working copy' ($LASTEXITCODE -eq 1 -and (@($r) -join ' ') -match 'inside a Git working copy')
    $before = (Get-ChildItem -LiteralPath $dest -Recurse -File | Measure-Object).Count
    $w = Initialize-SyntheticDist -Commit $c[1] -Files @{ 'q/Q.ps1' = "# Version 9.9.9`n" } -IdSuffix ''
    $null = Invoke-Publish @('-Ref', $c[1], '-FromDist', $w.Dir, '-WhatIf')
    Assert-True '-WhatIf writes nothing' ((Get-ChildItem -LiteralPath $dest -Recurse -File | Measure-Object).Count -eq $before)
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host ('{0} passed, {1} failed' -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 }
exit 0
