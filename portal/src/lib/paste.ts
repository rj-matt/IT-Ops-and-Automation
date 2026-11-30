// Self-extracting paste blocks: text a technician pastes into a remote shell on the endpoint.
// The block writes the script (and its data files) into a new private temporary folder, checks
// each file's SHA-256 against the catalog (a truncated or altered paste is caught: transfer
// integrity only; it does not prove who produced the file), runs the script there AS A FILE with
// the chosen options, passes on its exit code and removes the folder.
//
// Why not paste the script itself: every toolkit script ends with `exit`, which would close the
// remote session, and its parameters only bind when it runs as a file. The whole block is wrapped
// in `& { ... }` (PowerShell) or `( ... )` (bash) so nothing in it can end the session.
//
// Encoding: PowerShell files travel as Base64 (byte-exact, BOM included; Base64 text can never
// contain the here-string terminator '@). Bash files travel in a quoted heredoc (taken
// literally); the build checks that no file contains the delimiter.

export interface PasteFile {
  name: string;
  bytes: Uint8Array;
  sha256: string;
}

export const HEREDOC_DELIMITER = 'AH_PORTAL_EOF';

function base64Lines(bytes: Uint8Array): string[] {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const b64 = btoa(bin);
  const out: string[] = [];
  for (let i = 0; i < b64.length; i += 100) out.push(b64.slice(i, i + 100));
  return out;
}

export interface PasteHeader {
  toolId: string;
  version?: string;
  /** release id of the portal build the block came from */
  release?: string;
}

/**
 * Windows PowerShell block. `args` are already quoted for PowerShell (see command.ts).
 *
 * Hardening (decision register ADR-20):
 * - the folder gets an owner-only ACL (Windows) or mode 700 (pwsh elsewhere) before any file is
 *   written into it;
 * - the folder is removed in `finally`, which also runs on a script error and on Ctrl+C.
 *   Best effort: a killed process, a reboot or power loss can leave it behind;
 * - the script's exit code is set as $LASTEXITCODE for the caller (the session is not closed);
 * - the SHA-256 checks prove the paste arrived complete (transfer integrity only, not who made it).
 */
export function powershellBlock(files: PasteFile[], scriptName: string, args: string[], h: PasteHeader, exe = 'powershell.exe'): string {
  const lines: string[] = [];
  lines.push(`# Automation Hub: ${h.toolId} ${scriptName}${h.version ? ' v' + h.version : ''}${h.release ? ' (release ' + h.release + ')' : ''}. Paste into PowerShell on the computer to check.`);
  lines.push('# Writes the file(s) to a new private folder in TEMP, checks them (SHA-256: transfer integrity only),');
  lines.push('# runs the script as a file, then removes the folder. $LASTEXITCODE is the script\'s exit code.');
  lines.push('& {');
  lines.push("$ahDir = Join-Path ([IO.Path]::GetTempPath()) ('MSP-Portal-' + [guid]::NewGuid().ToString('N').Substring(0, 8))");
  lines.push('$ahCode = $null');
  lines.push('try {');
  lines.push('$null = New-Item -ItemType Directory -Path $ahDir -ErrorAction Stop');
  lines.push("if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {");
  lines.push('$ahAcl = New-Object System.Security.AccessControl.DirectorySecurity');
  lines.push('$ahAcl.SetAccessRuleProtection($true, $false)');
  lines.push("$ahAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.WindowsIdentity]::GetCurrent().User, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))");
  lines.push('Set-Acl -LiteralPath $ahDir -AclObject $ahAcl -ErrorAction Stop');
  lines.push("} else { [IO.File]::SetUnixFileMode($ahDir, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute') }");
  for (const f of files) {
    lines.push("$ahData = @'");
    lines.push(...base64Lines(f.bytes));
    lines.push("'@");
    lines.push(`$ahPath = Join-Path $ahDir '${f.name.replace(/'/g, "''")}'`);
    lines.push("[IO.File]::WriteAllBytes($ahPath, [Convert]::FromBase64String(($ahData -replace '\\s', '')))");
    lines.push(`if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ahPath).Hash -ne '${f.sha256.toUpperCase()}') { throw 'The paste was incomplete (checksum mismatch). Nothing was run.' }`);
  }
  lines.push(`& ${exe} -NoProfile -ExecutionPolicy Bypass -File (Join-Path $ahDir '${scriptName.replace(/'/g, "''")}')${args.length ? ' ' + args.join(' ') : ''}`);
  lines.push('$ahCode = $LASTEXITCODE');
  lines.push('} catch { Write-Warning $_.Exception.Message }');
  lines.push('finally {');
  lines.push('Remove-Item -LiteralPath $ahDir -Recurse -Force -ErrorAction SilentlyContinue');
  lines.push("if (Test-Path -LiteralPath $ahDir) { Write-Warning ('Could not remove ' + $ahDir + ': delete it by hand.') }");
  lines.push('}');
  lines.push("if ($null -eq $ahCode) { $global:LASTEXITCODE = 1; 'Exit code: 1 (not run)' } else { $global:LASTEXITCODE = $ahCode; \"Exit code: $ahCode\" }");
  lines.push('}');
  return lines.join('\n') + '\n';
}

/**
 * bash block (macOS / Linux). `args` are already quoted for sh (see command.ts).
 *
 * Hardening (ADR-20): mktemp -d (mode 700) and files written under umask 077; an EXIT trap removes
 * the folder on every exit of the subshell, and INT / TERM exit through it (best effort, as above);
 * the subshell exits with the script's exit code, so `$?` after the block is that code.
 */
export function bashBlock(files: PasteFile[], scriptName: string, args: string[], h: PasteHeader, opts: { sudo?: boolean; runner?: string } = {}): string {
  const dec = new TextDecoder('utf-8', { fatal: true });
  const lines: string[] = [];
  lines.push(`# Automation Hub: ${h.toolId} ${scriptName}${h.version ? ' v' + h.version : ''}${h.release ? ' (release ' + h.release + ')' : ''}. Paste into a terminal on the computer to check.`);
  lines.push('# Writes the file(s) to a new private temporary folder, checks them (SHA-256: transfer integrity only),');
  lines.push('# runs the script as a file, then removes the folder. $? is the script\'s exit code.');
  lines.push('(');
  lines.push('ah_sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d" " -f1; }');
  lines.push('ah_umask=$(umask); umask 077');
  lines.push('ah_dir=$(mktemp -d "${TMPDIR:-/tmp}/msp-portal.XXXXXX") || exit 1');
  lines.push('trap \'rm -rf "$ah_dir"\' EXIT');
  lines.push("trap 'exit 130' INT");
  lines.push("trap 'exit 143' TERM");
  for (const f of files) {
    const text = dec.decode(f.bytes);
    if (text.split('\n').includes(HEREDOC_DELIMITER)) throw new Error(`${f.name} contains the heredoc delimiter`);
    if (!text.endsWith('\n')) throw new Error(`${f.name} does not end with a newline`);
    lines.push(`cat > "$ah_dir/${f.name}" <<'${HEREDOC_DELIMITER}'`);
    lines.push(text.replace(/\n$/, ''));
    lines.push(HEREDOC_DELIMITER);
    lines.push(`[ "$(ah_sum "$ah_dir/${f.name}")" = "${f.sha256}" ] || { echo "The paste was incomplete (checksum mismatch). Nothing was run." >&2; exit 1; }`);
  }
  lines.push('umask "$ah_umask"');
  lines.push(`${opts.sudo ? 'sudo ' : ''}${opts.runner ?? 'bash'} "$ah_dir/${scriptName}"${args.length ? ' ' + args.join(' ') : ''}`);
  lines.push('ah_code=$?');
  lines.push('echo "EXIT=$ah_code"');
  lines.push('exit "$ah_code"');
  lines.push(')');
  return lines.join('\n') + '\n';
}

/** Size of a block, for the size check against RMM console limits (characters = UTF-16 units). */
export function blockSize(block: string): { chars: number; lines: number; bytes: number } {
  return { chars: block.length, lines: block.split('\n').length - 1, bytes: new TextEncoder().encode(block).length };
}
