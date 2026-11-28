// Self-extracting paste blocks: text a technician pastes into a remote shell on the endpoint.
// The block writes the script (and its data files) into a new temporary folder, checks each
// file's SHA-256 against the catalog (a truncated paste is caught), runs the script there AS A
// FILE with the chosen options, prints the exit code and removes the folder.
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
}

/** Windows PowerShell block. `args` are already quoted for PowerShell (see command.ts). */
export function powershellBlock(files: PasteFile[], scriptName: string, args: string[], h: PasteHeader, exe = 'powershell.exe'): string {
  const lines: string[] = [];
  lines.push(`# Automation Hub: ${h.toolId} ${scriptName}${h.version ? ' v' + h.version : ''}. Paste into PowerShell on the computer to check.`);
  lines.push('# Writes the file(s) to a new folder in TEMP, checks them, runs the script as a file, then removes the folder.');
  lines.push('& {');
  lines.push("$ahDir = Join-Path ([IO.Path]::GetTempPath()) ('MSP-Portal-' + [guid]::NewGuid().ToString('N').Substring(0, 8))");
  lines.push('$null = New-Item -ItemType Directory -Path $ahDir -Force');
  for (const f of files) {
    lines.push("$ahData = @'");
    lines.push(...base64Lines(f.bytes));
    lines.push("'@");
    lines.push(`$ahPath = Join-Path $ahDir '${f.name.replace(/'/g, "''")}'`);
    lines.push("[IO.File]::WriteAllBytes($ahPath, [Convert]::FromBase64String(($ahData -replace '\\s', '')))");
    lines.push(`if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ahPath).Hash -ne '${f.sha256.toUpperCase()}') { Write-Warning 'The paste was incomplete (checksum mismatch). Nothing was run.'; Remove-Item -LiteralPath $ahDir -Recurse -Force; return }`);
  }
  lines.push(`& ${exe} -NoProfile -ExecutionPolicy Bypass -File (Join-Path $ahDir '${scriptName.replace(/'/g, "''")}')${args.length ? ' ' + args.join(' ') : ''}`);
  lines.push('$ahCode = $LASTEXITCODE');
  lines.push('Remove-Item -LiteralPath $ahDir -Recurse -Force -ErrorAction SilentlyContinue');
  lines.push('"Exit code: $ahCode"');
  lines.push('}');
  return lines.join('\n') + '\n';
}

/** bash block (macOS / Linux). `args` are already quoted for sh (see command.ts). */
export function bashBlock(files: PasteFile[], scriptName: string, args: string[], h: PasteHeader, opts: { sudo?: boolean; runner?: string } = {}): string {
  const dec = new TextDecoder('utf-8', { fatal: true });
  const lines: string[] = [];
  lines.push(`# Automation Hub: ${h.toolId} ${scriptName}${h.version ? ' v' + h.version : ''}. Paste into a terminal on the computer to check.`);
  lines.push('# Writes the file(s) to a new temporary folder, checks them, runs the script as a file, then removes the folder.');
  lines.push('(');
  lines.push('ah_sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d" " -f1; }');
  lines.push('ah_dir=$(mktemp -d "${TMPDIR:-/tmp}/msp-portal.XXXXXX") || exit 1');
  for (const f of files) {
    const text = dec.decode(f.bytes);
    if (text.split('\n').includes(HEREDOC_DELIMITER)) throw new Error(`${f.name} contains the heredoc delimiter`);
    if (!text.endsWith('\n')) throw new Error(`${f.name} does not end with a newline`);
    lines.push(`cat > "$ah_dir/${f.name}" <<'${HEREDOC_DELIMITER}'`);
    lines.push(text.replace(/\n$/, ''));
    lines.push(HEREDOC_DELIMITER);
    lines.push(`[ "$(ah_sum "$ah_dir/${f.name}")" = "${f.sha256}" ] || { echo "The paste was incomplete (checksum mismatch). Nothing was run." >&2; rm -rf "$ah_dir"; exit 1; }`);
  }
  lines.push(`${opts.sudo ? 'sudo ' : ''}${opts.runner ?? 'bash'} "$ah_dir/${scriptName}"${args.length ? ' ' + args.join(' ') : ''}`);
  lines.push('ah_code=$?');
  lines.push('rm -rf "$ah_dir"');
  lines.push('echo "EXIT=$ah_code"');
  lines.push(')');
  return lines.join('\n') + '\n';
}
