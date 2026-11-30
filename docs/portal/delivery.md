# Script delivery: what each method means, how support is decided, how it is verified

The portal shows, for every tool and platform, which of seven delivery methods work. The status
of each is **worked out at build time** (`portal/scripts/delivery.ts`) from facts: the script's
parameters and code, the README sentences quoted in `portal/catalog/supplement.yml` (the build
fails if a quoted sentence disappears from the README), and the verification status recorded
there. Nothing in the frontend decides it. Statuses: Supported, With conditions, Pending
verification (held back from the builder), Not supported, Not applicable.

| Method | What the technician gets | When it is supported |
|---|---|---|
| Generate execution command | A command line in a documented form (PowerShell window, existing session, RMM shell step, `pwsh`, `bash`) | Always (forms from README.md and final-summary.md) |
| Copy configured script (self-extracting block) | One block to paste into a remote shell on the endpoint: writes the script and its data files to a new temp folder, checks each file's SHA-256, runs the script **as a file** with the chosen options, prints the exit code, removes the folder | Endpoint tools that do not run sibling scripts and are not refused in a remote shell, **on platforms where the block is verified** (below). Not offered for `pwsh` scripts on macOS/Linux or for the Microsoft 365 tools |
| Paste the script text into a shell | (nothing: refused) | **Never.** Every toolkit script ends with `exit`, which closes the session it is pasted into; PowerShell `param()` and bash options only bind when the code runs as a file |
| Download standalone script | The `.ps1` / `.sh` file | Self-contained scripts (shared helpers are embedded). With conditions for A8 and E2 (their data file must sit next to them, or checks weaken / are SKIPPED). Not for the bundles (they run the other audit scripts) |
| Download package with dependencies | `packages/<ID>-<platform>.zip`: one flat folder with the script, its data files and `SHA256SUMS`; the bundles also carry A1-A8 for that platform and A9 | Always |
| RMM execution | The README's RMM shell-step form with `-Rmm` / `--rmm` | Scripts with RMM mode, except D2 (always refuses), D3 (refuses under SYSTEM), A9 (no RMM mode); A7 needs `-ActiveNetwork`; change scripts need `-Force`. Microsoft 365 tools: not applicable (interactive sign-in on the technician's computer). No real RMM run yet (final-summary hand test 8) |
| Remote shell on the endpoint | Run with a copied file, the package or a paste block in a remote session | Read-only tools: yes. Change scripts: with `-Force` (no one can answer YES). A7: `-SkipChecklistPrompt`. D3: only in the signed-in user's session. D2: not supported (drops the connection) |

The bundles (Invoke-HomeAuditBundle / run-home-audit-bundle) are identified from the README
Script Catalog's Dependencies cell ("The A1-A8 scripts"); the Microsoft 365 tools from the README
sentence "Run from the technician's computer". Data files are the `.txt` files a script reads.

## Why the paste block is safe to paste

- The whole block is wrapped (`& { ... }` in PowerShell, `( ... )` in bash): no `exit` or
  `return` in it can close the technician's session.
- PowerShell files travel as Base64 (byte-exact, BOM kept; Base64 can never contain the `'@`
  that ends the here-string). Bash files travel in a quoted heredoc (taken literally); the
  generator refuses a file that contains its delimiter.
- Each written file's SHA-256 must equal the catalog's before anything runs: a paste that was cut
  short stops with "The paste was incomplete" and removes the folder.
- Option values follow the same quoting and refusal rules as the command builder.

## Verification (automated)

`portal/tests/delivery.test.ts` runs on every portal build:

- every bash paste block, fed to `bash` as pasted text with `--help` (usage only; nothing on the
  computer is checked): file written, checksum passes, script runs, `EXIT=0`, temp folder removed;
- every Windows PowerShell block's write / checksum / run path under PowerShell 7 (`pwsh` in place
  of `powershell.exe`, script help `-?` only);
- a cut-short paste stops before running anything; a block followed by another command leaves the
  session open;
- every package's files and `SHA256SUMS`, and the bundles' contents.

Result 2026-11-27 (Linux, bash 5.2, pwsh 7.4.6): 49 passed.

## Hardening (ADR-20), automated

`portal/tests/delivery-hardening.test.ts` runs small synthetic scripts through real blocks:

| Property | bash (bash 5) | PowerShell (pwsh 7) |
|---|---|---|
| Private folder | `mktemp -d` is mode 700; files written under umask 077 (600); the caller's umask is restored before the script runs | Owner-only ACL on Windows (hand test); mode 700 elsewhere, checked |
| Cleanup | EXIT trap: normal end, script failure, TERM, Ctrl+C (INT to the process group) | `finally`: normal end, failure to start the script, checksum refusal |
| Exit code to the caller | The subshell exits with the script's code: `$?` | `$LASTEXITCODE` is set; the session stays open |
| Altered payload | Refused before anything runs | Refused before anything runs |

Cleanup is **best effort**: a killed process, a reboot or power loss can leave the folder
(`MSP-Portal-*` in TEMP, `msp-portal.*` in `$TMPDIR`). The checklist records what remains.

`portal/tests/quoting-fuzz.test.ts` runs about 340 values (known-awkward plus seeded random)
through the quoting for sh (bash) and for PowerShell. PowerShell is tested both in-process and
through `pwsh -File`. Every accepted value must arrive byte for byte.

The fuzz test found that PowerShell also ends single-quoted strings at typographic quotes (’).
Those are now doubled. Values starting with an en or em dash, and typographic double quotes for
PowerShell, are now refused.

## Hand tests that unlock the remaining platforms

**Q-1. Quoting under Windows PowerShell 5.1 and cmd.** On a Windows test PC:
1. Generate the test: `cd portal && npx tsx scripts/quoting-handtest.ts <folder>`.
2. Copy the folder to the PC.
3. Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <folder>\Test-Quoting.ps1`.
4. It passes every accepted value through `powershell.exe -File`, and the RMM shell-step line
   through `cmd.exe /c`. Expect "0 failed". Any failure is a value the builder must refuse.

The script's own logic was checked under pwsh 7: 205 cases, 0 failed.


Recorded in `portal/catalog/supplement.yml` under `delivery.pasteVerification`; change the
platform's `status` to `verified` (with the date and who ran it in `note`) after the test passes.

**D-1. Windows PowerShell 5.1** (a Windows 10/11 test PC, once in a local PowerShell window and
once through the remote shell the technicians use):

1. In the portal, Command Builder, B5 Disk space report, Windows: temporarily set
   `delivery.pasteVerification.Windows.status: verified` in a local build (`npm run dev`), choose
   "Self-extracting block (PowerShell)", set `-ScanSeconds 30`, copy the block.
2. Paste it into Windows PowerShell 5.1 (not 7). Check:
   - The report runs.
   - The last line is `Exit code: 0`, and `$LASTEXITCODE` is 0.
   - The window stays open.
   - While it runs, `icacls` on the `MSP-Portal-*` folder lists only the running account.
   - Afterwards, `Get-ChildItem $env:TEMP -Filter 'MSP-Portal-*'` lists nothing.
   - Run it again and press Ctrl+C during the scan: the folder is still removed.
3. Paste it again with its middle line deleted. Check: "The paste was incomplete", nothing ran.
4. Repeat 2 with B4 `-WhatIf` (change script, plan only).

**D-2. macOS `/bin/bash` 3.2** (a Mac, in Terminal): the same with B5 `--scan-seconds 30` and the
"Self-extracting block (bash)" for macOS. Check:
- `EXIT=0`, and `echo $?` afterwards prints 0.
- `ls -ld` on the folder while it runs shows `drwx------`.
- Ctrl+C during the scan still removes the folder.
- `ls "$TMPDIR" | grep msp-portal` lists nothing afterwards.

**D-3. Linux** (a real endpoint, not a container): the same as D-2 under the distribution's
bash. The Linux block was held back again on 2026-11-30 (ADR-19).

**B4 list through `-File`** (unchanged, still restricted):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\endpoint-systems\remediation\safe\restart-services\Restart-CommonServices.ps1 -Services Spooler,BITS -WhatIf
```

Check: the plan lists Spooler and BITS. If it does, remove the `builder:` entry for B4.
