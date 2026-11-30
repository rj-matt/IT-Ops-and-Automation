# Technician acceptance checklist

For each **delivery method × platform × execution context** before it is offered in the portal,
and before any approval (`docs/operations/approvals.yml`) is recorded for that context. Use a
test device owned by Bay Computing, never a customer device. Use a read-only tool unless the row
says otherwise. Endpoint security stays as deployed: **no exclusions**, in either direction.

Record each run in `docs/portal/acceptance-results/<date>-<platform>.md`. Copy the record block
at the end. A row passes only when every check in it passes.

## Environments

| Code | Platform and shell | Context |
|---|---|---|
| W5-U / W5-A | Windows 10/11, Windows PowerShell 5.1 | interactive standard user / interactive administrator |
| W7-U / W7-A | Windows 10/11, PowerShell 7 | interactive standard user / administrator |
| W-SYS | Windows, Windows PowerShell 5.1 | SYSTEM, `psexec -s` (no RMM) |
| M-U / M-A | macOS, `/bin/bash` 3.2 | standard user / `sudo` |
| L-U / L-A | Linux (Ubuntu LTS and one other distribution in use) | standard user / `sudo` |
| L-ROOT | Linux | root, non-interactive |
| RMM-<product> | the RMM platforms in use (not named here): each one in use, with Windows and macOS/Linux agents | the agent's shell step (SYSTEM / root) |

**Candidate platforms, all unconfirmed:**
- RMM: the RMM platforms in use (not named here).
- Endpoint security: the products in use (not named here).

Which of them are in production, their versions, and their policies and deployment contexts
are not yet confirmed. Record what the test device actually runs. Test only against products the
organization confirms, with the policy as deployed. The candidates are metadata in
`portal/catalog/supplement.yml` (`rmmPlatforms`, `endpointSecurity`) and appear in the portal as
"not acceptance-tested".

## Checks per delivery method

**A. Generated command** (all environments)
1. Paste the command from the builder unchanged: it runs, and the output matches the options
   chosen.
2. Every value that needs quoting arrives intact. On Windows, run hand test Q-1
   (`docs/portal/delivery.md`): the generated `Test-Quoting.ps1` covers about 200 values for
   `powershell.exe -File` and the RMM `cmd /c` line. On macOS and Linux the automated fuzz test
   covers bash. A value the builder refuses gives the builder's message, never a wrong command.
3. The exit code matches the result (0 OK, 1 WARN, 2 FAIL, 3 ERROR/not run): `$LASTEXITCODE` or
   `echo $?`.
4. Dry run (change tools only, where offered): nothing changes. Compare the state before and
   after.

**B. Package and download** (all environments)
1. The SHA-256 of the downloaded file equals the one on the tool page and in `SHA256SUMS`.
2. Unzipped with the platform's own tool, the files keep their names. The `.sh` files are
   executable on macOS/Linux.
3. Mark of the Web on Windows: note whether `Unblock-File` is needed for each shell and
   execution policy.

**C. Self-extracting paste block** (each environment where it would be offered)
1. Size: paste the largest block. Record the size in characters and whether the terminal or RMM
   console truncated it, changed it or refused it.
2. Transfer integrity: change one character of the payload; the block refuses to run and says
   why.
3. Parameter escaping: same values as A2.
4. Temporary folder: during the run it exists only under the user's (or SYSTEM's) temp folder,
   and only the running account can read it (`icacls` / `ls -ld`).
5. Cleanup: after a normal run, after a script error, and after Ctrl+C mid-run, the folder is
   removed. **Best effort:** the RMM killing the process, a reboot or power loss may leave it;
   record what remains.
6. Exit code: the caller sees the script's exit code (`$LASTEXITCODE` / `$?`), not only a
   printed line.
7. Endpoint security (whatever the device runs): the run is not
   blocked or quarantined, and no alert is raised. If it is, record the product, version, rule
   and alert text. **Do not add an exclusion**; the method stays restricted on that platform.
   Repeat for a package download (B) and for the RMM step (D).
8. Size: the builder shows the block's size. Record whether that size went through the
   terminal or RMM console intact (C1). Enter measured limits under `rmmPlatforms[].limits`.

**D. RMM shell step** (each RMM product, Windows and macOS/Linux agents)
1. The documented RMM command runs as SYSTEM/root with `-Rmm` / `--rmm`: no prompt, the summary
   line is last, the RMM shows the exit code, and the JSON result is in the fixed results
   folder.
2. Output limits: the full summary is visible in the RMM console. Record the console's maximum
   output length.
3. Script length or upload limits of the product's script editor (for the paste block or an
   inline script).
4. Timeout: the product's default step timeout against the tool's longest documented run.
5. Refusals: D2 and D3 refuse in RMM mode with their documented messages and exit 3.

**E. Interactive versus SYSTEM**
1. Tools that report per-user data (A5, A8, E2) give the expected coverage in each context.
2. D3 refuses under SYSTEM and works as the signed-in user (a test profile only).

## Record block

```
Date:            YYYY-MM-DD
Tester:          <name>
Device:          <company asset tag>, <OS and build>, <shell and version>
Context:         <code from the table>
Endpoint security: <product and version, as deployed>
Portal release:  <tag> (manifest <SHA-256 of manifest.json>)
Tool / method:   <ID> / <A-E>
Checks:          A1 pass, A2 pass, ... (with notes for anything not "pass")
Result:          pass | fail | limited (<what is limited>)
```

Record per product in the result: RMM product and agent version, endpoint security product and
version, and the policy name if visible. Findings go under `rmmPlatforms[].findings` or
`endpointSecurity[].findings`.

When a row passes:
- The maintainer updates the delivery status (`portal/catalog/supplement.yml`, `pasteVerification`).
- For RMM rows, the maintainer adds the finding under `rmmPlatforms[].findings`.

Approval for customer use is a separate step (`docs/operations/README.md`).
