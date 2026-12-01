# Technician testing guide (all outstanding manual tests)

Version 1, 2026-11-30. Replaces `acceptance-checklist.md` and gathers in one place every manual
test the automated checks cannot do: the delivery hand tests (`delivery.md`: Q-1, D-1 to D-3),
the SharePoint hand tests (`sharepoint-distribution.md`: S-1 to S-7), the toolkit's own hand
tests (`docs/toolkit-review/final-summary.md`, "Outstanding hand tests" 1 to 8) and the
acceptance checks per delivery method. Where a procedure is long and already written, this guide
names it rather than copying it.

**None of these tests has been run.** Nothing below is a result. Results are recorded as
described at the end, and only recorded results change what the portal offers.

## Ground rules

- **Devices.** Company-owned test devices only, never a customer device. Use read-only tools
  unless the test says otherwise.
- **Endpoint security** stays as deployed: no exclusions, in either direction.
- **Unverified delivery stays restricted.** A passing test changes nothing by itself: the
  maintainer updates `portal/catalog/supplement.yml` (or `rmmPlatforms` / `endpointSecurity`
  findings) in a reviewed commit. To test a held-back method, enable it only in a local
  `npm run dev` build, never in a published release.
- **Approval is separate.** Passing tests does not approve a tool for customers
  (`docs/operations/README.md`). No approval is recorded to make a test or a demo look complete.
- **Clean up.** Results folders hold device, user and account names: delete them afterwards.

## Gates and priority

| Gate | Meaning (`mvp-acceptance-criteria.md`) |
|---|---|
| **Demo** | Demonstrated locally with synthetic data and controlled test environments |
| **Pilot** | A small named group on company test devices, with organizational approval |
| **Prod** | Every applicable requirement met |

In the tables, ● = required for that gate, – = not required. Priority: **P1** blocks the demo,
**P2** blocks the pilot, **P3** blocks production. Within a priority, run the tests in the order
listed: earlier tests are prerequisites for later ones.

## Summary: what to run first

| Priority | Tests |
|---|---|
| P1 (demo) | RP-1, RP-2 (publish, launch and roll back on the maintainer's Windows PC), BR-1 (the demo browser), AN-1 (network panel), AN-2 (an analyzer walkthrough on real-format files), PS-1 (local validation on Windows) |
| P2 (pilot) | S-1 to S-7, BR-2, BR-3, Q-1, D-1, D-2, D-3, PS-2, PS-3, MAC-1, LNX-1, RMM-1 to RMM-5 for each RMM in use, SYS-1, ES-1 to ES-3 for each product in use, the delivery checks A to E for each method offered in the pilot, RP-3 to RP-5, TK-1 to TK-7 for the pilot tools |
| P3 (production) | Every remaining row for every platform and context offered; AN-3; RP-6 |

## 1. SharePoint and OneDrive synchronization

Procedures: `sharepoint-distribution.md`, "Hand tests". These need a test folder in the
SharePoint library, which needs organizational permission (not requested). **Do not** use, move,
rename or change the existing SharePoint script library for these tests.

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| S-1 | Publish to a test folder in the library from a maintainer's Windows PC | The folder appears on a second PC; the launcher opens the release | – | ● | ● |
| S-3 | Files On-Demand: open the launcher with the release still online-only | Files download on use and the portal opens. After "Always keep on this device" it works offline | – | ● | ● |
| S-4 | Publish a second release while a technician has the portal open | The open page keeps working; reopening the launcher gets the new release; a page of the old release shows "stale" | – | ● | ● |
| S-5 | Pause OneDrive on the second PC halfway through syncing a new release | The launcher says the release is incomplete and offers the previous one | – | ● | ● |
| S-6 | Edit a file in `releases\` by hand | That release refuses the file with a message | – | ● | ● |
| S-7 | Downloads and paste blocks from the published copy | SHA-256 matches the tool page; the `Scripts\` folder matches `Scripts\SHA256SUMS` | – | ● | ● |
| S-8 | Revoke a test release (`Publish-Portal.ps1 -Revoke`), then on the second PC open a copy of it that is still synchronized | The revoked release shows only the revocation screen. Record how long OneDrive took to remove the folder, and that a copy kept outside the library still opens without the revocation screen (expected: see `release-security.md`) | – | ● | ● |
| S-9 | Permissions: a technician account reads, cannot write; an account outside the group cannot open the folder | As stated; screenshot of the permissions page kept with the record | – | ● | ● |

## 2. Managed Edge and Chrome

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| BR-1 | On the PC used for the demo, open `Open Automation Hub.html` from a local test folder in the browser that will be used | The launcher opens the current release; search, a tool page, the Command Builder and `#/analyzer?samples=1` work | ● | ● | ● |
| BR-2 (S-2) | Open the launcher in Edge and in Chrome on a managed company device | The portal works. If a policy blocks `file://` scripts or stylesheets, record the policy name and value | – | ● | ● |
| BR-3 | Downloads from the portal on a managed device | The download completes with the expected name; record SmartScreen or download-policy prompts and whether Mark of the Web is set | – | ● | ● |

## 3. Windows PowerShell 5.1

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| PS-1 | Local validation without CI: `tests\Invoke-ToolkitTests.ps1` under Windows PowerShell 5.1 (TK-1a) and `npm run check` in `portal\` | 0 failed; every NOT RUN has a reason | ● | ● | ● |
| Q-1 | Quoting under Windows PowerShell 5.1 and `cmd` (`delivery.md`, Q-1) | "0 failed". Any failure is a value the builder must refuse | – | ● | ● |
| D-1 | Self-extracting block under Windows PowerShell 5.1, in a local window and through the remote shell technicians use (`delivery.md`, D-1) | Every check in D-1, including Ctrl+C cleanup and the truncated-paste refusal | – | ● if paste blocks are in the pilot | ● if offered |
| PS-2 | B4 list through `-File` (`delivery.md`, "B4 list through -File") | The plan lists Spooler and BITS. Until then the B4 `-Services` restriction stays | – | ● if B4 is in the pilot | ● |
| TK-1 | Toolkit hand test 1, Windows PC (final-summary) | As written there | – | ● pilot tools | ● |
| TK-2 | Toolkit hand test 2, Windows Server | As written there | – | ● if servers are in scope | ● |
| TK-3 | Toolkit hand test 3, domain controller | As written there | – | ● if DCs are in scope | ● |

## 4. PowerShell 7

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| PS-3 | Generated commands from the Command Builder, pasted unchanged into `pwsh` 7 (check A below), and `Publish-Portal.ps1` itself (it requires PowerShell 7) | Runs; options as chosen; exit code matches the result | – | ● | ● |
| TK-4 | Toolkit hand test 4, Microsoft 365 tenant (C1, C2, C4, C5): sends traffic to Microsoft 365; needs a test tenant | As written there | – | ● if M365 tools are in the pilot | ● |

## 5. macOS

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| MAC-1 | Toolkit hand test 5, macOS with sudo (final-summary) | As written there | – | ● pilot tools | ● |
| D-2 | Self-extracting block under `/bin/bash` 3.2 (`delivery.md`, D-2) | Every check in D-2 | – | ● if paste blocks are in the pilot | ● if offered |

## 6. Linux

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| LNX-1 | Toolkit hand test 6, real Linux (Ubuntu LTS and one other distribution in use) | As written there | – | ● pilot tools | ● |
| D-3 | Self-extracting block on a real Linux endpoint, not a container (`delivery.md`, D-3). The Linux block stays held back until this and the delivery checks pass (ADR-19) | Every check in D-2, under the distribution's bash | – | ● if paste blocks are in the pilot | ● if offered |
| TK-7 | Toolkit hand test 7, active network on a home network (sends traffic on the LAN) | As written there | – | – | ● for A2/A4/A7 active options |

## 7. RMM execution

Candidate products, **all unconfirmed**: the RMM platforms in use (not named here). Test only the
products the organization confirms are in use, each with Windows and macOS/Linux agents. No RMM
API integration is involved. Record measured limits under `rmmPlatforms[].limits`.

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| SYS-1 | Toolkit hand test 8, SYSTEM without an RMM (`psexec -s`) and root without a technician (`env -u SUDO_USER`) | As written there | – | ● | ● |
| RMM-1 | The README's RMM shell-step command, as SYSTEM/root with `-Rmm` / `--rmm` | No prompt; summary line last; the RMM shows the exit code; the JSON result is in the fixed results folder | – | ● per product | ● |
| RMM-2 | Output limits | The full summary line is visible in the console; record the maximum output length | – | ● | ● |
| RMM-3 | Script editor limits | Record the maximum script length the editor or upload accepts | – | ● | ● |
| RMM-4 | Timeout | Record the default step timeout against the tool's longest documented run | – | ● | ● |
| RMM-5 | Refusals | D2 and D3 refuse in RMM mode with their documented messages and exit 3; change tools without `-Force` change nothing | – | ● | ● |
| RMM-6 | Per-user coverage under SYSTEM (A5, A8, E2) | The "Users covered" findings match the profiles on the device | – | ● if those tools are in the pilot | ● |

## 8. Endpoint security

Candidate products, **unconfirmed**: the products in use (not named here). Test only what the device
actually runs, with the policy as deployed. Never add an exclusion: a blocked method stays
restricted on that platform.

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| ES-1 | A read-only tool run from a generated command, a downloaded package and (if offered) a paste block | Not blocked or quarantined, no alert. Otherwise record product, version, rule and alert text | – | ● per product | ● |
| ES-2 | The same through the RMM step (RMM-1) | As ES-1 | – | ● | ● |
| ES-3 | Opening the published portal from the synchronized folder | No alert on `launcher.js`, the app bundle or the stylesheet data files | – | ● | ● |

## 9. Script delivery, per method

For each delivery method offered at a gate, on each platform and context in which it is offered.
Contexts: W5-U/W5-A (Windows PowerShell 5.1, standard user/administrator), W7-U/W7-A (PowerShell
7), W-SYS (SYSTEM via `psexec -s`), M-U/M-A (macOS bash 3.2, user/sudo), L-U/L-A (Linux),
L-ROOT (root, non-interactive), RMM-<product> (the agent's shell step).

**A. Generated command**
1. Pasted unchanged, it runs and the output matches the options chosen.
2. Values that need quoting arrive intact (Windows: Q-1; macOS/Linux: covered by the automated
   fuzz test). A value the builder refuses gives the builder's message, never a wrong command.
3. The exit code matches the result (0 OK, 1 WARN, 2 FAIL, 3 ERROR or not run).
4. Dry run (change tools, where offered): nothing changes; compare before and after.

**B. Package and download**
1. The SHA-256 of the file equals the tool page and `SHA256SUMS`.
2. Unzipped with the platform's own tool, names are kept and `.sh` files are executable.
3. Windows: record whether `Unblock-File` is needed for each shell and execution policy.

**C. Self-extracting paste block** (held back on every platform until D-1 to D-3 pass)
1. Paste the largest block; record its size and whether the terminal or RMM console truncated,
   changed or refused it.
2. One changed payload character: the block refuses to run and says why.
3. Parameter escaping: the same values as A2.
4. During the run the temporary folder exists only under the account's temp folder, readable
   only by that account (`icacls` / `ls -ld`).
5. After a normal run, a script error and Ctrl+C, the folder is gone. Best effort: record what
   a killed process, reboot or power loss leaves.
6. The caller sees the script's exit code, not only a printed line.

**D. RMM shell step**: RMM-1 to RMM-5.

**E. Interactive versus SYSTEM**
1. A5, A8 and E2 give the expected per-user coverage in each context.
2. D3 refuses under SYSTEM and works as the signed-in user (test profile only).

Gates: A and B for every method in the pilot (Pilot ●); C only if paste blocks are offered; D
and E per RMM product in use.

## 10. Results Analyzer

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| AN-1 | Open the portal in the demo browser with developer tools, Network panel recording; load the synthetic samples and open several result files | No request at all after the page loads (the CSP also forbids them); the files are not stored anywhere (reload clears them) | ● | ● | ● |
| AN-2 | Results written by the toolkit on a test device (TK hand tests), opened in the analyzer: one valid set, one run with SKIPPED checks, and two runs of the same tool on the same device | Summary counts match the files; the partial run is marked Partial; the before/after view lists the status changes and its stated limits; the ticket summary copies. Delete the files afterwards | ● (test device only) | ● | ● |
| AN-3 | Result files from each RMM product in use (collected with the product's "get file" step) | They validate (`tests/Test-MSPResultSchema.ps1`) and open in the analyzer | – | – | ● |

## 11. Release publishing and rollback

Run against a local test folder first (RP-1 to RP-2), then the SharePoint test folder (S-1).
`Publish-Portal.ps1` needs PowerShell 7, Node and npm, and a clean commit.

| ID | Test | Pass when | Demo | Pilot | Prod |
|---|---|---|---|---|---|
| RP-1 | On the maintainer's Windows PC: `pwsh -NoProfile -File tools/Publish-Portal.ps1 -Destination <test folder>\Automation Hub` for two commits, then `-Verify` | Both publish; Verify reports every release OK and `Scripts` matching; the launcher opens the newer release | ● | ● | ● |
| RP-2 | `-Rollback <previous id>`, then the launcher; `-Revoke` the newer one with a reason | The launcher opens the previous release; the revoked id is refused for publishing; revoking the current release is refused | ● | ● | ● |
| RP-3 | Publish while a technician's PC is syncing (with S-4 and S-5) | No technician ever opens a half-copied release | – | ● | ● |
| RP-4 | Uncommitted edits in the working copy; `-FromDist` with a build made from uncommitted changes; a destination inside a Git working copy; `AH_INCLUDE_DRAFTS=1` set in the shell | The edits are not in the release (it is built from the commit); the `-FromDist` build and the destination are refused; the release has no draft workflows | – | ● | ● |
| RP-5 | `Scripts\` coexisting with files someone else put there | Unknown files are left alone and reported, never deleted | – | ● | ● |
| RP-6 | Pruning over more than `-Keep` releases | The newest `-Keep`, the current and the previous remain | – | – | ● |

## 12. Demonstration rehearsal

| ID | Test | Pass when | Demo |
|---|---|---|---|
| DM-1 | The walkthrough (AC-70) end to end on the demo PC, from a build with `AH_INCLUDE_DRAFTS=1` and synthetic samples only | Every step works; every draft and the unsigned build are labelled; no production approval is shown | ● |

## Recording a result

Record each run in `docs/portal/acceptance-results/<date>-<area>.md`:

```
Date:              YYYY-MM-DD
Tester:            <name>
Test:              <ID from this guide>
Device:            <company asset tag>, <OS and build>, <shell and version>
Context:           <W5-U, W-SYS, RMM-<product>, ...>
Endpoint security: <product and version, as deployed>
Portal release:    <release id from the footer>
Checks:            <each check: pass / fail / limited, with notes>
Result:            pass | fail | limited (<what is limited>)
```

After a pass, the maintainer updates in a reviewed commit:
- delivery status (`portal/catalog/supplement.yml`, `delivery.pasteVerification`, the B4
  `builder` entry);
- RMM and endpoint security findings (`rmmPlatforms[].findings`, `endpointSecurity[].findings`);
- the readiness criteria (`mvp-acceptance-criteria.md`, "Now").

Approval for customer use is a separate step (`docs/operations/README.md`).
