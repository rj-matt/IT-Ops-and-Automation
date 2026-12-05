# Third-party notices

Some toolkit scripts are based on, or follow the design of, open-source work by others. Each
script also carries the notice in its own help (`.NOTES`), so it travels with the file.

| Script | Based on | Licence | What was used |
|---|---|---|---|
| `security-operations/audit/Get-KerberosRC4Usage.ps1` (RC4) | [microsoft/Kerberos-Crypto](https://github.com/microsoft/Kerberos-Crypto): Get-KerbEncryptionUsage.ps1 and List-AccountKeys.ps1 (Will Aftring, Microsoft) | MIT | Event parsing |
| `core-infrastructure/servers/windows/diagnostics/Get-ADHealthReport.ps1` (E5) | [ruudmens/LazyAdmin](https://github.com/ruudmens/LazyAdmin): ADHealtCheck.ps1 (R. Mens, lazyadmin.nl) | MIT | The list of checks; the code is new |

Repositories without a licence are not copied or adapted, even in part; they may only inform
which checks are worth having.

The full MIT licence text, with each copyright holder, is in the help of each script above.
