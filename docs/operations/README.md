# Operational approval

`approvals.yml` records which exact script versions may be used in customer environments. It is
the third of three separate records about every script:

| Record | Answers | Source |
|---|---|---|
| Functional validation | Was it tested, how, and with what outcome? | `docs/toolkit-review/final-summary.md` |
| Release membership | Is this version in a tagged release? | git tags |
| Operational approval | May technicians use this version, on this platform, in this context, for customers? | `docs/operations/approvals.yml` |

None of them implies another. A script that passed every test and is in the latest release is
still "Not approved for production" until it has an entry here.

## Recording an approval

1. Confirm the acceptance checklist (`docs/portal/acceptance-checklist.md`) passed for the
   platform and context being approved.
2. Copy the script's version and SHA-256 from its tool page (Details, File) or run
   `Get-FileHash -Algorithm SHA256 <path>` / `shasum -a 256 <path>`.
3. Add an entry (the format is at the top of `approvals.yml`). `pilot` needs a maintainer;
   `production` also needs the organization's approval reference.
4. Open a pull request. The portal build validates the file against `approvals.schema.json` and
   the catalog, and fails on any error.

An approval stops applying as soon as the script changes (new version or different SHA-256): the
portal then shows the tool as needing re-approval. To withdraw an approval, add an entry with
`state: revoked` and a `revocation`; it overrides pilot and production entries for the same
version, platform and context. Do not delete entries: the file is the history.

## Who may approve

- **Pilot:** a designated repository maintainer (listed under `maintainers`).
- **Production:** a maintainer, plus the organization's approval, recorded in
  `organizationalApproval`.

No maintainers are designated yet. `.github/CODEOWNERS` names who must review changes to this
file. Code-owner review is only *enforced* where the GitHub plan offers protected branches for the
repository; on GitHub Free with a private repository it is not (see
`docs/portal/decision-register.md`, ADR-12), and the review is a documented procedure instead.
