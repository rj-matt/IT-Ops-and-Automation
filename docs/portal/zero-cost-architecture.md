# Zero-cost architecture: hosting, distribution, signing, costs and contingencies

> **Direction changed on 2026-11-30.** The portal is distributed through the existing
> SharePoint-synchronized library (`sharepoint-distribution.md`, ADR-44). A separately hosted
> web app is a possible later enhancement: the hosting research below is **kept, but no vendor is
> selected**, and nothing is requested or provisioned (ADR-31). DNS is not migrated for a
> branded hostname (ADR-33). The cost inventory, signing and contingency sections still apply.
> With SharePoint, the "offline build" of option D became the main build (ADR-43).

Updated 2026-11-30. This document replaces the Azure Static Web Apps Standard recommendation in
`hosting-options.md`. Everything in it is a proposal. Nothing has been provisioned, no DNS has
changed, and no identity resource has been created.

## Constraint

The project must not cause **$0 of additional recurring or one-time cost** of any kind:
infrastructure, software, licences or services. Bay Computing infrastructure and licences it
already has may be used, subject to organizational approval. Nothing personally owned is used
in production: no personal accounts, devices, payment methods or credentials.

Costs fall into three classes in this document:

- **Free:** $0 from the provider, with no payment method needed.
- **Free, payment method on file:** $0 under the free plan, but the provider requires a payment
  method. That method can be charged if a paid feature or over-limit usage is turned on.
- **Already paid by Bay Computing:** an existing subscription or licence, used at no additional
  cost.

## 1. Hosting recommendation

The portal is a static build: about 8 MB and about 140 files today, plus about 7 MB for each
versioned release kept online. It needs no server, database or API, so any static host that
can put authentication in front of every path is suitable.

### Options evaluated (verified 2026-11-30 against the providers' own pages)

| | A. Existing company web hosting | B. Cloudflare Pages + Cloudflare Access (Zero Trust Free) | C. Azure Static Web Apps Free | D. SharePoint-distributed offline build |
|---|---|---|---|---|
| Cost class | Already paid (if it exists) | Free, **payment method on file** | Already paid, **if** Bay Computing has an Azure subscription | Already paid (Microsoft 365) |
| Authentication | Whatever the platform provides | Cloudflare Access in front of every request; Entra ID as the identity provider | Built-in sign-in with the preconfigured Entra provider (accepts **any** Microsoft account) plus a custom role required on every route | SharePoint permissions |
| Group-based access (`BCG-AutomationHub-Technicians`) | Depends | **Yes.** Access policy on the Entra group's object ID. "Support groups" reads membership through Graph. Does not need SCIM, so does not need Entra ID P1 | **No.** Roles are given by per-user invitation, at most 25. Role-assigning functions and tenant-locked custom auth are Standard only | **Yes.** SharePoint permissions accept security groups. No P1 needed |
| `automation.baymcp.com` | Depends | Only if `baymcp.com` DNS moves to Cloudflare. Access needs the hostname in a Cloudflare zone; partial (CNAME) setup is Business/Enterprise only. Today the domain's DNS is hosted at GoDaddy (`domaincontrol.com`). Without the move, use the `*.pages.dev` hostname | Yes, by a CNAME at the current DNS host (2 custom domains on Free) | Not applicable (SharePoint URL) |
| Preview / alternate hostnames | Depends | Previews and `*.pages.dev` can both be put behind Access (two policies; to be verified by test C5) | Route rules apply to every environment (3 preview environments on Free); to be verified | None |
| Limits | Depends | 500 builds a month (not used: direct upload); 20,000 files; 25 MiB per file; 50 Access users; 24-hour Access logs | 100 GB/month bandwidth, overage *unavailable* (no surprise charge); 250 MB per environment; 15,000 files; no SLA; Microsoft labels the plan "personal projects" | SharePoint storage quota |
| Overage risk | Depends | A card is on file: someone enabling a paid feature (Workers Paid, more seats, Logpush, browser isolation) would be charged. What happens at the 50-user limit is to be confirmed before the pilot | None found: overage is not available on Free | None |
| Customer endpoints authenticate? | No | No | No | No |
| Fit | Unknown until the organization says what exists | Best match for Entra group access at $0 | Matches $0 and the hostname, but not group-based access | Fallback: no live site; updates are manual |

**Not evaluated in depth:**
- GitHub Pages: private-repository Pages with access control needs GitHub Enterprise Cloud (paid), and public Pages would expose everything.
- Netlify and Vercel: their site-wide authentication is on paid plans (not re-verified this session).

### Recommendation

1. **First, ask whether Bay Computing already has suitable hosting** (option A): an internal web
   server, an existing Azure subscription, or an existing Cloudflare account. If it does, using
   it costs nothing extra and adds no vendor.
2. **Otherwise, B: Cloudflare Pages (direct upload) behind Cloudflare Access Free**, with Entra
   ID as the identity provider and one Access policy that includes only the
   `BCG-AutomationHub-Technicians` group. It is the only verified $0 option that gives
   group-based Entra access to every path. Conditions:
   - **A company-owned Cloudflare account and a company payment method on file.** Zero Trust
     Free requires one even though it charges $0. This needs organizational approval. A
     personal card is not acceptable.
   - Entra admin consent for the Cloudflare app registration. The requested delegated Graph
     permissions include `Directory.Read.All` and `GroupMember.Read.All`: a security-review item.
   - Hostname: the `*.pages.dev` name, unless the organization chooses to move `baymcp.com`
     DNS to Cloudflare (free, but it affects every record of the domain). `automation.baymcp.com`
     is **not** attached until then: a CNAME to Pages without a Cloudflare zone would bypass
     Access.
   - Deployment by **direct upload** (`wrangler pages deploy`) with a company-owned API token
     limited to Pages. Cloudflare's Git integration is not used, so Cloudflare gets no access to
     the repository.
3. **If a payment method on file is not acceptable, and an Azure subscription exists: C, Azure
   Static Web Apps Free.** Access becomes a per-user invitation list (at most 25), not the Entra
   group. Not using the group is a documented deviation that the organization must accept.
4. **Fallback in all cases: D**, the SharePoint-distributed offline build (contingency plan
   below).

The build stays **hosting-agnostic**:
- One static folder.
- The base path is set by `AH_BASE`.
- HashRouter, so no server rewrites are needed.
- Security headers are generated for each host (`_headers` for Cloudflare,
  `staticwebapp.config.json` for Azure).
- No host-specific code in the application.

### Verification before the pilot (test C5)

With no session, scripted `curl` runs plus one browser check each must get a sign-in redirect,
never content, for each of these:
- `/`, `index.html`, `assets/*`, `catalog.json`, `files/**`, `packages/**`, `releases/**`, an unknown path.
- The `*.pages.dev` production hostname, a preview deployment URL, and any custom hostname.

A signed-in user who is not in the group is refused. The results are recorded in
`docs/portal/hosting-verification.md`.

## 2. Distribution and signing

The three properties are separate, and the MVP provides the first two:

| Property | Meaning | MVP mechanism |
|---|---|---|
| **Authenticated distribution** | Only signed-in technicians can fetch the portal, scripts and packages | The host's access control (section 1), verified by test C5 |
| **Release authenticity and integrity** | The files the portal serves are exactly the files of a release signed by Bay Computing | A signed release manifest, verified at build time (below) |
| **Endpoint authenticity** | The customer endpoint itself verifies who produced the script before running it | **Deferred.** It needs a trust anchor deployed to every endpoint (certificate or public key), which is new endpoint infrastructure with no established requirement yet |

**Transfer integrity** is a separate, smaller property. The SHA-256 inside a paste block or
package detects a truncated or corrupted transfer, but anyone who can alter the payload can
alter the hash too. The portal labels it "transfer integrity only".

### Signing tool: OpenSSH (`ssh-keygen -Y sign`)

Free and open-source options considered:

| Tool | Cost | Fit |
|---|---|---|
| **OpenSSH `ssh-keygen -Y sign / -Y verify`** (Ed25519) | Free, already installed on macOS, Linux and Windows 10+ (OpenSSH client) | **Chosen.** Nothing to install. Signing is done on a maintainer's company device. The build and CI verify with the stock `ssh-keygen` |
| minisign / signify | Free (ISC) | Equivalent strength; needs installing on the signer's device and in CI |
| GnuPG | Free (GPL) | Heavier key management for no gain here |
| Sigstore cosign (keyless) | Free | Writes to a **public** transparency log, which would publish metadata about a private repository |
| GitHub artifact attestations | Free on public repositories only | For private repositories it needs GitHub Enterprise Cloud |
| Authenticode with Microsoft Artifact Signing or a commercial certificate | Paid | Excluded |

Manifest and process:
1. On a `v*` tag, CI (or the maintainer locally) builds the packages and `manifest.json`. The
   manifest lists the tag, the commit, and every file with its SHA-256, size and script version.
2. A maintainer verifies the CI result and signs it:
   `ssh-keygen -Y sign -f <release key> -n automation-hub-release manifest.json`.
3. The public key is committed in `release-keys/allowed_signers`. The private key is **owned by
   Bay Computing**: generated on a company device, protected by a passphrase, and stored in the
   company password manager. It is never in GitHub secrets while the repository is personally
   owned, and never on a personal device.
4. The portal build verifies the signature with `ssh-keygen -Y verify`. It refuses to publish
   any file whose hash does not match the manifest, and refuses an unsigned release.
5. The approvals file entries that apply to a release are copied into the manifest, so a
   release records what was approved when it was signed.

### Releases: versioned, superseded and revoked

| State | Meaning | Portal behaviour |
|---|---|---|
| Current | The latest signed release | Offered by default in the builder, packages and paste blocks |
| Superseded | An older signed release | Stays reachable at `releases/<tag>/` for reproducibility. Labelled "superseded by <tag>". Never offered by default |
| Revoked | Listed in a signed `revocations.json`, with reason and date | Its files are removed from the published site. Its page remains, with the reason, and offers no downloads, commands or paste blocks. Approvals for its script versions stop applying |

Revoking a release is itself a signed act (same key and namespace). Revocations are never
deleted.

### Private repository: what changes

- GitHub Release assets of a private repository need a GitHub sign-in, so technicians never
  download from GitHub. The portal host serves the release files behind its own access control.
- The deploy step fetches the release assets with the workflow's own token, or the maintainer
  uploads them. No personal access token is used.
- `catalog.json` and the release files are served with `Cache-Control: no-store`.
- **Repository ownership:** the repository is currently under a personal GitHub account
  (`rj-matt`). Production use should move it to a Bay Computing GitHub organization first. The
  Free plan costs nothing, and transferring the repository costs nothing.

## 3. Cost inventory (including hidden costs)

| Item | Class | Recurring | One-time | Hidden-cost risk and control |
|---|---|---|---|---|
| GitHub repository (private) | Free (Free plan) | $0 | $0 | Branch protection and enforced CODEOWNERS are **not** available for private repositories on Free. Not bought; review is a documented procedure instead |
| GitHub Actions | Free allowance ($12/month on Free) | $0 | $0 | Metered beyond the allowance. Controlled by having no payment method or a $0 stop-usage budget (`ci-strategy.md`). Larger runners are always billed and never used |
| Actions artifact storage | Free allowance | $0 | $0 | Billed per GB-day beyond the allowance. Harness summaries are kilobytes; release zips are about 1 MB with 90-day retention |
| GitHub Releases (private) | Free | $0 | $0 | None known |
| Cloudflare account, Pages, Access Free (option B) | Free, payment method on file | $0 | $0 | A card on file can be charged for paid add-ons or over-limit use. Control: Pages only, no Workers or Functions, at most 50 users, owners alerted on billing changes |
| Cloudflare DNS for `baymcp.com` (optional) | Free | $0 | $0 | Not a monetary cost: an operational change for the whole domain |
| Azure Static Web Apps Free (option C) | Already paid (needs an existing subscription) | $0 | $0 | No overage on Free. The subscription itself must already exist |
| Microsoft Entra ID (sign-in, groups, app registration) | Already paid (Microsoft 365) | $0 | $0 | P1 is **not** required for options B, C or D |
| SharePoint (option D) | Already paid (Microsoft 365) | $0 | $0 | Storage quota |
| Signing: OpenSSH | Free | $0 | $0 | Key custody is a process, not a cost |
| npm packages, Node, PowerShell, ShellCheck, PSScriptAnalyzer | Free (open source) | $0 | $0 | None |
| RMM platforms (the RMM platforms in use (not named here)) | Already paid | $0 | $0 | No API integration. Acceptance tests use existing consoles |
| Maintainer time | Staff time | Not a purchase | Not a purchase | Out of scope for this constraint; the work estimate is for the organization to weigh |

## 4. Contingency plan (a free service becomes unavailable)

| Event | Detection | Response |
|---|---|---|
| Actions allowance used up | Usage alerts, then runs blocked | Local validation procedure (`ci-strategy.md`); release only after a full local run on all three platforms |
| GitHub Actions free allowance withdrawn or reduced | GitHub announcement or billing page | Same local procedure. The scripts and harness do not depend on CI |
| Cloudflare free plan changes, or Access becomes paid | Announcement, dashboard | Switch to option C or D. The build is host-agnostic; only the headers file and the deploy command change. Target: same day for D |
| Hosting outage | Technicians report it; the status page | The offline build (D) is published to SharePoint with every release, so the latest release is always available there |
| Entra sign-in to the host fails | Pilot users | Option D (SharePoint permissions) until fixed. Never open the site without authentication |
| GitHub repository unavailable | | Every release zip, manifest and signature is also kept in SharePoint. Clones on maintainer company devices |
| Signing key lost | | Generate a new key, publish it in `allowed_signers` with a signed note from a second maintainer (or an organizational record), and re-sign the current release. Older releases stay verifiable with the old public key |
| Signing key compromised | | Revoke the key (remove it from `allowed_signers`), revoke every release it signed after the suspected date, and re-sign the current release with a new key |

### Option D in detail (fallback, already paid)

A build mode (`AH_OFFLINE=1`, step 5 work) produces one folder that opens from disk:
- The catalog is inlined into the page.
- Scripts and packages are linked as files in the same folder.
- No fetch requests, so it works from `file://`.

It is published as a zip to a SharePoint library that only the technician group can read.
Technicians download it and open `index.html`. Updates are manual, one zip per release.

## 5. Organizational permissions and licensing questions

| # | Question | Needed for | Blocking? |
|---|---|---|---|
| 1 | Does Bay Computing already have web hosting, an Azure subscription or a Cloudflare account that this may use? | Hosting choice | Yes (step 5) |
| 2 | May a company-owned Cloudflare account be opened with a company payment method on file for the $0 Zero Trust plan? Who owns it? | Option B | Yes, for B |
| 3 | May the Entra app registration for Cloudflare Access be created and granted admin consent (`Directory.Read.All`, `GroupMember.Read.All`)? | Option B | Yes, for B |
| 4 | May the security group `BCG-AutomationHub-Technicians` be created, and who manages its membership? | Options B and D | Yes |
| 5 | Should `baymcp.com` DNS move to Cloudflare (needed for `automation.baymcp.com` on option B), or is the `pages.dev` hostname acceptable? | Hostname | No (pages.dev works) |
| 6 | May the repository move to a Bay Computing GitHub organization (Free) before it becomes private? Who are its owners? | No personally owned infrastructure | Yes, before the pilot |
| 7 | Who are the designated repository maintainers (approvals and release signing)? | Approvals, signing | Yes |
| 8 | Who gives organizational approval for production use, and what reference is recorded (change ticket, email)? | Production approvals | Before production |
| 9 | Which RMM platforms and versions are in active use: the RMM platforms in use (not named here)? | Acceptance tests | Yes (step 2) |
| 10 | Which endpoint security products are deployed (recorded outside the public repository), and who may review their alerts during acceptance tests? No exclusions will be requested | Acceptance tests | Yes (step 2) |
| 11 | Where may the release signing key be stored (company password manager)? | Signing | Yes (step 4) |
| 12 | Is Entra ID P1 available? Not required by any option above; it would allow "assignment required" with group assignment as an extra layer | Optional | No |
| 13 | May the GitHub billing settings be confirmed: no payment method, or a $0 stop-usage budget? | Zero billable CI | Yes, before the repository becomes private |

Sources checked on 2026-11-30:
- Cloudflare: Zero Trust plans and Access pricing, Pages limits, Pages preview deployments and
  known issues, Access self-hosted application prerequisites, CNAME setup, Entra ID integration,
  Zero Trust onboarding.
- Microsoft: Azure Static Web Apps plans, quotas, and authentication and authorization.
- GitHub: plans, Actions billing and budgets, artifact attestations, the 2026 Actions pricing
  changes.
- A public DNS lookup of `baymcp.com`'s name servers.
