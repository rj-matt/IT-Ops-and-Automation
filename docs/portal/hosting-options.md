# Automation Hub hosting: options for authenticated, internal access (for review)

> **Superseded on 2026-11-30.** The project must add no cost (ADR-01), so the Azure Static Web
> Apps Standard recommendation below no longer applies. See `zero-cost-architecture.md`. This
> document is kept for its research.

**Status: recommendation only. Nothing is deployed, and no hosting account, app registration or
DNS record has been created.** Prices and plan limits were checked on 2026-11-27 (sources at the end).

## Requirements

- Only Bay Computing technicians can open the portal, its documentation, downloads and packages.
- Sign-in with Microsoft Entra ID (single sign-on, the tenant's MFA / Conditional Access).
- Client endpoints never authenticate against Bay Computing infrastructure, and never fetch
  anything from the portal.
- Minimal infrastructure and recurring cost; no servers to patch.

The portal is already built for this: it is a fully static site with relative URLs and no
sign-in code of its own, so any host that puts an Entra sign-in in front of static files can
serve it **without changing the application**. Authentication belongs at the edge, not in the
page (a sign-in screen inside a static page would only simulate access control).

## First decision: the repository is public

Everything the portal shows comes from `rj-matt/IT-Ops-and-Automation`, which is **public**. A
signed-in portal keeps the portal private, but the scripts, README, review documents and git
history stay readable by anyone on GitHub. If the goal is that only technicians can see the
toolkit, the repository has to become private too. That has a cost of its own:

- GitHub Actions minutes are free only for public repositories. Private repositories get a monthly
  quota (GitHub Free: 2,000 minutes; Team: 3,000), and Windows and macOS runners use it at 2× and
  10× the Linux rate.
- The existing CI runs Windows (5.1 and 7), Linux and macOS on every push. Measure a few runs'
  durations before deciding. As an order of magnitude, at the listed per-minute rates
  (Linux $0.006, Windows $0.010, macOS $0.062), a run of 20 Windows + 10 Linux + 10 macOS minutes
  costs about $0.88 beyond the quota. Mitigations: run the macOS job on tags or on request only,
  or on a self-hosted runner (free; e.g. the development Mac).

**Decision needed (H1):** keep the repository public (the portal is a private convenience over
public scripts), or make it private (scripts become internal; CI starts using paid minutes).

## Options

| | A. Cloudflare Pages + Cloudflare Access | B. Azure Static Web Apps, Standard | C. Azure Static Web Apps, Free | D. GitHub Pages, private | E. SharePoint Online |
|---|---|---|---|---|---|
| Recurring cost | **$0** up to 50 users (Zero Trust Free); $7/user/month beyond | **~$9 per month** (one app) | $0 | GitHub Enterprise Cloud, $21 per user/month | $0 (already licensed) |
| Entra sign-in | Entra ID as identity provider (OIDC app registration) | Custom Entra provider, locked to your tenant | Preconfigured provider that lets **any** Microsoft account sign in | GitHub accounts (Entra only through Enterprise Managed Users) | Native |
| Restrict to technicians | Access policy: email domain, Entra group, or both | Tenant-locked provider + Entra "assignment required" on the app (group assignment needs Entra ID P1) | Custom role by invitation, at most 25 people | Repository read access | SharePoint permissions |
| Conditional Access / MFA | Entra's (applies at sign-in) | Entra's | Not tenant-scoped | Not Entra | Entra's |
| Downloads and packages protected | Yes (same origin) | Yes | Yes | Yes | Yes |
| Fit for this app | Static SPA as is | Static SPA as is | Static SPA as is | Static SPA as is | **No**: SharePoint does not serve a custom single-page app (HTML files download); needs an SPFx rebuild |
| Vendors in the trust chain | Cloudflare + Microsoft | Microsoft only | Microsoft only | GitHub | Microsoft only |
| SLA | Free plan: none | Yes | None ("personal projects") | Yes | Yes |
| Notes | Protect `<project>.pages.dev` (docs: known issues) or a custom subdomain on a Cloudflare-managed zone; deploy from GitHub Actions with a scoped API token | Plan billed hourly; 100 GB bandwidth included; deploy from GitHub Actions | Cheapest but not acceptable: no tenant restriction, shared app registration | Disproportionate cost for a portal | Fine as a place for documents, not for this app |

## Recommendation

**Option B, Azure Static Web Apps Standard with a tenant-locked Entra provider (~$9/month).** It
is the only option where:

- everything stays in Microsoft's platform, already trusted for the tenant;
- sign-in uses your own app registration, limited to your tenant, with your MFA and Conditional
  Access;
- there is an SLA;
- the cost is small and fixed.

Restrict access to technicians by setting "Assignment required" on the enterprise app and
assigning the technicians (users, or a group if the tenant has Entra ID P1 or higher). Route
rules in `staticwebapp.config.json` then require the `authenticated` role for every path,
including `files/` and `packages/`.

**Option A (Cloudflare, $0 up to 50 technicians)** is the cost-minimal alternative, and it is
secure if you accept Cloudflare in the access path. Choose it if a fixed ~$108 a year matters
more than a single vendor, or if Cloudflare is already in use.

Not recommended: C (any Microsoft account can sign in, and the invitation-based workaround caps
at 25 people), D (cost), E (it cannot host the app).

## How client endpoints stay out of it

The portal is for technicians only. Endpoints receive scripts one of three ways, and none of
them contacts the portal:

1. **Paste block**: the technician copies it from the portal and pastes it into the remote shell.
   The script travels inside the paste.
2. **Package or download**: the technician downloads it and copies it to the device with the
   remote-access or RMM tool's own file transfer.
3. **RMM**: the package is uploaded once to the RMM's own script or file library, and the agent
   runs it from there with the RMM command the portal builds.

No endpoint is given a portal URL, token or service credential. Cloudflare Access service tokens
or SWA API keys could let agents pull from the portal, but that would put a credential on every
client device. It is deliberately not part of the design.

## What changes in the repository when a host is approved

- A deploy workflow for the chosen host, replacing the GitHub Pages workflow planned earlier
  (that workflow was never added). It runs after CI succeeds on `main`, from a protected
  environment. Its secret is a deployment token or API token scoped to this one site.
- A host config file with the security headers that a `<meta>` tag cannot set
  (`frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy`), the same CSP, and the
  auth route rules. For B, `staticwebapp.config.json`; for A, `_headers` plus the Access policy,
  configured outside the repository.
- `AH_BASE=/` at build time (no project sub-path).
- The organization name (`src/brand.ts`) can stay: the site is no longer public.

## Decisions needed

- **H1.** Repository public or private (see above).
- **H2.** Host: B (recommended) or A.
- **H3.** Who gets access: every member of a technicians group, or named users. Group-based
  assignment needs Entra ID P1 or higher, which Microsoft 365 Business Premium includes. Please
  confirm the tenant's licence.
- **H4.** Hostname: the default (`*.azurestaticapps.net` / `*.pages.dev`), or a Bay Computing
  subdomain.

## Sources

- Azure Static Web Apps: plans, quotas, custom authentication, authentication and authorization
  (learn.microsoft.com/azure/static-web-apps/plans, /quotas, /authentication-custom,
  /authentication-authorization). Standard plan list price $9 per app per month (TrustRadius
  pricing summary; the Azure pricing page gives the price only through its calculator).
- Cloudflare Access pricing (cloudflare.com/products/cloudflare-access: Free plan, $0, teams under
  50 users; pay-as-you-go $7 per user per month). Entra ID as an identity provider
  (developers.cloudflare.com/cloudflare-one/identity/idp-integration/entra-id). Pages and Access
  (developers.cloudflare.com/pages/configuration/preview-deployments, /pages/platform/known-issues).
- Microsoft Entra: group-based assignment to an enterprise application requires Entra ID P1 or
  P2; with "assignment required", only assigned users can sign in
  (learn.microsoft.com/entra/identity/enterprise-apps/assign-user-or-group-access-portal,
  /what-is-access-management).
- GitHub: privately published Pages need GitHub Enterprise Cloud
  (docs.github.com/enterprise-cloud@latest/pages/...); Enterprise $21 per user per month
  (github.com/pricing); Actions billing, minute multipliers and per-minute rates
  (docs.github.com/billing/... github-actions, /actions-runner-pricing).
