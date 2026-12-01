---
title: "Suspected account compromise (BEC)"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["phishing", "compromised", "hacked", "bec", "payment change", "inbox rule", "forwarding", "odd emails"]
summary: "Gather evidence first; the remediation steps are done by hand afterwards."
steps:
  - tool: C5
    why: "Sign-ins, risk, inbox rules, forwarding, MFA methods, app consents, sent-mail spikes, audit log; ends with What to do now."
  - tool: C1
    why: "The mailbox's forwarding, hiding rules and delegates in detail."
  - tool: C4
    why: "Afterwards: the tenant-wide settings that allowed it (MFA, legacy auth, external forwarding)."
---
