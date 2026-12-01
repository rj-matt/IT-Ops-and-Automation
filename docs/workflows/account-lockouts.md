---
title: "Account lockouts"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["lockout", "locked out", "account locked", "password", "sign-in failures", 4740]
summary: "There is no lockout tool. For Microsoft 365 accounts, the sign-in history is the closest evidence."
steps:
  - tool: C5
    why: "Lists the user's recent Microsoft 365 sign-ins and failed-MFA patterns (needs Entra ID P1). It does not report lockouts as such."
notCovered: "No tool reads on-premises Active Directory lockout events (4740) or finds the lockout source."
---
