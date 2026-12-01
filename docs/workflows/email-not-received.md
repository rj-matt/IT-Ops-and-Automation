---
title: "User cannot receive email"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["email", "mail", "inbox", "not receiving", "missing messages", "mailbox full", "quota", "outlook"]
summary: "Check the mailbox itself first (size, rules, forwarding), then rule out tampering, then the Outlook client."
steps:
  - tool: C1
    why: "Mailbox size and quota, archive, holds, forwarding and hiding rules, devices and delegates in one read."
  - tool: C5
    why: "If C1 shows forwarding or rules nobody recognises: checks the account for signs of compromise."
  - tool: D3
    why: "Only if mail arrives in Outlook on the web but the Outlook desktop app will not open or sync."
notCovered: "No tool traces inbound message delivery or reads transport rules. Use message trace in the Exchange admin center."
---
