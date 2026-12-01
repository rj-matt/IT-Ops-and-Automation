---
title: "Endpoint security concerns"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["security", "antivirus", "firewall", "encryption", "bitlocker", "filevault", "protected", "hardening"]
summary: "Start with the protection status, then updates and anything that looks tampered with."
steps:
  - tool: A1
    why: "Antivirus, firewall, disk encryption, admins, sign-in settings, platform protections."
  - tool: A6
    why: "Whether the OS still gets security updates and when it last did."
  - tool: C3
    why: "First-look triage for signs of tampering (not an antivirus or EDR)."
  - tool: A4
    why: "Listening ports and risky services reachable from the network."
  - tool: Bundle
    why: "For a full home audit: runs A1-A8 into one results folder."
---
