---
title: "DNS resolution failure"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["dns", "name resolution", "website not found", "cannot resolve", "nslookup"]
summary: "Find the failing layer, restart the DNS cache, and only then reset the network stack."
steps:
  - tool: B2
    why: "Confirms DNS is the failing layer (and not the adapter or gateway)."
  - tool: B4
    why: "Restarts the DNS cache service (Windows Dnscache, macOS mDNSResponder flush, Linux systemd-resolved). Changes something: -WhatIf first."
  - tool: D2
    why: "Windows only, last resort: resets Winsock and TCP/IP; needs a restart and is not fully reversible."
---
