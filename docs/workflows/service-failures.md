---
title: "Service failures"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["service", "crashed service", "stopped service", "spooler", "printing", "service failed"]
summary: "Find which service failed, then restart it if it is on the allow-list."
steps:
  - tool: B3
    why: "Service failures, crashes and unexpected shutdowns in the event logs / journal."
  - tool: B4
    why: "Restarts allow-listed services only (printing, Windows Update, DNS cache). Changes something: -WhatIf first."
  - tool: E4
    why: "On servers: stopped automatic services, roles and recent events."
notCovered: "B4 restarts only its allow-list. No tool restarts other services."
---
