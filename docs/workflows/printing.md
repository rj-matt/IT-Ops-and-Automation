---
title: "Printing problems"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["printer", "printing", "print queue", "spooler", "cups", "offline printer"]
summary: "Restart the print service safely."
steps:
  - tool: B4
    why: "Restarts the print spooler (Windows) or CUPS (macOS/Linux). Changes something: -WhatIf first."
  - tool: B3
    why: "If it fails again: service failures in the logs."
---
