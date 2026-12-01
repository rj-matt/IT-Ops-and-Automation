---
title: "Windows Update issues"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["windows update", "updates failing", "patch", "stuck update", 2147942402, "wuauserv"]
summary: "Check update status and disk space before clearing anything."
steps:
  - tool: A6
    why: "Last update, pending updates, restart needed, and whether the Windows version is still supported."
  - tool: B5
    why: "Updates often fail for lack of space; measures the update cache too."
  - tool: B4
    why: "Restarts the Windows Update and BITS services. Changes something: -WhatIf first."
  - tool: D1
    why: "Renames (never deletes) the update caches when a restart has not helped."
---
