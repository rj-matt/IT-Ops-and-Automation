---
title: "Computer is running slowly"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["slow", "performance", "freezing", "lag", "high cpu", "memory", "disk 100", "sluggish"]
summary: "Measure while it is slow, then check disk space, health and recent errors."
steps:
  - tool: B6
    why: "Samples CPU, memory and disk while the PC is slow and names known causes (scans, updates, indexing, full disk)."
  - tool: B5
    why: "A nearly full system disk slows everything down; shows where the space went."
  - tool: B1
    why: "Uptime, pending restart and waiting updates."
  - tool: B3
    why: "Crashes, disk errors and service failures in the last 48 hours."
  - tool: C3
    why: "If unknown programs appear in B6's top processes or startup list."
---
