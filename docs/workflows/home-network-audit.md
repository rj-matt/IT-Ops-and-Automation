---
title: "Home network security audit"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["home audit", "household", "network audit", "router", "iot", "client audit"]
summary: "The bundle runs every audit script; A9 turns the results into the client report."
steps:
  - tool: Bundle
    why: "Runs A1-A8 on this computer into one results folder (-Passive sends nothing on the network)."
  - tool: A9
    why: "One HTML report from every computer's results, with the other-devices checklist."
---
