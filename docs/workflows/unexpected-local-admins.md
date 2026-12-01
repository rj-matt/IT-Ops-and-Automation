---
title: "Unexpected local administrator accounts"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["admin", "administrator", "local admin", "sudo", "privileges", "accounts", "unknown user"]
summary: "List who has admin rights, then look for signs of tampering."
steps:
  - tool: E1
    why: "Who has admin rights: too many, built-in/root, unused, orphaned entries, LAPS, sudo rules."
  - tool: A8
    why: "Accounts with last sign-in, and remote-access tools installed."
  - tool: C3
    why: "Startup items and programs from unusual folders, if an account looks planted."
---
