---
title: "VPN connectivity failure"
status: draft            # draft | reviewed (see README.md in this folder)
reviewedBy: null
reviewedOn: null
keywords: ["vpn", "tunnel", "remote access", "cannot connect remotely"]
summary: "The toolkit has no VPN check. Confirm the underlying connection works before looking at the VPN itself."
steps:
  - tool: B2
    why: "Tests adapter, address, gateway, DNS, internet and web in order and names the first failing layer."
notCovered: "No tool tests a VPN client, tunnel or VPN server. If B2 passes every layer, troubleshoot the VPN client directly."
---
