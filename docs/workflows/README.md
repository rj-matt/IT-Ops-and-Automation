# Diagnostic workflows

Each file here maps a symptom a technician hears ("the computer is slow") to the toolkit tools to
run, in order, and says what no tool covers. Automation Hub shows them on its Workflows page and
in search.

## Status

Every workflow in this folder is a **draft**. They were written for the portal from the scripts'
Purpose and Use Case fields and the cross-references in their help, not by the toolkit owner, and
none has been reviewed. They are not operational guidance.

- Builds include drafts only when `AH_INCLUDE_DRAFTS=1` is set (demonstrations, review). Every
  draft is then labelled Draft wherever it appears.
- Builds without it, including every release `tools/Publish-Portal.ps1` publishes, leave drafts
  out. The Workflows page then says how many were left out and why.

## Reviewing a workflow

A workflow becomes `reviewed` through a pull request a maintainer approves, like any code change:

1. Check each step against the tool's help and the README: right tool, right order, the `why`
   accurate, nothing promised that the script does not do.
2. Check `notCovered`: it must name what the toolkit cannot do for this symptom.
3. Set `status: reviewed`, `reviewedBy:` to your GitHub login and `reviewedOn:` to the date
   (YYYY-MM-DD). The build rejects `reviewed` without both.

Editing a reviewed workflow's steps should set it back to `draft` until it is reviewed again.

## Format

```yaml
---
title: "Computer is running slowly"
status: draft            # draft | reviewed
reviewedBy: null         # GitHub login, required when reviewed
reviewedOn: null         # YYYY-MM-DD, required when reviewed
keywords: ["slow", "performance"]
summary: "One sentence: the approach."
steps:
  - tool: B6             # a catalog ID; the build fails on an unknown one
    why: "What this tool shows for this symptom."
    options: "-Optional"  # optional: options worth using here
notCovered: "Optional: what no tool covers, and where to go instead."
---
Optional Markdown body: decision points and escalation, shown below the steps.
```

The file name (without `.md`) is the workflow's ID and its address in the portal.
