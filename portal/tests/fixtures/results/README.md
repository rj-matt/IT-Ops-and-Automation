# Results Analyzer fixtures (synthetic)

Every file here is **invented test data** in the shape of toolkit result schema 2.0. They are not
real results. Host and user names use `CONTOSO`, and the values are made up. They are used by:
- `tests/results.test.ts` and `tests/results-parity.test.ts`. The parity test checks that
  `tests/Test-MSPResultSchema.ps1` and the portal parser give the same verdict and the same errors.
- The Results Analyzer's "Load synthetic samples" button, for demonstrations. The UI labels them
  as samples.

| File | Case |
|---|---|
| `b5-windows-valid.json`, `b1-windows-attention.json` | Valid; findings that need attention |
| `b1-windows-after-restart.json` | Valid; a later run of B1 on the same device as `b1-windows-attention.json`, for the before/after comparison |
| `a1-macos-unknown-fields.json` | Valid, with an unknown top-level field and an unknown finding field |
| `b3-linux-partial-run.json` | Valid, but some checks were SKIPPED or ended in ERROR (incomplete run) |
| `b2-hostile-strings.json` | Valid, with markup, script and link text that must be shown as plain text |
| `a2-legacy-1.0.json` | Schema 1.0 (legacy) |
| `b4-invalid-values.json` | Wrong types, statuses, IDs, counts and timestamps |
| `c1-missing-fields.json` | Required fields missing |
| `b6-unsupported-schema-3.0.json` | A schema version the analyzer does not support |
| `e1-truncated.json` | Cut off half way (malformed JSON) |
| `not-an-object.json` | JSON, but not a result object |
