# ADR 0005: Platform/runtime quirks worked around deliberately

Date: 2026-12-01
Status: Accepted

## Context
A few workarounds look like they could be deleted by someone "cleaning up"
the code, but each one addresses a real, specific failure:

- On Windows with `PYTHONUTF8=0`, `sys.stdout`/`sys.stderr` can be bound to a
  cp1252 console or pipe; printing `--report` output containing non-cp1252
  characters after the VEX file was already written must not crash the
  process (it would look like the run failed when the output is actually
  fine). `reconfigure(errors="backslashreplace")` is applied defensively,
  swallowing `ValueError`/`OSError` from streams that don't support
  reconfiguration at all.
- RFC 3339 / ISO 8601 timestamps from Veracode sometimes use a lowercase `z`
  or a 1-2 digit fractional-second part; Python's `datetime.fromisoformat`
  (3.9/3.10) rejects both, so a custom regex (`DT_RE`) parses the subset of
  the grammar actually seen from Veracode instead of relying on stdlib
  parsing.
- `json.dumps(..., allow_nan=False)` is used deliberately: `NaN`/`Infinity`
  are valid Python floats but not valid JSON per RFC 8259, and strict
  downstream consumers (schema validators, other tools) will reject them;
  better to fail with a clear `VexError` at generation time than ship
  technically-invalid JSON.
- `RecursionError` from deeply nested input that slips past the explicit
  `MAX_NESTING` check (e.g. deeply nested JSON rather than XML) is caught at
  the top level and converted to the same `VexError`-style message as every
  other bad-input case, rather than showing a Python traceback to a CLI
  user.

## Decision
Keep these as narrow, targeted exception handlers / format routines at the
specific call sites where the underlying platform or stdlib limitation
actually bites, rather than a general "catch everything" policy.

## Consequences
- These are easy to mistake for dead code or over-defensiveness in review;
  this ADR is the record of why each one exists. If Python's stdlib fixes
  the underlying parsing gap (e.g. a future `fromisoformat` accepting more
  of RFC 3339) these can be revisited, but should not be removed without
  checking the specific Veracode date formats and Windows console behavior
  that motivated them.
