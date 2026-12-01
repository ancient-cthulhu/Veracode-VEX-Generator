# ADR 0001: Input hardening and encoding rules

Date: 2026-12-01
Status: Accepted

## Context
This is a community tool (not an official Veracode product) that parses
SBOM/findings files of unknown provenance, including XML. A handful of
non-obvious constraints came up while making that parsing safe and portable:

- CycloneDX XML input can carry a DOCTYPE with an `ENTITY` declaration, which
  enables XXE and "billion laughs" style attacks if parsed naively.
- Windows/PowerShell `>` redirection writes UTF-16 (sometimes UTF-32) with a
  BOM, not UTF-8; files must be sniffed, not assumed.
- XML 1.0 cannot carry certain control characters or lone UTF-16 surrogates,
  and Python can produce lone surrogates when decoding; these must be
  stripped from any string that ends up in XML output, and rejected outright
  from bom-refs/CVE ids used to build BOM-Links.
- `json.loads` by default accepts `NaN`/`Infinity`, which are not valid JSON
  per RFC 8259 and will break strict downstream consumers.
- Deeply nested XML/JSON input can exhaust the recursion limit; both the
  recursive XML component reader and `RecursionError` from `json.loads` need
  an explicit, user-facing error instead of a traceback.
- `finding_details`, `annotations`, and Reporting API rows come from an
  external API whose documented types are sometimes wrong in practice (e.g.
  `finding_details.metadata` is typed as a string in the spec but objects are
  seen too); both shapes must be accepted, and anything else must fail with a
  message, not a stack trace.

## Decision
- Reject any `<!` markup before the XML root element (DOCTYPE/ENTITY) before
  calling `ElementTree.fromstring`; this blocks XXE and entity-expansion
  attacks at the parser boundary.
- Detect encoding from BOM bytes (UTF-32 BOM, then UTF-16 BOM, else
  `utf-8-sig`) before decoding input files.
- Strip XML-invalid characters (control chars, lone surrogates, `\ufffe`/
  `\uffff`) from every string written into VEX output, and separately reject
  lone surrogates in bom-refs and CVE ids that feed BOM-Link construction
  (`_check_text`).
- Parse JSON with `parse_constant` raising on `NaN`/`Infinity` tokens so
  malformed numeric input fails loudly instead of producing non-standard
  output.
- Cap recursive component/entity depth (`MAX_NESTING = 64`, well above any
  real-world SBOM) and convert `RecursionError` to a plain `VexError` at both
  the SBOM reader and the top-level CLI.
- Explicitly type-check Findings/Reporting API fields that the API spec may
  mis-describe, accepting the known alternate shapes and failing clearly on
  anything else.

## Consequences
- Slightly more defensive code than a "trust the input" parser, but no
  external dependency is required for any of this (stdlib only).
- If Veracode's APIs change documented types again, `_check_finding_types`/
  `_check_row_types` need updating — these are the single place that encodes
  "what the API spec claims vs. what has actually been seen."
