# ADR 0004: CycloneDX/OpenVEX output modeling and CISA minimums

Date: 2026-12-01
Status: Accepted

## Context
Several output details are not obvious from the CycloneDX/OpenVEX schemas
alone:

- A CycloneDX `affects[].ref` BOM-Link fragment is percent-encoded per
  RFC 3986 except for the characters the spec explicitly allows raw; getting
  this wrong breaks round-tripping back to the SBOM.
- `--no-comments` is a stated privacy boundary: with it set, vulnerability
  properties must carry only enum/number/date/short-token values, never free
  text, because free text (mitigation comments) is exactly what the flag
  promises to leave out.
- `veracode:exploit_observed` must only be emitted when Veracode returns an
  actual boolean *and* its exploit service status is `available`; a
  null/unavailable signal means "unknown," not "false," and must not be
  conflated with a real negative.
- When several CVE×component pairs merge into one CycloneDX vulnerability
  entry under the same id, a second (different-analysis) group for the same
  vulnerability id needs a distinct `bom-ref` (`<id>#2`, `<id>#3`, ...) since
  CycloneDX bom-refs must be unique within the document.
- CycloneDX 1.5+ `firstIssued`/`lastUpdated` must reflect the real mitigation
  timeline (first proposal, newest annotation), not the time the tool ran.
- `datetime.strftime("%Y")` does not zero-pad years below 1000 on every
  platform, so RFC 3339 timestamps are built by manual string formatting
  instead.
- OpenVEX's CISA profile requires a statement `version`, `timestamp` (first
  issued), and `last_updated`, and the document's own `last_updated`; a
  `not_affected` statement needs a justification or impact statement, an
  `affected` statement needs an action statement, and one CVE×product (or
  ×subcomponent, when nested under `--product`) must never appear in two
  statements.
- Components that share a purl are merged into one OpenVEX product entry
  before the worst-outcome merge runs, since OpenVEX keys statements by
  product `@id`, not by SBOM component.

## Decision
Centralize BOM-Link construction and validation (`bom_link`, `check_cdx`)
instead of ad hoc string building; always compute output timestamps from
verdict data never `_now()` except as a last-resort fallback; implement
`check_openvex`/`check_cdx` as an explicit post-build validation pass that
refuses to write output on failure (exit code 3) rather than emitting
schema-invalid VEX.

## Consequences
- Output correctness is enforced by code (`check_cdx`/`check_openvex`) rather
  than by trusting the builder functions, at the cost of some duplicated
  knowledge of the schema's required fields.
- Any new OpenVEX/CycloneDX field added to the builders should get a matching
  check if it has a required-field or uniqueness constraint, or it will slip
  past validation.
