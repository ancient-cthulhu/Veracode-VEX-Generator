# ADR 0003: SBOM component matching strategy

Date: 2026-12-01
Status: Accepted

## Context
A Veracode SCA finding has to be matched to exactly one component in the
CycloneDX SBOM so a VEX statement can point at it. Veracode's two scan modes
describe components differently, and naive matching is either ambiguous or
wrong:

1. **Upload & Scan** findings carry a `component_path` that corresponds
   exactly to an SBOM component's `File Path` property (Veracode-specific
   CycloneDX property, backslash-insensitive). An exact-case match must be
   tried first; a case-insensitive fallback is only safe when exactly one
   SBOM path folds to the same lowercase form (otherwise it's ambiguous).
   Version must also agree when both sides have one.
2. **Agent scans** don't have a `File Path`; instead the path looks like
   `.../pom.xml/group:artifact` or a package manager path tail such as
   `.../node_modules/@scope/name`. This must be compared against the
   component's `group/name` or purl, trying the most specific path tail
   first and falling back to shorter tails, while keeping npm `@scope/name`
   pairs together (an npm scope is not a path segment to peel off alone).
3. **Fallback**: `component_filename` in the shape `<name>-<version>.<ext>`
   can identify a package by name+version alone, but only when that
   name+version combination belongs to a single component group — otherwise
   the match is ambiguous and must not be silently applied to the wrong
   component.

Rule 2/3 must only run when rule 1 found nothing, since a `File Path` exact
match is strictly more reliable than filename/package-tail heuristics.

## Decision
`SbomIndex` builds several lookup tables up front (`by_path`, `path_case`,
`by_gav`, `by_key`, `by_nv`) and `resolve()` tries the three rules above in
order, stopping at the first rule that produces any hits, and separately
reporting "ambiguous" vs. "wrong version" so `--report` can tell operators
why a finding didn't match instead of just saying "no match."

## Consequences
- Matching is deterministic and explainable: every unmatched/ambiguous
  finding has a specific reason surfaced in `--report`.
- The three-tier fallback is Veracode-API-shape-specific; if Veracode changes
  how `component_path`/`component_filename` are populated for a scan type,
  `SbomIndex.resolve` is the single place to adjust.
