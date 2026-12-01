# ADR 0002: Veracode mitigation/annotation state machine

Date: 2026-12-01
Status: Accepted

## Context
Veracode's Findings API annotation history and the Reporting API's
mitigation fields encode a workflow (propose -> approve/reject -> reopen)
that this tool has to replay deterministically to decide whether a VEX
statement is `not_affected`/`affected`/`in_triage`. Constraints that forced
specific decisions:

- Only an *approved* mitigation may ever produce a `not_affected` /
  `false_positive` VEX statement; a pending proposal is not evidence of
  anything by itself.
- A later bare `APPROVE` action must not resurrect a proposal that was
  already `REJECT`ed — rejection permanently clears the pending proposal
  until a new one is made.
- `REOPENED` clears any standing approval, proposal, and approval record.
- The Findings API's `include_annot` parameter is documented as "not valid
  for SCA," and in practice SCA exports carry no annotation history even
  when a finding shows `resolution_status=APPROVED`. Without a reason, the
  tool must never guess a VEX state — it falls back to `in_triage`.
- The Reporting API's `resolution`/`resolution_status`/`mitigation_status`
  values are undocumented; only spellings matching known Veracode UI labels
  are trusted (case/space/`_`/`-` insensitive). Anything else is reported as
  `in_triage` and surfaced via `--report` so the operator can see what
  Veracode actually sent.
- A finding whose Veracode status is `CLOSED` but whose CVE×component pair
  still appears in the SBOM means the two exports are from different scans —
  it is never safe to claim `fixed`/`resolved` in that case.
- When several findings land on the same CVE×component (e.g. an agent scan
  and an upload scan), the worst outcome wins, and ties are broken on
  content (never on input order) so output is reproducible.
- OpenVEX 0.2.0 has no justification label that matches "mitigated by
  design" or "mitigated by network/OS environment" mitigations; the
  existing labels (`inline_mitigations_already_exist`,
  `vulnerable_code_cannot_be_controlled_by_adversary`) claim more than
  Veracode's categories mean, so the impact/action statement names the
  actual Veracode control in free text instead of picking a label.
- `BYENV` (generic "mitigated by environment," no detail) is deliberately
  mapped to the *weakest* CycloneDX justification
  (`protected_by_mitigating_control`) because it doesn't say whether the
  control is at the network perimeter or the OS/runtime layer.

## Decision
Implement a small explicit state machine (`Trail`/`replay`) over
time-ordered annotations: a reason action opens a pending proposal; `ACCEPT`
promotes it to approved; `REJECT` clears the pending proposal only; `REOPEN`
clears everything. `classify()` only emits a mitigated VEX state when
`resolution_status == APPROVED` *and* the replay still shows a standing
approval; any disagreement between Veracode's status field and the replayed
history resolves to the more conservative `in_triage`/`under_investigation`.
Reporting API rows are normalized into the same shape (`row_to_finding`) so
they flow through the identical `classify()` logic, with unrecognised values
funnelled into `in_triage` plus a counted warning rather than silently
guessed.

## Consequences
- The tool never over-claims "not affected": every non-trivial disagreement
  between data sources defaults to the conservative outcome.
- Adding a new Veracode mitigation reason or Reporting API status spelling
  means updating `MITIGATIONS`/`ACTION_ALIASES`/`REPORT_STATUS_ALIASES` in
  one place; `classify()` and `replay()` should not need to change.
- `--report`'s "Unrecognised Reporting API values" output is the mechanism
  for noticing when Veracode changes an undocumented string — treat new
  entries there as a signal to update the alias tables, not as a bug.
