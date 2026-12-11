# 0009. Findings triage in a committed ledger

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Findings-based models (security and reliability; open-source health decides per dependency and
keeps its decisions elsewhere) are lists that people and agents work through: each finding is
judged a false positive, an accepted risk, something to fix, or something that needs a person.
Maintainability findings can also be accepted or queued for fixing. Platform tools keep that
status on a server with an audit trail. Spokeshave has no server, but the decisions must be shared
by the whole team, survive across machines and branches, and be reviewable.

## Decision

We will store triage decisions in `.spokeshave/triage.jsonl`, committed to the repository. Each line
is one decision event: the finding fingerprint, the rule ID, the new status, the Impact and
Exploitability labels where applicable, the justification with its evidence (file and line), who
made it (the git author identity, plus `agent:<runtime>` when an agent recorded it), and when.
The file is append-only; readers order events by fingerprint, then time. The latest event per
fingerprint is the current status; older events are the audit trail. `spokeshave init` marks the
file `merge=union` in `.gitattributes`, so appends from different branches merge without conflicts.

Statuses: `RAW`, `REFINED`, `WILL_FIX`, `ACCEPTED`, `FALSE_POSITIVE`, `FIXED` (SPEC §10.4).
`FIXED` is set by Spokeshave when a finding stops being detected, never by hand.

## Consequences

- Triage is reviewed in pull requests like code, and history is in git.
- Fingerprints must be stable across unrelated edits (SPEC §10.3); otherwise decisions detach.
- Concurrent decisions on different branches merge as line appends through the union merge driver.

## Alternatives considered

- **Inline suppression comments only**: cannot carry status, scores or evidence, and touch code.
  Spokeshave supports them for maintainability and architecture findings in addition to the ledger.
- **A local database**: not shared, not reviewable.
