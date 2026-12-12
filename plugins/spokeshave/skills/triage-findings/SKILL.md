---
name: triage-findings
argument-hint: "[security|reliability]"
description: >
  Triages security or reliability findings: decides for each whether it is a false positive, an
  accepted risk, a decision for a person, or something to fix, scores its Impact and
  Exploitability, and records the decision in the committed triage ledger. Never changes code.
  Use for "triage the security findings", "which of these findings are real", "go through the
  reliability findings", "score these vulnerabilities".
---

# Triage findings

Triage turns a list of findings into decisions with evidence. It never edits code; `autofix`
carries out the findings marked to fix.

The argument names the model: `security` (default) or `reliability`.

## Gather

1. Ask the MCP tool `security_get_findings` (or `reliability_get_findings`) for the open findings:
   `RAW`, `REFINED` and `WILL_FIX`, highest severity first. Without the MCP server, use
   `spokeshave findings --model security --format json`.
2. Read `SECURITY-CONTEXT.md` at the repository root when it exists: who uses the system, where it
   runs, what data it handles, which controls exist. Without it, assume the system is public-facing
   and business-critical.
3. Read `.spokeshave/profile.md` when it exists and apply its guidance.

With more than about ten findings, split them by file or rule and judge the groups in parallel
(subagents), each with this skill's rules and the context above.

## Judge each finding

Read the flagged code and what calls it. Then decide:

| Decision | Status | When |
|---|---|---|
| False positive | `FALSE_POSITIVE` | The code does not have the weakness: the value is not a secret, the input is not attacker-controlled, the hash is not used for security. |
| Accepted risk | `ACCEPTED` | The weakness is real but acceptable here, and you can say why (a compensating control, test-only code, an internal tool). |
| Needs a person | `REFINED` | The weakness is real, and the decision needs knowledge you do not have (product, legal, operations). |
| Fix | `WILL_FIX` | The weakness is real and should be fixed. |

**Rules:**

- `FALSE_POSITIVE` and `ACCEPTED` need evidence: a file and line (`path:line`) and one sentence
  that proves the point, for example `src/db.py:42 the query uses bound parameters only`. Ask the
  user to confirm each of these before recording it.
- A secret is never a false positive because it looks like test data. Mark it `FALSE_POSITIVE` only
  when it is provably not a credential, for example a public key or a documented example value.
  Otherwise it needs rotating, even after removal.
- When in doubt between `ACCEPTED` and `REFINED`, choose `REFINED`.
- Never mark a finding to make a rating go up.

## Score

Every decision except `FALSE_POSITIVE` carries an **Impact** and an **Exploitability** label:
`INFORMATION`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Spokeshave derives the severity from them;
you never set a severity directly. Use [the scoring guide](references/scoring.md).

## Record

Record each decision with the MCP tool `update_finding`. Pass:

- `finding_id`, `status` and `evidence` where needed;
- `impact` and `exploitability`;
- a `remark` that starts with `spokeshave triage:` and says in one sentence why.

Without the MCP server, use `spokeshave triage <id> --status ... --impact ... --exploitability ...
--evidence ... --remark ...`. The decisions land in `.spokeshave/triage.jsonl`, which is committed
and reviewed like code.

## Report

- **Summary:** how many findings were triaged, per decision.
- **To fix:** the `WILL_FIX` findings, most severe first, each with one line on the fix. Offer to
  write a handover for `autofix`.
- **For a person:** the `REFINED` findings, each with the open question.
- **Not real or accepted:** the `FALSE_POSITIVE` and `ACCEPTED` findings, each with its evidence.
- **Past their deadline:** the findings that `spokeshave ratings` lists as past the remediation
  deadline (`security.sla_days`), if any.
