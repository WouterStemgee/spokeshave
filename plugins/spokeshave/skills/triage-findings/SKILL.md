---
name: triage-findings
argument-hint: "[security|reliability|open-source]"
description: >
  Triages security, reliability or open-source findings. For each security or reliability
  finding it decides false positive, accepted risk, decision for a person, or fix; scores its
  Impact and Exploitability; and records the decision in the committed triage ledger. For
  dependencies it plans upgrades and records accepted risks as exclusions. Never changes code.
  Use for "triage the security findings", "which of these findings are real", "go through the
  reliability findings", "score these vulnerabilities", "what should we do about our
  dependencies".
---

# Triage findings

Triage turns a list of findings into decisions with evidence. It never edits code; `autofix`
carries out the findings marked to fix.

The argument names the model: `security` (default), `reliability` or `open-source`. Open-source
findings follow [their own section](#open-source-health).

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

## Open-source health

Open-source findings have no triage status: dependency decisions go into a handover, and accepted
risks into `open_source.exclude` with a reason.

1. Ask `opensource_get_risks` for the dependencies at `medium` risk or worse, and
   `opensource_get_vulnerabilities` for the known vulnerabilities. Without the MCP server, use
   `spokeshave open-source --format json`. When vulnerability, freshness or activity show as not
   measured, say that they need network access (`--network` or `network.enabled = true`), and ask
   before turning it on.
2. Group the findings per dependency and decide:
   - **Fix:** vulnerabilities with a fixed version, freshness, and management problems with a
     simple fix (declare the dependency, commit the lockfile).
   - **Needs a person:** activity (an unmaintained or deprecated project), stability (a
     pre-release in production), and vulnerabilities without a fix.
   - **Accept, with the user's confirmation:** a license approved by the organisation, or an
     advisory whose vulnerable code this system never calls. Propose an `open_source.exclude`
     entry with the package URL (or advisory, or license), the dimension and a reason.
3. For each dependency to fix, ask the `dependency-researcher` agent for the smallest fixing
   version, the upgrade size and breaking changes. It searches the web, so ask it only when the
   repository allows network access (`network.enabled = true` in `spokeshave.toml`) or the user
   asked for the research in this conversation; otherwise list the upgrades to research and ask
   the user. Pass only the ecosystem, name, version and risks. Never pass anything for packages
   that match `open_source.blocklist`: check each name against its patterns first.
4. Write a handover for `autofix` with the upgrades: package, from and to versions, the reason,
   and the sources the researcher cited.

