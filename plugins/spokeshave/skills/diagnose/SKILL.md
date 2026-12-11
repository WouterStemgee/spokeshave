---
name: diagnose
argument-hint: "[maintainability]"
description: >
  Finds the single most valuable maintainability improvement in the repository, or reports that
  none qualifies, and writes a handover for the autofix skill. Never changes code. Use for "what
  is our biggest maintainability problem", "where should we start refactoring", "why is our
  rating low", "what technical debt matters most".
---

# Diagnose

Commands use `spokeshave-run`, the plugin's launcher, which runs the engine version that
matches the plugin. Outside the plugin, run `spokeshave` instead.

Diagnose describes a state and picks one fix. It never edits code; `autofix` carries out the plan.
Findings-based models (security, reliability, open-source health) are lists to triage, not a state
to diagnose: say so in one line and stop.

## Gather

1. `spokeshave-run ratings --format json`: the rating per property and the overall rating. Sort the
   properties worst first, with the gap to 4.0. A property that is `not measured` is not a
   candidate.
2. For each property below 4.0: `spokeshave-run findings --property <property> --format json
   --limit 100`. Findings come ranked by weight (the share of the system carrying the risk).
3. Read `.spokeshave/profile.md` if present and apply its guidance.

## Judge

Find what explains a low rating:

- **A concentrated cluster**: a few files or units carry most of the risky lines. Fixing them is
  contained and moves the rating. This is what to look for.
- **A diffuse spread**: risk thinly spread over many unrelated files. Look for one shared cause (a
  base class, a template, a copied pattern). Without one, the property is low leverage.

A candidate that appears under several properties (for example a unit that is long, complex and
has many parameters) is higher leverage than one that affects a single property.

Reject a candidate, naming the rule, when:

- the property is within 0.1 of 4.0 and there is no cluster behind it;
- the code is generated, vendored or test code;
- the finding is `ACCEPTED`;
- the only fix visibly worsens another property or file (say what the trade-off is);
- the only fix changes an external interface: a public API, a serialized name, a wire contract.
  Internal changes behind a public unit are fine.

Read the code of every candidate you report. Cite values from the tool output, never re-count.

## Report

- **Ratings at a glance**: each property, its rating and its gap to 4.0.
- **Primary finding**: the problem in the code's own terms (what someone working in the repository
  would recognise) and the fix in one or two sentences, plus the properties it affects.
- **Runner-ups**: the same, briefer.
- **Rejected candidates**: one line each, with the rule that removed them.

Never promise a rating change; describe the impact qualitatively.

If nothing qualifies, say so with one sentence per property naming what removed its best candidate,
and stop without a handover.

## Handover

Write the plan as described in the `autofix` skill's `references/handover.md`, with per item:
the finding IDs, the properties, the file and line range, and the current values. Then offer to
fix now, save for later, or stop.
