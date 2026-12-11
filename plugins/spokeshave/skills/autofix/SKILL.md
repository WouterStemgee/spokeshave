---
name: autofix
argument-hint: "[maintainability] [handover path]"
description: >
  Carries out a Spokeshave plan as verified commits on a branch, one item at a time; never pushes or
  opens pull requests. Works from a handover written by diagnose, or from findings in the
  conversation. Use for "fix this", "apply the plan", "start refactoring", "fix these findings".
---

# Autofix

Commands use `spokeshave-run`, the plugin's launcher, which runs the engine version that
matches the plugin. Outside the plugin, run `spokeshave` instead.

## Input

Take, in this order: findings or a handover from this conversation; a handover path in
`$ARGUMENTS`; the only open handover in `.spokeshave/handovers/` for the model; otherwise ask which
one, or offer to run `diagnose` first. Read handovers as described in `references/handover.md`.

## Branch

The working tree must be clean; if it is not, ask. On the base branch, create a branch (use the
naming in `.spokeshave/profile.md` if it has one). On another branch that contains the base, stay.
Never fetch, pull or push.

## For each item

1. **Check it still applies.** If the code moved, changed or no longer has the problem, mark the item
   `skipped: no longer applies` and continue.
2. **Read the whole file** and the tests that cover the code. Run those tests first, so a later
   failure is known to be yours. If nothing covers the behaviour you are about to move, add a test.
3. **Fix the cause.** Shorten long units by extracting well-named steps, simplify branching (early
   returns, lookups, polymorphism), group parameters that travel together, and replace copies with
   one shared unit. Never change an external interface; update every call site.
4. **Verify.** Run the same tests, the project's formatter and linter on changed files, and
   `spokeshave-run check --format json`. The item is done when the tests pass, the check reports no
   new or worsened findings, and the original finding is gone or clearly smaller. Close is good
   enough: a 40-line unit that became 17 lines is a success.
5. **Commit** the item on its own, with a message that says what changed and why, ending with the
   trailer `Generated-by: spokeshave autofix`.
6. **If it fails** (tests, build or check), try one different approach. If that fails too, revert
   the item, mark it `skipped: <reason>` and move on.

Update the handover's item status as you go.

## Report

The branch name; per item what changed and the values before and after; what was skipped and why;
what needs a person. Do not push, open pull requests or create issues: that is the user's call.
