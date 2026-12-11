---
name: change-feedback
argument-hint: "[maintainability|architecture|security|reliability|open-source]"
description: >
  Spokeshave's verdict on the current change, before committing or pushing: what the change made
  worse compared with the base branch, and whether it meets the objectives. Use for "check my
  changes", "is this ready to push", "run spokeshave", "did I make the code worse",
  "check this diff".
---

# Change feedback

Commands use `spokeshave-run`, the plugin's launcher, which runs the engine version that
matches the plugin. Outside the plugin, run `spokeshave` instead.

Run the change check and explain the result in terms of the code.

## Which models

Take them from `$ARGUMENTS` or the request. With none named, use the models this Spokeshave
version supports (`spokeshave-run check` lists models that are not available yet as `not run`).

## Steps

1. Run `spokeshave-run check --format json --models <models>` from the repository root. Add `--staged`
   when the user means what is staged, and `--base <ref>` when they name a base.
2. Read the per-model verdicts and the `findings` (introduced and worsened only). The `unchanged`
   list is existing debt in code the change touched: mention it only when the user asks.
3. Report, most severe first:
   - the overall verdict and each model's status, with the ratings it compared;
   - each finding as `path:line unit`: what got worse (value, and the value before), and a concrete
     fix for this code, not a restatement of the rule;
   - what went well (`resolved`), in one line.
4. If the user asks you to fix the findings, fix the cause in the code you changed. Never split code
   arbitrarily, suppress a rule, or weaken a test to make a finding disappear. Run the check again
   afterwards and report what is left, and why anything is left.
