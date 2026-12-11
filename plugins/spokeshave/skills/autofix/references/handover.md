# Handovers

A handover carries a plan from `diagnose` (or, later, `triage-findings`) to `autofix`, across
sessions in one checkout. Its reader has no other context, so it must be complete on its own.

## Writing

- Path: `.spokeshave/handovers/<model>-<YYYYMMDD-HHMMSS>.md`. Never overwrite an existing file.
  The folder is git-ignored; to hand a plan to someone else, share or commit the file.
- Contents:
  - **Header**: model, time, and the targets as file paths.
  - **The fix and why**, in terms the reader can check against the code.
  - **Rejected alternatives and user decisions**, so they are not reopened.
  - **Items**, each with its status (`remaining`, `done`, `skipped: <reason>`), the finding IDs,
    the file and line range, and the current values (for example "14 parameters", "82 lines").
- Write `unknown` rather than guessing. Spell out paths; never write "as discussed".

Then tell the user the path and the one-line goal, and offer: fix now, save for later, or stop.

## Reading

- Check each item against the code before acting; mark items that no longer apply as skipped.
- Update item statuses as you go. Never delete a handover. When nothing is `remaining`, rename it to
  `<name>.done.md`.
