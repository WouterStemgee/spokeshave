---
name: setup
description: >
  Sets up Spokeshave for this repository: writes spokeshave.toml (scope, base branch, objectives)
  and, when the user states preferences, .spokeshave/profile.md with behaviour guidance for agents.
  Use when Spokeshave is first used in a repository, when another Spokeshave skill reports missing
  configuration, or for "set up spokeshave", "configure the quality checks", "our base branch is …".
---

# Setup

Configure Spokeshave for the repository at `git rev-parse --show-toplevel`. Never change project
code.

## Steps

0. **Engine.** Run `spokeshave --version`. If the command is missing or older than the plugin,
   show the user the install command from the plugin's README
   (`uv tool install git+https://github.com/WouterStemgee/spokeshave@v<plugin version>`) and run it
   only when the user agrees: installing downloads the engine, and Spokeshave never uses the
   network without consent.
1. **Look before writing.** If `spokeshave.toml` (or `[tool.spokeshave]` in `pyproject.toml`) or
   `.spokeshave/profile.md` exists, this is an update: show what is set and ask what to change.
   Never overwrite a populated value without the user's say-so.
2. **Initialise.** Run `spokeshave init`. It writes `spokeshave.toml` with the detected base branch,
   adds Spokeshave's local folders to `.gitignore`, and marks the triage ledger `merge=union` in
   `.gitattributes`. It never overwrites an existing configuration.
3. **Inspect.** Run `spokeshave doctor` and read the file categories. Look for obvious mistakes:
   generated code counted as production (add a `scope.generated` pattern), fixtures or examples
   counted as production (`scope.test` or `scope.exclude`), a monorepo that needs `project.source_roots`.
   Propose each change with the evidence (the path and why), and apply it only when the user agrees.
4. **Objectives.** Ask once whether the defaults suit the team: maintainability and new-and-changed
   code at 3.5. Record different targets under `[objectives]`.
5. **Behaviour guidance.** Ask, lightly, whether agents should follow team rules (for example
   "never touch `generated/`", branch naming such as `fix/<area>`, commit conventions). Write only
   what the user states to `.spokeshave/profile.md`:

   ```markdown
   # Spokeshave profile

   - **Branch naming**: fix/<area>

   ## Behaviour guidance

   - Never touch `generated/`.
   ```

6. **Report.** Show what was written and where each value came from, run `spokeshave ratings`
   once so the user sees the starting point, and say that `spokeshave.toml` and
   `.spokeshave/profile.md` should be committed.

## Rules

- Do not guess values the repository does not show; ask.
- Keep `spokeshave.toml` minimal: only values that differ from the defaults, plus the base branch.
