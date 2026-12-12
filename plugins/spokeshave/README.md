# Spokeshave plugin for Claude Code and Codex

This plugin connects your coding agent to [Spokeshave](../../README.md), which runs locally:

- **Hooks.** Every prompt gets a short quality nudge. When the agent finishes a turn, Spokeshave
  checks what the change made worse and hands the findings back to the agent, at most once per
  prompt. Hooks never block a commit or push, and they fail open.
- **MCP server.** Exposes `guardrails_quality_check`, `check_changes`, `maintainability_get_ratings`,
  `maintainability_get_findings`, `get_finding`, `update_finding`, and the architecture tools
  `architecture_get_internal`, `architecture_get_external_deps`, `architecture_get_worst_dirs` and
  `architecture_get_findings`, and the open-source tools `opensource_get_risks` and
  `opensource_get_vulnerabilities`.
- **Skills.** `setup`, `change-feedback`, `diagnose`, `autofix`, `triage-findings`,
  `explore-architecture` and `architecture-drift`.
- **Agents** (Claude Code).
  - `architecture-explorer` answers questions about code structure from the dependency graph.
  - `dependency-researcher` researches fixed versions, upgrade size and alternatives for one
    dependency from public sources, without seeing the repository.

  Codex has no plugin agents; its prompt nudge points at the `explore-architecture` skill
  instead.

The plugin needs the engine, installed once with [uv](https://docs.astral.sh/uv/):

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave@v0.5.0
```

The plugin never downloads anything by itself: Spokeshave uses the network only with consent.

- **The MCP server and the skills** run the installed `spokeshave`.
- **The hooks** run the installed `spokeshave` when it has the plugin's major version and is at
  least the plugin's version. Otherwise they use that version from uv's cache, if it is there.
  Without an engine, hooks show a one-line notice with the install command and never block the
  agent. Set `SPOKESHAVE_PLUGIN_DOWNLOAD=1` to let the hooks fetch the plugin's version through
  `uvx` instead.

## Claude Code

```text
/plugin marketplace add WouterStemgee/spokeshave
/plugin install spokeshave@spokeshave
```

Then run `/spokeshave:setup` in each repository.

## Codex

```bash
codex plugin marketplace add WouterStemgee/spokeshave
codex plugin add spokeshave@spokeshave
```

Codex asks you to review and trust the plugin's hooks: open `/hooks` and approve them. On Windows,
the Codex hooks call `spokeshave` directly.

## Configuration

Behaviour is configured per repository in `spokeshave.toml`
([SPEC §14](../../docs/SPEC.md#14-configuration)):

```toml
[agent]
mode = "continue-once"   # or "notify" (never continue a turn) or "off"
post_edit = false        # check each edited file right away
nudges = { guardrails = true, architecture_explorer = true, architecture_drift = false, profile = true }
```

Set `SPOKESHAVE_DISABLE=1` to turn every hook off for a shell or session.

## Requirements

- macOS or Linux, or Windows with Git Bash (the Claude Code hooks are POSIX shell commands).
- The engine, installed as above.
