# Spokeshave plugin for Claude Code and Codex

This plugin connects your coding agent to [Spokeshave](../../README.md), which runs locally:

- **Hooks.** Every prompt gets a short quality nudge. When the agent finishes a turn, Spokeshave
  checks what the change made worse and hands the findings back to the agent, at most once per
  prompt. Hooks never block a commit or push, and they fail open.
- **MCP server.** Exposes `guardrails_quality_check`, `check_changes`, `maintainability_get_ratings`,
  `maintainability_get_findings`, `get_finding` and `update_finding`.
- **Skills.** `setup`, `change-feedback`, `diagnose` and `autofix`.

The hooks and the server run the `spokeshave` command. When it is not installed, the plugin falls
back to `uvx`, pinned to the plugin's version. Install it once to skip that step:

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave
```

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

Codex asks you to review and trust the plugin's hooks: open `/hooks` and approve them. The Codex MCP
configuration calls `spokeshave mcp` directly, so install the command first (see above).

## Configuration

Behaviour is configured per repository in `spokeshave.toml`
([SPEC §14](../../docs/SPEC.md#14-configuration)):

```toml
[agent]
mode = "continue-once"   # or "notify" (never continue a turn) or "off"
post_edit = false        # check each edited file right away
nudges = { guardrails = true, architecture_explorer = true, profile = true }
```

Set `SPOKESHAVE_DISABLE=1` to turn every hook off for a shell or session.

## Requirements

- macOS or Linux, or Windows with Git Bash (the hooks are POSIX shell commands).
- Either the `spokeshave` command or [uv](https://docs.astral.sh/uv/).
