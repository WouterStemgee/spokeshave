# Using Spokeshave with coding agents

Spokeshave reaches agents in three ways ([SPEC §12](SPEC.md#12-agent-integration)):

- **Hooks** run at fixed moments (a prompt, the end of a turn) and need no cooperation from the
  agent. Claude Code and Codex get them through the plugin.
- **The MCP server** (`spokeshave mcp`) gives any MCP-capable agent tools such as
  `guardrails_quality_check` and `maintainability_get_findings`.
- **Skills** (`setup`, `change-feedback`, `diagnose`, `autofix`, `triage-findings`,
  `explore-architecture`, `architecture-drift`) are written instructions the agent follows for
  bigger tasks.

All of them run the same local engine. Nothing leaves your machine.

## Install the engine

Spokeshave is not on PyPI yet. Install it from this repository with [uv](https://docs.astral.sh/uv/):

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave@v0.5.0
```

Check it works in a repository:

```bash
spokeshave doctor
```

## Claude Code

Install the engine once (the plugin never downloads it by itself), then add the marketplace and
install the plugin:

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave@v0.5.0
```

```text
/plugin marketplace add WouterStemgee/spokeshave
/plugin install spokeshave@spokeshave
```

The plugin brings the hooks (prompt nudges and the end-of-turn change check), the MCP server and the
skills. Run `/spokeshave:setup` once per repository.

To use only the MCP server, without the plugin:

```bash
claude mcp add spokeshave -- spokeshave mcp
```

## Codex

See the plugin section of the [README of the plugin](../plugins/spokeshave/README.md). For the MCP
server alone, add this to `~/.codex/config.toml` (or `.codex/config.toml` in the repository):

```toml
[mcp_servers.spokeshave]
command = "spokeshave"
args = ["mcp"]
```

## Other agents (MCP)

Every recipe starts the same command, `spokeshave mcp`, in the repository the agent works in.

**Cursor** (`.cursor/mcp.json`):

```json
{ "mcpServers": { "spokeshave": { "command": "spokeshave", "args": ["mcp"] } } }
```

**VS Code with GitHub Copilot** (`.vscode/mcp.json`):

```json
{ "servers": { "spokeshave": { "type": "stdio", "command": "spokeshave", "args": ["mcp"] } } }
```

**Gemini CLI** (`.gemini/settings.json`):

```json
{ "mcpServers": { "spokeshave": { "command": "spokeshave", "args": ["mcp"] } } }
```

**OpenCode** (`opencode.json`):

```json
{ "mcp": { "spokeshave": { "type": "local", "command": ["spokeshave", "mcp"] } } }
```

**Cline** (`cline_mcp_settings.json`):

```json
{ "mcpServers": { "spokeshave": { "command": "spokeshave", "args": ["mcp"] } } }
```

Other MCP clients take the same command and arguments. Use `spokeshave mcp --tools a,b` to expose
only some tools.

## Agents without hooks

Agents that cannot run hooks can still be asked to check their work. `spokeshave init --agents-md`
adds standing instructions to `AGENTS.md`, and the git hooks report without blocking:
`spokeshave hook pre-commit --runtime git` judges the staged change, and `spokeshave hook pre-push
--runtime git` judges the commits being pushed (not uncommitted work). With the [pre-commit](https://pre-commit.com/)
framework:

```yaml
repos:
  - repo: https://github.com/WouterStemgee/spokeshave
    rev: v0.4.0
    hooks:
      - id: spokeshave
```

## Turning things off

- Per repository: `[agent] enabled = false` in `spokeshave.toml`, or `mode = "notify"` to never
  hand findings back during a turn.
- Per nudge: `[agent] nudges = { guardrails = false }`.
- For one shell or session: `SPOKESHAVE_DISABLE=1`.
