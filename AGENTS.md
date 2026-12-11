# Instructions for coding agents

This file tells coding agents (Claude Code, Codex and others) how to work in this repository.
Humans should read [CONTRIBUTING.md](CONTRIBUTING.md); everything here applies to them too.

## What this project is

Spokeshave measures code quality (maintainability, architecture, security, reliability and
open-source health) locally and feeds the results to coding agents through hooks, an MCP server and
skills. The behaviour is defined in [docs/SPEC.md](docs/SPEC.md). Decisions are recorded in
[docs/adr/](docs/adr/).

## Commands

```bash
uv sync                      # install
uv run pytest                # all tests
uv run pytest tests/<file>   # one test file
uv run ruff check --fix      # lint and autofix
uv run ruff format           # format
uv run mypy                  # strict type check
```

Run lint, format, type check and tests before you say a change is done.

## Rules

- **The spec is the contract.** If a change makes the code disagree with `docs/SPEC.md`, update the
  spec in the same change or don't make the change.
- **Never execute analysed code.** Spokeshave parses source text. It never imports, evaluates or
  builds the repository it analyses, and never runs the project's own scripts.
- **No network by default.** Code paths that reach the network must be behind the
  `network.enabled` setting or the `--network` flag (SPEC §16) and covered by a test that proves
  they stay offline when it is off.
- **Deterministic output.** The same input must give byte-identical reports. Sort everything you
  emit; never include timestamps or absolute paths in findings.
- **Stable identifiers.** Rule IDs, finding fingerprints, JSON field names and MCP tool names are
  public API. Changing one needs an ADR.
- **Measurement changes need fixtures.** Any change to a metric needs a fixture with the expected
  numbers, so the diff shows exactly what moved.
- **Type everything.** mypy runs in strict mode. No `Any` without a comment saying why.
- **Keep units small.** This project dogfoods its own model: aim for functions of at most 15 lines
  of code, McCabe complexity of at most 5 and at most 2 parameters (4 at the very most). Ruff
  enforces looser hard limits in CI (complexity 8, 5 parameters); the aim is the model's low-risk
  band.

## Layout

```
src/spokeshave/      the package
tests/               pytest suite; fixtures under tests/fixtures/
docs/SPEC.md         the specification
docs/adr/            architecture decision records
plugins/             agent integrations (Claude Code / Codex plugin, skills, agents)
```
