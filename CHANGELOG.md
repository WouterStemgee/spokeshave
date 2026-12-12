# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, minor versions may
contain breaking changes; they are called out under **Changed** or **Removed**.

## [Unreleased]

## [0.2.0] - 2026-12-12

### Added

- Agent loop (milestone M2): the hook contract (`spokeshave hook`) for Claude Code, Codex, git and
  generic runtimes, with prompt nudges, the end-of-turn change check (`continue-once`, `notify`,
  `off`), session state and fail-open behaviour; a Claude Code and Codex plugin with the skills
  `setup`, `change-feedback`, `diagnose` and `autofix`; the MCP server (`spokeshave mcp`) with
  `guardrails_quality_check`, `check_changes`, `maintainability_get_ratings`,
  `maintainability_get_findings`, `get_finding` and `update_finding`; the committed triage ledger
  (`spokeshave triage`, `findings --status`, `findings --history`, inline acceptance); advisory git
  hooks and a pre-commit hook; `spokeshave init --agents-md`; setup guides for other agents.

## [0.1.0] - 2026-12-11

### Added

- Maintainability engine (milestone M1): file categories and source roots, unit extraction with
  Lizard for 15 languages, lines of code, duplication, risk profiles, ratings, sub-characteristics
  and the overall maintainability rating of the `spokeshave-2026` model, and refactoring candidates.
- Change check: base-revision detection, unit matching, `introduced`, `worsened`, `improved` and
  `fixed` findings, and the maintainability verdict against objectives.
- Commands `check`, `analyze`, `ratings`, `findings`, `explain`, `init` and `doctor`, with text,
  JSON, Markdown, SARIF, JUnit and GitHub annotation output.
- Configuration in `spokeshave.toml` or `pyproject.toml`, environment overrides and `extends`.
- Release workflow: tag-triggered build, provenance attestations, GitHub release, and PyPI trusted
  publishing once enabled (see `RELEASING.md`).
- Project foundation: specification (`docs/SPEC.md`), architecture decision records, roadmap,
  community health files, CI, and the `spokeshave` package skeleton with a `--version` command.

[Unreleased]: https://github.com/WouterStemgee/spokeshave/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/WouterStemgee/spokeshave/releases/tag/v0.1.0
