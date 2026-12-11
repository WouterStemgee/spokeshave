# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, minor versions may
contain breaking changes; they are called out under **Changed** or **Removed**.

## [Unreleased]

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
