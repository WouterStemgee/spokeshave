# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, minor versions may
contain breaking changes; they are called out under **Changed** or **Removed**.

## [Unreleased]

### Added

- Explicit components, groups and flattening (`architecture.components`, `architecture.groups`,
  `architecture.flatten`). Defined components replace the directories in both the architecture
  and the maintainability model, and files that none includes form the component `(other)`.
  Groups nest between a source root and its top-level components and are rated like any
  component. Flattened directories are not components, and `component_depth` skips them.
  Architecture views report each component's `kind`. See `docs/architecture.md`.
- Data stores and data coupling (closes #27). Entities are detected from JPA, Django,
  SQLAlchemy, SQLModel, Entity Framework, TypeORM and Prisma declarations, `.sql` files and SQL
  statements in string literals. Modules that use them get `DATA_ACCESS` edges, and data coupling
  is rated per store and per component on its own scale. Stores can be merged with
  `architecture.merge_data_stores`. The graph export includes the entities.

## [0.6.0] - 2026-12-12

### Added

- Reports and trends (milestone M6):
  - delta quality between two revisions (`spokeshave delta`): new, changed, new and changed, and
    removed code, with file ratings and risk changes;
  - snapshots (`spokeshave snapshot`) with ratings, objective statuses, finding counts, open
    findings, time to resolve and change activity;
  - static HTML and Markdown reports (`spokeshave report`) with trends, objective progress and
    process signals, and a multi-repository overview with a library inventory;
  - prioritised findings across models (`findings --rank prioritized`);
  - Spokeshave never lets git download missing objects of a partial clone.
  See `docs/reports.md`.

## [0.5.0] - 2026-12-12

### Added

- Open-source health, offline part (milestone M5, part 1):
  - a dependency inventory from about 30 manifest and lockfile formats across npm, pnpm, Yarn,
    Bower, LibMan, Python, Maven, Gradle, Ivy, sbt, Go, Cargo, Composer, RubyGems, NuGet, SwiftPM,
    pub and Hex. Only production dependencies count, and transitive ones are found by walking the
    lockfile's graph from the direct ones;
  - unmanaged dependencies: `.jar` and `.dll` files and JavaScript libraries copied into the
    repository;
  - license, stability and management risks with ratings; license policies
    (`open_source.license_policy`) and exclusions with reasons (`open_source.exclude`);
  - `spokeshave open-source`, `findings --model open-source`, and the MCP tool
    `opensource_get_risks`;
  - SBOM export (`spokeshave sbom`, CycloneDX 1.6 or SPDX 2.3 JSON, with risk and rating
    properties) and import (`.spokeshave/sbom/`, `open_source.sbom`, `open_source.source`);
  - the AI technology inventory.
  See `docs/open-source.md`.
- Open-source health, network part (milestone M5, part 2):
  - vulnerabilities from OSV, online or from an offline OSV database (`open_source.osv_database`),
    with fixed, next and latest versions; they also appear among the security findings
    (`security/spokeshave-open-source/<advisory>`);
  - freshness and activity from deps.dev and the Packagist, pub and Hex registries, measured to
    the committer date of `HEAD`, with their ratings; licenses from the registries;
  - network access only with consent (`--network`, `network.enabled`), to a fixed list of hosts,
    with a 24-hour cache, never for packages matching `open_source.blocklist`;
  - a CVSS 3.x and 4.0 base-score calculator, matching every score in NVD's 2020 to 2025 feeds;
  - open-source health in the change check: fails on fixable violations of the objectives;
  - the MCP tool `opensource_get_vulnerabilities`, the `dependency-researcher` agent, and the
    open-source part of `triage-findings`;
  - SBOM export with vulnerabilities, release dates and next and latest versions.
- Manual security and reliability findings (`spokeshave findings add`), kept in
  `.spokeshave/findings.jsonl` with the reviewer's Impact and Exploitability labels.
- Finding activity (`new`, `recurring`, `resolved`) in the JSON output of `spokeshave findings`,
  and `findings --group-by activity|tool|severity|status|cwe|location|model`.
- `spokeshave ratings --component <path>` and `--technology <language>`.
- `spokeshave architecture worst --show-authors`: who changed each component, on request only.
- A Kotlin dependency resolver, sharing Java's index so mixed Java and Kotlin repositories resolve
  across both (refs #29). Kotlin modules now count for module coupling, component independence,
  component entanglement and the architecture model.
- A C# dependency resolver: namespaces (also enclosing ones), `using` aliases, `using static`
  and `global using` (refs #29).
- A Rust dependency resolver: crates from `Cargo.toml`, modules from the file layout, `use`
  declarations, `crate::`/`self::`/`super::` paths, workspace crates and re-exports (refs #29).
- A PHP dependency resolver: namespaces, `use` imports of classes and functions, qualified and
  fully qualified names, resolved as PHP resolves them (refs #29).
- A Ruby dependency resolver: constants by lexical scope (`module Shop; class Orders`),
  `A::B` paths, superclasses, `require_relative` and `require` of repository files (closes #29).
- A GitHub Action (`action.yml`) that runs the change check on pull requests, uploads SARIF to
  code scanning and keeps one pull request comment up to date. The engine is installed from the
  action's own source. CI recipes for GitHub, GitLab and Azure Pipelines are in `docs/ci.md`.
  Only security, reliability and open-source findings become code scanning alerts by default
  (`code-scanning-models`, and `check --sarif-models`).
- Normative unit fixtures for Kotlin, PHP, Ruby, C, C++, Swift, Scala and Dart, so every supported
  language is covered; deviations from Lizard are documented in the fixtures.

### Changed

- `security.enabled_rules` and `disabled_rules` entries ending in `/` name every rule under them,
  for example `security/spokeshave-open-source/`; the lists also apply to dependency
  vulnerabilities.

### Fixed

- PHP units: a parameter with a default value no longer swallows the next one; the declared
  parameters are counted (Lizard counted `$a, $b = 1` as one).
- Scala units end at their own closing brace. Lizard ended them on the next definition's line,
  adding a line to every method and making neighbouring methods overlap.
- `spokeshave triage` reports an invalid decision before it asks for a git identity.

## [0.4.0] - 2026-12-12

### Added

- Security and reliability (milestone M4, part 1):
  - built-in rules for hard-coded credentials, weak hashes, disabled TLS verification, command,
    code and SQL injection, unsafe deserialization, debug mode, and three reliability defects;
  - scanner adapters for Gitleaks (secrets), Bandit, Opengrep or Semgrep (your rule files) and
    Ruff;
  - SARIF import (`spokeshave import-sarif`, `.spokeshave/sarif/`) with CWE classification and
    suppressions;
  - cross-tool deduplication and the security and reliability ratings;
  - `findings --model`;
  - security and reliability verdicts in the change check (a secret always fails it);
  - the MCP tools `security_get_findings` and `reliability_get_findings`, and security findings
    in `guardrails_quality_check`.
  See `docs/security.md`.
- Security models and severity (milestone M4, part 2):
  - categories from MITRE's CWE views: OWASP Top 10 2021 and 2025 (release candidate), CWE Top 25
    and ISO/IEC 5055 security and reliability, plus Spokeshave's reliability top 10;
  - the CWE benchmark: severities before triage from the CVSS scores of 159,768 CVEs published from
    2021 to 2025, per CWE and attack vector, following `project.deployment`;
  - CWE references in findings;
  - reproducible build scripts in `scripts/`.

- Triage and process (milestone M4):
  - the `triage-findings` skill with a scoring guide for Impact and Exploitability;
  - remediation deadlines for open security findings (`security.sla_days`): findings past their
    deadline in `ratings`, and due dates in `security_get_findings`.

### Changed

- **Breaking:** `[tools]` can no longer be set in repository configuration; give scanner paths in
  the environment (`SPOKESHAVE__TOOLS__<NAME>`). A repository can no longer choose which program
  Spokeshave runs.

## [0.3.0] - 2026-12-12

### Added

- Dependency graph (milestone M3, part 1):
  - tree-sitter extraction and resolvers for Python, TypeScript, JavaScript, Java and Go, which
    under-report and never over-report (`docs/dependencies.md`);
  - external dependencies per module, and manual corrections (`architecture.add_dependencies`,
    `architecture.remove_dependencies`);
  - `spokeshave architecture graph` as JSON, CSV or DOT, per module or per component.
- Maintainability properties that need the graph:
  - module coupling (fan-in risk profile), component independence and component entanglement,
    with their findings and ratings;
  - module coupling in the change check (`introduced`, `worsened`, `improved`, `fixed`).
  Languages without a resolver are reported as `partial`.
- Architecture model (milestone M3, part 2):
  - every directory with production modules is a component, with utility components
    (`architecture.utility`);
  - the graph properties: code breakdown, component coupling, adjacency, cohesion and
    communication centralization;
  - the process properties from git history: bounded evolution, knowledge distribution and
    component freshness. Authors stay opaque; `architecture.process_metrics = false` turns them off;
  - sub-characteristic, architecture and structure ratings per component, and the system's
    architecture rating;
  - `architecture.rules` and `architecture.layers`, with undesirable-dependency and
    cyclic-dependency findings;
  - `spokeshave architecture internal|deps|worst|findings`, architecture ratings in
    `spokeshave ratings`, and the MCP tools `architecture_get_internal`,
    `architecture_get_external_deps`, `architecture_get_worst_dirs` and
    `architecture_get_findings`.
- Architecture drift in the change check (`--models architecture`): undesirable, cyclic,
  bypassed-gateway and new dependencies between components, `introduced`, `worsened`, `improved`
  or `fixed`. It never fails the check unless `--fail-on architecture` is given.
- Plugin: the `architecture-explorer` agent (Claude Code), the `explore-architecture` and
  `architecture-drift` skills, and the `architecture_explorer` nudge, now on by default.

### Changed

- The maintainability verdict compares a change with the system on the code-level properties
  (unit properties, duplication and module coupling), so both sides are rated like with like.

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

[Unreleased]: https://github.com/WouterStemgee/spokeshave/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/WouterStemgee/spokeshave/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/WouterStemgee/spokeshave/releases/tag/v0.1.0
