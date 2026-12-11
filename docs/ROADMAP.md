# Roadmap

Spokeshave is built in milestones. Each milestone is a minor release and is tracked as a
[GitHub milestone](https://github.com/WouterStemgee/spokeshave/milestones) with its issues. The
[specification](SPEC.md) defines the behaviour, and its
[capability matrix](SPEC.md#appendix-a-capability-matrix) says which milestone delivers what. This
page defines the order.

| Milestone | Release | Scope | SPEC |
|---|---|---|---|
| **M0 Foundation** | — | Specification, ADRs, community health files, CI, package skeleton. | all |
| **M1 Maintainability engine** | 0.1.0 | Scope and change detection; unit extraction; LOC; duplication; risk profiles, ratings, sub-characteristics and objectives for the unit properties and duplication; refactoring candidates; the change check with its verdicts and text, JSON, Markdown, JUnit and SARIF output; `init`, `check`, `analyze`, `ratings`, `findings`, `explain`, `doctor`. | §4–§11, §13–§15 |
| **M2 Agent loop** | 0.2.0 | Hook contract; Claude Code and Codex plugin with nudges and the Stop check; session state; triage ledger; MCP server with the maintainability, change and finding tools; skills `setup`, `change-feedback`, `diagnose`, `autofix`; handovers and profile; git hooks and pre-commit; MCP recipes for other agents. | §10.4, §12 |
| **M3 Architecture** | 0.3.0 | Dependency extraction and resolvers; dependency graph with data stores; module coupling, component independence and component entanglement; the architecture properties, sub-characteristics and ratings; rules and drift; architecture MCP tools; `architecture-explorer` agent; `architecture-drift` and `explore-architecture` skills. | §9.1.4–§9.2 |
| **M4 Security and reliability** | 0.4.0 | Built-in rules; scanner adapters; SARIF import; CWE benchmark severity; security and reliability models; security rating; remediation deadlines; security and reliability MCP tools; `triage-findings` skill. | §9.3–§9.4 |
| **M5 Open-source health** | 0.5.0 | Inventory of manifests, lockfiles and unmanaged dependencies; OSV vulnerabilities; deps.dev metadata; the six risk dimensions and ratings; license policy; SBOM export and import; AI technology inventory; open-source MCP tools; `dependency-researcher` agent. | §9.5 |
| **M6 Reports and trends** | 0.6.0 | Delta quality; snapshots; objectives over time; static HTML report; multi-repository overview and library inventory; process metrics; shared base configuration (`extends`). | §9.1.11, §9.6 |
| **M7 Open benchmark** | 0.7.0 | Reproducible benchmark of open-source repositories, calibration script, first calibrated model. | §9.6, ADR 0006 |
| **1.0** | 1.0.0 | Public API frozen ([§18](SPEC.md#18-compatibility-and-versioning)), documentation site, GitHub Action with pull request comments. | §12.11, §18 |

Milestones can overlap: work on a later milestone may start before an earlier one ships, as long as
it does not change the earlier milestone's public API.
