# Prior art

Spokeshave stands on a lot of existing work. This page says what it borrows, from where, and how it
differs. Descriptions reflect public documentation as of December 2026; product names are
trademarks of their owners, and Spokeshave is not affiliated with any of them.

## Quality models and platforms

- **Software Improvement Group: Sigrid and Sigrid Axis.** A commercial platform measuring
  maintainability, architecture, security, reliability and open-source health against a large
  private benchmark, with an agent integration ("Axis") that gives coding agents an MCP server,
  skills (setup, change feedback, architecture drift, diagnose, triage, autofix) and a prompt nudge
  hook. Spokeshave uses the *publicly documented* parts of this approach as its reference: the
  measurement method from the 2007 paper, the published risk categories, 4-star limits and
  sub-characteristic mappings, and the agent workflow of the open-source Axis plugin. It does not
  use or approximate the private benchmark. The full mapping is in the
  [capability matrix](SPEC.md#appendix-a-capability-matrix).
- **CodeScene.** Behavioural code analysis (hotspots from change frequency, code health) with an
  MCP server for agents; analysis features beyond local code health need an account. Spokeshave's
  history-based signals and prioritised findings draw on the same idea that churn plus complexity
  marks where to start.
- **SonarQube.** Rule-based static analysis with a server, an MCP server and agent hooks;
  per-edit agentic analysis needs a paid entitlement. Spokeshave can import SonarQube results
  through SARIF.
- **Qlty.** A source-available CLI with maintainability smells (complexity, duplication, parameter
  counts) on changed files and a linter orchestrator. Its change-scoped smells are close to
  Spokeshave's guardrail.

## Agent tooling

- **desloppify.** An agent harness that scores a whole codebase (mechanical detectors plus LLM
  review) and drives a fix queue. Spokeshave keeps judgement out of the engine and focuses on the
  change the agent just made, with diagnosis as a separate workflow.
- **smixs/code-quality.** An MIT-licensed advisory quality gate with git and Stop hooks (complexity,
  CRAP, diff coverage, test-tampering red flags) for Claude Code, Codex and other agents. It showed
  that advisory hooks that never block work well; its stored baseline is what
  [ADR 0005](adr/0005-judge-changes-against-the-base-revision.md) replaces with base-revision
  comparison.
- **TDD Guard** and similar hook-based tools show the value of checking agent work at the moment it
  happens, which Spokeshave applies to quality.

## Building blocks

- [Lizard](https://github.com/terryyin/lizard): unit extraction and metrics for many languages.
- [tree-sitter](https://tree-sitter.github.io/): parsing for dependency extraction.
- [Opengrep](https://github.com/opengrep/opengrep) and Semgrep CE, [Gitleaks](https://github.com/gitleaks/gitleaks),
  [OSV-Scanner](https://github.com/google/osv-scanner), [OSV](https://osv.dev/) and
  [deps.dev](https://deps.dev/): security, secrets and dependency data.

## Research

- Heitlager, Kuipers and Visser, *A Practical Model for Measuring Maintainability* (2007), and the
  follow-up work on benchmark-based thresholds by Alves, Ypma and Visser (2010). See
  [SPEC §21](SPEC.md#21-references).
