# Spokeshave

**Open, local-first code quality guardrails for coding agents.**

[![CI](https://github.com/WouterStemgee/spokeshave/actions/workflows/ci.yml/badge.svg)](https://github.com/WouterStemgee/spokeshave/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/WouterStemgee/spokeshave/badge)](https://scorecard.dev/viewer/?uri=github.com/WouterStemgee/spokeshave)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Coding agents write code that works and passes its tests, and quietly leave behind long functions,
copy-pasted blocks, tangled dependencies and risky packages. Spokeshave measures that, locally, and
tells the agent exactly what *its own change* made worse, at the moment it can still fix it.

> **Status: pre-alpha.** The [specification](docs/SPEC.md) is a complete first draft. The
> implementation is being built milestone by milestone; see the [roadmap](docs/ROADMAP.md). Nothing
> is released to PyPI yet.

## What it does

- **Change guardrail.** When your agent finishes a turn, Spokeshave compares the changed code with
  the base revision and hands the agent a short, prioritised list of what got worse: units that grew
  too long or too complex, new duplication, new dependency cycles, security findings on new lines,
  risky new dependencies. The agent fixes them or says why not. Commits and pushes are never
  blocked, and the agent is handed findings at most once per prompt.
- **An open quality model.** Maintainability ratings for unit size, unit complexity, unit
  interfacing, duplication, module coupling, component independence and component entanglement,
  architecture ratings per directory, and findings-based models for security, reliability and
  open-source health. Every definition and threshold is
  documented in the [spec](docs/SPEC.md#9-quality-models).
- **Diagnose, fix, triage.** Agent skills find the single most valuable refactoring, carry it out
  safely on a branch with verification, and triage security and dependency findings into a
  committed, reviewable ledger.
- **Architecture awareness.** A local dependency graph lets agents explore structure and catch
  architecture drift in a change.
- **Works where your agent works.** A Claude Code and Codex plugin (hooks, skills, agents), an MCP
  server for any MCP-capable agent, a CLI, git hooks and SARIF for CI.
- **Private by design.** No account, no telemetry, no network unless you turn it on, and it never
  executes the code it analyses.

## Quick start

Spokeshave is not on PyPI yet. With [uv](https://docs.astral.sh/uv/) you can run it straight from
this repository:

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave@v0.6.0
```

Then, in any git repository:

```bash
spokeshave check      # what did my change make worse, compared with the base branch?
spokeshave ratings    # maintainability ratings of the whole system
spokeshave findings   # refactoring candidates, highest impact first
spokeshave init       # write spokeshave.toml with the defaults
```

`spokeshave check --format markdown|json|sarif|junit|github` produces reports for pull requests and
CI, and `--fail-on objectives` turns the verdict into an exit code. `spokeshave delta`, `snapshot` and `report` add delta
quality between revisions, trends and multi-repository overviews
([docs/reports.md](docs/reports.md)).

For your agent, install the plugin (Claude Code shown; see [docs/agents.md](docs/agents.md) for
Codex and MCP recipes for other agents):

```text
/plugin marketplace add WouterStemgee/spokeshave
/plugin install spokeshave@spokeshave
```

Spokeshave measures maintainability, architecture, security, reliability and open-source health.

Open-source health reads about 30 manifest and lockfile formats offline. From them it gives
license, stability and management risks, an SBOM, and an AI technology inventory. With your
consent (`--network`), or with an offline OSV database, it adds known vulnerabilities, freshness
and activity ([docs/open-source.md](docs/open-source.md)).

## How it works

```mermaid
sequenceDiagram
  participant U as You
  participant A as Coding agent
  participant S as Spokeshave (local)
  U->>A: "Add discount codes to checkout"
  A->>A: edits code
  A-->>S: Stop hook: about to report done
  S->>S: measure changed files vs base revision
  S-->>A: 2 findings: apply_discount complexity 6 → 14; new clone of 9 lines
  A->>A: extracts validation, reuses the existing helper
  A-->>S: Stop hook again
  S-->>A: clean
  A->>U: "Done. Quality check clean."
```

## Documentation

- [Specification](docs/SPEC.md): what Spokeshave measures and how it behaves.
- [Architecture](docs/architecture.md): shaping the component tree with configuration.
- [Architecture decision records](docs/adr/README.md): why.
- [Roadmap](docs/ROADMAP.md): in which order it gets built.
- [Prior art](docs/prior-art.md): how Spokeshave relates to other tools.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Issues labelled
[good first issue](https://github.com/WouterStemgee/spokeshave/labels/good%20first%20issue) are a
good place to start. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Spokeshave is an independent open-source project. It is not
affiliated with, endorsed by, or compatible by certification with any commercial code-quality
product. Product names mentioned in the documentation are trademarks of their owners.
