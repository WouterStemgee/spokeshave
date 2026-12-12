# Spokeshave specification

- **Status**: Draft, version 0.1
- **Last updated**: 2026-12-11
- **Audience**: contributors, integrators, and users who want to know exactly what Spokeshave
  measures and how it behaves

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) when written in capitals.

Decisions behind this specification are recorded in [architecture decision records](adr/README.md).
Where this document and an accepted ADR disagree, the ADR wins until this document is corrected.

## Contents

1. [Overview](#1-overview)
2. [Goals and non-goals](#2-goals-and-non-goals)
3. [Users and scenarios](#3-users-and-scenarios)
4. [Concepts and definitions](#4-concepts-and-definitions)
5. [Architecture](#5-architecture)
6. [Analysis scope](#6-analysis-scope)
7. [Change detection](#7-change-detection)
8. [Language support](#8-language-support)
9. [Quality models](#9-quality-models)
10. [Findings](#10-findings)
11. [Change check](#11-change-check)
12. [Agent integration](#12-agent-integration)
13. [Command-line interface](#13-command-line-interface)
14. [Configuration](#14-configuration)
15. [Output formats](#15-output-formats)
16. [Security and privacy](#16-security-and-privacy)
17. [Performance](#17-performance)
18. [Compatibility and versioning](#18-compatibility-and-versioning)
19. [Quality assurance](#19-quality-assurance)
20. [Open questions](#20-open-questions)
21. [References](#21-references)
- [Appendix A. Capability matrix](#appendix-a-capability-matrix)
- [Appendix B. Example outputs](#appendix-b-example-outputs)

## 1. Overview

Coding agents write code that works and passes its tests, but they routinely leave behind long
functions, copy-pasted blocks, tangled dependencies, and risky dependencies. The agent is not shown
these costs at the moment it could still avoid them, and reviewers catch only part of them.

Commercial software-quality platforms solve this with a measurement model, a server that analyses
the code, and an agent plugin that asks the agent to check its changes before it reports done. They
need an account and a paid licence, and their hosted editions send analysis results to the vendor.

**Spokeshave is an open-source, local-first alternative.** It:

1. **measures** a repository's maintainability, architecture, security, reliability and
   open-source health with a documented, open model ([§9](#9-quality-models)),
2. **judges changes**: at the end of each agent turn it compares the changed code with the base
   revision and tells the agent precisely what its change made worse ([§11](#11-change-check)),
3. **helps fix and triage**: skills and agents diagnose the most valuable improvement, fix it
   safely, and triage security, reliability and dependency findings with a shared, reviewable
   ledger ([§12](#12-agent-integration)),
4. **runs everywhere** the agent runs: Claude Code and Codex hooks, an MCP server, a CLI, git
   hooks and CI, all over one engine ([ADR 0007](adr/0007-one-hook-contract-thin-integrations.md)),
5. **stays on the machine**: no account, no telemetry, no network unless enabled, and it never
   executes the code it analyses ([§16](#16-security-and-privacy)).

## 2. Goals and non-goals

### 2.1 Goals

| ID | Goal |
|---|---|
| G1 | **Change guardrail.** When an agent finishes a turn, report the quality problems its change introduced or worsened, in a form the agent can act on immediately. |
| G2 | **Open, complete quality model.** Measure maintainability with system properties, risk profiles and ratings; architecture structure per directory; security, reliability and open-source health findings. Every definition and threshold is documented and reproducible. |
| G3 | **Diagnose, fix, triage.** Provide agent workflows to find the most valuable improvement, fix it with verification, and triage findings into shared decisions. |
| G4 | **Architecture awareness.** Build a local dependency graph so agents can explore structure and detect architecture drift in a change. |
| G5 | **Security and dependency hygiene.** Integrate open-source scanners for code security, secrets, reliability defects, vulnerable or unhealthy dependencies, and licenses, and produce an SBOM. |
| G6 | **Local-first and private.** No account, no telemetry, no network unless enabled, never execute analysed code. |
| G7 | **Agent-agnostic.** First-class Claude Code and Codex support; any MCP-capable agent; git hooks and CI for humans. |
| G8 | **Fast enough for every turn.** A change check on a typical change finishes within the budgets in [§17](#17-performance). |
| G9 | **Deterministic.** The same input produces byte-identical output. Input includes the repository at its revision, the configuration, tool versions and any cached network data; ages and periods are measured from the committer date of `HEAD`, never from the wall clock. |

### 2.2 Non-goals

- **Not a linter or formatter.** Spokeshave does not enforce style. It may *import* linter results
  as reliability or security findings ([ADR 0008](adr/0008-external-scanners-via-sarif.md)).
- **No gate by default.** Hooks never refuse a commit or a push. At the end of an agent turn they
  may hand findings back to the agent, at most once per user prompt
  ([ADR 0003](adr/0003-advisory-by-default.md)). Gating is opt-in, in CI.
- **No LLM calls in the engine.** All measurements are deterministic. Judgement (is this worth
  fixing, is this a false positive) belongs to the agent and the people using it.
- **No equivalence claims.** Spokeshave's ratings are its own
  ([ADR 0006](adr/0006-open-quality-model.md)); they are not a certification and do not reproduce
  any vendor's numbers.
- **No hosted service.** Spokeshave is a tool, not a platform. Multi-repository overviews are built
  from local snapshot files ([§9.6](#96-ratings-objectives-and-trends)).
- **No test execution.** Spokeshave does not run test suites. It can read a coverage report the
  user's own tooling produced.

## 3. Users and scenarios

| Persona | Scenario |
|---|---|
| **Developer working with an agent** | Installs the plugin once. Every time the agent finishes, it either says "quality clean" or fixes what its change made worse, and explains anything it leaves. |
| **Team lead** | Commits `spokeshave.toml` with objectives (for example maintainability 4.0) and architecture rules. Every teammate's agent applies the same rules. |
| **The agent itself** | Gets short, prioritised findings with file, line, measured value, threshold and a fix strategy, and can ask follow-up questions through MCP tools. |
| **Maintainer paying down debt** | Runs `/spokeshave:diagnose maintainability`, gets the single highest-leverage refactoring with evidence, and lets `/spokeshave:autofix` carry it out on a branch with verification. |
| **Security champion** | Runs `/spokeshave:triage-findings security`; each finding gets a status, Impact and Exploitability scores and evidence in the committed triage ledger. |
| **CI owner** | Runs `spokeshave check --base origin/main --format sarif --fail-on high` in pull requests and uploads the SARIF to code scanning. |

## 4. Concepts and definitions

These definitions are normative. Metrics in [§9](#9-quality-models) are defined in their terms.

| Term | Definition |
|---|---|
| **Repository** | A git working tree. Spokeshave always runs relative to the repository root (`git rev-parse --show-toplevel`). Worktrees are repositories. |
| **Source root** | A directory below the repository root whose contents are analysed. Default: the repository root. A repository MAY have several. |
| **File category** | Every file in a source root is exactly one of: `production`, `test`, `generated`, `vendored`, `excluded`, or `non-code` ([§6](#6-analysis-scope)). Only `production` code counts towards ratings by default. |
| **Line of code (LOC)** | A physical line that contains at least one character that is neither whitespace nor part of a comment. Blank lines and comment-only lines are not LOC. A line with code and a trailing comment is one LOC. LOC is counted with the reference extractor's tokenizer ([§8](#8-language-support)), so comment markers inside strings are not comments, and standalone string literals used as documentation (Python docstrings) count as comments. |
| **Unit** | The smallest separately invocable piece of code: a function, method, constructor or property accessor, including nested functions. Anonymous functions are separate units, named `(anonymous)`, where the reference extractor reports them (for example JavaScript and TypeScript function expressions and arrow functions); otherwise (for example Python lambdas) they belong to their enclosing unit. A nested unit's lines and decision points are not counted in the unit that encloses it, except the line on which the nested unit starts, which counts for both. Code outside any unit (module-level statements, field initialisers) belongs to no unit. A declaration without a body (an abstract or interface method, or a constructor that only declares its parameters, such as Dart's `Account(this.balance);` or a Kotlin primary constructor) is not a unit: it has no code of its own. |
| **Module** | A source file. Language-specific nuances (for example several classes in one file) do not change this. |
| **Component** | A directory together with everything below it, or a component defined in configuration ([§9.2.2](#922-components-and-roles)). The *top-level components* used by component-level maintainability properties are the directories `maintainability.component_depth` levels below each source root, counting only directories that `architecture.flatten` does not flatten, or the components defined explicitly in `architecture.components` ([§14](#14-configuration)). Files in a directory shallower than the component depth belong to a top-level component named after their own directory; files directly in a source root belong to a component named after the root (`(root)` for the repository root); with defined components, files that none of them includes form the component `(other)`. |
| **System** | All `production` code in all source roots of the repository, as measured at one revision. |
| **Dependency** | A reference from one module to a definition in another module that Spokeshave resolved to exactly one target module ([§9.2.1](#921-dependency-graph)). Dependencies are counted per referencing statement. |
| **Risk category** | One of `low`, `moderate`, `high`, `very_high`, assigned to a unit or module by comparing a metric with the model's thresholds. |
| **Risk profile** | For a property, the percentage of the system's LOC that falls in each risk category. |
| **Rating** | A number from 0.5 to 5.5 derived from a risk profile or a system-level metric ([§9.6](#96-ratings-objectives-and-trends)). Its star level is the rating rounded half up and clamped to 1–5. |
| **Finding** | A specific, located problem reported by a rule, with a stable fingerprint ([§10](#10-findings)). |
| **Base revision** | The commit a change is judged against: the merge base of `HEAD` and the base branch ([§7](#7-change-detection)). |
| **Change** | The difference between the base revision and the working tree (committed, staged, unstaged and untracked, non-ignored files). |
| **Model** | A quality model. Canonical identifiers, used in rule IDs, `--models`, `--fail-on` and JSON: `maintainability`, `architecture`, `security`, `reliability`, `open-source`. Configuration sections and keys spell the last one `open_source`. |
| **Handover** | A Markdown file that carries a plan from a diagnosing or triaging workflow to a fixing workflow, across sessions in one checkout ([§12.8](#128-handovers)). |
| **Not measured** | The state of a metric whose inputs are missing or whose denominator is zero (for example cohesion of a component without edges). A metric that is not measured has no rating and is left out of every mean. |

## 5. Architecture

```mermaid
flowchart LR
  subgraph Integrations
    CC[Claude Code plugin<br/>hooks, skills, agents]
    CX[Codex plugin<br/>hooks, skills]
    MCP[MCP server]
    GIT[git / pre-commit hooks]
    CI[CI: check, SARIF]
  end
  subgraph Engine
    CLI[CLI and hook contract]
    SCOPE[Scope and change detection]
    EXT[Extractors<br/>units, dependencies, clones]
    MODELS[Quality models<br/>maintainability, architecture]
    ADAPT[Scanner adapters<br/>security, reliability, OSH]
    FIND[Findings, triage ledger]
    REND[Renderers<br/>text, JSON, SARIF, Markdown, runtime]
  end
  CC --> CLI
  CX --> CLI
  MCP --> CLI
  GIT --> CLI
  CI --> CLI
  CLI --> SCOPE --> EXT --> MODELS --> FIND --> REND
  SCOPE --> ADAPT --> FIND
```

| Component | Responsibility |
|---|---|
| **CLI and hook contract** | Parses commands, loads configuration, normalises hook payloads from each runtime, enforces time budgets, and fails open ([§12.1](#121-hook-contract)). |
| **Scope and change detection** | Classifies files ([§6](#6-analysis-scope)), resolves the base revision, lists changed files and line ranges, and reads base versions without checking them out ([§7](#7-change-detection)). |
| **Extractors** | Unit extractor (Lizard by default), dependency extractor (tree-sitter), clone detector (built in). Pure functions from source text to facts, cached by content hash. |
| **Quality models** | Turn facts into risk profiles, ratings and metric findings ([§9](#9-quality-models)). |
| **Scanner adapters** | Detect, run and map external tools for security, reliability, secrets and dependencies ([ADR 0008](adr/0008-external-scanners-via-sarif.md)). |
| **Findings and triage ledger** | One schema for every finding, stable fingerprints, statuses from `.spokeshave/triage.jsonl` ([§10](#10-findings)). |
| **Renderers** | Human text, JSON, SARIF 2.1.0, Markdown, GitHub annotations, and runtime-specific hook output ([§15](#15-output-formats)). |

The engine is a library (`spokeshave` Python package) with the CLI as its only public entry point
for integrations. Integrations MUST NOT import engine internals.

## 6. Analysis scope

### 6.1 Discovery

Spokeshave analyses files that git knows about: tracked files plus untracked files that are not
ignored (`git ls-files --cached --others --exclude-standard`). It never walks ignored directories
such as `node_modules/` or `.venv/`.

### 6.2 Categories

Each file gets one category, decided in this order; the first match wins:

1. `excluded`: larger than 1 MiB, binary (contains a NUL byte in its first 4 KiB), or matches
   `scope.exclude` or, unless `scope.default_excludes = false`, the default excludes (build output,
   version-control, IDE and virtual-environment directories, and `.spokeshave/`).
2. `vendored`: matches `scope.vendored` or a default vendored pattern (`vendor/`, `third_party/`,
   `third-party/`, `node_modules/`, `bower_components/`, `*.min.js`, `*.min.css`).
3. `generated`: matches `scope.generated`, or its first 5 lines contain a generated-file marker
   (`@generated`, `Code generated`, `DO NOT EDIT`, `<auto-generated`, `autogenerated`), case
   insensitive.
4. `test`: matches `scope.test` or a default test pattern for its language (for example
   `test_*.py`, `*_test.py`, `*_test.go`, `*.test.ts`, `*.spec.ts`, `*Test.java`, `*Tests.cs`,
   files under `test/`, `tests/`, `__tests__/`, `spec/`, `src/test/`).
5. `non-code`: no unit extractor exists for its language ([§8](#8-language-support)).
6. `production`: everything else.

Scope patterns are gitignore-style globs relative to the repository root. A pattern without a slash
matches a name at any depth; a trailing slash matches everything below a directory; `**` matches
any number of directories.

### 6.3 What each category contributes

| Category | Ratings | Change findings | Test-code ratio | Architecture graph |
|---|---|---|---|---|
| production | yes | yes | denominator | yes |
| test | no | maintainability rules off by default (`scope.check_tests`) | numerator | no |
| generated, vendored, excluded, non-code | no | no | no | no (vendored code counts as an external dependency) |

Security and reliability scanners have their own scope ([§9.3.1](#931-sources)): by default they
scan production and test code, and secret scanning covers every file git knows about, in every
category. `security.include` and `security.exclude` change that scope independently of the
maintainability scope.

## 7. Change detection

### 7.1 Base revision

The base revision is resolved in this order:

1. `--base <ref>` on the command line.
2. `project.base` in configuration.
3. The remote default branch, from `refs/remotes/origin/HEAD`.
4. `origin/main`, `origin/master`, `main`, `master`, the first that exists.

A base named on the command line or in configuration that does not exist is a usage error (exit
2); Spokeshave never silently falls back. The base revision is the merge base of `HEAD` and that ref.
If there is none (unrelated histories, a repository without commits), every file is new. Spokeshave
MUST NOT fetch, pull or check out anything, and diffs ignore the user's git display settings (colour,
external diff and text conversion drivers).

### 7.2 Changed files and lines

A change consists of every file whose content differs between the base revision and the working
tree, including staged, unstaged and untracked non-ignored files. `--staged` restricts the working
side to the index. For each changed file Spokeshave records:

- its status (`added`, `modified`, `deleted`, `renamed` with similarity ≥ 50%; renames to untracked
  files are detected too, through a temporary copy of the index, so the user's index is never
  changed),
- the added and modified line ranges in the working version, and the working-version lines next
  to which lines were deleted,
- the base path (for renames) and base content (read with `git show <base>:<path>`).

### 7.3 Session scope

For agent hooks, a change is only judged if the agent session touched the repository: the working
tree differs from the base revision in files the session changed, or `HEAD` moved since the
session's first hook call. Spokeshave records the `HEAD` and the content hashes of changed files
per session in its state directory ([§12.3](#123-session-state)). This prevents a session that only
read code from being handed somebody else's findings.

## 8. Language support

Support has two layers. A language is **supported** when both have fixtures in the test suite.

| Layer | Provides | Implementation |
|---|---|---|
| **Units** | units with LOC, McCabe complexity, parameters, location | Lizard |
| **Dependencies** | imports, references and resolution to modules | tree-sitter grammars plus a per-language resolver |

LOC counting and duplication use the unit extractor's tokenizer, so they work for every language
with a unit extractor.

Initial support targets, in this order: Python, TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust,
PHP, Ruby, C, C++, Swift, Scala. Version 0.3 has dependency resolvers for Python, TypeScript,
JavaScript, Java and Go, and version 0.5 adds Kotlin, C#, Rust, PHP and Ruby ([dependencies.md](dependencies.md)). Languages that have units but no dependency resolver yet are
measured for every unit-level and duplication property and marked `partial` for architecture
properties in every output.

Definitions that depend on the language:

- **McCabe complexity** is 1 plus the number of decision points in the unit's own body: branches
  (`if`, `else if`/`elif`, `case`/`when` arms), loops (`for`, `foreach`, `while`, `do`, and
  comprehension clauses), exception handlers (`catch`, `except`), conditional expressions, and
  short-circuit boolean operators (`&&`, `||`, `and`, `or`). `else` does not count. Exactly which
  tokens count per language is defined by the reference unit extractor (Lizard, pinned version);
  the conformance fixtures under `tests/fixtures/units/` are normative, and any deviation we
  introduce is documented next to its fixture.
- **Parameters** are the declared parameters of a unit, excluding a leading receiver parameter
  (`self`, `cls`, `this`, `&self`, `&mut self`). A variadic parameter counts as one. Type parameters
  do not count.

## 9. Quality models

Spokeshave has two kinds of models:

- **Metric-based models** (maintainability, architecture) describe a *state*: risk profiles and
  ratings. You diagnose them.
- **Findings-based models** (security, reliability, open-source health) are *lists*: individual
  findings with a status. You triage them.

All models are versioned together under a model name. This specification defines
`spokeshave-2026`. A repository can pin a model with `model.name`; a new model version never
silently changes the numbers of a pinned repository.

### 9.1 Maintainability

Maintainability follows ISO/IEC 25010 and the measurement method first published by Heitlager,
Kuipers and Visser and refined in later public guidance ([§21](#21-references)): source-code
properties are measured, aggregated into risk profiles weighted by lines of code, rated, mapped
onto the maintainability sub-characteristics, and combined into one rating.

#### 9.1.1 Properties

| Property | Level | Measures | Rated |
|---|---|---|---|
| Duplication | system | share of redundant LOC in clones | yes |
| Unit size | unit | LOC per unit | yes, by risk profile |
| Unit complexity | unit | McCabe complexity per unit | yes, by risk profile |
| Unit interfacing | unit | parameters per unit | yes, by risk profile |
| Module coupling | module | fan-in per module | yes, by risk profile |
| Component independence | component | share of code in modules not used from other components | yes |
| Component entanglement | component | share of problematic communication between components | yes |
| Volume | system | production LOC | no (reported) |
| Test code ratio | system | test LOC ÷ production LOC | no (reported, usable as an objective) |

Unit properties and duplication are rated per language; the system rating of such a property is
the mean of its language ratings weighted by each language's production LOC. Risk profiles shown
for the system are computed over all production LOC. Module coupling and the component properties
are measured on the whole system.

#### 9.1.2 Risk categories

Each unit (or module, for module coupling) gets a risk category from its metric value:

| Property | low | moderate | high | very high |
|---|---|---|---|---|
| Unit size (LOC) | 1–15 | 16–30 | 31–60 | 61+ |
| Unit complexity (McCabe) | 1–5 | 6–10 | 11–25 | 26+ |
| Unit interfacing (parameters) | 0–2 | 3–4 | 5–6 | 7+ |
| Module coupling (fan-in) | 0–10 | 11–20 | 21–50 | 51+ |

These category edges are the ones used in published maintainability guidance and literature
([§21](#21-references)). The **risk profile** of a property is the percentage of the system's
production LOC in units (or modules) of each category. LOC outside units counts in no unit profile.
For module coupling, a module's weight is its LOC.

#### 9.1.3 Duplication

Duplication is detected on the **comparable lines** of each production file: its lines of code,
with leading and trailing whitespace removed (whitespace inside a line is significant), excluding
lines that start an import, include, using or package declaration; when such a line opens a bracket
it does not close (`import (`, `import {`, `from x import (`), every line up to the closing bracket is
excluded too. Blank and comment-only lines are not lines of code, so a clone may span them.

1. A **window** is a run of 6 consecutive comparable lines of one file. A window counts only if at
   least 3 of its lines contain a letter or digit, so runs of closing brackets never form a clone.
2. A window is **duplicated** when the same 6 lines occur at another position in the system. In one
   file, an occurrence that overlaps the previous occurrence of the same window is ignored.
3. Occurrences of each duplicated window are ordered by path, then line. The first is the original;
   the lines of every other occurrence are **redundant**. The **duplication percentage** is the
   number of distinct redundant lines divided by production LOC. (For a block of *n* lines that
   occurs *k* times, this is *n* × (*k* − 1) redundant lines.)
4. In each file, consecutive comparable lines covered by duplicated windows form a **clone
   instance**. Instances connected by sharing a duplicated window form a **clone class**. Each clone
   class is one finding, reporting its instances, the largest instance's length, the number of
   occurrences, its redundant lines, and whether all instances are in the same file and in the same
   top-level component.

#### 9.1.4 Module coupling

A module's **fan-in** is the number of references from other production modules into it, counted
per referencing statement over the `CODE_CALL` and `INTERFACE_CALL` edges of the dependency graph
([§9.2.1](#921-dependency-graph)).

#### 9.1.5 Component independence

A module is **hidden** when no module in another top-level component depends on it through a
`CODE_CALL` or `INTERFACE_CALL` edge, and **exposed** otherwise. Outgoing dependencies do not matter.
Component independence is the percentage of production LOC in hidden modules. With a single
top-level component it is 100%.

#### 9.1.6 Component entanglement

Consider the **communication lines** between top-level components: a line A → B exists when some
module in A depends on a module in B through `CODE_CALL` or `INTERFACE_CALL` edges, and its weight
is the number of references. Violations are marked with this algorithm; a line gets at most one
violation type, and its violation weight is its own weight:

1. **Cycles.** While the graph of unmarked lines contains a cycle, take the lightest line that lies
   on any cycle (ties broken by source name, then target name), mark it, and remove it. It is a
   **cyclic dependency** when its reverse line exists, otherwise an **indirect cyclic dependency**.
2. **Transitive dependencies.** In the remaining (acyclic) graph, mark B → D as a **transitive
   dependency** when D has at least one outgoing line (components without outgoing lines are
   treated as libraries and exempt) and there is another path from B to D of at least two lines
   whose every line is heavier than B → D.

The **violation degree** is the sum of violation weights divided by the total weight of all
communication lines. The **communication density** is the number of communication lines divided by
the number of top-level components that have at least one line; it is reported but not part of the
rating in `spokeshave-2026`. Component entanglement is the violation degree, as a percentage.
Without communication lines it is `not measured`.

#### 9.1.7 Volume and test code ratio

Volume is the total production LOC, reported per language and in total. It does not affect the
maintainability rating. Test code ratio is test LOC ÷ production LOC × 100%; it is reported and can
be used as an objective, but it does not affect any rating, because test volume says little about
test quality.

#### 9.1.8 Ratings

A risk-profile property is rated by comparing its cumulative percentages (LOC in `moderate` or worse,
`high` or worse, `very high`) with the model's rating table ([§9.6](#96-ratings-objectives-and-trends)
defines the interpolation). The `spokeshave-2026` tables:

| Property | Stars | moderate or worse | high or worse | very high |
|---|---|---|---|---|
| Unit size | 5 / **4** / 3 / 2 | 24.0 / **48.0** / 72.0 / 100 | 12.1 / **24.2** / 36.3 / 54.5 | 4.6 / **9.1** / 13.7 / 20.5 |
| Unit complexity | 5 / **4** / 3 / 2 | 10.4 / **20.7** / 31.1 / 46.6 | 3.8 / **7.5** / 11.3 / 16.9 | 0.6 / **1.1** / 1.7 / 2.5 |
| Unit interfacing | 5 / **4** / 3 / 2 | 7.7 / **15.4** / 23.1 / 34.7 | 1.7 / **3.4** / 5.1 / 7.7 | 0.5 / **0.9** / 1.4 / 2.0 |
| Module coupling | 5 / **4** / 3 / 2 | 4.9 / **9.7** / 14.6 / 21.8 | 2.7 / **5.3** / 8.0 / 11.9 | 0.9 / **1.8** / 2.7 / 4.1 |

| System-level property | 5 stars | **4** | 3 | 2 |
|---|---|---|---|---|
| Duplication, % redundant LOC (at most) | 2.9 | **5.8** | 8.7 | 13.1 |
| Component independence, % hidden LOC (at least) | 97.3 | **94.5** | 91.8 | 87.6 |
| Component entanglement, violation degree % (at most) | 2.5 | **5.0** | 7.5 | 11.3 |

The **bold 4-star columns** are the 4-star limits published in public maintainability guidance for
producers ([§21](#21-references)), except component entanglement, whose published limit applies to
a combined metric whose normalisation is not publicly documented; Spokeshave's 5% is its own. The
other columns are derived from the 4-star column (5 stars: × 0.5; 3 stars: × 1.5; 2 stars: × 2.25,
capped at 100%; for component independence the factors apply to the exposed share) until the open
benchmark calibrates them ([ADR 0006](adr/0006-open-quality-model.md)). Tables show values rounded
half up to one decimal; the model data file holds the exact derived values. Every output that shows a rating names
the model and marks it `uncalibrated` until then.

#### 9.1.9 Sub-characteristics and overall rating

Property ratings map onto the ISO/IEC 25010 maintainability sub-characteristics as in the published
2026 model, which no longer rates volume:

| Sub-characteristic | Properties |
|---|---|
| Analysability | duplication, unit size |
| Modifiability | duplication, unit complexity, module coupling |
| Testability | unit complexity, component independence |
| Modularity | module coupling, component entanglement, component independence |
| Reusability | unit size, unit interfacing |

A sub-characteristic rating is the arithmetic mean of its properties' ratings (equal weights;
published weights are not public). The **maintainability rating** is the geometric mean of the five
sub-characteristic ratings. Properties that are `not measured` are left out of the means. Ratings
are also computed per top-level component (`maintainability_get_ratings` with `component=true`) and
per language.

#### 9.1.10 Refactoring candidates

Every unit or module above low risk, every clone class, every exposed module and every
entanglement violation is a **refactoring candidate**: a maintainability finding with status `RAW`
until triaged (`WILL_FIX` or `ACCEPTED`). Candidates are ranked by their **weight**
([§10.2](#102-rules) defines it per rule), which is the share of the system that carries the
candidate's risk. A rating
improves in exactly two ways: a metric value crosses a category edge, or the LOC carrying a risk
category shrinks. Both are legitimate; splitting code arbitrarily to cross an edge is not
([§12.5](#125-agent-facing-report)).

#### 9.1.11 Delta quality

`spokeshave delta <from> <to>` rates the code that changed between two revisions, in four views:
**new code** (files added), **changed code** (files modified, before and after), **new and changed
code**, and **removed code**. Each view reports ratings and risk profiles per property, LOC and file
counts. Per file it reports the **file rating** before and after (the maintainability rating
computed from the file alone, using the unit properties and the file's redundant lines; component
properties are not measured per file) and the **risk change**: the file's LOC after the change (its
LOC before, for a deleted file) times the change in file rating. Whole files are rated, not only the
changed lines, so leaving a touched file better counts (the boy-scout rule). Deleted code does not
influence the new-and-changed rating.

### 9.2 Architecture

#### 9.2.1 Dependency graph

The dependency graph has a node per production module and an edge A → B when code in A references a
definition in B that the dependency extractor resolved to exactly one module. Edge weight is the
number of referencing statements (the distinct lines of A that refer to B), and each edge keeps its
source and target line pairs. What each language's resolver resolves, and what it leaves out, is
documented in [dependencies.md](dependencies.md).

- References are calls (including constructor and static calls), instantiations, inheritance and
  interface implementation, and type references, resolved through the language's import system to a
  module in the repository.
- An import alone, without a use of the imported name, creates no edge. Re-exports (barrel files,
  `__init__.py` re-exports, facades that only re-export) are followed to the defining module.
- References that cannot be resolved to exactly one module (dynamic dispatch, dependency injection,
  reflection, string-based lookups, ambiguous names) create no edge. **The graph under-reports and
  never over-reports**: a missing edge means "not measured", not "independent".
- Edge types: `CODE_CALL` (resolved in-process reference), `INTERFACE_CALL` (an HTTP or messaging
  call whose route matches a route declared elsewhere in the repository, for supported frameworks),
  `DATA_ACCESS` (a module reading or writing a detected data entity, [§9.2.3](#923-data-stores)),
  and the hidden types `CO_EVOLUTION` and `DUPLICATION` ([§9.2.5](#925-history-based-properties)).
- References to code outside the repository are recorded per module as **external dependencies**
  (package name) for open-source health and architecture views; they are not graph edges.
- Test, generated and vendored code is not in the graph.
- Manual corrections from configuration (`architecture.add_dependencies`,
  `architecture.remove_dependencies`) are applied last and marked as manual.

The graph is exported with `spokeshave architecture graph` as JSON, CSV or Graphviz DOT. At the
module level the export includes the `DATA_ACCESS` edges, whose target is an entity key, and the
JSON export lists the entities.

#### 9.2.2 Components and roles

Every directory is an **architecture component**; components nest, below their source root.
Configuration shapes the tree in three ways ([architecture.md](architecture.md) has examples):

- **Flatten** (`architecture.flatten`): a directory whose repository-relative path a pattern
  names is not a component. Its files belong to the nearest ancestor that is one, and its
  subdirectories become that ancestor's children. A pattern names the directory itself, not the
  directories below it (`src/main` flattens `src/main` but not `src/main/java`). Source roots are
  never flattened. Flattening applies to both models: `maintainability.component_depth` counts
  only the directories that remain.
- **Defined components** (`architecture.components`, each with a name and include and exclude
  globs): they replace the directories. Each file belongs to the first defined component, in
  configuration order, whose include patterns match it and whose exclude patterns do not; files
  that none includes form the component `(other)`. The tree then has a single root, the
  repository (`.`), whose children are the defined components; a defined component has no
  subcomponents. Defined components are also the top-level components of the maintainability
  model, and flattening does not apply to them.
- **Groups** (`architecture.groups`, each with a name and include and exclude globs): a group is
  a component between a source root and the top-level components it includes, matched on their
  path (their name, for defined components); a component belongs to the first group that
  includes it. A group is measured and rated like any other component and nests like a
  directory: the far end of an edge between two groups is the other group. Groups shape the
  architecture model only. A group's name may not be the path of a component, and its
  components must share a source root; otherwise the configuration is invalid.

Names of defined components and groups are unique, written as plain relative names (no leading,
trailing or doubled slash, no `.` or `..` segment), and `.`, `(root)` and `(other)` are reserved.
Group errors are reported as soon as the dependency graph is built, by every command.
Architecture views report each component's `kind`: `directory`, `defined` or `group`.

A component has the **utility role** when its path below the source root (its name, for a
defined component), or an ancestor's, matches `architecture.utility` (default: a path segment
named `common`, `core`, `shared`, `util`, `utils`, `lib`, `libs`, `helper`, `helpers` or
`framework`). Source roots and groups never have it. Utility components are not rated on component
coupling or component adjacency, and edges to them do not count towards other components' coupling
or adjacency.

#### 9.2.3 Data stores

Spokeshave detects **data entities** from source text, without connecting to anything. Text in
comments and string literals never declares an entity; each entity has a name, the table it maps
to, and a data store.

| Framework | Declaration | Table | Store |
|---|---|---|---|
| JPA (Java, Kotlin) | an `@Entity` class | `@Table(name)`, else `@Entity(name)`, else the class name | `@Table(schema)` |
| Django | in a file that imports Django, a top-level class deriving `models.Model` or another model of the repository, whose own `Meta` is not abstract or proxy | `Meta.db_table`, else `<app label>_<model name>` | — |
| SQLAlchemy | a top-level class with its own `__tablename__`, a `db.Model` class; in a file that imports SQLAlchemy, a `Table("name", metadata, ...)` | `__tablename__` or the `Table` name, else the class name in snake case | the `schema` table argument |
| SQLModel | in a file that imports SQLModel, a top-level class with `table=True` | `__tablename__`, else the class name in lower case | — |
| Entity Framework (C#) | each `DbSet<T>` property in the body of a class deriving a `DbContext` (such as `IdentityDbContext<TUser>`) declares `T` | `[Table]` on `T`, else the property name | the context class |
| TypeORM, MikroORM | an `@Entity()` class | the decorator's name, else the class name in snake case | the decorator's `schema` |
| Prisma | a `model` in a `.prisma` file | `@@map`, else the model name | `@@schema` |
| SQL | `CREATE TABLE` or `CREATE VIEW` in a `.sql` file | the name | its schema qualifier |

Without a store, an entity is in the store `default`. An entity's key is `<store>/<name>` (with
the declaring file and line added when two entities would share it). A table that a `.sql` file
creates and that another declaration already maps in the same store, ignoring case and
underscores, is that entity (a migration of an ORM model, a table created again).
`architecture.merge_data_stores` (`[{ name = "main", stores = ["default", "ShopContext"] }]`)
merges stores under a new name.

A module gets a `DATA_ACCESS` edge to an entity when:

- it refers to the entity's class, as the dependency graph resolves the reference
  ([§9.2.1](#921-dependency-graph)); a module that declares entities of the same store does not
  access them by referring to them, since relations between entity classes are schema, not access
  (for Entity Framework this includes the context that declares the `DbSet`);
- it calls a Prisma model method (`findMany` and the others) on a Prisma client: a variable
  named `prisma`, `db`, `tx` or `client`, or one created or typed as a `PrismaClient`;
- a string literal in it is an SQL statement Spokeshave recognises (`SELECT … FROM`,
  `INSERT INTO`, `UPDATE … SET`, `DELETE FROM`, with their `JOIN`s) on the entity's table. A
  statement counts when its keywords are in upper case, or in lower case with what a sentence
  would not have: a `*`, comma or parenthesis in the selected columns, a `WHERE`, `JOIN`,
  `ORDER BY`, `GROUP BY` or `LIMIT` clause, `VALUES` or a column list after `INSERT INTO`, an `=`
  after `UPDATE … SET`, or a `WHERE` after `DELETE FROM`. Quoted values in the statement are not
  read, and a name followed by `(` is a function, not a table. Tables
  are matched ignoring case and underscores; when the statement names a schema, entities of that
store are preferred, then those of `default`. A
  table that matches no entity becomes an SQL entity of its own; a table that matches several is
  ambiguous and gives no edge. Interpolated names, system schemas and `dual` are not tables.

Each supported framework has a fixture under `tests/fixtures/datastores/` with the expected
entities, accesses and data coupling. Stacks without a detector report data coupling as
`not measured`.

#### 9.2.4 Architecture properties

Graph properties use `CODE_CALL` and `INTERFACE_CALL` edges; data coupling uses `DATA_ACCESS` edges.

| Property | Level | Definition | Better | 4-star limit |
|---|---|---|---|---|
| **Code breakdown** | component | source files directly in the component while it also has subcomponents (0 for a leaf directory) | lower | ≤ 10 files |
| **Component coupling** | component | sum of the weights of external edges (edges with exactly one endpoint inside the component; edges to and from ancestors count, edges to utility components do not) | lower | ≤ 42 |
| **Component adjacency** | component | distinct components at the far end of external edges, excluding ancestors and utility components | lower | ≤ 6 |
| **Component cohesion** | component | internal edge weight ÷ (internal + external edge weight) | higher | ≥ 70% |
| **Communication centralization** | component | percentage of the component's LOC in files without any external edge | higher | ≥ 47% |
| **Data coupling** | data store, component | average number of top-level components accessing each accessed entity of the store; for a component, of each entity its modules access | lower | ≤ 1 |
| **Bounded evolution** | component | percentage of the component's commits that also change another component | lower | ≤ 16% |
| **Knowledge distribution** | component | authors with significant contributions (≥ 5% of the component's changed lines in the period) per 1,000 LOC | higher | ≥ 0.26 |
| **Component freshness** | component | changed LOC in the period, annualised, as a percentage of the component's LOC | higher | ≥ 26% |

The far end of an external edge is the component of its other module just below the lowest common
ancestor of the two ends; when that module sits directly in the common ancestor, the far end is an
ancestor and does not count for adjacency. Changed lines in the history period are the added plus
deleted lines that `git log --numstat` reports. Data coupling is `not measured` for a component
whose modules access no entity, and everywhere when no entities are detected
([§9.2.3](#923-data-stores)). Each data store is reported with its entities, the entities accessed,
its data coupling and its rating.

The 4-star limits are those of the published architecture quality guidance ([§21](#21-references));
the other rating points are derived as in [§9.1.8](#918-ratings) and interpolated as in
[§9.6.1](#961-rating-scale-and-interpolation): code breakdown, component coupling and component
adjacency as unbounded "lower is better" counts; cohesion, centralization and bounded evolution as
percentages; knowledge distribution and component freshness (which can exceed 100%) as unbounded
"higher is better" values. Data coupling cannot be below 1, so its published limit leaves no room
for higher stars; Spokeshave uses its own points: 1.0 → 5.5, 1.25 → 4.5, 1.5 → 3.5, 2.0 → 2.5,
3.0 → 1.5, 6.0 → 0.5. The history period is the 12 months before the committer date of `HEAD`
(`architecture.history_months`).
Process properties (bounded evolution, knowledge distribution, component freshness) can be switched
off with `architecture.process_metrics = false`, which is advisable when agents or squash merges
distort authorship.

#### 9.2.5 History-based properties

Bounded evolution, knowledge distribution and component freshness read the git history of the
period: merge commits are skipped, squashed commits count as one, and only production files count.
Moved files count only their changed lines, authors are identified after `.mailmap`, and a
component without commits in the period has freshness and knowledge distribution 0. A shallow
clone has no reliable history, so its process properties are `not measured`.
Author identities are reduced to opaque counts in memory and never written to any output unless
`--show-authors` is passed, and then only in that run's output. Co-evolution between components (pairs changing together in at least
20% of either one's commits) is exported as `CO_EVOLUTION` edges, and clone classes spanning
components as `DUPLICATION` edges, so agents can see coupling the call graph cannot.

#### 9.2.6 Sub-characteristics and ratings

| Sub-characteristic | Properties |
|---|---|
| Structure | code breakdown, component cohesion, communication centralization |
| Communication | component coupling, component adjacency, communication centralization, data coupling, bounded evolution |
| Data access | component coupling, component adjacency, communication centralization, data coupling |
| Evolution | code breakdown, component coupling, component adjacency, component cohesion, bounded evolution, knowledge distribution, component freshness |
| Knowledge | knowledge distribution, component freshness |

For each component:

A component's own ratings are measured on the component as a whole (its external edges, its
files). When it has subcomponents, its **internal** rating is the mean of its children's ratings
weighted by their LOC, and its rating is the mean of its own and its internal rating. This is
applied per property, bottom-up, and gives for each component:

- each **sub-characteristic rating**: the arithmetic mean of its available properties, aggregated
  over children as above;
- its **architecture rating**: the geometric mean of its sub-characteristic ratings;
- its **structure rating**: the geometric mean of its five graph properties (code breakdown,
  coupling, adjacency, cohesion, centralization), aggregated over children as above. The structure
  rating is not the Structure sub-characteristic: it is the single number used to rank directories
  for diagnosis, and it includes the coupling properties.

The system's architecture rating is the mean of its source roots' architecture ratings weighted by
LOC. `architecture_get_worst_dirs` ranks components by structure rating, excluding test, generated
and vendored directories and components below a minimum volume (default 1% of system LOC).

#### 9.2.7 Rules and drift

Teams express the intended architecture as rules in `architecture.rules`:

- **Undesirable dependencies**: `{ from = "<regex>", to = "<regex>", type = "CODE_CALL", bidirectional = false, reason = "…" }`,
  where `from` and `to` are regular expressions matched against repository-relative module paths.
- **Layers** (shorthand for a set of undesirable dependencies): an ordered list of path regular
  expressions, top layer first, where a layer may only depend on layers below it.

Cyclic dependencies between components are flagged automatically.

In a change check, Spokeshave builds the edges of changed modules at the base revision and in the
working tree and classifies every edge whose weight changed, in this order of precedence:

| Qualification | When |
|---|---|
| `UNDESIRABLE` | the edge matches a rule |
| `CYCLIC` | the edge is part of a cycle between top-level components ([§4](#4-concepts-and-definitions)) |
| `BYPASSED_GATEWAY` | at the base revision, the target component receives at least 80% of its incoming references (at least 5 of them) through at most 3 entry modules, and the edge targets a different module |
| `NEW` | no edge existed between the two components, in that direction, at the base revision |

Each edge also gets an activity: `INTRODUCED`, `REMOVED`, `INCREASED` or `DECREASED`.
A new edge that matches an existing component dependency is normal evolution and is not reported.
Architecture feedback never fails a check unless `--fail-on` explicitly names `architecture`.

### 9.3 Security

Security is findings-based.

#### 9.3.1 Sources

| Source | Languages | Notes |
|---|---|---|
Spokeshave runs only tools that read source text without loading code or plugins from the
repository and without network access. Tools that would execute repository-controlled code (for
example ESLint, which loads `eslint.config.js`; RuboCop and golangci-lint plugins; Clippy, which
compiles the crate and runs build scripts) or that need a build are **SARIF import only**: the user
runs them in their own build and Spokeshave imports the results.

| Source | Languages | How |
|---|---|---|
| Built-in rules | all supported languages | a small, high-precision rule set shipped with Spokeshave (hard-coded credentials, weak hashing, disabled TLS verification, …), with fixed rule IDs `security/spokeshave/<rule>` whichever engine runs them |
| Opengrep or Semgrep CE | 30+ | run: the built-in rules plus the user's rule files in `security.rules`, with metrics and registry access disabled |
| Gitleaks | all | run: secrets in the working tree, and in the change's commits during change checks |
| Bandit | Python | run |
| Flawfinder | C, C++ | run |
| KICS | Dockerfiles, Kubernetes, Terraform, Ansible, other IaC | run |
| gosec, ESLint with security plugins, njsscan, SpotBugs with FindSecBugs, Error Prone, Roslyn analyzers (Security Code Scan, Puma), Fortify, Checkmarx, SonarQube | Go, JavaScript, TypeScript, Java, Kotlin, C#, any | SARIF import |
| Any SARIF 2.1.0 file | any | `spokeshave import-sarif`, or `*.sarif` files placed in `.spokeshave/sarif/` |
| Manual findings | any | `spokeshave findings add`: a reviewer's finding with Impact and Exploitability labels, kept in `.spokeshave/findings.jsonl` under the rule `<model>/manual`; it starts `REFINED`, follows its first line when lines move, and is never merged with a tool's finding |

Tools are found on `PATH` or at paths given in the environment (`SPOKESHAVE__TOOLS__<NAME>`,
[§14](#14-configuration)), never in repository configuration, and a program inside the repository
runs only from a location git ignores (a local virtual environment). Scanners run with
Spokeshave's own settings: the repository's scanner configuration files (`.gitleaks.toml`,
`.gitleaksignore`, `.semgrepignore`, `.bandit`) and inline suppressions (`# nosec`, `# noqa`,
`nosemgrep`, `gitleaks:allow`) are ignored, so a security or reliability finding is accepted only
through triage, with evidence ([§10.4](#104-statuses-and-triage)). Opengrep and
Semgrep are treated as one engine (`opengrep`), so switching between them keeps findings and their
triage. Open-source vulnerabilities ([§9.5](#95-open-source-health)) also appear in the security
findings list, with tool `spokeshave-open-source`. Imported SARIF results marked as suppressed
(`suppressions`) are imported as `ACCEPTED` with the tool's justification as remark.

Version 0.4 ships the built-in rules, the Gitleaks, Bandit, Opengrep/Semgrep and Ruff adapters, and
SARIF import ([security.md](security.md)). The change check runs the built-in rules on both versions
of the changed files and looks for secrets in the changed files and the change's commits; the full
scanners run in `spokeshave analyze`, `ratings` and `findings`.

Per repository, scanners and rules can be enabled or disabled (`security.scanners`,
`security.disabled_rules`, `security.enabled_rules`), and security has its own include and exclude
globs (`security.include`, `security.exclude`), independent of the maintainability scope
([§6.3](#63-what-each-category-contributes)).

#### 9.3.2 Classification and security models

Each finding carries its CWE identifiers (from the tool or rule metadata; results without a CWE are
kept, have no category, and count as one extra category in the rating). Findings are categorised by
the configured **security model**:

| Model | Categories |
|---|---|
| `owasp-top10-2021` (default) | OWASP Top 10 2021 |
| `owasp-top10-2025` | OWASP Top 10 2025 |
| `cwe-top25` | the current CWE Top 25 Most Dangerous Software Weaknesses |
| `iso-5055-security` | ISO/IEC 5055 security weaknesses |
| `pci-dss-4` (planned) | PCI DSS 4.0.1 requirement 6 secure-coding topics |
| `owasp-asvs-5` (planned) | OWASP ASVS 5.0 chapters |
| `owasp-asvs-4` (planned) | OWASP ASVS 4.0 chapters |
| `owasp-lcnc-top10` (planned) | OWASP Low-Code/No-Code Top 10 |

The planned models follow once a published CWE mapping exists to build them from. Mappings are data
files under `src/spokeshave/data/security_models/`, built from MITRE's CWE views by
`scripts/build_security_models.py`, each citing its source; the rating output names the model and
its source. A CWE that a view does not list takes the category of its nearest listed ancestor: along
the view's own hierarchy when it has one (ISO/IEC 5055), else along primary parents in the Research
Concepts view, then other parents; at equal distance the lowest CWE number decides, so an inherited
CWE has one category. Every finding links its CWE to the CWE website and to OWASP OpenCRE.

#### 9.3.3 Severity

Severity is CVSS-based on a 0–10 scale with these bands: `information` (0, anti-patterns), `low`
(0.1–3.9), `medium` (4.0–6.9), `high` (7.0–8.9), `critical` (9.0–10.0).

- **Before triage**, a finding's score is the **CWE benchmark score**: for its CWE, the average
  CVSS base score (v4.0 where NVD has one, else v3.1) of CVEs published in the five years before the
  model's release that have that CWE and the attack vector of the repository's deployment type,
  walking up the CWE hierarchy when fewer than 20 such CVEs exist; when no ancestor has enough, the
  next more exposed attack vector's score is used (an upper bound), then the CWE's CVEs of every
  attack vector, then the average of all CVEs with that attack vector, so every CWE in the catalog
  has a score. Deployment type
  (`project.deployment`) maps to attack vector: `public-facing` (default) → Network, `connected` →
  Adjacent, `internal` → Local, `physical` → Physical. The benchmark is a data file generated by a
  reproducible script from the public NVD data feeds and shipped with each release; Spokeshave never
  downloads it at run time. Without a CWE in the catalog the tool's own severity is used; a tool's
  `information` result keeps that severity. Secrets are always `critical`.
- Reliability findings keep the severity of their rule or tool: the CVE data behind the benchmark
  describes security weaknesses.
- **After triage**, the Impact and Exploitability labels ([§10.4](#104-statuses-and-triage))
  determine the severity (except for secrets, which stay `critical`).

#### 9.3.4 Security rating

The security rating is computed per category of the configured security model from the highest
severity of open (`RAW`, `REFINED`, `WILL_FIX`) findings in that category; findings without a
category form one extra category. It is aggregated to 0.5–5.5 with the `spokeshave-2026` table:

| Rating point | Condition (all must hold) |
|---|---|
| 5.5 | no open findings above `information` |
| 4.5 | nothing above `medium`; at most 2 categories with `medium` |
| 3.5 | no `critical`; at most 2 categories with `high` |
| 2.5 | at most 1 category with `critical`; at most 4 with `high` or worse |
| 1.5 | at most 3 categories with `critical` |
| 0.5 | otherwise |

The rating is the highest point whose conditions all hold; it does not interpolate. The table is
Spokeshave's own and uncalibrated.

#### 9.3.5 Process signals

From the triage ledger and snapshots Spokeshave reports, per severity: open versus resolved findings
over time, time to resolve, and findings past their **remediation deadline** (`security.sla_days`,
default critical 14, high 30, medium 60, low 90 days from first detection, measured to the committer
date of `HEAD`). Each finding has an **activity**, from the triage ledger: `resolved` when it is
fixed, `recurring` when it is open again after it was fixed, and `new` otherwise.
`spokeshave findings --group-by` groups findings by activity, tool, severity, status, CWE, location
(file) or model.

### 9.4 Reliability

Reliability findings are defects and error-prone constructs that make software fail at run time.
They come from the reliability rules of Opengrep or Semgrep (built-in rules and the user's
`reliability.rules`), from Ruff's bugbear and pylint rules (run with Spokeshave's own rule
selection, ignoring repository configuration), and from SARIF imports (ESLint, golangci-lint,
Clippy, RuboCop, SpotBugs, Error Prone, Roslyn analyzers, and others), following the same execution
rule as security ([§9.3.1](#931-sources)). They are categorised by the configured
**reliability model**:

| Model | Categories |
|---|---|
| `reliability-top10` (default) | inter-process communication; logic and data flow; memory allocation and release; concurrency and synchronization; pointers; resource management; hard-coded configuration; error handling; arithmetic; dead, irrelevant and obsolete code |
| `iso-5055-reliability` | ISO/IEC 5055 reliability weaknesses |

Reliability uses the same statuses, Impact and Exploitability labels (Exploitability read as
*likelihood to trigger*), severity bands, triage ledger and objective (`reliability_max_severity`) as
security.

### 9.5 Open-source health

#### 9.5.1 Inventory

Spokeshave builds an inventory of third-party dependencies from manifests and lockfiles, without
running any package manager:

npm, pnpm, Yarn (including catalogs), Bower; PyPI requirement files, `pyproject.toml`, Poetry, uv,
`pylock.toml`; Maven (`pom.xml`), Gradle (including version catalogs), Ivy, SBT; NuGet (including
lockfiles), LibMan; Go modules; Cargo; RubyGems; Composer; pub; SwiftPM; Hex. Package managers
are never run, so the inventory works offline and cannot execute install scripts.

It also detects **unmanaged dependencies**: third-party files copied into the repository (JavaScript
libraries with a recognisable header, `.jar` and `.dll` files) that no manifest declares.

- Only production dependencies count: development, test and `provided`-scope dependencies are
  ignored. A manifest's production dependencies are the roots of its lockfile, even when it
  declares none; declared dependencies the lockfile lacks count with their declared ranges.
- A version range is never taken for a version: only a lockfile or a pin in the ecosystem's own
  syntax gives an exact version.
- Manifests and lockfiles are data: a lockfile's "generated" header does not exclude it, and
  inventory files are read up to 32 MiB (source files up to 1 MiB, §6.2). A file that cannot be
  read is noted; it never stops the analysis (§16.4).
- Transitive dependencies (from lockfiles) are off by default (`open_source.transitive`); when on,
  they count only for vulnerability and license risk.
- An imported CycloneDX or SPDX SBOM (`open_source.sbom`, or files in `.spokeshave/sbom/`) is merged
  with the scan, or replaces it with `open_source.source = "sbom"` (unmanaged dependencies are still
  scanned).
- Dependencies matching `open_source.blocklist` (regular expressions, for internal packages) are
  never sent to any external service and get `not measured` for network-based dimensions.

Every dependency is identified by its [package URL](https://github.com/package-url/purl-spec).

Version 0.5 ships all of §9.5 ([open-source.md](open-source.md)). The vulnerability, freshness and
activity dimensions run only with network access or an offline OSV database. Vulnerability
severities come from CVSS vectors, scored by Spokeshave's own CVSS 3.x and 4.0 calculator.
Open-source vulnerabilities in the security list have no remediation deadline yet.

#### 9.5.2 Risk dimensions

Each dependency gets a risk level (`none`, `low`, `medium`, `high`, `critical`) per dimension:

| Dimension | Risk | Levels |
|---|---|---|
| **Vulnerability** | known vulnerabilities affecting the used version (CVSS v4 preferred, v3 otherwise) | the highest severity band of any affecting advisory |
| **License** | the license's risk class | default classes, following the published guidance: `critical` AGPL; `high` CC-BY-NC, CC-BY-NC-ND, CC-BY-SA; `medium` GPL, MPL, CC-BY-ND; `low` LGPL, CDDL, EPL; `none` MIT, BSD, Apache, ISC and similar permissive licenses; unknown or missing license `high`. An SPDX expression is evaluated with its grouping and precedence (`WITH`, then `AND`, then `OR`): a choice (`OR`) takes its least restrictive term, a combination (`AND`) its most restrictive one. |
| **Freshness** | how long a newer version has been available, measured to the committer date of `HEAD` | `none` latest; `low` ≤ 1 year; `medium` > 1 year; `high` > 2 years; `critical` > 3.5 years |
| **Activity** | time since the project's latest release | `none` ≤ 1 year; `low` > 1 year; `medium` > 2 years; `high` > 4 years; `critical` > 5.5 years, or deprecated, discontinued or abandoned at the registry |
| **Stability** | the used version is not stable | `medium` a pre-release (alpha, beta, rc; in SemVer ecosystems any `-` suffix) or a `0.x` version; `high` a version the registry withdrew: yanked, retracted, retired or deprecated (reported, not rated) |
| **Management** | the dependency is not managed by a package manager | `high` unmanaged dependency; `low` declared without a lockfile in an ecosystem that supports one |

Teams replace the license classes with their own policy (`open_source.license_policy`). Risks can be
excluded by path, advisory ID, license, or dimension (`open_source.exclude`, each with a reason);
excluded risks do not count in ratings. An entry naming a license and no dimension excludes only
the license risk; a path entry covers a dependency only when every manifest declaring it matches. Each vulnerable dependency reports whether a fix exists and
the **next** and **latest** versions with their release dates.

Vulnerability data comes from OSV (online, or from an offline OSV database the user downloaded with
OSV-Scanner, at `open_source.osv_database`). Freshness, activity and license metadata come from deps.dev or the ecosystem's
registry and need the network ([§16](#16-security-and-privacy)). Missing data is `not measured`,
never `none`: vulnerabilities count as measured only when OSV answered, and release ages only in a
repository with a commit to date them.

#### 9.5.3 Ratings

The 4-star conditions are those published in public open-source health guidance
([§21](#21-references)). The other points are Spokeshave's own: derived with the factors of
[§9.1.8](#918-ratings) where a condition is a percentage, and explicit otherwise.

**Freshness and activity** are rated like risk profiles: percentages of dependencies beyond each age,
each rated separately, minimum taken.

| Dimension | Stars | > 1 year | > 2 years | > 3.5 years (freshness) or > 4 years (activity) | > 5 years (freshness) or > 5.5 years (activity) |
|---|---|---|---|---|---|
| Freshness | 5 / **4** / 3 / 2 | 17.1 / **34.2** / 51.3 / 77.0 | 9.6 / **19.1** / 28.7 / 43.0 | 5.6 / **11.1** / 16.7 / 25.0 | 0 / **0** / 2.0 / 5.0 |
| Activity | 5 / **4** / 3 / 2 | 10.7 / **21.4** / 32.1 / 48.2 | 6.5 / **13.0** / 19.5 / 29.3 | 4.8 / **9.6** / 14.4 / 21.6 | 0 / **0** / 2.0 / 5.0 |

**Management** is rated on the percentage of unmanaged dependencies with the scale
3 / **6** / 9 / 13.5.

**Vulnerability and license** are rated as steps: the highest point whose condition holds.

| Rating point | Vulnerability | License |
|---|---|---|
| 5.5 | no known vulnerability | every dependency `none` |
| 4.5 | nothing above `low` | at most 1 dependency `low`, none above |
| 3.5 | **nothing above `medium`** | **at most 3 dependencies `low`, none above** |
| 2.5 | nothing above `high` | nothing above `medium`, at most 3 dependencies `medium` |
| 1.5 | at most 1 dependency `critical` | nothing `critical` |
| 0.5 | otherwise | otherwise |

Stability is not rated. The open-source health rating is the minimum of the vulnerability rating and
the geometric mean of the other rated dimensions.

#### 9.5.4 SBOM

`spokeshave sbom` writes a CycloneDX 1.6 JSON SBOM (or SPDX 2.3 JSON with `--format spdx-json`) of
the inventory, with each component's purl, a unique `bom-ref`, evidence (the manifest that declares
it), whether it is transitive, its risk per dimension as `spokeshave:risk:<dimension>` properties,
its release date, the next and latest versions, and its vulnerabilities with ratings. The root
carries the ratings as `spokeshave:ratings:<dimension>` properties; the dependency graph follows the
lockfiles. Dates are the commit date in UTC.

#### 9.5.5 AI technology inventory

From the same inventory, Spokeshave lists the AI technologies a system uses, by matching dependency
names against a curated, versioned list in `src/spokeshave/data/ai-technologies.toml`: generative
AI SDKs (for example LLM provider clients), classic machine-learning libraries, agent frameworks, AI
protocols (MCP and agent-to-agent SDKs) and AI infrastructure clients (vector stores, model
serving). It is reported per category with the declaring manifests, and never affects a rating.

### 9.6 Ratings, objectives and trends

#### 9.6.1 Rating scale and interpolation

Ratings run from 0.5 to 5.5.

- **"Lower is better" values.** For a table with maxima T₅ ≤ T₄ ≤ T₃ ≤ T₂, the rating interpolates
  linearly between the points (0 → 5.5), (T₅ → 4.5), (T₄ → 3.5), (T₃ → 2.5), (T₂ → 1.5) and
  (Tmax → 0.5), where Tmax is 100% for percentages and 2 × T₂ for unbounded counts; values beyond
  Tmax rate 0.5. Where table values coincide or reach Tmax, the first segment that contains the value
  determines the rating (so a value at a shared point gets the higher rating).
- **"Higher is better" percentages** are rated on their complement (for example the exposed share
  for component independence, 100% minus cohesion for component cohesion).
- **"Higher is better" unbounded values** (knowledge distribution, component freshness) use minima
  T₅ = 2 × T₄, T₃ = T₄ ÷ 1.5, T₂ = T₄ ÷ 2.25 and interpolate between the points (0 → 0.5),
  (T₂ → 1.5), (T₃ → 2.5), (T₄ → 3.5), (T₅ → 4.5) and (2 × T₅ → 5.5); values above 2 × T₅ rate 5.5.
- **Risk profiles** are rated on each cumulative category separately; the property gets the minimum.

Ratings are stored with full precision, shown truncated to one decimal, and their **star level** is
the rating rounded half up and clamped to 1–5 (2.5 to 3.49 is 3 stars).

#### 9.6.2 Objectives

Objectives are targets in `[objectives]` ([§14](#14-configuration)):

| Objective | Default | Scale |
|---|---|---|
| `maintainability` | 3.5 | rating |
| `new_and_changed_code` | the `maintainability` objective | rating |
| per maintainability property, for example `unit_complexity` | none | rating |
| `test_code_ratio` | none | percentage (evaluated in analyses and reports, not in change verdicts) |
| `architecture` | 3.5 | rating |
| per architecture property | none | rating |
| `security_max_severity` | `high` (no critical findings) | severity |
| `reliability_max_severity` | `high` | severity |
| `open_source_max_severity` | `high` (no critical vulnerabilities) | severity |
| `open_source_max_license_risk` | none | risk level |
| `open_source_max_freshness_risk` | none | risk level |

An objective's status at a revision is `met`, `not met` or `unknown`, and between two revisions its
delta is `improved`, `unchanged` or `worsened`.

#### 9.6.3 Trends and multi-repository overviews

`spokeshave snapshot` writes the ratings, risk profiles, objective statuses, finding counts per
status and severity, and the dependency inventory of the current revision to
`.spokeshave/snapshots/<commit>.json`. Teams decide whether to commit snapshots or keep them as CI
artifacts. `spokeshave report` renders a static HTML or Markdown report with trends from the
snapshots it is given; given the latest snapshots of several repositories it renders a
**multi-repository overview**: ratings per repository, objective progress, systems with critical or
high findings, improving and declining systems, hotspots (repositories with high change activity,
coloured by quality change), and a **library inventory** listing every dependency with the
repositories and versions that use it (for incident response such as "who uses this vulnerable
version").

#### 9.6.4 Prioritised findings

`spokeshave findings --rank prioritized` orders all findings across models for a person or agent
deciding what to do next: security findings and vulnerable dependencies first, then reliability,
then duplication overlapping other findings, then other maintainability findings by severity and
size. Findings in models whose objectives are already met move down one tier, findings in files
changed on the current branch or in the working tree move to the top of their tier, and findings in
files without changes in the history period move down one tier. Vendored, generated and non-code
files are excluded; test files form their own tier.

## 10. Findings

### 10.1 Schema

Every model reports findings in one schema. The JSON form (schema version `1`) is:

```json
{
  "schema_version": 1,
  "fingerprint": "sha256:4f1c…",
  "rule": "maintainability/unit-complexity",
  "model": "maintainability",
  "property": "unit_complexity",
  "severity": "medium",
  "risk": "high",
  "status": "RAW",
  "location": {
    "path": "src/orders/service.py",
    "start_line": 42,
    "end_line": 97,
    "unit": "OrderService.place_order",
    "component": "src/orders"
  },
  "measure": { "metric": "mccabe", "value": 14, "base_value": 6, "threshold": 5 },
  "weight": 0.0042,
  "message": "place_order has McCabe complexity 14 (was 6); the guideline is at most 5.",
  "guidance": "Extract the validation and pricing branches into separate methods; replace the status switch with a lookup.",
  "change": "worsened",
  "source": { "tool": "spokeshave", "version": "0.3.0" },
  "classification": { "cwe": [], "categories": [] },
  "remark": null
}
```

| Field | Notes |
|---|---|
| `rule` | `<model>/<rule-name>`, stable public identifier ([§18](#18-compatibility-and-versioning)). External tool rules are namespaced: `security/opengrep/<rule-id>`. |
| `severity` | `information`, `low`, `medium`, `high`, `critical`, as defined per rule in [§10.2](#102-rules). |
| `risk` | For unit and module findings: the risk category of the measured value. |
| `weight` | For maintainability findings: the share of the system carrying the candidate's risk, as defined per rule in [§10.2](#102-rules). |
| `change` | In change checks: `introduced`, `worsened`, `unchanged` (existing, in changed code), `improved` or `fixed`. |
| `measure.base_value` | The value at the base revision, when the unit or module existed there. |
| `classification` | CWE identifiers, the categories of the configured security or reliability model, and `references`: links for each CWE to the CWE website and to OWASP OpenCRE. |
| `remark` | The latest triage remark, if any. |

Paths are repository-relative with `/` separators on every platform. Findings never contain
absolute paths, timestamps, user names or environment details.

### 10.2 Rules

| Rule | Raised for | Severity | Weight |
|---|---|---|---|
| `maintainability/unit-size` | a unit above low risk for unit size | moderate `low`, high `medium`, very high `high` | unit LOC ÷ system LOC |
| `maintainability/unit-complexity` | a unit above low risk for McCabe complexity | as unit size | unit LOC ÷ system LOC |
| `maintainability/unit-interfacing` | a unit above low risk for parameters | as unit size | unit LOC ÷ system LOC |
| `maintainability/duplication` | a clone class ([§9.1.3](#913-duplication)) | `low` under 20 redundant lines, `medium` 20–99, `high` 100 or more | redundant lines ÷ system LOC |
| `maintainability/module-coupling` | a module above low risk for fan-in | as unit size | module LOC ÷ system LOC |
| `maintainability/component-independence` | an exposed module | `low` | module LOC ÷ system LOC |
| `maintainability/component-entanglement` | a violating communication line ([§9.1.6](#916-component-entanglement)) | cyclic `medium`; indirect cyclic and transitive `low` | violation weight ÷ total line weight |
| `architecture/undesirable-dependency` | a dependency that matches a rule ([§9.2.7](#927-rules-and-drift)) | `medium` | — |
| `architecture/cyclic-dependency` | a dependency in a cycle between top-level components | `medium` | — |
| `architecture/bypassed-gateway` | a change's dependency that skips a component's entry modules | `low` | — |
| `architecture/new-dependency` | a change's dependency between components that had none | `information` | — |
| `security/<engine>/<rule>` | an external security finding | [§9.3.3](#933-severity) | — |
| `security/spokeshave/<rule>` | a built-in security rule | [§9.3.3](#933-severity) | — |
| `security/secret` | a secret in source or in the change's commits | `critical` | — |
| `reliability/<engine>/<rule>` | an external or built-in reliability finding | the rule's or tool's severity | — |
| `open-source/<dimension>` | a dependency at `medium` risk or worse in `vulnerability`, `license`, `freshness`, `activity`, `stability` or `management` | the risk level | — |

### 10.3 Fingerprints

A fingerprint identifies a finding across unrelated edits, so triage decisions stay attached. It is
the SHA-256 of a canonical string:

- unit findings: rule, path, the unit's qualified name, its parameter count, and its ordinal among
  units of the same file with the same name and parameter count (by start line). The qualified name
  is the reference extractor's name, qualified with the enclosing classes where it leaves them out
  (Python, from indentation) and with the receiver type for Go methods;
- module findings: rule, path;
- duplication: rule and the sorted hashes of the clone class's duplicated windows;
- component entanglement and architecture: rule, source component, target component;
- security and reliability: rule ID (whose engine part is `opengrep` for both Opengrep and Semgrep),
  path, the normalised text of the flagged line together with the line before and the line after
  it, and the ordinal of that context among identical contexts in the file;
- open-source health: rule, the package URL without version, and for vulnerabilities the advisory ID.

Fingerprints drive automatic `FIXED` status, re-opening (a `FIXED` finding that reappears becomes
`RAW` again, keeping its history) and deduplication: findings from different tools that share a CWE
and a start line merge into one finding that lists every tool, whose fingerprint is the smallest of
its members'. On rename ([§7.2](#72-changed-files-and-lines)) Spokeshave carries triage status from
the old fingerprint to the new one.

### 10.4 Statuses and triage

| Status | Meaning | Models |
|---|---|---|
| `RAW` | Detected, not yet looked at. Default. | all except open-source health |
| `REFINED` | Confirmed by a person or agent, decision pending; also used for "needs a person". | security, reliability |
| `WILL_FIX` | Real; will be fixed. | all except open-source health |
| `ACCEPTED` | Real; the residual risk is accepted (maintainability: deliberately left as is), with evidence. | all except open-source health |
| `FALSE_POSITIVE` | Not a real problem, with evidence. | security, reliability |
| `FIXED` | No longer detected at the current revision. Set by Spokeshave only: `spokeshave analyze`, `spokeshave triage` and `update_finding` record it for triaged findings of the analysed models that are gone. Read-only commands and tools never write the ledger. | all except open-source health |

Open-source health findings have no status: decisions about dependencies live in handovers and
`open_source.exclude` entries with reasons.

Rules for triage decisions, enforced by `spokeshave triage` and the `update_finding` MCP tool:

1. `ACCEPTED` and `FALSE_POSITIVE` MUST carry evidence: a file and line plus one sentence.
2. Security and reliability findings that are not `FALSE_POSITIVE` MUST carry an **Impact** and an
   **Exploitability** label, each `INFORMATION`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`, passed
   together. For security they are assessed with CVSS 4.0 base metrics; for reliability,
   Exploitability is the likelihood that the defect triggers. The scoring guide ships with the
   `triage-findings` skill. Severity is derived, never set directly: the lower of the two labels,
   raised one level when both are at least `HIGH`, capped at `CRITICAL`. A secret stays
   `critical`: the labels record the assessment but do not lower it.
3. A decision can carry a **remark** (free text, replaces the previous remark).

Decisions are appended to `.spokeshave/triage.jsonl` ([ADR 0009](adr/0009-committed-triage-ledger.md)):
fingerprint, rule, status, labels, remark, evidence, actor (the git author identity, plus
`agent:<runtime>` when an agent recorded it), and timestamp. Readers order events by fingerprint,
then timestamp; the newest event per fingerprint is the current state, and all events form the
**audit trail** (`spokeshave findings --history <fingerprint>`). `spokeshave init` marks the file
`merge=union` in `.gitattributes`, so appends on different branches merge without conflicts.

Rules can be disabled for a repository (`security.disabled_rules`, `reliability.disabled_rules`).
Findings of a disabled rule are no longer reported; their ledger history is kept.

Maintainability and architecture findings can also be accepted inline, with a comment on the unit's
first line or the line above it: `spokeshave: accept <rule> -- <reason>`. A suppression without a
reason is ignored and reported as `note: suppression without reason`.

## 11. Change check

The change check (`spokeshave check`) is the guardrail. It answers: *what did this change make
worse, and does the change meet the objectives?*

### 11.1 Procedure

1. Resolve the base revision and the change ([§7](#7-change-detection)).
2. For every changed `production` file, extract units, LOC and dependencies from both the working
   version and the base version.
3. Match units between versions ([§11.2](#112-matching-units)).
4. Rate **new and changed code** per maintainability property: all units and modules of added and
   modified files in the working version (whole files, not only changed lines). Rate **changed code
   before** from the base versions of the modified files.
5. Evaluate each requested model ([§11.3](#113-findings-in-a-change)).
6. Produce a verdict per model and overall ([§11.4](#114-verdict)).

### 11.2 Matching units

A working-tree unit matches a base unit when, in order of preference:

1. the file matches (same path, or renamed) and the qualified name and parameter count match;
2. the file matches and the qualified name matches;
3. the file matches and the similarity of the bodies is at least 0.7, where similarity is the
   `difflib.SequenceMatcher` ratio (without the automatic junk heuristic) of the whitespace-separated
   tokens of the units' source lines.

Within each rule, candidates are taken in order of start line; ties between candidate base units go
to the closest start line, measured after moving the base unit's start line through the diff between
the two versions (so code inserted above does not change the pairing), then the smaller name. Each base unit matches at most once. Unmatched
working-tree units are new. A unit is changed when any of its lines are added or modified, or lines
were deleted inside it.

### 11.3 Findings in a change

| Model | Reported as `introduced` or `worsened` when |
|---|---|
| Maintainability, unit properties | a new unit is above low risk; or a changed unit's risk category is higher than at the base revision; or a changed unit's metric grew by more than 25% while staying above low risk |
| Maintainability, duplication | a clone class with an instance overlapping changed lines that is new (introduced), or whose redundant lines grew compared with the base clone classes sharing its windows (worsened) |
| Maintainability, module coupling | a module whose fan-in crossed into a higher risk category because of the change |
| Architecture | a dependency qualified `UNDESIRABLE`, `CYCLIC`, `BYPASSED_GATEWAY` or `NEW` ([§9.2.7](#927-rules-and-drift)) |
| Security, reliability | a finding on an added or modified line that did not exist at the base revision |
| Secrets | any secret in added lines or in the change's commits |
| Open-source health | a dependency added or upgraded in a manifest or lockfile with a vulnerability, license or freshness risk above its objective; risks in other dimensions, or below the objective, are not reported |

Findings that the change resolved or reduced are reported as `fixed` or `improved`. Changed units
that stay in the same risk category above low risk are `unchanged`; they are listed in the report as
non-urgent and are not sent to agents unless `agent.report_touched = true`.

### 11.4 Verdict

Each model gets a verdict, following the objectives ([§9.6.2](#962-objectives)):

| Model | Verdict |
|---|---|
| Maintainability | `achieved` if the new-and-changed-code rating meets the objective. Otherwise, if the change modified existing files, compare the changed code before and after: `improved`, `unchanged` or `worsened`; if it only added files, compare the new code with the system rating at the base revision. Ratings of a change and the system rating it is compared with use the code-level properties only (unit properties, duplication and module coupling, with fan-in measured on the whole system); component properties need the whole system and are not rated for part of it. Ratings are compared truncated to two decimals. `unknown` when no production files changed. **Fails only when `worsened`.** Per-property objectives are evaluated the same way. |
| Security, reliability | **Fails** when an introduced finding is more severe than the max-severity objective. |
| Open-source health | **Fails** when an added or upgraded dependency violates an objective **and** one newer version fixes every violation; violations without a fix are reported as `needs investigation` and do not fail. `unknown` when a dimension that has an objective could not be measured. |
| Architecture | Never fails, unless `--fail-on` names `architecture`. |

The overall verdict is `passed` when no model fails, else `failed`. A secret always makes the
verdict `failed`. Hooks never block on a verdict ([ADR 0003](adr/0003-advisory-by-default.md)).

In CI, `--fail-on` makes the command exit with status 1. Its value is a comma-separated list of:

- `objectives`: the overall verdict is `failed`;
- a severity (`low`, `medium`, `high`, `critical`): an `introduced` or `worsened` finding has at
  least that severity (existing findings never count);
- `architecture`: an `introduced` or `worsened` architecture finding exists.

The command fails when any listed condition holds.

## 12. Agent integration

### 12.1 Hook contract

Every agent runtime calls one command:

```text
spokeshave hook <event> --runtime <claude-code|codex|generic>
```

- Input: the runtime's hook payload as JSON on stdin.
- Output: the runtime's expected JSON on stdout, or nothing.
- Events: `session-start`, `prompt` (user prompt submitted), `post-edit` (after a file-editing tool),
  `stop` (the agent is about to end its turn).
- **Fail open.** On any internal error, timeout or missing dependency, the hook exits 0 and, where
  the runtime supports it, shows one line to the user (`spokeshave: check skipped: <reason>`). It
  MUST NOT exit with a status that the runtime interprets as blocking.
- **Budget.** The hook stops work at `agent.budget_seconds` (default 20) and reports what it
  finished, marking skipped models as `not run: time budget`.
- **Quiet when irrelevant.** Outside a git repository, with `SPOKESHAVE_DISABLE=1`, or when the
  repository sets `agent.enabled = false`, every event returns immediately with no output.

### 12.2 Events and behaviour

| Event | Default behaviour |
|---|---|
| `session-start` | Records the session's starting `HEAD`. Adds no context unless `agent.session_context = true`. |
| `prompt` | Adds the enabled nudges ([§12.4](#124-nudges)) and any report queued by an earlier `notify`-mode stop, as additional context for the agent. |
| `post-edit` | Off by default. When `agent.post_edit = true`, measures the edited file's units only (no scanners) and returns new unit findings as context. Budget 2 seconds. |
| `stop` | Runs the change check if the session touched the repository ([§7.3](#73-session-scope)), then acts according to `agent.mode` ([ADR 0003](adr/0003-advisory-by-default.md)). |

Stop behaviour per mode:

- `continue-once` (default): if there are introduced or worsened findings, return the report so
  the agent continues and can act on them, unless the agent already continued once since the user's
  last prompt, this change fingerprint was already reported in the session, or the runtime reports
  that a stop hook is active. The "continued since the last prompt" flag lives in the session state
  and is reset by the `prompt` event, so the bound holds for runtimes that do not report active stop
  hooks too.
- `notify`: let the turn end; show a one-line summary to the user; queue the full report for the
  next `prompt` event of the same session.
- `off`: do nothing.

The **change fingerprint** is the SHA-256 of the sorted list of `(path, base blob id, working
content hash)` of the changed files.

### 12.3 Session state

Per-session state lives outside the repository, in the user state directory
(`$XDG_STATE_HOME/spokeshave/` or the platform equivalent), keyed by a hash of the runtime's session
ID: the starting `HEAD`, reported change fingerprints, and queued notes. Entries older than 7 days
are deleted on the next run. Nothing in it is needed for correctness; deleting it is always safe.

### 12.4 Nudges

Nudges are short, fixed texts added on every `prompt` event. Each can be switched off.

| Nudge | Default | Text |
|---|---|---|
| `guardrails` | on | Keep units short and focused, branching shallow, parameter lists small, and code in one place. Spokeshave checks your change when you finish; you can check earlier with `guardrails_quality_check` or `spokeshave check`. Resolve what your change introduced or worsened in production code. If you decide to keep something, say what and why. Fix security findings when the fix stays within your change; otherwise tell the user. |
| `architecture_explorer` | on | Prefer the `spokeshave:architecture-explorer` agent over a generic explorer for questions about code structure. |
| `architecture_drift` | off | Before pushing or opening a pull request, run the `architecture-drift` skill; fix drift or explain why the new dependency is intended. |
| `profile` | on when `.spokeshave/profile.md` has behaviour guidance | Adds the profile's behaviour guidance verbatim, capped at 1,000 characters. |

`spokeshave init --agents-md` adds the same standing instructions to `AGENTS.md` (or `CLAUDE.md`) for
agents without hook support.

### 12.5 Agent-facing report

Reports given to an agent follow these rules, because they land in the agent's context on every
turn:

1. **Short.** At most `agent.max_findings` findings (default 10), secrets first, then most severe
   first, then the count of the rest with the command to see them. Target under 2,000 tokens.
2. **Actionable.** Each finding: `path:line`, unit, measured value and base value, threshold, one
   sentence of fix guidance.
3. **No raw repository text** beyond identifiers (unit and file names). Messages are templates
   filled with measured values, so repository content cannot inject instructions; the exceptions are
   listed in [§16](#16-security-and-privacy).
4. **Explicit about gaming.** Every report ends with: *Fix the cause. Do not split code
   arbitrarily, suppress rules, or change tests to make findings disappear. If you leave a
   finding, say why.*
5. **Deterministic** ordering: secrets, then severity, then path, then line.

### 12.6 MCP server

`spokeshave mcp` starts a Model Context Protocol server over stdio. It speaks both the legacy
handshake versions (up to `2025-11-25`) and the stateless versions from `2026-07-28`
([ADR 0011](adr/0011-mcp-server-without-sdk.md)). Tool names, parameters and result
fields are public API ([§18](#18-compatibility-and-versioning)); names follow the established
agent-facing vocabulary for code-quality platforms ([ADR 0007](adr/0007-one-hook-contract-thin-integrations.md)).
Tools read the repository the server was started in. Unlike platform tools that describe the last
published analysis, Spokeshave's tools describe the **working tree**, analysed on demand and cached;
every result says which revision and whether uncommitted changes were included.

| Tool | Parameters | Returns |
|---|---|---|
| `guardrails_quality_check` | `filename`, `code_snippet` (the full file content as it would be written) | maintainability guideline violations per unit with severity and line range, compared with the file at the base revision, and a separate list of security findings from the built-in rules. Both empty means pass. No rating. |
| `check_changes` | `models`, `base` | the change check ([§11](#11-change-check)) |
| `maintainability_get_ratings` | `component` (bool), `technology` (bool) | ratings per property, sub-characteristic and overall, optionally per top-level component and per language, with the model name and calibration status |
| `maintainability_get_findings` | `system_property`, `count` (default 20), `technology`, `status` (default `RAW`, `WILL_FIX`, `ACCEPTED`) | refactoring candidates ranked by weight, each with its fingerprint as `id` |
| `security_get_findings` | `severity_min` (default `low`), `model`, `path_prefix`, `limit` (≤ 100, default 25), `status` (default `RAW`, `REFINED`, `WILL_FIX`) | findings ranked by severity, then exploitability, with CWE, categories and location |
| `reliability_get_findings` | as `security_get_findings` | reliability findings |
| `opensource_get_risks` | `risk_dimension`, `risk_min` (default `medium`), `limit` | dependencies with their risk per dimension |
| `opensource_get_vulnerabilities` | `severity_min` (default `medium`), `limit` | vulnerabilities ranked by CVSS, with affected, next and latest versions |
| `get_finding` | `finding_id` | one finding with its full triage history |
| `update_finding` | `finding_id`, `status`, `remark`, `evidence` (required for `ACCEPTED` and `FALSE_POSITIVE`), `impact` and `exploitability` (together) | records a triage decision ([§10.4](#104-statuses-and-triage)) |
| `architecture_get_internal` | `path` (default: top-level components) | the children of `path`, with their kind and LOC, and the dependencies among them with counts |
| `architecture_get_external_deps` | `path` (required), `direction` (`incoming`, `outgoing`, `all`) | one-hop dependencies across the boundary of a file, directory, defined component or group, with counts and example files; at most 50, with `truncated` |
| `architecture_get_worst_dirs` | `path`, `min_volume`, `count` (≤ 20) | components at or below `path` ranked by structure rating with their kind and property ratings |
| `architecture_get_findings` | `path`, `limit` (default 25) | undesirable and cyclic file-to-file dependencies with the components they connect and the call-site lines; `total` and `truncated` |

### 12.7 Plugin: skills and agents

The repository ships one plugin directory that installs as a Claude Code plugin and as a Codex
plugin, and as plain skills for other agents (`npx skills add`). It contains the hooks
([§12.2](#122-events-and-behaviour)), the MCP server definition, and the skills and agents below.
The plugin runs an installed engine and never downloads one by itself: installing the engine is an
explicit step, and its hooks fall back only to an engine already in uv's cache unless the user opts
in to downloads ([§16](#16-security-and-privacy)). Its triage ledger is never read or written
through a symbolic link.
Skills ask only at real decision points and otherwise take the conservative default, which they
record in their report.

| Skill | What it does |
|---|---|
| `setup` | Detects languages, source roots, base branch, branch naming, test and generated patterns; writes `spokeshave.toml` and, if the user states behaviour preferences, `.spokeshave/profile.md`. Never overwrites populated fields silently. Never changes code. |
| `change-feedback` | Runs the change check for the requested models (default: maintainability, security, open-source health; architecture on request) and explains the verdict per model. |
| `architecture-drift` | `change-feedback architecture`: every new cross-component reference in the diff checked against the graph at the base revision; reports each as clean or drift, naming the existing file it should route through. |
| `explore-architecture` | Hands a structural question to the `architecture-explorer` agent. |
| `diagnose` | Metric-based models only (findings-based models are handed to `triage-findings`). **Maintainability**: reads all property ratings and the top 100 candidates per property, cross-references candidates that hurt several properties, tells a concentrated cluster from a diffuse spread, and applies the reject rules: rating within 0.1 of 4.0 without a cluster; generated, vendored or test code; `ACCEPTED` findings; fixes that visibly worsen another property; fixes that change an external interface (public API, serialized names, wire contracts). **Architecture**: picks the directory that owns the problem (structure rating below 3.5; 3.5–4.0 only as a fallback; never 4.0 or above), proposes a move, split, facade or rerouting with the edge arithmetic, or a utility role. Outputs one primary finding, runner-ups and rejected candidates as problem/solution pairs in the code's own terms, never projected rating gains, and writes a handover. Never changes code. |
| `triage-findings` | Findings-based models. **Security and reliability**: fans out over findings in parallel, decides each as false positive, accepted risk, needs a person (`REFINED`) or will fix; false positives and accepted risks need file-and-line evidence and the user's confirmation; re-scores Impact and Exploitability (CVSS 4.0 for security, assuming public-facing and business-critical when context is unknown; likelihood × impact for reliability); reads `SECURITY-CONTEXT.md` when present; records each decision with `update_finding` and a remark prefixed `spokeshave triage:`. **Open-source health**: groups findings per dependency, classifies vulnerability, freshness and trivial management fixes as will-fix, activity and stability as needs-a-person, uses the `dependency-researcher` agent for upgrade options, and records decisions in the handover. Never changes code. |
| `autofix` | Carries out a handover or findings from the conversation, one item at a time, on a branch: needs a clean tree, never fetches, pulls, pushes or opens pull requests or issues. Maintainability: runs the covering tests before and after (adding a test when nothing covers the code), re-checks with `guardrails_quality_check`, never changes external interfaces, updates every call site. Architecture: recounts the edges against the plan and runs `architecture-drift`. Dependencies: bumps to the smallest sufficient version and re-runs `change-feedback open-source`. Security and reliability: fixes, tests, and leaves `FIXED` to Spokeshave's next analysis. Commits each item separately with the trailer `Generated-by: spokeshave autofix`, reverts items it cannot verify, and reports per item what changed, what was skipped and why, and what needs a person. |

| Agent | What it does |
|---|---|
| `architecture-explorer` | Answers questions about structure by combining the architecture tools (graph first for module-level questions) with reading and searching files (for symbol- and content-level questions). Read-only. A missing edge means unmeasured, not independent. |
| `dependency-researcher` | Researches fixed versions, upgrade size and alternatives for one dependency from public registries and advisory databases, with source URLs; says explicitly when no fix exists and never invents versions. Receives only the package name, ecosystem and risk descriptions; has no access to project files or MCP tools. Never used for packages matching `open_source.blocklist`. |

The skills' exact wording lives in `plugins/spokeshave/skills/` and is tested with recorded
transcripts where practical.

### 12.8 Handovers

A handover carries a plan from `diagnose` or `triage-findings` to `autofix`, across sessions in one
checkout. It is written to `.spokeshave/handovers/<model>-<YYYYMMDD-HHMMSS>.md`, which is git-ignored
(personal; share or commit the file to hand a plan to someone else), and contains: the target as concrete file paths, the chosen fix and why,
rejected alternatives and user decisions, per-item status (`remaining`, `done`, `skipped: <reason>`),
and pointers to the evidence (finding IDs, metric values, files and lines). For architecture it adds
the goal, the baseline edge numbers per file, numbered plan steps with their expected effect, the
"done when" numbers, what must not get worse, and what the fix does not cover. Handovers are never
overwritten or deleted; a finished one is renamed to `<name>.done.md`. At the end of a plan the skill
offers to fix now, save for later, or stop. `autofix` takes, in order: a handover or findings in the
conversation, a handover path argument, the only open handover for the model, or asks.

### 12.9 Profile and security context

`.spokeshave/profile.md` is optional and committed. It holds what agents need beyond
`spokeshave.toml`: branch naming for `autofix`, the triage status scope, and free-text behaviour
guidance (for example "never touch `generated/`"). Skills write missing answers back to it.

`SECURITY-CONTEXT.md` at the repository root, when present, lists externally reachable entry points,
internal-only paths with the mechanism that enforces it, inputs already validated upstream, and
accepted risks. `triage-findings` uses it as evidence.

### 12.10 Git hooks and pre-commit

For people and for agents without hook support, `spokeshave hook pre-commit --runtime git` and
`spokeshave hook pre-push --runtime git` run the change check (on the index, and on the pushed
commits) and print the text report. They always exit 0: git hooks advise and never block
([ADR 0003](adr/0003-advisory-by-default.md)). The repository ships a `.pre-commit-hooks.yaml` entry
(`id: spokeshave`) for the [pre-commit](https://pre-commit.com/) framework with the same behaviour.

### 12.11 CI

A GitHub Action (`WouterStemgee/spokeshave@v1`; until 1.0, a release tag) installs a pinned
Spokeshave, runs `spokeshave check --out` on pull requests, uploads `report.sarif` to code
scanning, and posts or updates one pull request comment with `feedback.md`. Its inputs are
`models`, `fail-on`, `comment` (on by default) and `code-scanning-models` (by default security,
reliability and open-source: maintainability and architecture feedback stays in the comment, where
it does not open an alert for every guideline). The engine is installed from the action's own
source, so the version is pinned with the action. Other CI systems run the same command;
[ci.md](ci.md) has recipes.

## 13. Command-line interface

| Command | Purpose |
|---|---|
| `spokeshave init` | Detect languages, source roots, base branch and scope patterns; write `spokeshave.toml`; add local paths to `.gitignore`; mark the triage ledger `merge=union` in `.gitattributes`; `--agents-md` adds standing instructions for agents to `AGENTS.md` (or `CLAUDE.md`). |
| `spokeshave check` | Change check ([§11](#11-change-check)). Options: `--base`, `--staged`, `--models`, `--format`, `--out <dir>`, `--sarif-models` (the models in `report.sarif`; `none` for none), `--detail-level default|full`, `--fail-on`, `--max-findings`. |
| `spokeshave analyze` | Full analysis of the system; writes `.spokeshave/reports/latest.json`. |
| `spokeshave ratings` | Ratings of the last analysis (runs one if missing or stale); `--component <path>` or `--technology <language>` for the maintainability ratings of one top-level component or one language. |
| `spokeshave findings` | List findings: `--model`, `--property`, `--status`, `--severity`, `--group-by`, `--rank weight|prioritized`, `--history <id>`, `--format`. `findings add` records a manual security or reliability finding. |
| `spokeshave delta <from> <to>` | Delta quality between two revisions ([§9.1.11](#9111-delta-quality)). |
| `spokeshave architecture` | `graph` (JSON, CSV, DOT; `--level module|component`), `internal [path]`, `deps <path>`, `worst`, `findings`; `worst --show-authors` lists the authors of each component's changes in the history period (identity, changed lines, share). |
| `spokeshave open-source` | Open-source health of the inventory, and the AI technology inventory. |
| `spokeshave sbom` | Write an SBOM: `--format cyclonedx-json|spdx-json`. |
| `spokeshave triage <id>` | Record a triage decision: `--status`, `--impact`, `--exploitability`, `--remark`, `--evidence`. |
| `spokeshave import-sarif <file>` | Import SARIF as `--model security|reliability` findings. |
| `spokeshave snapshot` | Write a snapshot for trends. |
| `spokeshave report` | Render an HTML or Markdown report from the last analysis and given snapshots, or a multi-repository overview. |
| `spokeshave explain <rule>` | A rule's definition, thresholds and fix guidance. |
| `spokeshave hook <event>` | Hook contract ([§12.1](#121-hook-contract)) and git hooks ([§12.10](#1210-git-hooks-and-pre-commit)). |
| `spokeshave mcp` | MCP server ([§12.6](#126-mcp-server)); `--tools` restricts the exposed tools. |
| `spokeshave doctor` | Configuration, detected languages, available scanners, and what each missing one would add. |

Global options: `-C <path>` (the repository), `--network` (allow network access for this run,
[§16](#16-security-and-privacy)), `--verbose`.

Exit codes: `0` success (including findings, unless `--fail-on` matched), `1` `--fail-on` matched,
`2` usage or configuration error, `3` internal error. Hooks always exit `0`.

## 14. Configuration

Configuration lives in `spokeshave.toml` at the repository root, or in `[tool.spokeshave]` in
`pyproject.toml`. Unknown keys are an error (exit 2) naming the key. Every key has a default; an
empty or missing file is valid. A JSON Schema for the file is published with each release.

```toml
extends = ""                     # optional local path to a shared base configuration

[project]
base = ""                        # base branch for change checks; empty: detect (§7.1)
source_roots = ["."]
deployment = "public-facing"     # public-facing | connected | internal | physical (§9.3.3)
metadata = {}                    # free-form labels (criticality, lifecycle, team) for overviews

[scope]
default_excludes = true          # build output, VCS, IDE and virtual-environment directories
exclude = []
languages = []                   # empty: every language with a unit extractor
test = []                        # added to the per-language defaults
generated = []
vendored = []
check_tests = false              # maintainability rules on test code in change checks

[model]
name = "spokeshave-2026"
thresholds = {}                  # overrides, same shape as the model data file (§9.1.8)

[objectives]
maintainability = 3.5
architecture = 3.5
security_max_severity = "high"
reliability_max_severity = "high"
open_source_max_severity = "high"
# optional: new_and_changed_code, duplication, unit_size, unit_complexity, unit_interfacing,
# module_coupling, component_independence, component_entanglement, test_code_ratio,
# open_source_max_license_risk, open_source_max_freshness_risk

[maintainability]
component_depth = 1              # top-level components (§4)

[architecture]
utility = ['(^|/)(common|core|shared|utils?|libs?|helpers?|framework)(/|$)']
rules = []                       # [{ from = "^src/ui/", to = "^src/db/", reason = "UI goes through services" }]
layers = []                      # ["^src/ui/", "^src/services/", "^src/db/"]
components = []                  # [{ name = "api", include = ["src/api/"], exclude = [] }]
groups = []                      # [{ name = "frontend", include = ["web/", "mobile/"] }]
flatten = []                     # ["src/main", "src/main/java"]
add_dependencies = []            # [{ source = "src/a.py", target = "src/b.py", count = 1 }]
remove_dependencies = []
merge_data_stores = []           # [{ name = "main", stores = ["default", "ShopContext"] }]
history_months = 12
process_metrics = true

[security]
model = "owasp-top10-2021"
scanners = []                    # empty: every supported scanner found
rules = []                       # extra Opengrep/Semgrep rule files or directories
include = []
exclude = []
enabled_rules = []
disabled_rules = []
sla_days = { critical = 14, high = 30, medium = 60, low = 90 }

[reliability]
model = "reliability-top10"
scanners = []
rules = []
include = []
exclude = []
enabled_rules = []
disabled_rules = []

[open_source]
source = "all"                   # all | sbom
sbom = []                        # SBOM files to import, besides .spokeshave/sbom/
transitive = false
license_policy = "default"       # or a path to a policy file (see open-source.md)
blocklist = []                   # regexes of internal package names, never sent anywhere
exclude = []                     # [{ purl = "pkg:npm/left-pad", dimension = "activity", reason = "…" }]
osv_database = ""                # path to an offline OSV database

[agent]
enabled = true
mode = "continue-once"           # continue-once | notify | off
max_findings = 10
budget_seconds = 20
post_edit = false
report_touched = false
session_context = false
nudges = { guardrails = true, architecture_explorer = true, architecture_drift = false, profile = true }

[tools]                          # environment only: SPOKESHAVE__TOOLS__GITLEAKS=/opt/bin/gitleaks

[network]
enabled = false                  # §16
```

**Pattern syntax.** Keys in `[scope]`, `security.include`, `security.exclude`,
`reliability.include`, `reliability.exclude`, `architecture.flatten`, and the `include` and
`exclude` lists of components and groups are gitignore-style globs ([§6.2](#62-categories)); a glob
that does not compile is a configuration error. `architecture.utility`,
`architecture.rules`, `architecture.layers` and `open_source.blocklist` are regular expressions
matched against repository-relative paths (or package names, for the blocklist).

**Precedence.** Command-line flags, then environment variables, then the configuration file, then
the file named by `extends`, then defaults. `extends` takes a local path (never a URL), resolved
relative to the file that contains it; chains are limited to 5 levels. Environment variables are
named `SPOKESHAVE__<SECTION>__<KEY>` (double underscores, case-insensitive) and their values are
parsed as TOML values (for example `SPOKESHAVE__AGENT__MAX_FINDINGS=5`,
`SPOKESHAVE__SCOPE__EXCLUDE='["docs/"]'`). `SPOKESHAVE_DISABLE=1` turns every hook off.

Users can override thresholds under `[model.thresholds]`; a repository that does so is reported as
using model `custom` in every output.

## 15. Output formats

| Format | Used for |
|---|---|
| `text` | Humans in a terminal. No colour when not a TTY or when `NO_COLOR` is set. |
| `json` | Machines: `schema_version`, `verdict`, per-model verdicts, `ratings`, `findings`, `notes`; described by a JSON Schema published with each release. |
| `sarif` | Code scanning (SARIF 2.1.0): one run per tool, rules with help text, `security-severity` for security findings, Spokeshave fingerprints in `partialFingerprints`. |
| `markdown` | Pull request comments and the agent report: a headline (`passed` or `failed`) with one line per model; a **Failed checks** table (risk, finding, details, location, suggested action); **Non-urgent findings** (collapsed); **Things that went well** (fixed and improved findings); and a **ratings** table with columns *system at base*, *changed code before*, *new and changed code*. Top 10 findings by default, all with `--detail-level full`. |
| `junit` | CI test reports: one test case per model verdict, failures for failing models. |
| `github` | GitHub Actions workflow annotations. |
| runtime | Hook output for `claude-code`, `codex` and `generic` runtimes ([§12.1](#121-hook-contract)). |

`spokeshave check --out <dir>` writes `feedback.md`, one `<model>.json` per model, `junit.xml` and
`report.sarif` at once.

## 16. Security and privacy

1. **No telemetry.** Spokeshave collects nothing about its users or their code
   ([ADR 0004](adr/0004-local-first.md)).
2. **Network off by default.** With `network.enabled = false` (and without `--network`) Spokeshave
   and the scanners it runs make no network requests; scanners are started with their own network
   features (registries, metrics, update checks) disabled.
   Capabilities that need the network print `not run: needs network`. When enabled, it only
   contacts: `api.osv.dev` (vulnerabilities), `api.deps.dev` (package metadata, licenses,
   versions), and the public registries of the ecosystems in use. It only sends package
   identifiers (ecosystem, name, version), never for packages matching `open_source.blocklist`.
   Responses are cached in the user cache directory for 24 hours.
3. **Never execute analysed code.** Spokeshave reads files and git objects. It does not import,
   evaluate, build or test the repository, never runs package managers, and runs only external tools
   that do not load code, plugins or executable configuration from the repository
   ([§9.3.1](#931-sources)), on explicit file lists.
4. **Untrusted input.** Repository content is untrusted. Parsers have size and time limits;
   pathological input yields `not run: file too complex`, never a crash or a hang. Paths are
   normalised and confined to the repository.
5. **Prompt-injection resistance.** Agent-facing output is built from templates and measured values.
   It includes identifiers (file, unit and component names) but no other text from the repository,
   with these explicit exceptions, each quoted and limited to 1,000 characters: the behaviour
   guidance in `.spokeshave/profile.md` (the `profile` nudge), triage remarks and evidence (returned
   by `get_finding`), and rule messages of scanner rules. Rule messages are taken from the rule
   definition without metavariable substitution, so matched source code never appears in them.
6. **Secrets.** Secret findings show the rule, file and line, never the secret. Scanner output that
   contains secrets is redacted before it is stored or rendered: an imported SARIF file is stored
   without result messages, snippets, code flows and fixes. Fingerprints of secret findings hash
   the masked line (the name before the value), never the value, so a published fingerprint cannot
   be used to guess a weak secret.
7. **Authors.** Git author identities used for process metrics stay in memory and are reduced to
   counts; they appear in output only with `--show-authors`. Triage ledger entries record the git
   identity of whoever made the decision, as a commit would.
8. **Writes.** Spokeshave writes only to `.spokeshave/` in the repository; to `spokeshave.toml`,
   `.gitignore`, `.gitattributes` and `AGENTS.md` or `CLAUDE.md` on `init` (the last two only with
   `--agents-md`); to the user cache and state directories; and to files named on the command line.
9. **Supply chain.** Releases are built in GitHub Actions, published to PyPI with trusted
   publishing and build attestations, and tagged from `main` only. Plugin manifests pin the engine
   version they invoke.

## 17. Performance

Budgets on a 2023-class laptop, for a 200,000-LOC repository, with warm caches:

| Operation | Budget (p95) |
|---|---|
| `prompt` hook | 150 ms |
| `stop` hook, change of ≤ 20 files, maintainability and architecture only | 3 s |
| `stop` hook including external scanners on changed files | 20 s (the default `agent.budget_seconds`) |
| `guardrails_quality_check` for one file | 1 s |
| `spokeshave analyze`, maintainability and architecture, cold cache | 60 s |

Extraction results are cached by content hash in the user cache directory, so base versions and
unchanged files are parsed once. A benchmark job tracks these numbers on pinned open-source
repositories and blocks a release when a budget regresses by more than 20%.

## 18. Compatibility and versioning

Spokeshave follows [Semantic Versioning](https://semver.org/). Public API:

- CLI commands, options and exit codes,
- the configuration schema,
- the JSON report and findings schema (`schema_version`),
- rule IDs and fingerprint definitions,
- MCP tool names, parameters and result fields,
- the hook contract,
- the triage ledger format.

Before 1.0, minor releases may break public API; the changelog calls it out. From 1.0, breaking
changes need a major release, and deprecated items keep working for at least one minor release with
a warning. Quality model versions (`spokeshave-2026`) are independent of package versions: a new
model version is a new name, and the previous one stays selectable for at least a year.

## 19. Quality assurance

- **Unit tests** for every module, run on Linux, macOS and Windows and on every supported Python.
- **Conformance fixtures** per language: small source files with expected units and metrics
  (`tests/fixtures/units/`), expected dependency edges (`tests/fixtures/deps/`) and expected clones
  (`tests/fixtures/clones/`). They are the normative definition of measurement.
- **Change-check scenarios**: temporary git repositories built in tests, with a base commit and a
  working-tree change, asserting the exact findings and verdicts.
- **Hook contract tests**: recorded payloads from each runtime and the exact expected output.
- **Property-based tests** for diff-range mapping, fingerprint stability and rating monotonicity
  (a worse risk profile never rates higher).
- **Dogfooding**: CI runs `spokeshave check` on its own pull requests.
- **Benchmarks**: [§17](#17-performance).

## 20. Open questions

1. **Call-level resolution.** The first dependency extractors resolve imports and references to
   imported names. Resolving method calls through types (for example `self.repo.save()`) needs
   per-language type inference. How far should we go before precision suffers?
2. **Calibration set.** Which open-source repositories form the open benchmark, how many per
   language, and how do we keep it representative of industrial code?
3. **Entanglement density.** Communication density is reported but not rated, because its published
   normalisation is not public. Should the open benchmark define one?
4. **Knowledge metrics.** The newest public models split knowledge distribution into awareness and
   stability without public definitions. Should Spokeshave define open variants?
5. **Codex hook parity.** Codex's hook events and output fields are close to Claude Code's but not
   identical; the contract tests will show where behaviour must differ.
6. **Coverage input.** Should Spokeshave accept LCOV or Cobertura reports for a testability signal,
   given that it never runs tests itself?

## 21. References

Measurement method and models:

- I. Heitlager, T. Kuipers, J. Visser. *A Practical Model for Measuring Maintainability.* QUATIC
  2007. [doi:10.1109/QUATIC.2007.8](https://doi.org/10.1109/QUATIC.2007.8)
- T. L. Alves, C. Ypma, J. Visser. *Deriving Metric Thresholds from Benchmark Data.* ICSM 2010.
  [doi:10.1109/ICSM.2010.5609747](https://doi.org/10.1109/ICSM.2010.5609747)
- J. Visser et al. *Building Maintainable Software.* O'Reilly, 2016.
- Software Improvement Group, TÜV NORD CERT.
  [*Evaluation Criteria Trusted Product Maintainability*](https://www.softwareimprovementgroup.com/wp-content/uploads/SIG-TUViT-Evaluation-Criteria-Trusted-Product-Maintainability.pdf)
  and its [*Guidance for Producers*](https://softwareimprovementgroup.com/wp-content/uploads/SIG-TUViT-Evaluation-Criteria-Trusted-Product-Maintainability-Guidance-for-producers.pdf)
  (2026 editions). Source of the published risk categories, 4-star limits and sub-characteristic
  mapping used in [§9.1](#91-maintainability).
- Software Improvement Group.
  [*Architecture Quality Model: Guidance for Producers*](https://www.softwareimprovementgroup.com/wp-content/uploads/Guidance-for-producers-Architecture-Quality-Model.pdf)
  (2025). Source of the architecture properties, 4-star limits and mapping in
  [§9.2](#92-architecture).
- Software Improvement Group.
  [*Open Source Health: Guidance for Producers*](https://docs.sigrid-says.com/reference/quality-model-documents/open-source-health.html).
  Source of the risk dimensions, license classes and 4-star conditions in
  [§9.5](#95-open-source-health).
- T. J. McCabe. *A Complexity Measure.* IEEE TSE, 1976.

Standards:

- ISO/IEC 25010:2023, *Product quality model.*
- ISO/IEC 5055:2021, *Automated source code quality measures.*
- [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [CycloneDX](https://cyclonedx.org/), [SPDX](https://spdx.dev/),
  [package URL](https://github.com/package-url/purl-spec)
- [FIRST CVSS v4.0](https://www.first.org/cvss/v4-0/), [CWE Top 25](https://cwe.mitre.org/top25/),
  [OWASP Top 10](https://owasp.org/Top10/), [OpenCRE](https://www.opencre.org/)
- [OSV schema](https://ossf.github.io/osv-schema/), [deps.dev API](https://docs.deps.dev/),
  [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds)

Agent integration:

- [Claude Code hooks](https://code.claude.com/docs/en/hooks) and
  [plugins](https://code.claude.com/docs/en/plugins)
- [Model Context Protocol](https://modelcontextprotocol.io/)
- [Sigrid Axis documentation](https://docs.sigrid-says.com/axis/) and its
  [open-source agent integrations](https://github.com/Software-Improvement-Group/agent-integrations)
  (Apache-2.0), the agent workflow Spokeshave's skills and tools follow.

Tools: [Lizard](https://github.com/terryyin/lizard), [tree-sitter](https://tree-sitter.github.io/).

## Appendix A. Capability matrix

Spokeshave aims to offer, locally and openly, every capability of a commercial code-quality platform
with an agent integration, using the publicly documented Sigrid and Sigrid Axis feature set as the
reference ([§21](#21-references)). This matrix lists each capability and how Spokeshave covers it:

- **Yes**: specified here, delivered in the listed milestone ([roadmap](ROADMAP.md)).
- **Equivalent**: the need is met differently, because Spokeshave is local and has no server.
- **Not planned**: with the reason.

Spokeshave is independent and not affiliated with Software Improvement Group. Product names are
trademarks of their owners. "Covered" means "the same kind of capability", not "the same numbers".

### A.1 Maintainability

| Capability | Spokeshave | Milestone |
|---|---|---|
| Units, modules, files and components per technology | Yes ([§4](#4-concepts-and-definitions), [§8](#8-language-support)) | M1 (units), M3 (dependencies) |
| Cleaned LOC (no blank or comment lines) | Yes | M1 |
| Technology auto-detection with manual override | Yes (`scope.languages`) | M1 |
| Production and test classification with overrides | Yes ([§6](#6-analysis-scope)) | M1 |
| Default excludes plus user excludes | Yes (`scope.default_excludes`, `scope.exclude`) | M1 |
| Generated and third-party code excluded | Yes | M1 |
| Component depth | Yes (`maintainability.component_depth`) | M1 |
| Explicit components shared by all models | Yes (`architecture.components`) | M3 |
| Duplication: literal clones, 6-line threshold, redundant-LOC % | Yes ([§9.1.3](#913-duplication)) | M1 |
| Unit size, complexity and interfacing risk profiles | Yes, same category edges | M1 |
| Module coupling (fan-in) risk profile | Yes | M3 |
| Component independence | Yes | M3 |
| Component entanglement with cyclic, indirect cyclic and transitive violations | Yes; density reported, not rated ([§9.1.6](#916-component-entanglement)) | M3 |
| COBOL-like thresholds | Not planned: no COBOL support | — |
| Volume in LOC | Yes, reported, not rated | M1 |
| Volume in person-months and person-years | Not planned: conversion factors are not public | — |
| Test code ratio | Yes, reported, usable as objective | M1 |
| Star ratings 0.5–5.5 with rounding rules | Yes ([§9.6.1](#961-rating-scale-and-interpolation)) | M1 |
| Benchmark calibration with yearly model versions and pinning | Equivalent: published 4-star limits, open benchmark, `model.name` | M1 (pinning), M7 (calibration) |
| Aggregation weighted by technology volume | Yes | M1 |
| ISO 25010 sub-characteristics and overall rating | Yes, published mapping, geometric mean | M1 (M3 for component properties) |
| Refactoring candidates per property, LOC-weighted ranking | Yes | M1 |
| Duplication details: occurrences, redundant LOC, same file or component | Yes | M1 |
| Finding status, remarks, audit trail | Yes, triage ledger | M2 |
| Delta quality: new, changed, new and changed, removed code | Yes (`spokeshave delta`) | M6 |
| Per-file before and after rating, risk change | Yes | M6 |
| Code explorer: tree, treemap, source with findings | Equivalent: static HTML report; SARIF in IDE SARIF viewers | M6 |
| Component-level ratings | Yes | M3 |
| Rating trends | Yes, snapshots | M6 |
| Static explanation per finding | Yes, rule guidance and `spokeshave explain` | M1 |

### A.2 Change feedback (CI)

| Capability | Spokeshave | Milestone |
|---|---|---|
| Feedback mode on a change | Yes (`spokeshave check`) | M1 |
| Publish mode for a baseline | Equivalent: no server; the base revision is the baseline ([ADR 0005](adr/0005-judge-changes-against-the-base-revision.md)), snapshots for trends | M1, M6 |
| Whole touched files rated (boy-scout rule) | Yes ([§11.1](#111-procedure)) | M1 |
| Maintainability verdict achieved / improved / unchanged / worsened, failing only on worsened | Yes ([§11.4](#114-verdict)) | M1 |
| Per-property objectives in the verdict | Yes | M1 |
| Security verdict on new findings above the objective | Yes | M4 |
| Open-source verdict failing only when a fix exists | Yes | M5 |
| Architecture feedback with activity, warning only | Yes | M3 |
| Stacked exit codes per capability | Equivalent: exit 1 with per-model verdicts in JSON and JUnit | M1 |
| Markdown report (failed, non-urgent, went well, ratings), JSON per model, JUnit | Yes ([§15](#15-output-formats)) | M1 |
| Static HTML report | Yes | M6 |
| Pull request comments | Yes, through the GitHub Action ([§12.11](#1211-ci)); recipes for other platforms | 1.0 |
| Detail level | Yes (`--detail-level`) | M1 |
| Capability selection | Yes (`--models`) | M1 |
| Multi-repository systems | Equivalent: multi-repository overview from snapshots | M6 |
| Anonymised git history | Equivalent: history read locally, authors reduced to counts | M3 |
| Proxy and custom CA | Yes, standard `HTTPS_PROXY` and system trust store | M5 |
| Scope file with JSON Schema | Yes (`spokeshave.toml`) | M1 |
| Ingest SARIF, SBOM and metadata files from the repository | Yes (`.spokeshave/sarif/`, `.spokeshave/sbom/`, `[project]`) | M4, M5 |
| Configuration through environment variables | Yes | M1 |
| Upload limits and remote timeouts | Not applicable: nothing is uploaded | — |

### A.3 Architecture

| Capability | Spokeshave | Milestone |
|---|---|---|
| Graph of components, files, data stores, entities, groups | Yes ([§9.2](#92-architecture)) | M3 |
| Endpoints, middleware and runtime observations | Not planned before 1.0 | — |
| Code call, interface call, data access, co-evolution, duplication edges | Yes | M3 |
| Cross-language and REST call detection | Yes, per supported framework | M3 onwards |
| Data store and entity detection | Yes, per supported framework | M3 |
| Git-history metrics: churn, co-evolution, authorship | Yes | M3 |
| Code breakdown, component coupling, adjacency, cohesion, communication centralization | Yes | M3 |
| Data coupling, bounded evolution, component freshness | Yes | M3 |
| Knowledge distribution | Yes | M3 |
| Knowledge awareness and team stability | Not planned until defined openly: no public definition ([§20](#20-open-questions)) | — |
| Five architecture sub-characteristics with recursive, volume-weighted aggregation | Yes | M3 |
| Benchmarked architecture ratings | Equivalent: published 4-star limits, open benchmark | M3, M7 |
| Utility role, detected by name and configurable | Yes | M3 |
| Undesirable dependency rules with type and direction | Yes, plus layers | M3 |
| Automatic cyclic dependency flagging | Yes | M3 |
| Manual corrections: add and remove dependencies, merge data stores, flatten directories, groups | Yes | M3 |
| Renaming elements | Not planned: local paths are the names | — |
| Disable process metrics | Yes (`architecture.process_metrics`) | M3 |
| Interactive explorer | Equivalent: `architecture-explorer` agent and MCP tools; graph view in the HTML report | M3, M6 |
| Dependency to code-location drill-down | Yes, edges keep line pairs | M3 |
| Graph export as JSON, CSV and Graphviz | Yes | M3 |

### A.4 Security and reliability

| Capability | Spokeshave | Milestone |
|---|---|---|
| Own rule set plus orchestration of third-party analysers | Yes ([§9.3.1](#931-sources)) | M4 |
| Enable or disable analysers and rules; security-specific scope | Yes | M4 |
| SARIF import, including Fortify and Checkmarx exports, keeping external triage | Yes | M4 |
| Manual findings | Yes (`spokeshave findings add`) | M4 |
| CVSS-based severity from a CWE benchmark with deployment type | Yes ([§9.3.3](#933-severity)) | M4 |
| Severity bands information to critical | Yes | M4 |
| Impact and Exploitability labels | Yes | M4 |
| OWASP Top 10, CWE Top 25, ISO 5055, PCI DSS 4, OWASP ASVS, OWASP LC/NC Top 10 categorisation | Yes, as mapping data files | M4 onwards |
| Vendor-specific security model | Not planned: not publicly defined | — |
| Security rating from per-category maximum severity | Equivalent: own table ([§9.3.4](#934-security-rating)) | M4 |
| Statuses raw, refined, will fix, risk accepted, false positive, fixed | Yes ([§10.4](#104-statuses-and-triage)) | M2 (ledger), M4 |
| Fingerprints for auto-fixed, re-opening and deduplication | Yes ([§10.3](#103-fingerprints)) | M4 |
| Activity new, recurring, resolved | Yes | M4 |
| Grouping by activity, tool, severity, status, CWE, location, model | Yes (`spokeshave findings --group-by`) | M4 |
| Remarks and audit trail | Yes | M2 |
| Organisation-wide rule exclusion | Equivalent: shared base configuration (`extends`) | M6 |
| Findings export as JSON and SARIF; edit through CLI and MCP | Yes | M4 |
| CWE and OpenCRE links | Yes | M4 |
| New-finding notifications to chat tools | Not planned: CI can post the JSON or SARIF output | — |
| Process metrics: open versus resolved, time to resolve, remediation deadlines | Yes | M4 (deadlines), M6 (trends) |
| Reliability findings with a top-10 and an ISO 5055 categorisation | Yes ([§9.4](#94-reliability)) | M4 |
| Reliability triage and max-severity objective | Yes | M4 |

### A.5 Open-source health

| Capability | Spokeshave | Milestone |
|---|---|---|
| Manifests and lockfiles of the major package ecosystems | Yes, the formats listed in [§9.5.1](#951-inventory) | M5 |
| Unmanaged JAR, DLL and JavaScript detection | Yes | M5 |
| Production-only scope; optional transitive scanning | Yes | M5 |
| Vulnerabilities, CVSS v4 preferred | Yes, from OSV (which aggregates GitHub, PyPA, RustSec, Go and other advisory databases) | M5 |
| Additional commercial vulnerability feeds | Not planned: they need accounts | — |
| License detection, SPDX expressions, least-restrictive rule, risk classes | Yes | M5 |
| Freshness, activity, stability and management risk | Yes | M5 |
| Ratings per dimension and overall | Yes, published 4-star conditions | M5 |
| Blocklist for internal packages; exclusions with reasons | Yes | M5 |
| Fixable versus unfixable, next and latest versions | Yes | M5 |
| CycloneDX 1.6 export with risk properties; SPDX export | Yes ([§9.5.4](#954-sbom)) | M5 |
| CycloneDX and SPDX import with enrichment, merged or SBOM-only | Yes | M5 |
| Multi-repository open-source overview and library inventory | Yes | M6 |
| AI technology inventory (LLM SDKs, ML, agent frameworks, MCP, AI infrastructure) | Yes ([§9.5.5](#955-ai-technology-inventory)) | M5 |

### A.6 Objectives, reports and portfolio

| Capability | Spokeshave | Milestone |
|---|---|---|
| Objectives per repository, all objective types | Yes ([§9.6.2](#962-objectives)) | M1–M5 |
| Organisation-wide objectives with per-repository overrides | Equivalent: `extends` a shared base configuration | M6 |
| Objective status and delta over a period | Yes | M1, M6 |
| Repository metadata (deployment type, criticality, lifecycle, teams) | Yes: `project.deployment` drives severity; `[project.metadata]` groups the overview | M4, M6 |
| Portfolio overview: ratings, objective progress, hotspots, improving and declining | Yes, static multi-repository report | M6 |
| Management dashboard: security process and quality | Yes, in the report (process metrics, ratings, objectives) | M6 |
| Technical debt and maintenance effort in person-years; modernisation scenarios | Not planned: the underlying models are not public | — |
| Generated slide decks | Not planned: HTML and Markdown reports instead | — |
| Users, roles, single sign-on, API tokens | Not applicable: access is access to the repository | — |
| REST API | Equivalent: CLI with JSON output and the MCP server | M1–M5 |

### A.7 Agent integration

| Capability | Spokeshave | Milestone |
|---|---|---|
| MCP server | Yes, local stdio, no token ([§12.6](#126-mcp-server)) | M2 |
| Restricting the exposed tools | Yes (`spokeshave mcp --tools`) | M2 |
| `guardrails_quality_check`, `check_changes`, `get_finding`, `update_finding` | Yes | M2 |
| `maintainability_get_ratings`, `maintainability_get_findings` | Yes | M2 |
| `architecture_get_internal`, `architecture_get_external_deps`, `architecture_get_worst_dirs`, `architecture_get_findings` | Yes | M3 |
| `security_get_findings`, `reliability_get_findings` | Yes | M4 |
| `opensource_get_risks`, `opensource_get_vulnerabilities` | Yes | M5 |
| Skills `setup`, `change-feedback`, `diagnose`, `autofix` | Yes ([§12.7](#127-plugin-skills-and-agents)) | M2 |
| Skills `architecture-drift`, `explore-architecture`; agent `architecture-explorer` | Yes | M3 |
| Skill `triage-findings` | Yes | M4 (security, reliability), M5 (open source) |
| Agent `dependency-researcher` | Yes | M5 |
| Handovers between skills | Yes ([§12.8](#128-handovers)) | M2 |
| Committed profile with behaviour guidance | Yes ([§12.9](#129-profile-and-security-context)) | M2 |
| Security context file for triage | Yes | M4 |
| Prompt nudges, each toggleable | Yes ([§12.4](#124-nudges)) | M2 |
| Automatic change check when the agent finishes | Yes, beyond the reference: the Stop hook ([ADR 0003](adr/0003-advisory-by-default.md)) | M2 |
| Standing instructions in `AGENTS.md` or `CLAUDE.md` | Yes (`spokeshave init --agents-md`) | M2 |
| Git hooks and the pre-commit framework | Yes, advisory ([§12.10](#1210-git-hooks-and-pre-commit)) | M2 |
| Claude Code plugin marketplace; Codex plugin; skills for other agents | Yes | M2 |
| MCP configuration recipes for other agents | Yes, documentation | M2 |
| Hosted or on-premise MCP deployment | Not applicable: runs on the developer's machine | — |
| AI-assisted development dashboard: output quality of new and changed code over time | Yes, from delta quality and snapshots | M6 |
| AI adoption and delivery speed analytics | Not planned before 1.0: adoption needs AI-code detection; speed needs forge data | — |

### A.8 Other

| Capability | Spokeshave | Milestone |
|---|---|---|
| AI-generated code detection | Not planned before 1.0: needs an open, well-labelled training corpus; to be proposed as an ADR | — |
| AI-generated explanations | Equivalent: the agent explains findings using the MCP tools; the engine stays deterministic | M2 |
| Hotspots | Yes: change activity in prioritised findings and in the overview | M6 |
| IDE extensions | Equivalent: SARIF output for IDE SARIF viewers; the agent integration | M1 |
| Offline, local analysis | Yes, by design | M1 |
| Capabilities without a public definition | Not planned until publicly defined | — |

## Appendix B. Example outputs

### B.1 Stop hook report to the agent

```text
spokeshave: failed. maintainability worsened (changed code 4.1 → 3.2, objective 3.5)
model: spokeshave-2026 (uncalibrated), base: origin/main

1. src/checkout/discounts.py:88 apply_discount
   unit complexity 14 (was 6), guideline ≤ 5 [worsened, medium]
   Extract branches into well-named units, return early, or replace conditionals with a lookup or polymorphism.
2. src/checkout/discounts.py:131
   A block of 9 lines occurs 2 times across components (9 redundant lines). [introduced, low]
   Extract the shared code into one unit and call it from every place that duplicated it.
3. src/checkout/api.py:22 -> src/db/models.py
   new dependency checkout -> db bypasses the entry modules of db [BYPASSED_GATEWAY, low]
   Depend on the component through its entry modules instead of its internals.

Fix the cause. Do not split code arbitrarily, suppress rules, or change tests to make findings
disappear. If you leave a finding, say why.
```

### B.2 Change check in a pull request (Markdown)

```markdown
## Spokeshave: ❌ failed

- Maintainability: worsened (new and changed code 3.2, objective 3.5)
- Security: passed (no new findings above high)
- Open-source health: passed
- Architecture: 1 new dependency (warning)

### Failed checks
| Risk | Finding | Details | Location | Action |
|---|---|---|---|---|
| 🟠 medium | Unit complexity | unit complexity 14 (was 6), guideline ≤ 5 | `src/checkout/discounts.py:88` | Extract branches into well-named units, return early, or replace conditionals with a lookup or polymorphism. |

### Things that went well
You fixed 2 findings and improved 1.

### Ratings
| Property | System at base | Changed code before | New and changed code |
|---|---|---|---|
| Unit complexity | 3.9 | 4.1 | 3.2 |
```
