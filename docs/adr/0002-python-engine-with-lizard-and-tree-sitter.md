# 0002. Python engine with Lizard and tree-sitter

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave must measure units (functions, methods, constructors) and dependencies across many
languages, run inside agent hooks with a tight latency budget, and be easy for contributors to
extend. Installing it must not require a compiler toolchain.

Available building blocks:

- [Lizard](https://github.com/terryyin/lizard) (MIT) extracts units with lines of code, McCabe
  complexity, parameter count and token count for over 20 languages from source text, without
  building the project.
- [tree-sitter](https://tree-sitter.github.io/) with prebuilt grammars gives concrete syntax trees
  for dependency extraction (imports, type references, calls) in all mainstream languages, again
  from source text only.
- [uv](https://docs.astral.sh/uv/) makes running a Python tool a single `uvx spokeshave` with no
  pre-installed Python.

## Decision

We will implement the engine in Python (3.11+), distributed on PyPI as `spokeshave` and runnable
through `uvx`. We will use Lizard for unit extraction and unit metrics, and tree-sitter (through
prebuilt grammar wheels) for dependency extraction. Duplication detection is implemented in
Spokeshave itself so that its definition (SPEC §9.1) is exactly what the spec says.

The engine is structured so that the unit extractor and the dependency extractor are interfaces;
Lizard and tree-sitter are the default implementations.

## Consequences

- Contributors can add languages in Python with fixtures; no compiled code in this repository.
- Startup cost of Python (tens of milliseconds) is acceptable within the hook budget (SPEC §17).
- We depend on Lizard's unit boundaries. Where they disagree with the spec's definitions we fix it
  upstream or post-process, with fixtures proving the result.
- Very large repositories may need caching (SPEC §17) to keep full scans fast.

## Alternatives considered

- **Rust**: fastest and a single binary, but a much higher barrier for contributors and a large
  up-front effort before the first useful release.
- **TypeScript/Node**: available wherever Claude Code is, but tree-sitter bindings and metrics
  libraries are less mature for our purposes.
- **Wrapping an existing all-in-one analyser** (for example a SonarQube server or Qlty): either
  needs a server, is not open source, or does not expose the model we specify.
