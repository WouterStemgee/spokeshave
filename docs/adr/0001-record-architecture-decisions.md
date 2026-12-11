# 0001. Record architecture decisions

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave measures code and tells coding agents what to fix. Users will only trust it if its
numbers are stable and its behaviour is explainable. Contributors need to know why the measurement
model, defaults and contracts are the way they are, or they will change them by accident.

## Decision

We will record every decision that changes the measurement model, the findings schema, the hook
contract, the configuration format, the set of runtime dependencies, or network behaviour as an
Architecture Decision Record in `docs/adr/`, using the template in `0000-template.md`.

## Consequences

- Design changes take slightly longer, because they need a written rationale.
- The reasoning behind defaults survives maintainer turnover.
- Reviews can point to an ADR instead of re-litigating settled questions.

## Alternatives considered

- **Decisions only in issues and pull requests.** Hard to find later, and scattered across threads.
- **Decisions only in the spec.** The spec says *what*, not *why*, and should stay readable.
