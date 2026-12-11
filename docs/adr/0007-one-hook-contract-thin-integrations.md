# 0007. One hook contract, thin agent integrations

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave should work with Claude Code, Codex and other agents, plus git hooks, pre-commit and CI.
Each runtime has its own hook events, payload shapes and output conventions, and these change over
time. Putting analysis logic in each integration would multiply bugs and drift.

## Decision

We will expose one engine through one CLI. Every integration is a thin adapter that:

1. receives its runtime's payload,
2. calls `spokeshave hook <event> --runtime <name>`, which normalises the payload, runs the engine
   and renders the runtime's expected output,
3. contains no analysis logic of its own.

The MCP server is another adapter over the same engine. MCP tools mirror the agent-facing concepts
agents already know from established quality platforms (a guardrail check on a file, ratings,
findings by model, architecture neighbourhood queries, finding status updates), so prompts and
skills written for that workflow carry over. Tool names are listed in SPEC §12.6 and are public API.

## Consequences

- One place to fix bugs; runtime adapters are a few dozen lines each, plus contract tests with
  recorded payloads.
- Adding a runtime means adding a payload normaliser and a renderer, not a new analyser.
- We must track runtime hook changes; contract tests fail loudly when a recorded payload shape no
  longer parses.

## Alternatives considered

- **Separate plugins per runtime with their own logic**: faster to start, but they drift apart.
- **MCP only**: MCP tools are pulled by the agent when it remembers; hooks are pushed at the right
  moment. We need both.
