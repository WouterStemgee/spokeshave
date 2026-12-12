# Architecture decision records

We record decisions that shape Spokeshave as short Architecture Decision Records (ADRs), following
[Michael Nygard's format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).
[GOVERNANCE.md](../../GOVERNANCE.md) says which changes need one.

## Process

1. Copy [`0000-template.md`](0000-template.md) to the next free number with a short, kebab-case
   title.
2. Fill it in with status `Proposed` and open a pull request containing the ADR (and, ideally, the
   change it decides).
3. When the pull request is merged, the status becomes `Accepted`. A later ADR that replaces it sets
   the old one to `Superseded by NNNN` and links both ways.

ADRs are never deleted. They are the project's memory of *why*.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-python-engine-with-lizard-and-tree-sitter.md) | Python engine with Lizard and tree-sitter | Accepted |
| [0003](0003-advisory-by-default.md) | Advisory by default, one continuation per change | Accepted |
| [0004](0004-local-first.md) | Local-first: no network by default, no telemetry, never execute analysed code | Accepted |
| [0005](0005-judge-changes-against-the-base-revision.md) | Judge changes against the base revision, not a stored baseline | Accepted |
| [0006](0006-open-quality-model.md) | An open, documented quality model and an open benchmark | Accepted |
| [0007](0007-one-hook-contract-thin-integrations.md) | One hook contract, thin agent integrations | Accepted |
| [0008](0008-external-scanners-via-sarif.md) | External scanners as optional adapters, SARIF as interchange | Accepted |
| [0009](0009-committed-triage-ledger.md) | Findings triage in a committed ledger | Accepted |
| [0010](0010-apache-2-no-cla.md) | Apache-2.0, no CLA | Accepted |
| [0011](0011-mcp-server-without-sdk.md) | Implement the MCP server without the SDK | Accepted |
