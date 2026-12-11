# 0011. Implement the MCP server without the SDK

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave exposes its tools to agents through the Model Context Protocol (SPEC §12.6). The official
Python SDK implements every transport and feature of the protocol, and depends on a web stack
(HTTP servers, validation and async libraries). Spokeshave needs only one transport (stdio) and one
feature (tools), and it is installed into agent hooks where install size and start-up time matter.
The stdio transport is newline-delimited JSON-RPC 2.0, and the tools subset is a handful of methods:
`initialize`, `ping`, `tools/list` and `tools/call`, plus notifications that need no answer.

## Decision

We will implement the stdio MCP server in Spokeshave itself (`spokeshave.mcp`), without the SDK:

- support both protocol eras on stdio: the legacy handshake (`initialize`, answered with the
  client's version when we support it, otherwise our latest legacy version, and `ping`) and the
  stateless versions from `2026-07-28` (`server/discover`, per-request `_meta` validated on every
  request, `resultType` and cache hints on results), choosing per request,
- answer `tools/list` and `tools/call`, ignore notifications, never exit on an unknown method, and
  use the JSON-RPC error codes the protocol prescribes,
- return every tool result both as text content and as `structuredContent`,
- write nothing but protocol messages to stdout; logs go to stderr.

Conformance tests drive the server through a full session over pipes, and the supported protocol
versions are listed in one constant.

## Consequences

- No new runtime dependency; `spokeshave mcp` starts as fast as the CLI.
- We must follow protocol changes ourselves. The tools subset has been stable across protocol
  versions, and the conformance tests make a breaking change visible.
- Features we do not need (resources, prompts, sampling, HTTP transport) are not available. If we
  need them, we revisit this decision.

## Alternatives considered

- **The official SDK**: complete and maintained, but it adds a large dependency tree to every
  install, for a fraction of its features.
- **An optional extra (`spokeshave[mcp]`) with the SDK**: keeps the core small but makes the plugin
  depend on an extra being installed, which is a common source of broken setups.
