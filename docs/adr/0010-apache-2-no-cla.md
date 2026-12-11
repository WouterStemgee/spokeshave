# 0010. Apache-2.0, no CLA

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave should be usable by individuals and companies without legal friction, and integrate with
an ecosystem (agent plugins, Lizard, tree-sitter, scanners) that is overwhelmingly permissively
licensed. Contributors should not have to sign anything.

## Decision

We will license Spokeshave under the Apache License 2.0, with a `NOTICE` file. Contributions are
accepted under the same license through section 5 of the Apache License ("inbound = outbound"). We
will not use a Contributor License Agreement or require a Developer Certificate of Origin sign-off.

Runtime dependencies must use licenses compatible with distributing Spokeshave under Apache-2.0.
External scanners are invoked as separate processes and are not distributed with Spokeshave.

## Consequences

- An explicit patent grant protects users and contributors.
- No relicensing is possible later without contributors' consent. We accept that.
- Dependency license compatibility is checked in review (and later in CI).

## Alternatives considered

- **MIT**: simpler, but no patent grant.
- **A copyleft license (GPL or AGPL)**: would discourage adoption inside companies and in other
  agent plugins.
