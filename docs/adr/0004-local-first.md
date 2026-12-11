# 0004. Local-first: no network by default, no telemetry, never execute analysed code

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave runs on developers' machines, inside agent sessions, on proprietary code. Users adopt
open tools precisely because they do not want to send their code or metadata to a service or
create an account. At the same time, some capabilities need public data: vulnerability databases,
package registry metadata (freshness, licenses, activity).

The analysed repository is untrusted input. Running its build, its tests or its scripts would turn
"check my code" into "execute whatever this repository says".

## Decision

We will:

1. Never send telemetry, usage data or crash reports. There is no opt-in either; the code does not
   exist.
2. Make no network requests unless `network.enabled = true` is set in configuration or `--network` is
   passed. Every capability that needs the network says so in its output when it is skipped
   (`not run: needs network`).
3. When the network is allowed, only contact the public data sources listed in SPEC §16 (OSV,
   deps.dev and package registries), only send package names and versions, and never send source
   code, paths or repository identity.
4. Never execute, import or build the analysed code, and never run its scripts or tests. External
   scanners we invoke are also run in modes that only read source.

## Consequences

- Open-source health is partial when offline: vulnerabilities can use an offline database, but
  freshness, activity and license metadata need the network.
- No usage analytics means we learn about problems only from issues; we compensate with good
  diagnostics (`spokeshave doctor`) and easy false-positive reporting.
- Coverage-based metrics (for example CRAP) are out of scope unless the user supplies a coverage
  report produced by their own tooling.

## Alternatives considered

- **Network on by default** (as most SaaS-backed tools are): better out-of-the-box results for
  dependency health, but it surprises users who run Spokeshave on sensitive code.
- **Opt-in telemetry**: still a maintenance and trust burden, for little value at this stage.
