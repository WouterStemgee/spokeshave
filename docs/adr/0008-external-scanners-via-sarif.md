# 0008. External scanners as optional adapters, SARIF as interchange

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Security, reliability, secret and dependency findings are best produced by specialised, actively
maintained open-source scanners (for example Opengrep or Semgrep CE, Gitleaks, OSV-Scanner,
language linters). Re-implementing them would be worse and slower. Bundling them would make
installation heavy and tie our releases to theirs. Their licenses differ, and some rule sets have
terms of their own.

Most of these tools can emit [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

## Decision

We will integrate external scanners as optional adapters:

1. An adapter knows how to detect the tool on `PATH` (or at a path in the `[tools]` table; amended in 0.4: from the environment only, never from repository configuration), the minimum version,
   how to run it read-only on a given set of files or lockfiles, and how to map its results.
2. Spokeshave only runs tools that read source without loading code, plugins or executable
   configuration from the repository and without network access. Tools that would execute
   repository-controlled code or need a build (for example ESLint, Clippy, SpotBugs) are supported
   through SARIF import only.
3. SARIF is the interchange format. Adapters for tools without SARIF output convert their JSON.
   Users can also feed any SARIF file into Spokeshave (`spokeshave import-sarif`), so any scanner
   works even without a dedicated adapter.
4. A missing tool is reported once as `not run: <tool> not found (install hint)`, never as an error
   finding.
5. Spokeshave never downloads scanners or rule sets itself. It uses the rules the user configures,
   plus a small set of rules shipped in this repository under the Apache-2.0 license.

## Consequences

- Security and reliability coverage depends on which tools the user has installed; `spokeshave
  doctor` shows what is available and what each missing tool would add.
- Findings from different tools share one schema, one triage ledger and one CWE/OWASP mapping.
- Adapter output mapping needs fixtures per tool version.

## Alternatives considered

- **Bundle scanners**: heavy, license-complex and ties release cadences.
- **Only built-in rules**: far weaker security coverage than the ecosystem's dedicated tools.
