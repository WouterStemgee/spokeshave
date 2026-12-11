# Security policy

Spokeshave runs inside coding agents and git hooks on developers' machines and reads source code
that may contain secrets. We take reports about it seriously.

## Supported versions

Spokeshave is pre-1.0. Only the latest released minor version receives security fixes. Once 1.0
ships, the latest two minor versions will be supported.

| Version          | Supported |
|------------------|-----------|
| latest `0.x`     | yes       |
| older `0.x`      | no        |

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub: go to the repository's **Security** tab and choose
**Report a vulnerability**. Only the maintainers listed in [MAINTAINERS.md](MAINTAINERS.md) can see
the report.

Please include:

- the affected version or commit,
- what an attacker can do and under which conditions,
- a minimal reproduction (a repository layout, a hook payload, or a command line),
- whether you want to be credited, and under which name.

## What to expect

Spokeshave is maintained by volunteers. We aim to:

- acknowledge your report within **7 days**,
- confirm or reject it within **14 days**,
- ship a fix or mitigation for confirmed issues within **90 days**, sooner for severe ones.

We publish fixes as a GitHub Security Advisory with a CVE where applicable, and credit reporters
who want to be credited. Please give us the chance to ship a fix before disclosing publicly; if we
miss the timelines above, you are free to disclose.

## In scope

Examples of issues we want to hear about:

- **Code execution through analysis**: Spokeshave executing, importing or evaluating code from the
  repository it analyses. By design it only parses source text; see
  [SPEC §16](docs/SPEC.md#16-security-and-privacy).
- **Prompt injection through findings**: repository content that makes Spokeshave's hook or MCP
  output carry instructions an agent would follow, beyond the quoted evidence the spec allows.
- **Secret leakage**: secrets from the analysed code, environment or scanner output appearing
  unredacted in reports, hook output, logs or caches.
- **Network access** when the configuration says the run is offline.
- **Path traversal** or writes outside the repository's `.spokeshave/` directory and the user cache.
- **Supply chain**: tampering risks in our release, packaging or plugin distribution.

## Out of scope

- Vulnerabilities in third-party scanners that Spokeshave can invoke (Semgrep, Opengrep, Gitleaks,
  OSV-Scanner and others). Please report those upstream.
- Findings that Spokeshave reports about *your* code. Those are the product working as intended;
  open a regular issue if you think a finding is wrong.
