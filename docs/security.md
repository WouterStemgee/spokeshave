# Security and reliability

Security and reliability are findings-based models ([SPEC §9.3](SPEC.md#93-security),
[§9.4](SPEC.md#94-reliability)): lists of findings to triage, with a rating derived from the open ones.
This page describes where the findings come from in this version.

## Sources

| Source | Model | Runs when |
|---|---|---|
| Built-in rules | security, reliability | always, in-process |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | security (`security/secret`) | installed |
| [Bandit](https://github.com/PyCQA/bandit) | security | installed |
| [Opengrep](https://github.com/opengrep/opengrep) or Semgrep CE | security, reliability | installed and `security.rules` / `reliability.rules` name rule files |
| [Ruff](https://github.com/astral-sh/ruff) (bugbear and pylint error rules, repository configuration ignored) | reliability | installed |
| SARIF files | security, reliability | imported with `spokeshave import-sarif`, or placed in `.spokeshave/sarif/` |

**How scanners run:**

- Only scanners that read source text run: none of them loads code or plugins from the repository.
- Opengrep and Semgrep run with metrics off and only the rule files you list; when both are
  installed, Opengrep runs.
- Gitleaks and Bandit read a temporary tree of links to the files git does not ignore, so
  dependencies and build output are skipped.

Tools that would execute repository code (ESLint, Clippy, golangci-lint plugins, RuboCop plugins,
SpotBugs) are import-only: run them in your own build and import their SARIF.

`spokeshave ratings` lists the scanners that ran and the ones that are missing. Choose scanners with
`security.scanners` and `reliability.scanners`, or point to them with `[tools]`.

## Built-in rules

The built-in rules favour precision over recall. They match single lines of code, skipping comments
and blank lines.

| Rule | CWE | Severity | Languages |
|---|---|---|---|
| `security/spokeshave/hardcoded-credential` | 798 | high | all |
| `security/spokeshave/weak-hash` | 328 | medium | Python, JavaScript, TypeScript, Java, Kotlin, Go, C# |
| `security/spokeshave/tls-verification-disabled` | 295 | high | Python, JavaScript, TypeScript, Go, Java, Kotlin, C# |
| `security/spokeshave/command-injection` | 78 | high | Python, JavaScript, TypeScript, Go |
| `security/spokeshave/code-injection` | 95 | high | Python, JavaScript, TypeScript |
| `security/spokeshave/sql-injection` | 89 | high | Python, JavaScript, TypeScript, Java, Kotlin, Go |
| `security/spokeshave/unsafe-deserialization` | 502 | high | Python, Java, Kotlin |
| `security/spokeshave/debug-enabled` | 489 | medium | Python |
| `reliability/spokeshave/bare-except` | 396 | low | Python |
| `reliability/spokeshave/mutable-default-argument` | 1188 | low | Python |
| `reliability/spokeshave/swallowed-exception` | 390 | low | Python, JavaScript, TypeScript |

`spokeshave explain <rule>` shows a rule's definition and how to fix it.

The severities above are used until findings get their score from the CWE benchmark
([SPEC §9.3.3](SPEC.md#933-severity), milestone M4, part 2).

A hard-coded credential is flagged only when all of these hold:

- the value is assigned to a name like `password`, `secret`, `api_key` or `token`;
- the value is at least 8 characters;
- the value is not a placeholder;
- the value contains a digit, or a symbol other than `-` and `_`.

## Scope

Findings come from production code, plus the files matching `security.include` (or
`reliability.include`), minus those matching `security.exclude`. Secrets are reported anywhere
except in excluded and vendored files.

Disable rules with `security.disabled_rules`. List rules in `security.enabled_rules` to keep only
those.

## In the change check

`spokeshave check --models security,reliability` does three things:

- It runs the built-in rules on both versions of the changed files.
- It reports findings on changed lines that did not exist at the base revision, as `introduced`.
- It looks for secrets in the changed files and in the change's commits.

The verdict fails when an introduced finding is more severe than `objectives.security_max_severity`
(or `reliability_max_severity`), and always fails when a secret is introduced. Secrets are never
shown, only the rule that matched and where.

## Rating

The rating looks at the highest severity of open findings (`RAW`, `REFINED`, `WILL_FIX`) per
category of the security model ([SPEC §9.3.4](SPEC.md#934-security-rating)). Until findings carry
categories (milestone M4, part 2), they all count as one category.
