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
- A scanner is found on `PATH`, or at a path in the environment
  (`SPOKESHAVE__TOOLS__GITLEAKS=/opt/bin/gitleaks`). Repository configuration cannot name one, and a
  program inside the repository runs only from a location git ignores, such as `.venv/`.
- Scanners read a temporary tree of the files in scope, so dependencies, build output and files
  outside the scope are skipped. Gitleaks reads every file git knows.
- Scanners use Spokeshave's settings, not the repository's: `.gitleaks.toml`, `.gitleaksignore`,
  `.semgrepignore`, `.bandit` and Ruff's configuration are ignored, and so are inline
  suppressions (`# nosec`, `# noqa`, `nosemgrep`, `gitleaks:allow`). Accept a finding with
  `spokeshave triage`, which records why.
- Opengrep and Semgrep run with metrics off and only the local rule files you list; when Opengrep
  is installed and enabled, it runs instead of Semgrep. Rule IDs do not depend on where the rule
  files are.
- Ruff reports every result as an error; Spokeshave rates them `low`, and `medium` for pylint
  errors, a `return` in `finally` and a closure over a loop variable.

Tools that would execute repository code (ESLint, Clippy, golangci-lint plugins, RuboCop plugins,
SpotBugs) are import-only: run them in your own build and import their SARIF.

`spokeshave ratings` lists the scanners that ran and the ones that are missing. Choose scanners with
`security.scanners` and `reliability.scanners`.

**Imported SARIF:**

- Results that are not failures (`kind` other than `fail`, `baselineState` `absent`) are skipped.
- Relative paths whose base is a CI checkout directory are read as relative to the repository root.
- Results outside the repository and malformed parts of a file are skipped with a note.
- Gitleaks results become `security/secret` findings.
- `spokeshave import-sarif` stores only what Spokeshave reads: no messages, snippets, code flows
  or fixes, so no source code or secret is kept.

`findings --format sarif` and `check --out report.sarif` write one run per tool, with CWE tags and
`security-severity` on security rules, for code scanning.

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
| `reliability/spokeshave/mutable-default-argument` | 665 | low | Python |
| `reliability/spokeshave/swallowed-exception` | 390 | low | Python, JavaScript, TypeScript |

`spokeshave explain <rule>` shows a rule's definition and how to fix it.

The severities above are the rules' own. Security findings get the severity of their CWE benchmark
score instead (see below); reliability findings keep them.

A hard-coded credential is flagged only when all of these hold:

- the value is assigned to a name like `password`, `secret`, `api_key` or `token`, also with a
  type (`password: str = …`) or a `$` or `@` sigil;
- the name does not end in a word for where or how a credential is used (`_url`, `_path`,
  `_file`, `_name`, `_header`, `_pattern`, `_template`, `_arn`, `_id` and similar);
- the value is at least 8 characters, without spaces (a value with spaces is far more often a
  sentence than a credential);
- the value is not a placeholder, a path, a URL, a pattern or a template;
- the value contains a digit, or a symbol other than `-` and `_`.

A swallowed exception (`except KeyError: pass`) is not flagged when a comment on the line says why.

## Scope

Findings come from production and test code, plus the files matching `security.include` (or
`reliability.include`), minus those matching `security.exclude`. Imported results may also point
at other files git knows, such as Dockerfiles and infrastructure code. Secrets are reported in
every file git knows, minus `security.exclude`.

Disable rules with `security.disabled_rules`. List rules in `security.enabled_rules` to keep only
those. An entry ending in `/` names every rule under it: `security/spokeshave-open-source/` for
every known vulnerability of a dependency. Rules are filtered before findings of different tools are merged, so disabling one tool's
rule never hides another tool's finding. Only findings of different tools merge; when one of them
is a secret, the merged finding is `security/secret`.

## In the change check

`spokeshave check --models security,reliability` does three things:

- It runs the built-in rules on both versions of the changed files.
- It reports findings on changed lines as `introduced`, unless the base version has the same
  finding on an identical line; and base findings as `fixed` only when no identical line still has
  them.
- It looks for secrets on the changed lines of the version it judges (the working tree, the index
  with `--staged`, or the pushed commit in the pre-push hook) and in the change's commits.

The verdict fails when an introduced finding is more severe than `objectives.security_max_severity`
(or `reliability_max_severity`), and always fails when a secret is introduced. Secrets are never
shown, only the rule that matched and where.

## Categories and severity

Findings are categorised by the model in `security.model` (and `reliability.model`) through their
CWEs. The mappings are built by `scripts/build_security_models.py` from views that MITRE publishes
in the CWE catalog. A CWE that a view does not list takes the categories of its nearest listed
ancestors.

| Model | Source |
|---|---|
| `owasp-top10-2021` (default) | CWE view 1344 |
| `owasp-top10-2025` | CWE view 1450 (release candidate 1) |
| `cwe-top25` | CWE view 1435 (2025); each weakness is its own category |
| `iso-5055-security` | CWE view 1305, CISQ security measures; each weakness is its own category |
| `reliability-top10` (default for reliability) | Spokeshave's own categories, mapped from CWE |
| `iso-5055-reliability` | CWE view 1305, CISQ reliability measures |

`pci-dss-4`, `owasp-asvs-5`, `owasp-asvs-4` and `owasp-lcnc-top10` follow once a published CWE
mapping exists to build them from.

Before triage, a security finding's severity comes from the **CWE benchmark**: the average CVSS base
score of the CVEs published in the five years before the model's release that carry the finding's
CWE and the attack vector of `project.deployment`. With fewer than 20 such CVEs, the CVEs of the
CWE's nearest ancestors count instead; when no ancestor has enough, the next more exposed attack
vector's score is used, so less exposure never means a higher severity. Every CWE in the catalog
has a score. `scripts/build_cwe_benchmark.py` builds it from every yearly NVD feed: 159,768 CVEs
published from 2021 to 2025 for `spokeshave-2026`, recorded with the feeds' timestamps in the data
file. Findings show the score as their measure (`cwe_benchmark_cvss`).

- Secrets are always `critical`, also after triage.
- A tool's `information` result keeps that severity.
- Reliability findings keep their rule's or tool's severity.
- After triage, the Impact and Exploitability labels decide, and the measure is dropped.

## Rating

The rating looks at the highest severity of open findings (`RAW`, `REFINED`, `WILL_FIX`, after
triage) per category of the security model ([SPEC §9.3.4](SPEC.md#934-security-rating)). Findings
without a category count as one more category.

## Triage and remediation deadlines

`/spokeshave:triage-findings security` (or `reliability`) goes through the open findings with the
agent. It decides each as a false positive, an accepted risk, a decision for a person (`REFINED`)
or something to fix, and scores its Impact and Exploitability. False positives and accepted risks
need file-and-line evidence and the user's confirmation. The decisions are recorded in
`.spokeshave/triage.jsonl`. `spokeshave triage` records the same decisions from the command line.

An open security finding is due `security.sla_days` days after it was first detected: by default
14 days for critical, 30 for high, 60 for medium and 90 for low. First detection is the commit that
introduced the flagged line (git blame), and deadlines are measured to the committer date of
`HEAD`. `spokeshave ratings` reports the findings past their deadline per severity, and the JSON
output lists the most overdue ones. `security_get_findings` gives each finding its due date.

```toml
[security]
sla_days = { critical = 7, high = 30, medium = 90, low = 180 }
```

## Manual findings

A reviewer records what no tool found with `spokeshave findings add`:

```bash
spokeshave findings add --model security --path app/search.py --line 42 \
  --title "SQL built from the search parameter" --impact HIGH --exploitability HIGH \
  --cwe 89 --remark "reached from the public search form"
```

Manual findings are kept in `.spokeshave/findings.jsonl` (commit it with the triage ledger) and
listed with the tools' findings under the rule `security/manual` (or `reliability/manual`), with
tool `manual`. Their severity comes from the Impact and Exploitability labels and they start as
`REFINED`; the labels, the author (the git identity) and the remark are recorded in the ledger. A
manual finding follows its first line when lines move, and stays where it was when that line
changes. It is resolved by triage, or when its file is removed.

## Activity and grouping

Each finding has an activity: `new`, `recurring` (open again after it was fixed) or `resolved`.
The JSON output of `spokeshave findings` carries it. `spokeshave findings --group-by` groups
findings by `activity`, `tool`, `severity`, `status`, `cwe`, `location` (file) or `model`, as text
or JSON. A finding with several CWEs appears under each of them.
