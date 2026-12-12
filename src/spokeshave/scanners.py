"""External scanners that read source text without running repository code (SPEC §9.3.1, §9.4).

Each scanner runs only when it is installed (on `PATH` or at the path in `[tools]`), with its
network features off, and its results are read as SARIF or JSON. Tools that would execute
repository-controlled code are never run; import their SARIF instead.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from spokeshave.config import Config
from spokeshave.findings import Finding, Location
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.security import Located, fingerprints

TIMEOUT_SECONDS = 300
SECRET_RULE = "security/secret"
LinesOf = Callable[[str], Sequence[str] | None]


@dataclass
class ScanResult:
    """Findings from the scanners that ran, and notes about those that did not."""

    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _tool(config: Config, name: str) -> str | None:
    configured = config.values.get("tools", {}).get(name)
    if isinstance(configured, str) and configured:
        return configured if Path(configured).is_file() else None
    return shutil.which(name)


def _enabled(config: Config, model: str, name: str) -> bool:
    chosen = list(config.get(model, "scanners"))
    return not chosen or name in chosen


def _run(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed arguments, no shell
        arguments,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def scan(repo: Path, config: Config, model: str, lines_of: LinesOf) -> ScanResult:
    """Run the installed scanners for a model."""
    result = ScanResult()
    adapters = _SECURITY if model == "security" else _RELIABILITY
    for name, adapter in adapters:
        if not _enabled(config, model, name):
            continue
        executable = _tool(config, name)
        if executable is None:
            result.notes.append(f"not run: {name} is not installed")
            continue
        try:
            result.findings += adapter(executable, repo, config, lines_of)
            result.ran.append(name)
        except (OSError, subprocess.SubprocessError, SarifError, ValueError) as error:
            result.notes.append(f"not run: {name} failed: {type(error).__name__}")
    return result


def _sarif_output(arguments: list[str], repo: Path) -> dict[str, Any]:
    completed = _run(arguments, repo)
    if not completed.stdout.strip():
        raise SarifError(f"no output (exit status {completed.returncode})")
    return load(completed.stdout)


def _gitleaks(executable: str, repo: Path, config: Config, lines_of: LinesOf) -> list[Finding]:
    del config
    arguments = [executable, "dir", str(repo), "--report-format", "sarif", "--report-path", "-"]
    data = _sarif_output([*arguments, "--redact", "--no-banner", "--exit-code", "0"], repo)
    return secrets(import_findings(data, "security", repo, lines_of), lines_of)


def secrets(found: list[Finding], lines_of: LinesOf) -> list[Finding]:
    """Gitleaks results as `security/secret` findings: critical, never showing the secret."""
    texts = {
        finding.location.path: list(lines_of(finding.location.path) or ()) for finding in found
    }
    prints = fingerprints(
        (Located(SECRET_RULE, f.location.path, f.location.start_line) for f in found), texts
    )
    return [
        replace(
            finding,
            fingerprint=digest,
            rule=SECRET_RULE,
            severity="critical",
            message=f"A secret matching gitleaks rule {finding.rule.rsplit('/', 1)[-1]}.",
            cwe=(798,),
            tool="gitleaks",
            tool_guidance=None,
            location=Location(
                finding.location.path, finding.location.start_line, finding.location.start_line
            ),
        )
        for finding, digest in zip(found, prints, strict=True)
    ]


def _opengrep(
    executable: str, repo: Path, config: Config, lines_of: LinesOf, *, model: str = "security"
) -> list[Finding]:
    rules = [str(item) for item in config.get(model, "rules")]
    if not rules:
        return []  # the built-in rules run in-process; Opengrep only runs the user's rule files
    arguments = [
        executable,
        "scan",
        "--sarif",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
    ]
    for rule in rules:
        arguments += ["--config", str(repo / rule)]
    data = _sarif_output([*arguments, str(repo)], repo)
    return import_findings(data, model, repo, lines_of)


def _bandit(executable: str, repo: Path, config: Config, lines_of: LinesOf) -> list[Finding]:
    del config
    completed = _run([executable, "-r", str(repo), "-f", "json", "-q", "--exit-zero"], repo)
    report = json.loads(completed.stdout or "{}")
    data = {"version": "2.1.0", "runs": [_bandit_run(report)]}
    return import_findings(data, "security", repo, lines_of)


_BANDIT_SEVERITY = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _bandit_run(report: dict[str, Any]) -> dict[str, Any]:
    """Bandit's JSON report as a SARIF run."""
    results, rules = [], {}
    for issue in report.get("results") or []:
        rule_id = str(issue.get("test_id") or "bandit")
        cwe = (issue.get("issue_cwe") or {}).get("id")
        rules[rule_id] = {
            "id": rule_id,
            "shortDescription": {"text": str(issue.get("test_name") or rule_id).replace("_", " ")},
            "properties": {"tags": [f"CWE-{cwe}"] if cwe else []},
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": _BANDIT_SEVERITY.get(str(issue.get("issue_severity")), "warning"),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(issue.get("filename"))},
                            "region": {"startLine": issue.get("line_number") or 1},
                        }
                    }
                ],
            }
        )
    return {
        "tool": {"driver": {"name": "bandit", "rules": list(rules.values())}},
        "results": results,
    }


def _ruff(executable: str, repo: Path, config: Config, lines_of: LinesOf) -> list[Finding]:
    del config
    # --isolated ignores the repository's configuration: Spokeshave's own rule selection.
    arguments = [executable, "check", "--isolated", "--select", "B,PLE", "--output-format", "sarif"]
    completed = _run([*arguments, "--exit-zero", "--no-cache", str(repo)], repo)
    return import_findings(load(completed.stdout), "reliability", repo, lines_of)


def _opengrep_reliability(
    executable: str, repo: Path, config: Config, lines_of: LinesOf
) -> list[Finding]:
    return _opengrep(executable, repo, config, lines_of, model="reliability")


Adapter = Callable[[str, Path, Config, LinesOf], list[Finding]]
_SECURITY: tuple[tuple[str, Adapter], ...] = (
    ("gitleaks", _gitleaks),
    ("opengrep", _opengrep),
    ("semgrep", _opengrep),
    ("bandit", _bandit),
)
_RELIABILITY: tuple[tuple[str, Adapter], ...] = (
    ("ruff", _ruff),
    ("opengrep", _opengrep_reliability),
    ("semgrep", _opengrep_reliability),
)


def change_secrets(repo: Path, config: Config, base: str, lines_of: LinesOf) -> list[Finding]:
    """Secrets in the commits between the base revision and `HEAD` (SPEC §9.3.1, §11.3)."""
    executable = _tool(config, "gitleaks")
    if executable is None or not _enabled(config, "security", "gitleaks"):
        return []
    with tempfile.TemporaryDirectory(prefix="spokeshave-gitleaks-") as directory:
        report = Path(directory) / "report.sarif"
        _run(
            [
                executable,
                "git",
                str(repo),
                f"--log-opts={base}..HEAD",
                "--report-format",
                "sarif",
                "--report-path",
                str(report),
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
            ],
            repo,
        )
        if not report.is_file():
            return []
        data = load(report.read_text(encoding="utf-8"))
    return secrets(import_findings(data, "security", repo, lines_of), lines_of)
